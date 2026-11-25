"""SSH public keys as the enrollment takes them: one line as ssh-keygen writes it (its type, its base64 key, a comment),
checked to be what it says it is, never a private key; its SHA256 fingerprint as OpenSSH prints it; the lines a
receiving sshd reads (an authorized_keys file managed apart from the account's own, or the answer of an
AuthorizedKeysCommand); and the pinned host key a Droplet checks before it says its enrollment password.

The standard library alone: the Droplet's agent (agent.py) has a copy of the few lines it needs, since it runs there
with nothing of Liminal's."""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

# What is taken: the types OpenSSH 9 offers by default and the hardware keys'; RSA only at RSA_LEAST bits or more
# (OpenSSH's own floor is 1024; NIST's advice for keys in use past 2030 is 3072).
KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-rsa")
HOST_KEY_TYPE = "ssh-ed25519"  # the endpoint's host key: one ed25519 key, the only one pinned and offered
RSA_LEAST = 3072
LINE_MOST = 16 << 10  # a public key's line at most (an RSA 16384-bit key's is under 3 KB)
COMMENT = re.compile(r"[^A-Za-z0-9@._:+=-]")  # what a comment may hold here: anything else is taken out
MANAGED = "# managed by Liminal's enroll plugin (plugin-platform-enroll): replaced whole at every change"


class KeyRefused(ValueError):
    """A key that is not taken, in words that never repeat a private key."""


@dataclass(frozen=True)
class PublicKey:
    type: str
    blob: bytes
    comment: str = ""

    @property
    def b64(self) -> str:
        return base64.b64encode(self.blob).decode("ascii")

    @property
    def line(self) -> str:
        """The key's one line, its comment after it when it has one."""
        return f"{self.type} {self.b64}" + (f" {self.comment}" if self.comment else "")

    @property
    def bare(self) -> str:
        """Its type and key alone: what identifies it (a comment is anyone's to change)."""
        return f"{self.type} {self.b64}"

    @property
    def fingerprint(self) -> str:
        """SHA256:<base64 without padding>, as ssh-keygen -l prints it."""
        return "SHA256:" + base64.b64encode(hashlib.sha256(self.blob).digest()).decode("ascii").rstrip("=")

    def same(self, other: "PublicKey") -> bool:
        return self.type == other.type and self.blob == other.blob


def _strings(blob: bytes) -> list[bytes]:
    """The SSH wire format's strings of a key blob (RFC 4251 5: a 32-bit length, then that many bytes), all of them;
    KeyRefused when the blob is not made of them exactly."""
    out, i = [], 0
    while i < len(blob):
        if i + 4 > len(blob):
            raise KeyRefused("not a public key: its key is cut short")
        n = int.from_bytes(blob[i:i + 4], "big")
        i += 4
        if n > len(blob) - i:
            raise KeyRefused("not a public key: its key is cut short")
        out.append(blob[i:i + n])
        i += n
    return out


def parse(text) -> PublicKey:
    """A public key as typed or sent: one line, `type base64 [comment]`, the type one of KEY_TYPES and the same as the
    one its key names, its parts sound (an ed25519 key 32 bytes; an RSA key RSA_LEAST bits at least). Options before
    the type (`command="..." ssh-ed25519 ...`) are refused: what a key may do is this plugin's to write, never the
    sender's. A private key is refused without a word of it said back."""
    raw = str(text if text is not None else "")
    if "PRIVATE KEY" in raw.upper():
        raise KeyRefused("that is a private key: only the public key (the .pub file's one line) is sent, and the private "
                         "key never leaves the machine that made it")
    if len(raw) > LINE_MOST:
        raise KeyRefused("not a public key: longer than any public key's line")
    if any(c in raw.strip() for c in "\r\n\0"):
        raise KeyRefused("not a public key: more than one line")
    parts = raw.strip().split(None, 2)
    if len(parts) < 2:
        raise KeyRefused("not a public key: one line as ssh-keygen writes it (ssh-ed25519 AAAA... comment)")
    kind, b64 = parts[0], parts[1]
    if kind not in KEY_TYPES:
        raise KeyRefused(f"not a key type taken here: {kind[:40]!r} (one of {', '.join(KEY_TYPES)}; no options before it)")
    try:
        blob = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        raise KeyRefused("not a public key: its key is not base64") from None
    fields = _strings(blob)
    if not fields or fields[0] != kind.encode("ascii"):
        raise KeyRefused(f"not a public key: its key is not an {kind} key")
    if kind in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        if len(fields) < 2 or len(fields[1]) != 32:
            raise KeyRefused("not a public key: an ed25519 key is 32 bytes")
    elif kind == "ssh-rsa":
        if len(fields) != 3:
            raise KeyRefused("not a public key: an RSA key is its exponent and its modulus")
        bits = int.from_bytes(fields[2], "big").bit_length()
        if bits < RSA_LEAST:
            raise KeyRefused(f"an RSA key of {bits} bits: {RSA_LEAST} at least (or an ed25519 key: ssh-keygen -t ed25519)")
    comment = COMMENT.sub("", parts[2])[:64] if len(parts) > 2 else ""
    return PublicKey(kind, blob, comment)


# -- the receiving side: what sshd reads ------------------------------------------------------------------------------
def authorized_line(key: PublicKey, tag: str, options: str = "restrict") -> str:
    """The line sshd reads for an enrolled key: `restrict` (no forwarding of any kind, no TTY, no ~/.ssh/rc: OpenSSH 7.2's
    option), the key, and the plugin's tag (`enroll:<account>:<key id>`) in place of the sender's comment."""
    if not re.fullmatch(r"[A-Za-z0-9:._-]{1,96}", tag):
        raise KeyRefused(f"not a tag for a key's line: {tag!r}")
    if options and not re.fullmatch(r'[a-z-]+(?:,[a-z-]+(?:="[^"\\\r\n]*")?)*', options):
        raise KeyRefused(f"not options for a key's line: {options!r}")
    return (f"{options} " if options else "") + f"{key.bare} {tag}"


def authorized_text(lines) -> str:
    """A managed authorized_keys file's text: the mark, then one line per key."""
    return "\n".join([MANAGED, *lines]) + "\n"


def write_authorized(path, lines) -> Path:
    """The managed authorized_keys file written whole, at once (a file beside it, then renamed over it: sshd reads the
    old one or the new one, never half of one), owner-only (0600, as sshd's StrictModes wants it). It is a file of its
    own beside the account's authorized_keys, which sshd reads too when its AuthorizedKeysFile names both
    (`AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys.liminal`): the account's own keys are never touched."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".enroll-", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="ascii", newline="\n") as f:
            f.write(authorized_text(lines))
        try:
            os.chmod(tmp, 0o600)
        except OSError:  # Windows keeps no such modes: the file is the user's alone by its folder's rights
            pass
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return target


# -- the pinned host key ------------------------------------------------------------------------------------------------
HOST = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
                  r"[A-Za-z0-9])?$|^\d{1,3}(?:\.\d{1,3}){3}$")


def check_host(host: str) -> str:
    h = str(host or "").strip().rstrip(".").lower()
    if not HOST.match(h):
        raise KeyRefused(f"not a host name or IPv4 address: {str(host)[:80]!r}")
    return h


def host_pattern(host: str, port: int) -> str:
    """known_hosts' name of the endpoint: [host]:port for any port but 22 (ssh's own rule), host for 22."""
    h = check_host(host)
    return h if int(port) == 22 else f"[{h}]:{int(port)}"


def known_hosts_line(host: str, port: int, key: PublicKey) -> str:
    """The one line the Droplet's pinned known_hosts holds: the endpoint's name and its host key, nothing else."""
    if key.type != HOST_KEY_TYPE:
        raise KeyRefused(f"the endpoint's host key is an {HOST_KEY_TYPE} key, not {key.type}")
    return f"{host_pattern(host, port)} {key.bare}"
