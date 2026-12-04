#!/usr/bin/env python3
"""liminal-enroll: the Droplet's side of the enrollment, run once by cloud-init at its first boot (the user data the
enroll plugin writes: droplet.py). The standard library alone, and OpenSSH's client, which every DigitalOcean image
has. In /etc/liminal-enroll (root's alone):

    enroll.json    {"host", "port", "account", "wireguard"}
    known_hosts    the endpoint's pinned host key, one line: [host]:2222 ssh-ed25519 AAAA...
    password       the one-time enrollment password (removed once it is spent or refused)

What it does, in order, stopping at the first thing wrong:
1. its own SSH key pair, made here (/root/.ssh/liminal_enroll): the private key never leaves the Droplet;
2. the endpoint's host key asked (ssh-keyscan) and compared with the pinned one: a mismatch stops it, and the
   password is never sent;
3. the enrollment: ssh to enroll@host with StrictHostKeyChecking=yes against the pinned file alone (so ssh itself
   checks the host key again, at the key exchange, before anything is sent: a key that changed after step 2 stops it
   too), no agent, no forwarding, no TTY, no password or key offered to sshd; the password and the public key go as
   one JSON line on its standard input, read by the endpoint's fixed command;
4. once enrolled: the password removed, what was enrolled kept (enrolled.json), and an ssh_config entry for the
   channel (Host liminal-enroll), which later logins use with the key;
5. WireGuard only when enroll.json asks for it and `wg` is installed: a WireGuard key pair made here and its public
   key sent over the enrolled channel, where it waits for approval on the platform's page. Nothing is configured or
   started for it here.

`main(folder, run=...)`: `run(args, input) -> (code, out, err)` is a test's stand-in; else subprocess.run."""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys

FOLDER = "/etc/liminal-enroll"
KEY = "/root/.ssh/liminal_enroll"
SSH_CONFIG = "/root/.ssh/config"
WG_KEY = "/etc/wireguard/liminal-enroll.key"
TIMEOUT_S = 60

SSH_OPTIONS = ("-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "CheckHostIP=no",
               "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "UpdateHostKeys=no", "-o", "BatchMode=yes",
               "-o", "RequestTTY=no", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes",
               "-o", "IdentityAgent=none", "-o", "ConnectTimeout=20", "-T")


class Stop(Exception):
    """The enrollment stopped, in words; `code` is the agent's exit code."""

    def __init__(self, words: str, code: int = 2):
        super().__init__(words)
        self.code = code


def _run(args, input=None):
    p = subprocess.run(list(args), input=input, capture_output=True, text=True, timeout=TIMEOUT_S)
    return p.returncode, p.stdout, p.stderr


def pinned_key(known_hosts: str, host: str, port: int) -> str:
    """The pinned key's `type base64` for [host]:port (host alone for 22) from the pinned file: exactly one line names
    it, or Stop."""
    name = host if int(port) == 22 else f"[{host}]:{int(port)}"
    found = []
    for line in known_hosts.splitlines():
        parts = line.split()
        if len(parts) >= 3 and not line.startswith("#") and name in parts[0].split(","):
            found.append(f"{parts[1]} {parts[2]}")
    if len(found) != 1:
        raise Stop(f"the pinned known_hosts names {name} {len(found)} times: once, or nothing is sent")
    return found[0]


def same_key(a: str, b: str) -> bool:
    """Two `type base64` keys the same key (their decoded bytes, whatever the base64's padding or a comment)."""
    try:
        ta, ka = a.split()[:2]
        tb, kb = b.split()[:2]
        return ta == tb and base64.b64decode(ka, validate=True) == base64.b64decode(kb, validate=True)
    except (ValueError, TypeError):
        return False


def scanned_keys(out: str) -> list[str]:
    """ssh-keyscan's lines: `name type base64` each (its comments left out)."""
    keys = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and not line.startswith("#"):
            keys.append(f"{parts[1]} {parts[2]}")
    return keys


def read_conf(folder: str) -> dict:
    with open(os.path.join(folder, "enroll.json"), encoding="utf-8") as f:
        conf = json.load(f)
    host, port, account = str(conf.get("host") or ""), int(conf.get("port") or 2222), str(conf.get("account") or "")
    if not host or not account:
        raise Stop("enroll.json names no host or no account")
    return {"host": host, "port": port, "account": account, "wireguard": conf.get("wireguard") is True}


def _write_private(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def _forget(path: str) -> None:
    """A file holding a secret overwritten, then removed."""
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as f:
            f.write(b"\0" * size)
            f.flush()
            os.fsync(f.fileno())
        os.unlink(path)
    except OSError:
        pass


def _said(words: str) -> None:
    """A line of the agent's into cloud-init's output, in the logs' form (liminal-libs 1.115.0's, written here with
    the standard library alone: the Droplet has no liminal-libs): local time with microseconds and its offset, the
    pid, `liminal-enroll`."""
    from datetime import datetime

    stamp = datetime.now().astimezone().isoformat(timespec="microseconds")
    print(f"{stamp} [pid {os.getpid()} liminal-enroll] liminal-enroll: {words}", flush=True)


def main(folder: str = FOLDER, run=None, key: str = KEY, ssh_config: str = SSH_CONFIG, wg_key: str = WG_KEY,
         which=shutil.which, log=None) -> int:
    run = run or _run
    log = log or _said
    try:
        conf = read_conf(folder)
        host, port, account = conf["host"], conf["port"], conf["account"]
        known = os.path.join(folder, "known_hosts")
        with open(known, encoding="ascii") as f:
            pinned = pinned_key(f.read(), host, port)
        secret_file = os.path.join(folder, "password")
        with open(secret_file, encoding="ascii") as f:
            password = f.read().strip()
        if not password:
            raise Stop("no enrollment password: it was spent or refused already")

        # 1. its own key pair, made here
        if not os.path.exists(key):
            os.makedirs(os.path.dirname(key), mode=0o700, exist_ok=True)
            code, _, err = run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"liminal-enroll:{account}",
                                "-f", key])
            if code != 0:
                raise Stop(f"ssh-keygen failed: {err.strip()[:200]}")
        with open(key + ".pub", encoding="ascii") as f:
            public = f.read().strip()

        # 2. the host key asked and compared with the pinned one, before the password goes anywhere
        code, out, err = run(["ssh-keyscan", "-T", "15", "-t", "ed25519", "-p", str(port), host])
        offered = scanned_keys(out) if code == 0 else []
        if not offered:
            raise Stop(f"the endpoint {host}:{port} offered no host key ({err.strip()[:200] or 'no answer'})", 3)
        if not any(same_key(k, pinned) for k in offered) or any(not same_key(k, pinned) for k in offered):
            raise Stop(f"the endpoint {host}:{port} offered a host key that is not the pinned one: stopped, the "
                       "password was not sent", 4)

        # 3. the enrollment, ssh checking the pinned key again at the key exchange
        line = json.dumps({"account": account, "password": password, "public_key": public}) + "\n"
        code, out, err = run(["ssh", "-p", str(port), "-o", f"UserKnownHostsFile={known}", *SSH_OPTIONS,
                              "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no",
                              "-o", "KbdInteractiveAuthentication=no", f"enroll@{host}"], line)
        if code == 255:
            raise Stop(f"ssh did not reach the enrollment (its host key check or the connection): {err.strip()[:200]}", 4)
        try:
            answer = json.loads((out.strip().splitlines() or ["{}"])[-1])
        except ValueError:
            answer = {}
        if not answer.get("ok"):
            _forget(secret_file)  # it was seen by the endpoint: spent or refused, never good again
            raise Stop(f"the enrollment was refused: {str(answer.get('why') or 'no answer')[:200]}", 5)

        # 4. enrolled
        _forget(secret_file)
        _write_private(os.path.join(folder, "enrolled.json"),
                       json.dumps({"key_id": answer.get("key_id"), "fingerprint": answer.get("fingerprint"),
                                   "account": account, "host": host, "port": port}) + "\n")
        entry = (f"\nHost liminal-enroll\n    HostName {host}\n    Port {port}\n    User channel\n"
                 f"    IdentityFile {key}\n    IdentitiesOnly yes\n    UserKnownHostsFile {known}\n"
                 "    StrictHostKeyChecking yes\n    HostKeyAlgorithms ssh-ed25519\n    RequestTTY no\n"
                 "    ForwardAgent no\n    ClearAllForwardings yes\n")
        old = ""
        if os.path.exists(ssh_config):
            with open(ssh_config, encoding="utf-8") as f:
                old = f.read()
        if "Host liminal-enroll" not in old:
            _write_private(ssh_config, old + entry)
        log(f"enrolled as {account} (key {answer.get('fingerprint')})")

        # 5. WireGuard, a grant of its own: asked for, never set up here
        if conf["wireguard"]:
            if not which("wg"):
                log("WireGuard was asked for, but wg is not installed: not asked")
                return 0
            if not os.path.exists(wg_key):
                code, private, err = run(["wg", "genkey"])
                if code != 0:
                    raise Stop(f"wg genkey failed: {err.strip()[:200]}", 6)
                _write_private(wg_key, private.strip() + "\n")
            with open(wg_key, encoding="ascii") as f:
                code, wg_public, err = run(["wg", "pubkey"], f.read())
            if code != 0:
                raise Stop(f"wg pubkey failed: {err.strip()[:200]}", 6)
            code, out, err = run(["ssh", "-p", str(port), "-o", f"UserKnownHostsFile={known}", *SSH_OPTIONS,
                                  "-i", key, "-o", "IdentitiesOnly=yes", "-o", "PasswordAuthentication=no",
                                  "-o", "KbdInteractiveAuthentication=no", f"channel@{host}"],
                                 json.dumps({"op": "wireguard", "public_key": wg_public.strip()}) + "\n")
            try:
                answer = json.loads((out.strip().splitlines() or ["{}"])[-1])
            except ValueError:
                answer = {}
            if code != 0 or not answer.get("ok"):
                raise Stop(f"the WireGuard key was not taken: {str(answer.get('why') or err.strip())[:200]}", 6)
            log("WireGuard key sent: it waits for approval on the platform's page")
        return 0
    except Stop as e:
        log(str(e))
        return e.code
    except (OSError, ValueError) as e:
        log(f"stopped: {type(e).__name__}: {e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
