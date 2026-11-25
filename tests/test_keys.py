"""The keys: only a sound public key is taken; the receiving sshd reads the enrolled ones (the broker's answer to its
AuthorizedKeysCommand, and a managed authorized_keys file beside the account's own); a removed key no longer
authorizes."""
from __future__ import annotations

import base64
import hashlib

import pytest

from plugin_platform_enroll import keys as keysmod

import standins


def test_a_sound_key_is_taken_with_its_fingerprint():
    line = standins.ed25519("a", "root@web1")
    key = keysmod.parse(line)
    blob = base64.b64decode(line.split()[1])
    assert key.fingerprint == "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    assert key.comment == "root@web1" and key.bare == " ".join(line.split()[:2])


@pytest.mark.parametrize("text, words", [
    ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----", "private key"),
    ('command="/bin/sh" ' + standins.ed25519("a"), "not a key type"),
    ("ssh-dss AAAAB3NzaC1kc3MAAACBAP", "not a key type"),
    ("ssh-ed25519 not-base64!", "not base64"),
    (standins.ed25519("a") + "\n" + standins.ed25519("b"), "more than one line"),
    ("ssh-rsa " + standins.ed25519("a").split()[1], "not an ssh-rsa key"),
    (standins.rsa(2048), "3072 at least"),
])
def test_anything_else_is_refused(text, words):
    with pytest.raises(keysmod.KeyRefused, match=words):
        keysmod.parse(text)


def test_a_large_rsa_key_is_taken():
    assert keysmod.parse(standins.rsa(4096)).type == "ssh-rsa"


def test_a_removed_key_no_longer_authorizes(plugin, login, tmp_path, token):
    """Both ways sshd learns the keys: the endpoint asks the broker at every login (the channel's
    AuthorizedKeysCommand), and a host's sshd reads the managed file beside the account's own authorized_keys."""
    home = tmp_path / "home" / "web" / ".ssh"
    home.mkdir(parents=True)
    own = home / "authorized_keys"
    own.write_text(standins.ed25519("the user's own") + "\n", encoding="ascii")
    managed = home / "authorized_keys.liminal"
    login.save("ENROLL_AUTHORIZED_FILE", str(managed))

    a, b = standins.ed25519("a"), standins.ed25519("b")
    got_a = plugin.enroll("web1", plugin.issue_password("web1")["shown_once"], a)
    plugin.enroll("web2", plugin.issue_password("web2")["shown_once"], b)
    assert standins.authorizes(managed, a) and standins.authorizes(managed, b)
    lines = plugin.broker(token, {"op": "keys", "user": "channel"})["lines"]
    assert any(" ".join(a.split()[:2]) in l for l in lines) and all(l.startswith("restrict ") for l in lines)

    assert plugin.revoke_key(got_a["key_id"])["ok"]
    assert not standins.authorizes(managed, a) and standins.authorizes(managed, b)
    lines = plugin.broker(token, {"op": "keys", "user": "channel"})["lines"]
    assert not any(" ".join(a.split()[:2]) in l for l in lines) and len(lines) == 1
    assert own.read_text(encoding="ascii") == standins.ed25519("the user's own") + "\n"  # never touched
    assert managed.read_text(encoding="ascii").startswith(keysmod.MANAGED)
    assert not plugin.revoke_key(got_a["key_id"])["ok"]  # once


def test_the_gate_takes_keys_only_for_the_channel_and_fails_closed(plugin, token):
    import io

    gate = standins.gate()
    plugin.enroll("web1", plugin.issue_password("web1")["shown_once"], standins.ed25519("a"))
    asker = lambda req: plugin.broker(token, req)  # noqa: E731
    out = io.StringIO()
    assert gate.main(["keys", "channel"], stdout=out, asker=asker) == 0 and out.getvalue().count("\n") == 1
    out = io.StringIO()
    assert gate.main(["keys", "root"], stdout=out, asker=asker) == 0 and out.getvalue() == ""

    def down(req):
        raise OSError("the broker is not there")
    out = io.StringIO()
    assert gate.main(["keys", "channel"], stdout=out, asker=down) == 1 and out.getvalue() == ""
    wrong = io.StringIO()
    assert gate.main(["keys", "channel"], stdout=wrong, asker=lambda r: plugin.broker("not it", r)) == 1
    assert wrong.getvalue() == ""


def test_the_broker_takes_only_its_token(plugin):
    assert plugin.broker("anything", {"op": "keys", "user": "channel"}) == {"ok": False, "why": "not the endpoint's token"}
    plugin._token()
    assert not plugin.broker("", {"op": "keys", "user": "channel"})["ok"]


def test_the_known_hosts_line_is_the_pinned_endpoints():
    key = keysmod.parse(standins.ed25519("host"))
    assert keysmod.known_hosts_line("Local.Domain.TLD", 2222, key) == f"[local.domain.tld]:2222 {key.bare}"
    assert keysmod.known_hosts_line("local.domain.tld", 22, key) == f"local.domain.tld {key.bare}"
    with pytest.raises(keysmod.KeyRefused):
        keysmod.known_hosts_line("local.domain.tld", 2222, keysmod.parse(standins.rsa(3072)))
    with pytest.raises(keysmod.KeyRefused):
        keysmod.known_hosts_line("bad host;rm", 2222, key)
