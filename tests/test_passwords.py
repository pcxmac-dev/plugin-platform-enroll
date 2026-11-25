"""The enrollment passwords: single use, short lived, scoped to one account, shown once and kept only as a hash with its
expiry through the login; and the race: two uses of one password, exactly one succeeds."""
from __future__ import annotations

import json
import threading

from liminal_libs.apps.authorization import pair_name

import plugin_platform_enroll as module
from plugin_platform_enroll import passwords as pw

import standins


def kept(login) -> dict:
    raw = login.env.get(pw.VARIABLE)
    return json.loads(raw) if raw else {}


def test_a_password_works_once(plugin):
    issued = plugin.issue_password("web1", 15)
    first = plugin.enroll("web1", issued["shown_once"], standins.ed25519("a"))
    second = plugin.enroll("web1", issued["shown_once"], standins.ed25519("b"))
    assert first["ok"] and first["account"] == "web1" and first["fingerprint"].startswith("SHA256:")
    assert second == {"ok": False, "why": pw.REFUSED}
    assert [k["account"] for k in plugin.enrolled_keys()] == ["web1"]


def test_a_password_works_only_before_it_expires(plugin, clock):
    late = plugin.issue_password("web1", 5)
    on_time = plugin.issue_password("web2", 5)
    clock.t += 5 * 60 - 1
    assert plugin.enroll("web2", on_time["shown_once"], standins.ed25519("b"))["ok"]
    clock.t += 1  # the moment it expires
    assert plugin.enroll("web1", late["shown_once"], standins.ed25519("a")) == {"ok": False, "why": pw.REFUSED}
    assert "expired" in plugin.status()["tables"][-1]["rows"][0][1]


def test_a_password_is_scoped_to_its_account_and_a_wrong_one_is_refused(plugin):
    issued = plugin.issue_password("web1")
    pid, secret = issued["shown_once"].split(".")
    assert not plugin.enroll("web2", issued["shown_once"], standins.ed25519("a"))["ok"]
    wrong = pid + "." + ("A" if secret[0] != "A" else "B") + secret[1:]
    assert not plugin.enroll("web1", wrong, standins.ed25519("a"))["ok"]
    assert not plugin.enroll("web1", "nonsense", standins.ed25519("a"))["ok"]
    assert plugin.enroll("web1", issued["shown_once"], standins.ed25519("a"))["ok"]  # the refusals spent nothing


def test_it_is_kept_only_as_a_hash_with_its_expiry_and_forgotten_once_spent(plugin, login):
    issued = plugin.issue_password("web1", 10)
    pid, secret = issued["shown_once"].split(".")
    record = kept(login)[pid]
    assert set(record) == {"id", "account", "salt", "hash", "n", "r", "p", "issued", "expires"}
    assert record["expires"] - record["issued"] == 600
    assert secret not in login.env[pw.VARIABLE] and issued["shown_once"] not in json.dumps(plugin.status())
    assert pair_name(pw.VARIABLE) == "enroll-passwords"
    plugin.enroll("web1", issued["shown_once"], standins.ed25519("a"))
    assert pid not in kept(login)
    assert not list((plugin.folder).glob("*.json"))  # nothing of it in a file of the plugin's


def test_its_life_and_account_are_checked_when_issued(plugin):
    import pytest

    for minutes in (0, 61, "x"):
        with pytest.raises(ValueError):
            plugin.issue_password("web1", minutes)
    for account in ("", "1web", "a" * 33, "web 1", "web_1", "root;"):
        with pytest.raises(ValueError):
            plugin.issue_password(account)


def test_two_uses_at_the_same_moment_exactly_one_succeeds(tmp_path, clock, login, containers):
    """The race, forced in its order: the first use has passed the password's check and is about to record its key when
    the second use runs, whole. Both checks passed (the login still held the hash); the ledger's transaction lets one
    alone through."""
    results = {}
    holder = {}

    def between(pid):
        if not holder.get("ran"):
            holder["ran"] = True  # the second use runs once, inside the first; its own check runs on through
            results["second"] = holder["p"].enroll("web1", holder["password"], standins.ed25519("second"))

    p = module.EnrollPlugin(state=tmp_path / "e", clock=clock, between=between)
    p.attach(standins.FakeApp(docker=containers), login)
    holder["p"] = p
    holder["password"] = p.issue_password("web1")["shown_once"]
    results["first"] = p.enroll("web1", holder["password"], standins.ed25519("first"))
    oks = [r for r in results.values() if r["ok"]]
    assert len(oks) == 1 and results["second"]["ok"] and not results["first"]["ok"]
    assert len(p.enrolled_keys()) == 1
    assert "spent by another use at the same moment" in p.status()["tables"][-1]["rows"][0][1]


def test_two_threads_released_together_exactly_one_succeeds(tmp_path, clock, login, containers):
    """The same with two threads, each held after its check until both have passed it, then let go together."""
    gate = threading.Barrier(2, timeout=10)
    p = module.EnrollPlugin(state=tmp_path / "e", clock=clock, between=lambda pid: gate.wait())
    p.attach(standins.FakeApp(docker=containers), login)
    password = p.issue_password("web1")["shown_once"]
    p.ledger().keys()  # the file made before the threads start
    out = []

    def use(seed):
        out.append(p.enroll("web1", password, standins.ed25519(seed)))

    threads = [threading.Thread(target=use, args=(s,)) for s in ("x", "y")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    assert sorted(r["ok"] for r in out) == [False, True]
    assert len(p.enrolled_keys()) == 1


def test_a_key_enrolled_already_spends_nothing(plugin):
    a = plugin.issue_password("web1")["shown_once"]
    b = plugin.issue_password("web2")["shown_once"]
    assert plugin.enroll("web1", a, standins.ed25519("same"))["ok"]
    refused = plugin.enroll("web2", b, standins.ed25519("same"))
    assert not refused["ok"] and "enrolled already" in refused["why"]
    assert plugin.enroll("web2", b, standins.ed25519("other"))["ok"]  # b was not spent by the refusal


def test_a_withdrawn_password_enrolls_nothing(plugin):
    issued = plugin.issue_password("web1")
    assert plugin.withdraw_password(issued["id"])["ok"]
    assert not plugin.enroll("web1", issued["shown_once"], standins.ed25519("a"))["ok"]
