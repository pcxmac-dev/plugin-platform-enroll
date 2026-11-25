"""WireGuard, a grant apart: a key sent over the enrolled channel waits for the page's approval; approved, it is a peer
with its tunnel address; SSH enrollment and the peer are revoked apart."""
from __future__ import annotations

import pytest

from liminal_libs.instances import Refusal
from plugin_platform_enroll import wireguard as wg

import standins


def enrolled(plugin, account="web1", seed="a"):
    line = standins.ed25519(seed)
    got = plugin.enroll(account, plugin.issue_password(account)["shown_once"], line)
    assert got["ok"]
    return got, " ".join(line.split()[:2])


def test_a_peer_needs_approval_and_is_a_grant_apart_from_ssh(plugin, token):
    got, key = enrolled(plugin)
    assert plugin.wireguard_peers()["peers"] == [] and plugin.wireguard_requests() == []  # enrolling grants no VPN
    asked = plugin.broker(token, {"op": "wireguard", "key": key, "public_key": standins.wg_key("a")})
    assert asked["ok"] and asked["state"] == "waiting"
    assert plugin.wireguard_peers()["peers"] == []
    assert plugin.broker(token, {"op": "peer", "key": key}) == {"ok": True, "state": "waiting"}

    rid = plugin.wireguard_requests()[0]["id"]
    peer = plugin.approve_peer(rid)
    assert peer["address"] == "10.77.0.2" and peer["allowed_ips"] == "10.77.0.2/32" and peer["access"] == "10.77.0.1/32"
    served = plugin.wireguard_peers()
    assert served["server_address"] == "10.77.0.1" and served["port"] == 51820
    assert f"PublicKey = {standins.wg_key('a')}\nAllowedIPs = 10.77.0.2/32" in served["config"]
    side = plugin.broker(token, {"op": "peer", "key": key})
    assert side["address"] == "10.77.0.2/24" and side["allowed_ips"] == "10.77.0.1/32"

    assert plugin.revoke_key(got["key_id"])["ok"]  # SSH revoked: the peer, its own grant, stays
    assert [p["account"] for p in plugin.wireguard_peers()["peers"]] == ["web1"]
    assert plugin.revoke_peer(peer["id"])["ok"] and plugin.wireguard_peers()["peers"] == []


def test_revoking_a_peer_leaves_the_ssh_key(plugin, token):
    got, key = enrolled(plugin)
    plugin.broker(token, {"op": "wireguard", "key": key, "public_key": standins.wg_key("a")})
    peer = plugin.approve_peer(plugin.wireguard_requests()[0]["id"])
    plugin.revoke_peer(peer["id"])
    assert [k["id"] for k in plugin.enrolled_keys()] == [got["key_id"]]


def test_only_an_enrolled_key_asks_and_a_removed_keys_request_is_dropped(plugin, token):
    assert not plugin.broker(token, {"op": "wireguard", "key": standins.ed25519("nobody"),
                                     "public_key": standins.wg_key("x")})["ok"]
    got, key = enrolled(plugin)
    assert not plugin.broker(token, {"op": "wireguard", "key": key, "public_key": "not a key"})["ok"]
    plugin.broker(token, {"op": "wireguard", "key": key, "public_key": standins.wg_key("a")})
    rid = plugin.wireguard_requests()[0]["id"]
    plugin.revoke_key(got["key_id"])
    assert plugin.wireguard_requests() == []
    with pytest.raises(Refusal):
        plugin.approve_peer(rid)


def test_addresses_come_from_the_pool_in_order_and_a_denied_request_makes_nothing(plugin, login, token):
    login.save("ENROLL_WG_POOL", "10.99.0.0/29")
    keys = [enrolled(plugin, f"web{i}", f"s{i}")[1] for i in range(1, 5)]
    for i, key in enumerate(keys):
        plugin.broker(token, {"op": "wireguard", "key": key, "public_key": standins.wg_key(str(i))})
    first, second, third, fourth = plugin.wireguard_requests()
    assert plugin.deny_peer(second["id"])["ok"]
    assert plugin.approve_peer(first["id"])["address"] == "10.99.0.2"
    assert plugin.approve_peer(third["id"])["address"] == "10.99.0.3"
    assert [p["account"] for p in plugin.wireguard_peers()["peers"]] == ["web1", "web3"]
    with pytest.raises(Refusal):
        plugin.approve_peer(second["id"])  # denied: never a peer


def test_keys_and_pools_are_checked():
    with pytest.raises(wg.PeerRefused):
        wg.public_key_of("x" * 44)
    assert wg.public_key_of(standins.wg_key("a")) == standins.wg_key("a")
    for pool in ("8.8.8.0/24", "10.0.0.0/31", "nonsense"):
        with pytest.raises(wg.PeerRefused):
            wg.pool_of(pool)
