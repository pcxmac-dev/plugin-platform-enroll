"""WireGuard, a grant apart from SSH: a Droplet's WireGuard public key, sent over its enrolled channel, waits for the
page's approval and is then a peer: its tunnel address from the pool, AllowedIPs that address alone, and what it may
reach. This module writes the peer entries of the WireGuard configuration the firewall plugin would serve; nothing
here installs WireGuard, makes an interface, starts one or opens its port (51820/UDP stays the user's decision).

A WireGuard key is a Curve25519 public key: 32 bytes, base64 (44 characters, one '=' at the end), as `wg pubkey`
prints it."""
from __future__ import annotations

import base64
import binascii
import ipaddress
import re

POOL = "10.77.0.0/24"  # the tunnel's addresses unless ENROLL_WG_POOL says others
PORT = 51820  # WireGuard's usual port: never opened here (the user's decision)
KEY = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")  # 32 bytes in base64: the last character's low bits are 0


class PeerRefused(ValueError):
    pass


def public_key_of(value) -> str:
    text = str(value or "").strip()
    if "PRIVATE" in text.upper() or not KEY.match(text):
        raise PeerRefused("not a WireGuard public key: 44 characters of base64, as `wg pubkey` prints it (never the "
                          "private key)")
    try:
        if len(base64.b64decode(text, validate=True)) != 32:
            raise PeerRefused("not a WireGuard public key: 32 bytes")
    except (binascii.Error, ValueError):
        raise PeerRefused("not a WireGuard public key: not base64") from None
    return text


def pool_of(value) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """The pool as set: a private network (RFC 1918, or IPv6's fc00::/7) with room for the server and a peer at least."""
    text = str(value or "").strip() or POOL
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError:
        raise PeerRefused(f"not a network: {text[:60]!r} (10.77.0.0/24, as an address and its prefix)") from None
    if not net.is_private or net.is_loopback or net.is_link_local:
        raise PeerRefused(f"{net} is not a private network: the tunnel's addresses are a private range's")
    if net.num_addresses < 4:
        raise PeerRefused(f"{net} is too small: the server's address and a peer's at least")
    return net


def server_address(net) -> str:
    """The tunnel's own end, the pool's first host (10.77.0.1): never given to a peer."""
    return str(next(net.hosts()))


def peer_block(peer: dict, *, endpoint: str = "") -> str:
    """One [Peer] section of the server's wg configuration (wg(8)'s format), as the firewall plugin would serve it: the
    Droplet's public key and AllowedIPs (its tunnel address alone). The account and the peer's id are a comment."""
    key = public_key_of(peer.get("public_key"))
    allowed = str(ipaddress.ip_interface(peer.get("allowed_ips")))  # checked: one address with its prefix
    lines = [f"# {peer.get('account')} (peer {peer.get('id')}, enrolled key {peer.get('key_id')})", "[Peer]",
             f"PublicKey = {key}", f"AllowedIPs = {allowed}"]
    if endpoint:
        lines.append(f"Endpoint = {endpoint}")
    return "\n".join(lines) + "\n"


def peers_config(peers) -> str:
    """Every live peer's [Peer] section, for the [Interface] the firewall plugin writes above them (its private key,
    its address, its ListenPort): this plugin holds none of those."""
    return "\n".join(peer_block(p) for p in peers)


def droplet_side(peer: dict, net, server_key: str = "", endpoint: str = "") -> dict:
    """What the Droplet would put in its own wg configuration once approved: its address in the tunnel, and the server as
    its one peer, AllowedIPs what it may reach (`access`). The server's public key and its endpoint are the firewall
    plugin's to say: empty until it serves them."""
    width = net.prefixlen
    return {"address": f"{peer['address']}/{width}", "allowed_ips": peer.get("access") or "",
            "server_public_key": server_key, "endpoint": endpoint, "state": "approved"}
