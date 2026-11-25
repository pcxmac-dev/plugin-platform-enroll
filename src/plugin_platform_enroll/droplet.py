"""The Droplet's side, as the DigitalOcean plugin would deliver it over its trusted channel: DigitalOcean's API, over
HTTPS with the account's token, carries a new Droplet's user data, which cloud-init reads at its first boot. This
module writes that user data; it sends nothing and makes no Droplet (that stays the DigitalOcean plugin's, a change
that costs money and is confirmed on its page).

The user data is cloud-config (written as JSON, which YAML reads as it is): three files in /etc/liminal-enroll, root's
alone (the endpoint's pinned host key as known_hosts' [host]:2222 line, the one-time password, what to enroll as),
the agent (agent.py, as it is in this package), and one command that runs it.

What it means for the password: DigitalOcean keeps a Droplet's user data and serves it to the Droplet's own metadata
address (169.254.169.254) for as long as the Droplet lives, readable by any process on it. So the password is short
lived and single use, spent at the first boot; once spent it opens nothing."""
from __future__ import annotations

import json
from importlib import resources

from . import keys as keysmod
from .passwords import account_of

PORT = 2222  # the endpoint's port on the host (the user's to open: until then a Droplet reaches nothing)
USER_DATA_MOST = 64 << 10  # DigitalOcean's limit on a Droplet's user data
FOLDER = "/etc/liminal-enroll"
AGENT = "/usr/local/sbin/liminal-enroll"


def agent_source() -> str:
    """The agent's source as this package has it (agent.py), with Unix line ends."""
    return resources.files(__package__).joinpath("agent.py").read_text(encoding="utf-8").replace("\r\n", "\n")


def user_data(*, host: str, account: str, password: str, host_key, port: int = PORT, wireguard: bool = False) -> str:
    """A new Droplet's cloud-config: the pinned host key of the endpoint at `host`:`port`, the one-time `password` for
    `account`, and the agent that enrolls with them at the first boot (and asks for WireGuard when `wireguard`)."""
    host = keysmod.check_host(host)
    account = account_of(account)
    key = host_key if isinstance(host_key, keysmod.PublicKey) else keysmod.parse(host_key)
    known = keysmod.known_hosts_line(host, port, key)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError(f"not a port: {port!r}")
    if any(c in str(password) for c in "\r\n\0") or not str(password).strip():
        raise ValueError("not a password")
    conf = {"host": host, "port": port, "account": account, "wireguard": wireguard is True}
    doc = {
        "write_files": [
            {"path": f"{FOLDER}/enroll.json", "permissions": "0600", "owner": "root:root",
             "content": json.dumps(conf) + "\n"},
            {"path": f"{FOLDER}/known_hosts", "permissions": "0600", "owner": "root:root", "content": known + "\n"},
            {"path": f"{FOLDER}/password", "permissions": "0600", "owner": "root:root", "content": str(password) + "\n"},
            {"path": AGENT, "permissions": "0700", "owner": "root:root", "content": agent_source()},
        ],
        "runcmd": [["python3", "-I", AGENT]],
    }
    if wireguard is True:
        doc["packages"] = ["wireguard-tools"]  # wg, to make the key pair; no interface is made or started by it
    text = "#cloud-config\n" + json.dumps(doc, indent=1) + "\n"
    if len(text.encode("utf-8")) > USER_DATA_MOST:
        raise ValueError(f"the user data is over DigitalOcean's {USER_DATA_MOST // 1024} KB")
    return text


def for_digitalocean(user_data_text: str, *, name: str) -> dict:
    """What the DigitalOcean plugin's Droplet creation adds to its POST /v2/droplets body (DigitalOcean's API: the
    `user_data` string), and what its confirmation says beside its price."""
    return {"user_data": user_data_text,
            "confirm_words": (f"{name} enrolls with this machine's enrollment endpoint at its first boot: it makes its "
                              "own SSH key, checks the endpoint's pinned host key, and spends a one-time password that "
                              "DigitalOcean keeps in the Droplet's user data (readable on the Droplet; spent at the first "
                              "boot, it opens nothing after).")}
