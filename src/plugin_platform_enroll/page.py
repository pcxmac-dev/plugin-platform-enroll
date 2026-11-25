"""What the platform's page draws of the plugin (its status: tables, actions and forms, liminal-platform's status.forms:
a form's fields are its hook's arguments in order; a field of type accept is asked as a second, explicit confirmation
when the hook refuses without it). Everything here is read from the ledger and the login; nothing is asked of anyone."""
from __future__ import annotations

import time

ACCEPT_INTERNET = "accept_internet"


def when(t) -> str:
    return "–" if not t else time.strftime("%b %d %H:%M", time.localtime(float(t)))


def short(text: str, most: int = 18) -> str:
    t = str(text or "")
    return t if len(t) <= most else "…" + t[-most:]


def passwords_table(records: dict) -> dict:
    rows = [[r.get("id"), r.get("account"), when(r.get("issued")), when(r.get("expires")),
             {"form": "withdraw", "title": "Withdraw", "values": {"pid": r.get("id")}}]
            for r in sorted(records.values(), key=lambda r: r.get("issued") or 0)]
    return {"title": "Enrollment passwords waiting",
            "note": ("each single use, for one account, until it expires; shown once when issued, kept since only as a "
                     "hash with its expiry through your login"),
            "columns": [{"title": "ID"}, {"title": "Account"}, {"title": "Issued"}, {"title": "Expires"}, {"title": ""}],
            "rows": rows, "empty": "No password is waiting."}


def keys_table(keys: list[dict]) -> dict:
    rows = [[k["account"], k["fingerprint"], k["type"], k.get("comment") or "–", when(k["added"]),
             {"form": "revoke-key", "title": "Revoke",
              "values": {"key_id": k["id"], "account": k["account"], "fingerprint": k["fingerprint"]}}] for k in keys]
    return {"title": "Enrolled SSH keys",
            "note": ("the keys the endpoint's channel takes, asked of this plugin at every login: a key revoked here "
                     "opens nothing from then on; the private keys stay on the Droplets"),
            "columns": [{"title": "Account"}, {"title": "Fingerprint"}, {"title": "Type"}, {"title": "Comment"},
                        {"title": "Enrolled"}, {"title": ""}],
            "rows": rows, "empty": "No key is enrolled."}


def requests_table(requests: list[dict]) -> dict:
    rows = [[r["account"], short(r["public_key"]), when(r["at"]),
             {"form": "approve-peer", "title": "Approve", "values": {"request": r["id"], "account": r["account"],
                                                                     "public_key": r["public_key"]}},
             {"form": "deny-peer", "title": "Deny", "values": {"request": r["id"], "account": r["account"]}}]
            for r in requests]
    return {"title": "WireGuard requests waiting",
            "note": ("a Droplet's WireGuard public key, sent over its enrolled channel: a grant of its own, made a peer "
                     "only when you approve it here"),
            "columns": [{"title": "Account"}, {"title": "WireGuard key"}, {"title": "Asked"}, {"title": ""}, {"title": ""}],
            "rows": rows, "empty": "No request is waiting."}


def peers_table(peers: list[dict]) -> dict:
    rows = [[p["account"], p["address"], p["allowed_ips"], p["access"], short(p["public_key"]), when(p["approved"]),
             {"form": "revoke-peer", "title": "Revoke", "values": {"peer": p["id"], "account": p["account"]}}]
            for p in peers]
    return {"title": "WireGuard peers",
            "note": ("the peers the firewall plugin's WireGuard configuration would hold (wireguard_peers); nothing is "
                     "installed, started or opened here"),
            "columns": [{"title": "Account"}, {"title": "Tunnel address"}, {"title": "AllowedIPs"},
                        {"title": "May reach"}, {"title": "WireGuard key"}, {"title": "Approved"}, {"title": ""}],
            "rows": rows, "empty": "No peer."}


def endpoint_table(facts: list[tuple[str, str]]) -> dict:
    return {"title": "The endpoint", "columns": [{"title": "What"}, {"title": "Now"}],
            "rows": [[a, b] for a, b in facts], "empty": ""}


def refusals_table(refusals: list[tuple[float, str]]) -> dict:
    return {"title": "Refused lately", "note": "what the senders were told: only that it was refused",
            "columns": [{"title": "When"}, {"title": "Why"}],
            "rows": [[when(t), why] for t, why in reversed(refusals)], "empty": "Nothing refused."}


ACTIONS = [
    {"form": "issue", "title": "Issue a password…"},
    {"form": "pin", "title": "Pin the host key…"},
    {"form": "plan", "title": "Plan the endpoint…"},
    {"form": "apply", "title": "Carry out an approved plan…"},
    {"form": "publish", "title": "Publish 2222/TCP… (your decision)"},
    {"form": "wg-port", "title": "Open 51820/UDP… (your decision)"},
]


def forms() -> list[dict]:
    return [
        {"id": "issue", "hook": "issue_password", "title": "Issue an enrollment password",
         "note": ("Single use, for one account, for a few minutes. It is shown once, now, and kept after only as a hash "
                  "with its expiry."),
         "fields": [{"name": "account", "label": "Account", "type": "text", "required": True, "placeholder": "web1"},
                    {"name": "minutes", "label": "Minutes it lives", "type": "text", "value": "15"}],
         "submit": "Issue",
         "confirm": {"title": "Issue a password for {account}?",
                     "words": "It opens one enrollment for {account}, once, for {minutes} minutes.", "yes": "Issue it"}},
        {"id": "withdraw", "hook": "withdraw_password", "title": "Withdraw a password",
         "fields": [{"name": "pid", "label": "ID", "type": "fixed"}],
         "confirm": {"title": "Withdraw {pid}?", "words": "It enrolls nothing from now on.", "yes": "Withdraw",
                     "danger": True}},
        {"id": "revoke-key", "hook": "revoke_key", "title": "Revoke an enrolled key",
         "fields": [{"name": "key_id", "label": "Key", "type": "fixed"},
                    {"name": "account", "label": "Account", "type": "fixed"},
                    {"name": "fingerprint", "label": "Fingerprint", "type": "fixed"}],
         "confirm": {"title": "Revoke {account}'s key?",
                     "words": ("{fingerprint} opens nothing from now on. A WireGuard peer approved for it stays, a grant "
                               "of its own: revoke it apart."), "yes": "Revoke", "danger": True}},
        {"id": "approve-peer", "hook": "approve_peer", "title": "Approve a WireGuard peer",
         "fields": [{"name": "request", "label": "Request", "type": "fixed"},
                    {"name": "account", "label": "Account", "type": "fixed"},
                    {"name": "public_key", "label": "WireGuard key", "type": "fixed"}],
         "confirm": {"title": "Make {account} a WireGuard peer?",
                     "words": ("{account} gets the next tunnel address of the pool, and may reach what the access setting "
                               "says. Nothing is started or opened: the firewall plugin serves the configuration."),
                     "yes": "Approve"}},
        {"id": "deny-peer", "hook": "deny_peer", "title": "Deny a WireGuard request",
         "fields": [{"name": "request", "label": "Request", "type": "fixed"},
                    {"name": "account", "label": "Account", "type": "fixed"}],
         "confirm": {"title": "Deny {account}'s request?", "words": "No peer is made.", "yes": "Deny", "danger": True}},
        {"id": "revoke-peer", "hook": "revoke_peer", "title": "Revoke a WireGuard peer",
         "fields": [{"name": "peer", "label": "Peer", "type": "fixed"},
                    {"name": "account", "label": "Account", "type": "fixed"}],
         "confirm": {"title": "Revoke {account}'s peer?", "words": "Its tunnel address is freed; its SSH key stays.",
                     "yes": "Revoke", "danger": True}},
        {"id": "pin", "hook": "pin_host_key", "title": "Pin the endpoint's host key",
         "note": ("Its fingerprint, as the endpoint's log says it at its start (host key: 256 SHA256:…): the key is read "
                  "from its volume through the container plugin, or pasted, and pinned only if they agree."),
         "fields": [{"name": "fingerprint", "label": "Fingerprint", "type": "text", "required": True,
                     "placeholder": "SHA256:…"},
                    {"name": "public_key", "label": "Public host key (optional)", "type": "text",
                     "placeholder": "ssh-ed25519 AAAA…"}],
         "confirm": {"title": "Pin {fingerprint}?", "words": "Every Droplet made from now on pins this key.",
                     "yes": "Pin it"}},
        {"id": "plan", "hook": "endpoint_plan", "title": "Plan the endpoint's container",
         "note": ("Asked of the container plugin you picked (ENROLL_CONTAINER_PLUGIN, ENROLL_CONTAINER_TARGET), which "
                  "writes the plan in its words; you approve it on that plugin's page. No port is published."),
         "fields": [{"name": "action", "label": "Action", "type": "choice", "value": "install",
                     "choices": [{"value": a, "title": a.capitalize()} for a in ("install", "start", "stop", "restart",
                                                                                   "remove")]}],
         "confirm": {"title": "Ask for a plan to {action} the endpoint?", "words": "Nothing changes until you approve it.",
                     "yes": "Ask for the plan"}},
        {"id": "apply", "hook": "endpoint_apply", "title": "Carry out an approved plan",
         "fields": [{"name": "plan", "label": "Plan", "type": "text", "required": True, "placeholder": "p-…"}],
         "confirm": {"title": "Carry out {plan}?", "words": "Only a plan you approved on the container plugin's page.",
                     "yes": "Carry it out"}},
        {"id": "publish", "hook": "publish_endpoint", "title": "Publish the endpoint on 2222/TCP",
         "note": ("Your decision (the ports rule of 2026-11-14): refused until ENROLL_ALLOW_PORT_2222 is set to yes, then "
                  "asked twice. The router's DMZ rule brings the internet to this machine."),
         "fields": [{"name": ACCEPT_INTERNET, "type": "accept", "title": "Reachable from the internet?",
                     "yes": "Publish 2222",
                     "words": ("2222/TCP is published on every address, and your router's DMZ rule brings the internet "
                               "to it: anyone can reach the enrollment's sshd (which takes nothing but a one-time "
                               "password or an enrolled key).")}],
         "confirm": {"title": "Plan the endpoint published on 2222?", "words": "The container plugin plans it; you approve "
                     "it there too.", "yes": "Ask for the plan", "danger": True}},
        {"id": "wg-port", "hook": "open_wireguard_port", "title": "Open WireGuard's 51820/UDP",
         "note": "Your decision: refused until ENROLL_ALLOW_PORT_51820 is set to yes; the firewall plugin opens it.",
         "fields": [{"name": ACCEPT_INTERNET, "type": "accept", "title": "Reachable from the internet?",
                     "yes": "Open 51820", "words": "51820/UDP is opened to the internet for the WireGuard peers."}],
         "confirm": {"title": "Ask the firewall plugin to open 51820/UDP?", "words": "", "yes": "Ask", "danger": True}},
    ]
