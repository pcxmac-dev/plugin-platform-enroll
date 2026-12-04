"""Enrollment for Liminal's platform (Monday list item 36; the user's design, Authorization_Scheme.docx, 2026-11-24; their
answer of 2026-11-25: "Build it, ports later"): how a DigitalOcean Droplet, or any web VM, enrolls with this machine.

- **The endpoint**: an sshd in a container (image/: the Dockerfile and its files), run through the container plugin the
  user picks (its standard hooks, `service_plan` then `apply_plan`, asked through the platform: never docker from here),
  its host key made once and kept on its volume. Its port 22 is the host's 2222 only when the user allows it
  (ENROLL_ALLOW_PORT_2222) and confirms it: by default nothing is published.
- **The passwords**: single use, short lived, each for one account; issued on the page and shown once, kept after only
  as a hash with its expiry through the login (passwords.py).
- **The enrollment**: the endpoint's `enroll` account runs one fixed command, which hands the account, the password and
  the Droplet's public key to this plugin's broker; the password is checked here and spent in the same SQLite
  transaction that records the key (ledger.py), so two uses of one password can never both succeed.
- **Later logins**: the endpoint's `channel` account takes the enrolled keys alone, asked of this plugin at every login
  (sshd's AuthorizedKeysCommand), and a managed authorized_keys file is written where ENROLL_AUTHORIZED_FILE names one
  (a receiving sshd's, beside the account's own): a key revoked on the page opens nothing from then on.
- **WireGuard**, a grant apart: a Droplet's WireGuard public key, sent over its enrolled channel, waits for approval on
  the page, then is a peer (its tunnel address from the pool, AllowedIPs) in the [Peer] entries the firewall plugin
  would serve (`wireguard_peers`). Nothing installs or starts WireGuard here; 51820/UDP stays closed until the user
  decides (ENROLL_ALLOW_PORT_51820), and even then it is the firewall plugin's to open.
- **The Droplet's side** (droplet.py, agent.py): the cloud-config the DigitalOcean plugin would send with a new Droplet
  (`droplet_user_data`, asked by a plugin the user named in ENROLL_ISSUERS): the pinned host key as [host]:2222, the
  one-time password, and the agent that makes the Droplet's own key, checks the pinned host key and enrolls.

Its settings are pairs read through the login (never a file); what it keeps beside them (the password records, the
broker's token, the pinned host key) is kept through the login too. The ledger holds no secret."""
from __future__ import annotations

import base64
import hmac
import os
import secrets
import threading
import time
from collections import deque
from pathlib import Path

from liminal_libs.apps import asking
from liminal_libs.apps.authorization import Unauthorized, pair_name
from liminal_libs.instances import Refusal
from liminal_libs.layout import Database
from liminal_libs.machines.plugin import MachinePlugin
from liminal_libs.sources.keys import KeyVar

from . import droplet as droplet_mod
from . import endpoint as endpoint_mod
from . import keys as keysmod
from . import page
from . import passwords as pw
from . import wireguard as wg
from .apis import APIS
from .ledger import Ledger, LedgerRefused, Spent

__version__ = "0.1.1"

PUBLIC_HOST = "ENROLL_PUBLIC_HOST"
BASE_DIGEST = "ENROLL_BASE_DIGEST"
CONTAINER_PLUGIN = "ENROLL_CONTAINER_PLUGIN"
CONTAINER_TARGET = "ENROLL_CONTAINER_TARGET"
ALLOW_2222 = "ENROLL_ALLOW_PORT_2222"
ALLOW_51820 = "ENROLL_ALLOW_PORT_51820"
ISSUERS = "ENROLL_ISSUERS"
WG_POOL = "ENROLL_WG_POOL"
WG_ACCESS = "ENROLL_WG_ACCESS"
AUTHORIZED_FILE = "ENROLL_AUTHORIZED_FILE"
BROKER_URL = "ENROLL_BROKER_URL"
HOST_KEY = "ENROLL_HOST_KEY"  # kept: the pinned host key's line
TOKEN = endpoint_mod.TOKEN_VARIABLE  # kept: the broker's token
DIR_VAR = "LIMINAL_PLATFORM_DIR"
YES = "yes"  # a port's setting allows it only when it is exactly this
REFUSALS_KEPT = 20

KEYS = (
    KeyVar(PUBLIC_HOST, label="Public host", secret=False,
           hint="the name Droplets reach this machine at (local.domain.tld: your router's public address, its DMZ rule)"),
    KeyVar(BASE_DIGEST, label="Base image digest", secret=False,
           hint=f"sha256:<64 hex>, the digest of {endpoint_mod.BASE_REF} as its registry gives it: the endpoint is built "
                "on it alone"),
    KeyVar(CONTAINER_PLUGIN, label="Container plugin", secret=False,
           hint="the container plugin that runs the endpoint: docker, kubernetes, windows-containers or lxd"),
    KeyVar(CONTAINER_TARGET, label="Container target", secret=False,
           hint="that plugin's engine or cluster for it, by its id (wsl-ubuntu, local ...)"),
    KeyVar(ALLOW_2222, label="Allow 2222/TCP", secret=False,
           hint="yes, once you decide the endpoint may be published on 2222/TCP (then each publish is still confirmed)"),
    KeyVar(ALLOW_51820, label="Allow 51820/UDP", secret=False,
           hint="yes, once you decide WireGuard's 51820/UDP may be opened (by the firewall plugin, confirmed there)"),
    KeyVar(ISSUERS, label="Plugins that may issue", secret=False,
           hint="the plugins that may ask for a Droplet's user data (each one issues a password): digitalocean"),
    KeyVar(WG_POOL, label="WireGuard pool", secret=False, hint=f"the tunnel's private network ({wg.POOL} unless set)"),
    KeyVar(WG_ACCESS, label="WireGuard access", secret=False,
           hint="what a peer may reach through the tunnel (AllowedIPs on its side): the tunnel's own end unless set"),
    KeyVar(AUTHORIZED_FILE, label="Managed authorized_keys", secret=False,
           hint="optional: a file a receiving sshd reads beside the account's own (.ssh/authorized_keys.liminal)"),
    KeyVar(BROKER_URL, label="Broker address", secret=False,
           hint=f"optional: where the endpoint asks this plugin ({endpoint_mod.BROKER_URL} unless set)"),
)


def exactly(value) -> bool:
    """A second confirmation as the page sends it: JSON true and nothing else."""
    return value is True


def plugin_dir() -> Path:
    """The plugin's own data folder: the platform's folder's enroll/ (LIMINAL_PLATFORM_DIR, else the data folder's
    platform/)."""
    named = (os.environ.get(DIR_VAR) or "").strip()
    if named:
        return Path(named).expanduser() / "enroll"
    from liminal_libs import layout

    return layout.data_dir() / "platform" / "enroll"


class _Runtime:
    """What the plugin holds, shared by its copies (the registry's with_ makes them)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.ledger: Ledger | None = None
        self.vault: pw.Vault | None = None
        self.refusals: deque = deque(maxlen=REFUSALS_KEPT)
        self.write_lock = threading.Lock()  # the managed authorized_keys file, one writer at a time


class EnrollPlugin(MachinePlugin):
    """The enrollment of Droplets and web VMs: passwords, keys, the endpoint's container, WireGuard peers."""

    name = "enroll"
    title = "Enrollment"
    about = ("Droplets and web VMs enroll with this machine: one-time passwords, their SSH keys through an endpoint in a "
             "container, and WireGuard peers, each a grant of its own")
    api = "2.2"
    order = 770
    ICON = "key"
    SECTION = "cloud"
    keys = KEYS
    apis = APIS
    databases = (Database("platform/enroll/enroll.db",
                          holds="the spent passwords' ids, the enrolled public keys, the WireGuard requests and peers"),)
    HOOKS = (*MachinePlugin.HOOKS, "issue_password", "withdraw_password", "enrolled_keys", "revoke_key",
             "wireguard_requests", "approve_peer", "deny_peer", "revoke_peer", "wireguard_peers", "pin_host_key",
             "endpoint_plan", "endpoint_apply", "publish_endpoint", "open_wireguard_port", "droplet_user_data", "broker")
    READ_HOOKS = ("enrolled_keys", "wireguard_requests", "wireguard_peers")
    SERVICE_HOOKS = ("wireguard_peers", "droplet_user_data", "broker")
    PLUGIN_ONLY_HOOKS = ("droplet_user_data", "broker")
    PAGE_ONLY_HOOKS = ("issue_password", "withdraw_password", "revoke_key", "approve_peer", "deny_peer", "revoke_peer",
                       "pin_host_key", "endpoint_plan", "endpoint_apply", "publish_endpoint", "open_wireguard_port")
    ASKS = (("", "service_plan", "the endpoint's container, planned by the container plugin you pick"),
            ("", "apply_plan", "that plan carried out once you approved it on that plugin's page"),
            ("", "hosted_file", "the endpoint's public host key, read from its volume to be pinned"),
            ("", "wireguard_listen", "51820/UDP opened by the firewall plugin, once you decide it"))
    KEEPS = ((pw.VARIABLE, "the enrollment passwords waiting: each a hash with its expiry, never the password"),
             (TOKEN, "the token the endpoint proves itself to the broker with"),
             (HOST_KEY, "the endpoint's pinned host key (its public key)"))
    INTERNAL_NOTES = (
        "Passwords are checked and spent in one SQLite transaction with the key's record (enroll.db in the plugin's "
        "folder): the login has no transaction across pairs, so the ledger decides which use wins.",
        "The endpoint is asked of a container plugin through the services design's hooks (service_plan, apply_plan, "
        "hosted_file); a container plugin without them is said so, and nothing is run.",
    )

    def __init__(self, state=None, clock=None, between=None):
        self._state = Path(state) if state is not None else None  # its data folder: a test's; else plugin_dir()
        self._clock = clock or time.time
        self._between = between  # a test's stand-in, run between the password's check and the ledger's transaction
        self._rt = _Runtime()

    # -- what it holds ---------------------------------------------------------------------------------------------------
    @property
    def folder(self) -> Path:
        return self._state if self._state is not None else plugin_dir()

    def ledger(self) -> Ledger:
        with self._rt.lock:
            if self._rt.ledger is None:
                self._rt.ledger = Ledger(self.folder, clock=self._clock)
            return self._rt.ledger

    def vault(self) -> pw.Vault:
        with self._rt.lock:
            if self._rt.vault is None:
                self._rt.vault = pw.Vault(self.held_login, clock=self._clock)
            return self._rt.vault

    def setting(self, variable: str) -> str:
        try:
            return str(self.held_login().vector(pair_name(variable)) or "").strip()
        except Unauthorized:
            return ""

    def _refused(self, why: str) -> None:
        self._rt.refusals.append((self._clock(), str(why)[:300]))

    # -- the machine hooks -----------------------------------------------------------------------------------------------
    def present(self) -> bool:
        return True  # nothing to install: the endpoint is a container, made on the page

    def status(self) -> dict:
        try:
            records = self.vault().records()
        except Unauthorized as e:
            records, said = {}, f"the login could not be asked: {e}"
        else:
            said = ""
        led = self.ledger()
        keys, waiting, peers = led.keys(), led.requests(), led.peers()
        host_key = self.setting(HOST_KEY)
        fp = ""
        if host_key:
            try:
                fp = keysmod.parse(host_key).fingerprint
            except keysmod.KeyRefused:
                fp = "kept, but not a key: pin it again"
        allowed = self.setting(ALLOW_2222) == YES
        facts = [
            ("Container", f"{self.setting(CONTAINER_PLUGIN) or 'not picked'} / {self.setting(CONTAINER_TARGET) or '–'}"),
            ("Public host", self.setting(PUBLIC_HOST) or "not set"),
            ("Base image", "pinned" if endpoint_mod.DIGEST.match(self.setting(BASE_DIGEST)) else "not pinned"),
            ("Host key", fp or "not pinned"),
            ("2222/TCP", "allowed by your setting: each publish still confirmed" if allowed
             else "not published: your decision (ENROLL_ALLOW_PORT_2222)"),
            ("51820/UDP", "allowed by your setting: the firewall plugin opens it" if self.setting(ALLOW_51820) == YES
             else "not opened: your decision (ENROLL_ALLOW_PORT_51820)"),
        ]
        summary = (f"{len(keys)} key{'s' if len(keys) != 1 else ''} enrolled, {len(peers)} peer"
                   f"{'s' if len(peers) != 1 else ''}, {len(records)} password{'s' if len(records) != 1 else ''} waiting")
        return {"present": True, "valid": True, "summary": summary + (f"; {said}" if said else ""),
                "tables": [page.endpoint_table(facts), page.passwords_table(records), page.keys_table(keys),
                           page.requests_table(waiting), page.peers_table(peers),
                           page.refusals_table(list(self._rt.refusals))],
                "actions": page.ACTIONS, "forms": page.forms()}

    # -- passwords (the page) ----------------------------------------------------------------------------------------------
    def issue_password(self, account, minutes=15) -> dict:
        """A new enrollment password for `account`: shown once, in this answer, and kept nowhere but as its hash."""
        password, record = self.vault().issue(pw.account_of(account), minutes)
        return {"ok": True, "account": record["account"], "id": record["id"], "expires": record["expires"],
                "shown_once": password,
                "words": (f"The password for {record['account']}, shown this once: it enrolls one key, once, until "
                          f"{page.when(record['expires'])}.")}

    def withdraw_password(self, pid) -> dict:
        return {"ok": self.vault().forget(str(pid or "")), "id": str(pid or "")}

    # -- the enrollment (the broker) ---------------------------------------------------------------------------------------
    def enroll(self, account, password, public_key) -> dict:
        """One enrollment: the password checked for the account, then spent together with the key's record in one
        transaction. What the sender is told: the key's id and fingerprint, or only that it was refused."""
        try:
            pid, secret = pw.split(password)
        except pw.PasswordRefused as e:
            self._refused(e.why)
            return {"ok": False, "why": pw.REFUSED}
        try:
            account = pw.account_of(account)
            key = keysmod.parse(public_key)
        except (ValueError, keysmod.KeyRefused) as e:
            self._refused(f"{pid}: {e}")
            return {"ok": False, "why": str(e)}
        led, vault = self.ledger(), self.vault()
        try:
            if led.spent(pid):
                raise pw.PasswordRefused("spent already")
            pw.check(vault.get(pid), secret, account, self._clock())
        except pw.PasswordRefused as e:
            self._refused(f"{pid} for {account}: {e.why}")
            return {"ok": False, "why": pw.REFUSED}
        if self._between is not None:
            self._between(pid)
        try:
            got = led.enroll(pid, account, key)
        except Spent:
            self._refused(f"{pid} for {account}: spent by another use at the same moment")
            return {"ok": False, "why": pw.REFUSED}
        except LedgerRefused as e:
            self._refused(f"{pid} for {account}: {e}")
            return {"ok": False, "why": str(e)}
        vault.forget(pid)
        self._write_authorized()
        return {"ok": True, **got}

    def authorized_lines(self) -> list[str]:
        """The enrolled keys' lines, as sshd reads them: `restrict`, the key, the plugin's tag."""
        out = []
        for k in self.ledger().keys():
            key = keysmod.PublicKey(k["type"], base64.b64decode(k["b64"]))
            out.append(keysmod.authorized_line(key, f"enroll:{k['account']}:{k['id']}"))
        return out

    def _write_authorized(self) -> None:
        """The managed authorized_keys file, where the user named one, written again whole."""
        target = self.setting(AUTHORIZED_FILE)
        if not target:
            return
        with self._rt.write_lock:
            keysmod.write_authorized(Path(target).expanduser(), self.authorized_lines())

    def broker(self, token, request) -> dict:
        """What the endpoint's command asks (through the platform's broker route): its token proves it; then an
        enrollment, the keys for sshd, a WireGuard key over the enrolled channel, or a peer's state."""
        kept = self.setting(TOKEN)
        if not kept or not hmac.compare_digest(str(token or "").encode("utf-8"), kept.encode("utf-8")):
            return {"ok": False, "why": "not the endpoint's token"}
        req = request if isinstance(request, dict) else {}
        op = req.get("op")
        if op == "enroll":
            return self.enroll(req.get("account"), req.get("password"), req.get("public_key"))
        if op == "keys":
            return {"ok": True, "lines": self.authorized_lines() if req.get("user") == "channel" else []}
        if op in ("wireguard", "peer"):
            try:
                key = keysmod.parse(req.get("key"))
            except keysmod.KeyRefused:
                return {"ok": False, "why": "no such enrolled key"}
            row = self.ledger().key_of(key.fingerprint)
            if row is None:
                return {"ok": False, "why": "no such enrolled key"}
            if op == "wireguard":
                try:
                    got = self.ledger().ask_peer(row["id"], wg.public_key_of(req.get("public_key")))
                except (wg.PeerRefused, LedgerRefused) as e:
                    return {"ok": False, "why": str(e)}
                return {"ok": True, "state": got["state"], "words": "it waits for approval on the platform's page"}
            peer = self.ledger().peer_of_key(row["id"])
            if peer is None:
                return {"ok": True, "state": "waiting" if any(r["key_id"] == row["id"] for r in self.ledger().requests())
                        else "none"}
            return {"ok": True, **wg.droplet_side(peer, wg.pool_of(self.setting(WG_POOL)))}
        return {"ok": False, "why": "nothing to do"}

    # -- keys (the page) ---------------------------------------------------------------------------------------------------
    def enrolled_keys(self) -> list[dict]:
        return [{k: r[k] for k in ("id", "account", "type", "fingerprint", "comment", "added")} for r in self.ledger().keys()]

    def revoke_key(self, key_id, account="", fingerprint="") -> dict:
        """A key revoked: no later login proves it (sshd asks the live keys at every login; the managed file is written
        again). Its WireGuard peer, a grant of its own, stays until revoked itself."""
        done = self.ledger().remove_key(str(key_id or ""))
        if done:
            self._write_authorized()
        return {"ok": done, "key_id": str(key_id or "")}

    # -- WireGuard (the page, and the firewall plugin) ---------------------------------------------------------------------
    def wireguard_requests(self) -> list[dict]:
        return self.ledger().requests()

    def approve_peer(self, request, account="", public_key="") -> dict:
        net = wg.pool_of(self.setting(WG_POOL))
        server = wg.server_address(net)
        access = self.setting(WG_ACCESS) or f"{server}/{32 if net.version == 4 else 128}"
        try:
            peer = self.ledger().approve_peer(str(request or ""), str(net), (server,), access)
        except LedgerRefused as e:
            raise Refusal(str(e)) from None
        return {"ok": True, **peer}

    def deny_peer(self, request, account="") -> dict:
        return {"ok": self.ledger().deny_peer(str(request or ""))}

    def revoke_peer(self, peer, account="") -> dict:
        return {"ok": self.ledger().revoke_peer(str(peer or ""))}

    def wireguard_peers(self) -> dict:
        """The live peers and their [Peer] entries, for the WireGuard configuration the firewall plugin would serve
        (its [Interface] is its own: this plugin holds no WireGuard private key)."""
        peers = self.ledger().peers()
        net = wg.pool_of(self.setting(WG_POOL))
        return {"pool": str(net), "server_address": wg.server_address(net), "port": wg.PORT,
                "peers": [{k: p[k] for k in ("id", "account", "public_key", "address", "allowed_ips", "access")}
                          for p in peers],
                "config": wg.peers_config(peers)}

    # -- the endpoint, through the container plugin ------------------------------------------------------------------------
    def _container(self) -> tuple[str, str]:
        plugin, target = self.setting(CONTAINER_PLUGIN), self.setting(CONTAINER_TARGET)
        if not plugin or not target:
            raise Refusal(f"no container plugin is picked: set {CONTAINER_PLUGIN} and {CONTAINER_TARGET} (the endpoint "
                          "runs only through the container plugin you pick)")
        return plugin, target

    def _ask(self, plugin: str, hook: str, *args):
        app = self.app
        if app is None:
            raise Refusal("not attached: the container plugin is asked through the platform")
        faces = dict(app.plugins() or {})
        hooks = (faces.get(plugin) or {}).get("hooks") or {}
        if hook not in hooks:
            raise Refusal(f"{plugin} answers no {hook}: the container plugins' standard interface (the services design "
                          "of 2026-11-23) is not in it yet, so nothing is run")
        ask = app.ask
        try:
            import inspect

            spread = inspect.signature(ask).parameters.get("args")
        except (TypeError, ValueError):
            spread = None
        if spread is not None and spread.kind is spread.VAR_POSITIONAL:
            return ask(plugin, hook, *args)
        return ask(plugin, hook, list(args))

    def _token(self) -> str:
        """The broker's token, made once and kept through the login."""
        kept = self.setting(TOKEN)
        if kept:
            return kept
        made = secrets.token_urlsafe(32)
        self.held_login().save(TOKEN, made)
        return made

    def _spec(self, publish: bool) -> dict:
        return endpoint_mod.spec(base_digest=self.setting(BASE_DIGEST), publish=publish,
                                 broker_url=self.setting(BROKER_URL) or endpoint_mod.BROKER_URL)

    def endpoint_plan(self, action="install") -> dict:
        """A plan for the endpoint's container asked of the container plugin you picked, publishing no port: you approve
        it on that plugin's page, then carry it out here (endpoint_apply)."""
        action = str(action or "install")
        if action not in ("install", "start", "stop", "restart", "remove"):
            raise Refusal(f"not an action for the endpoint: {action}")
        plugin, target = self._container()
        spec = self._spec(publish=False) if action == "install" else None
        if spec is not None:
            self._token()
        plan = self._ask(plugin, "service_plan", action, endpoint_mod.SID, spec, target, {})
        return {"ok": True, "plugin": plugin, "plan": plan,
                "words": f"Approve the plan on {plugin}'s page, then carry it out here."}

    def endpoint_apply(self, plan) -> dict:
        plugin, _ = self._container()
        return {"ok": True, "plugin": plugin, "work": self._ask(plugin, "apply_plan", str(plan or ""))}

    def publish_endpoint(self, accept_internet=False) -> dict:
        """The endpoint published on the host's 2222/TCP: the user's decision. Refused until ENROLL_ALLOW_PORT_2222 is
        exactly yes; then asked twice; then only planned by the container plugin, which asks its own approval."""
        if self.setting(ALLOW_2222) != YES:
            raise Refusal("2222/TCP is your decision (the ports rule of 2026-11-14 allows the four apps' ports alone): "
                          f"nothing is published until {ALLOW_2222} is set to yes")
        if not exactly(accept_internet):
            raise Refusal("2222/TCP would be reachable from the internet through your router's DMZ rule: confirm it",
                          accept=page.ACCEPT_INTERNET)
        plugin, target = self._container()
        self._token()
        plan = self._ask(plugin, "service_plan", "update", endpoint_mod.SID, self._spec(publish=True), target,
                         {"accept_lan": True})
        return {"ok": True, "plugin": plugin, "plan": plan,
                "words": f"Approve the plan on {plugin}'s page: it names the port your network will reach."}

    def open_wireguard_port(self, accept_internet=False) -> dict:
        """WireGuard's 51820/UDP: the user's decision, and the firewall plugin's to open. Refused until
        ENROLL_ALLOW_PORT_51820 is exactly yes; then asked twice; then asked of a plugin offering wireguard_listen."""
        if self.setting(ALLOW_51820) != YES:
            raise Refusal(f"51820/UDP is your decision: nothing is opened until {ALLOW_51820} is set to yes")
        if not exactly(accept_internet):
            raise Refusal("51820/UDP would be reachable from the internet: confirm it", accept=page.ACCEPT_INTERNET)
        app = self.app
        offers = [n for n, f in dict(app.plugins() or {}).items() if "wireguard_listen" in ((f or {}).get("hooks") or {})] \
            if app is not None else []
        if not offers:
            raise Refusal("no firewall plugin offers wireguard_listen yet: nothing is opened")
        return {"ok": True, "plugin": offers[0], "answer": self._ask(offers[0], "wireguard_listen", wg.PORT)}

    def pin_host_key(self, fingerprint, public_key="") -> dict:
        """The endpoint's host key pinned: read from its volume through the container plugin (or as pasted), and kept
        only when its fingerprint is the one you typed (read from the endpoint's log)."""
        typed = str(fingerprint or "").strip()
        text = str(public_key or "").strip()
        if not text:
            plugin, _ = self._container()
            got = self._ask(plugin, "hosted_file", endpoint_mod.SID, endpoint_mod.PART, "hostkey")
            text = got.decode("ascii", "replace") if isinstance(got, (bytes, bytearray)) else str(got or "")
        key = keysmod.parse(text)
        if key.type != keysmod.HOST_KEY_TYPE:
            raise Refusal(f"the endpoint's host key is an {keysmod.HOST_KEY_TYPE} key, not {key.type}")
        if not hmac.compare_digest(key.fingerprint, typed):
            raise Refusal(f"the key read is {key.fingerprint}, not the fingerprint typed: nothing pinned")
        self.held_login().save(HOST_KEY, key.bare)
        return {"ok": True, "fingerprint": key.fingerprint}

    # -- the Droplet's side (asked by the DigitalOcean plugin) ------------------------------------------------------------
    def droplet_user_data(self, account, minutes=15, wireguard=False, name="") -> dict:
        """A new Droplet's cloud-config, for a plugin you named in ENROLL_ISSUERS: a password issued for `account` (it
        is in the user data alone, never in this answer's other fields), the pinned host key, and the agent."""
        who = asking.asker()
        allowed = {p.strip() for p in self.setting(ISSUERS).split(",") if p.strip()}
        if not who or who == asking.PAGE or who not in allowed:
            raise Refusal(f"{who or 'no one'} may not ask for a Droplet's user data: {ISSUERS} names the plugins that may")
        host, host_key = self.setting(PUBLIC_HOST), self.setting(HOST_KEY)
        if not host or not host_key:
            raise Refusal(f"the endpoint is not ready: {PUBLIC_HOST} and its pinned host key are needed first")
        password, record = self.vault().issue(pw.account_of(account), minutes)
        text = droplet_mod.user_data(host=host, account=record["account"], password=password, host_key=host_key,
                                     wireguard=exactly(wireguard))
        out = droplet_mod.for_digitalocean(text, name=str(name or record["account"]))
        reach = self.setting(ALLOW_2222) == YES
        return {**out, "password_id": record["id"], "expires": record["expires"], "endpoint_published": reach,
                "words": "" if reach else ("the endpoint is not published (2222/TCP is your decision): a Droplet made "
                                           "now cannot enroll until it is, and its password expires first")}


MACHINE = EnrollPlugin()
