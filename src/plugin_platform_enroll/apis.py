"""What the enroll plugin attaches to (plugin API 2.2): OpenSSH (the endpoint's sshd, the Droplet's ssh, ssh-keygen and
ssh-keyscan), cloud-init (the Droplet's user data, carried by DigitalOcean's API) and WireGuard (the peers' format).
The addresses are the makers' manual and documentation pages as the plugin was written, 2026-11-25; they were not
fetched then (the build touched no network): liminal_libs.sources.apis.dead_links checks them
(LIMINAL_VENDOR_PAGES=1) when the user allows it."""
from __future__ import annotations

from liminal_libs.sources.apis import Api, Area, Call, Link

VERIFIED = "2026-11-25"
OPENSSH = "OpenSSH"
CLOUD_INIT = "cloud-init user data"
WIREGUARD = "WireGuard"

_MAN = "https://man.openbsd.org/"

OPENSSH_API = Api(
    name=OPENSSH, maker="The OpenBSD project (OpenSSH)", kind="command",
    about=("OpenSSH: the endpoint's sshd in its container (two accounts, each with one forced command; keys asked of the "
           "plugin's broker at every login) and, on the Droplet, ssh-keygen, ssh-keyscan and ssh, which make the "
           "Droplet's key, check the pinned host key and enroll."),
    base="sshd in the endpoint's container (port 22 inside; 2222 on the host once the user allows it); ssh on the Droplet",
    version="OpenSSH 9 and later (restrict, ExposeAuthInfo, DisableForwarding)",
    auth=("the enrollment: sshd's none method for the enroll account alone, the one-time password checked by the "
          "plugin; later: the Droplet's enrolled key (publickey); the endpoint proves itself with its pinned host key"),
    limits="MaxStartups 4:50:16, MaxAuthTries 2, LoginGraceTime 20 s, one session per connection",
    costs="free (OpenSSH's licence is BSD)",
    links=(
        Link("OpenSSH manual pages", "https://www.openssh.com/manual.html", "docs"),
        Link("sshd_config(5)", _MAN + "sshd_config", "reference"),
        Link("ssh_config(5)", _MAN + "ssh_config", "reference"),
        Link("sshd(8): AUTHORIZED_KEYS FILE FORMAT", _MAN + "sshd", "reference"),
        Link("ssh-keygen(1)", _MAN + "ssh-keygen", "reference"),
        Link("ssh-keyscan(1)", _MAN + "ssh-keyscan", "reference"),
        Link("OpenSSH release notes", "https://www.openssh.com/releasenotes.html", "changelog"),
        Link("OpenSSH security", "https://www.openssh.com/security.html", "auth"),
    ),
    areas=(
        Area("ForceCommand", "sshd_config: the one command a session runs, whatever the client asks", _MAN + "sshd_config",
             covered="enroll-gate enroll and enroll-gate channel, the endpoint's two accounts' commands"),
        Area("AuthorizedKeysCommand", "sshd_config: a program that prints the keys an account may log in with",
             _MAN + "sshd_config", covered="enroll-gate keys: the broker's live enrolled keys at every login"),
        Area("authorized_keys", "the keys file's format and its options (restrict, command=...)", _MAN + "sshd",
             covered="each enrolled key's line, `restrict` and the plugin's tag; a managed file beside the account's own"),
        Area("ExposeAuthInfo", "sshd_config: the session told which key it came in with (SSH_USER_AUTH)",
             _MAN + "sshd_config", covered="the channel knows its key from sshd, never from the client"),
        Area("known_hosts", "the client's pinned host keys ([host]:port names)", _MAN + "sshd",
             covered="the Droplet's one pinned line; StrictHostKeyChecking=yes"),
        Area("ssh-keygen", "key pairs and fingerprints", _MAN + "ssh-keygen",
             covered="the endpoint's host key (once, on its volume) and the Droplet's own key pair"),
        Area("ssh-keyscan", "a host's keys asked without logging in", _MAN + "ssh-keyscan",
             covered="the Droplet compares the offered host key with the pinned one before it sends anything"),
        Area("Certificates", "OpenSSH's own CA (ssh-keygen -s): signed user and host keys", _MAN + "ssh-keygen"),
        Area("Forwarding", "TCP, agent, X11, stream-local forwarding and tunnels", _MAN + "sshd_config",
             covered="every kind refused (DisableForwarding, PermitTunnel no)"),
    ),
    calls=(
        Call("sshd -D -e", "the endpoint's server in the foreground", "ForceCommand", used="the container's one process"),
        Call("ssh-keygen -t ed25519", "a key pair", "ssh-keygen", used="the host key, once; the Droplet's key, once",
             writes=True),
        Call("ssh-keyscan -t ed25519 -p 2222", "the endpoint's host key", "ssh-keyscan",
             used="the Droplet's check before the password goes"),
        Call("ssh enroll@host", "the enrollment", "ForceCommand", used="the Droplet, once, with the password on stdin",
             writes=True),
        Call("ssh channel@host", "the enrolled channel", "ExposeAuthInfo",
             used="the Droplet, with its key: its WireGuard public key sent", writes=True),
        Call("ssh-keygen -s", "a key signed by a CA", "Certificates"),
    ),
    verified=VERIFIED,
)

CLOUD_INIT_API = Api(
    name=CLOUD_INIT, maker="Canonical (cloud-init)", kind="file",
    about=("cloud-init's cloud-config, the first-boot instructions a new Droplet reads from its user data, which "
           "DigitalOcean's API carries when the DigitalOcean plugin makes the Droplet: the files of the enrollment and "
           "the one command that runs it."),
    base="a Droplet's user data (DigitalOcean's POST /v2/droplets, `user_data`), 64 KB at most",
    version="cloud-init 23 and later (write_files, runcmd, packages)",
    auth="none of its own: DigitalOcean's API token, the DigitalOcean plugin's",
    limits="64 KB of user data (DigitalOcean's)",
    costs="free; the Droplet is what costs, the DigitalOcean plugin's to confirm",
    links=(
        Link("cloud-init documentation", "https://cloudinit.readthedocs.io/en/latest/", "docs"),
        Link("cloud-init: module reference", "https://cloudinit.readthedocs.io/en/latest/reference/modules.html",
             "reference"),
        Link("DigitalOcean: provide user data", "https://docs.digitalocean.com/products/droplets/how-to/provide-user-data/",
             "guide"),
        Link("DigitalOcean API: create a Droplet",
             "https://docs.digitalocean.com/reference/api/digitalocean/#tag/Droplets/operation/droplets_create",
             "reference"),
    ),
    areas=(
        Area("write_files", "files written at the first boot", "https://cloudinit.readthedocs.io/en/latest/reference/modules.html",
             covered="enroll.json, known_hosts, the password and the agent, root's alone"),
        Area("runcmd", "commands run once at the first boot", "https://cloudinit.readthedocs.io/en/latest/reference/modules.html",
             covered="python3 -I /usr/local/sbin/liminal-enroll"),
        Area("packages", "packages installed at the first boot",
             "https://cloudinit.readthedocs.io/en/latest/reference/modules.html",
             covered="wireguard-tools, only when WireGuard is asked for"),
        Area("users", "accounts and their keys", "https://cloudinit.readthedocs.io/en/latest/reference/modules.html"),
    ),
    calls=(
        Call("user_data", "the Droplet's cloud-config", "write_files",
             used="written by droplet.user_data for the DigitalOcean plugin to send"),
    ),
    verified=VERIFIED,
)

WIREGUARD_API = Api(
    name=WIREGUARD, maker="Jason A. Donenfeld (WireGuard)", kind="file",
    about=("WireGuard's configuration format: each approved Droplet a [Peer] with its public key and AllowedIPs (its "
           "tunnel address), for the configuration the firewall plugin would serve. Nothing here installs, configures or "
           "starts WireGuard, or opens its port."),
    base="the [Peer] sections of a wg(8) configuration (wireguard_peers)",
    version="wg(8)'s configuration format",
    auth="the peers' Curve25519 public keys",
    limits="none",
    costs="free (GPLv2)",
    links=(
        Link("WireGuard quick start", "https://www.wireguard.com/quickstart/", "guide"),
        Link("WireGuard: the protocol", "https://www.wireguard.com/protocol/", "docs"),
        Link("wg(8)", "https://git.zx2c4.com/wireguard-tools/about/src/man/wg.8", "reference"),
        Link("Installation", "https://www.wireguard.com/install/", "tool"),
    ),
    areas=(
        Area("[Peer]", "a peer's public key, AllowedIPs, endpoint", "https://git.zx2c4.com/wireguard-tools/about/src/man/wg.8",
             covered="each approved Droplet's, its address from the pool"),
        Area("[Interface]", "the server's private key, address and ListenPort",
             "https://git.zx2c4.com/wireguard-tools/about/src/man/wg.8",
             covered="the firewall plugin's, never this plugin's"),
        Area("Keys", "wg genkey, wg pubkey", "https://www.wireguard.com/quickstart/",
             covered="the Droplet's own pair, made there; only its public key reaches here"),
    ),
    calls=(
        Call("wg genkey | wg pubkey", "a key pair", "Keys", used="on the Droplet, when WireGuard is asked for"),
        Call("wg set wg0 peer ...", "a peer added to a running interface", "[Peer]"),
    ),
    verified=VERIFIED,
)

APIS = (OPENSSH_API, CLOUD_INIT_API, WIREGUARD_API)
