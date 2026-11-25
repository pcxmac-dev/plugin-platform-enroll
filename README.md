# plugin-platform-enroll

Enrollment for Liminal's platform: a DigitalOcean Droplet (or any web VM) enrolls with this machine through an SSH
endpoint in a container. A one-time password allows the first registration, later logins prove the Droplet's own key,
and WireGuard access is a grant of its own.

The user's design is Authorization_Scheme.docx (Monday list item 36, 2026-11-24). Their answer of 2026-11-25 was "Build
it, ports later": everything is built and tested on stand-ins, and no port is opened until they decide (2222/TCP for the
enrollment, 51820/UDP for WireGuard).

## What it does

A machine plugin of the platform (`liminal_libs.machines.MachinePlugin`, plugin API 2.2), drawn under Cloud plugins:

- **The endpoint** (`image/`): an Alpine image with sshd and Python, built on a base pinned by its digest
  (`ENROLL_BASE_DIGEST`). It has two accounts:
  - `enroll` comes in with no SSH authentication and can only run the fixed enrollment command;
  - `channel` comes in with an enrolled key alone, its keys asked of this plugin at every login (AuthorizedKeysCommand).

  Neither has a shell, a TTY, forwarding of any kind or sftp. The host key is made once and kept on a volume. The
  container runs only through the container plugin the user picks (`ENROLL_CONTAINER_PLUGIN`,
  `ENROLL_CONTAINER_TARGET`): the plugin asks for `service_plan`, the user approves the plan on that plugin's page, and
  the plugin asks for `apply_plan`. It never runs docker itself. These hooks are the services design's (2026-11-23); a
  container plugin without them is refused, and nothing runs.
- **The passwords**: each is single use, for one account, and lives 1 to 60 minutes (15 by default). It is issued and
  shown once on the page. After that only an scrypt hash with its expiry is kept, through the login.
- **The enrollment**: the endpoint's command hands the account, the password and the public key to the plugin's
  `broker`. The password is checked, then spent in the same SQLite transaction that records the key (`enroll.db` in
  the plugin's folder: the login has no transaction across its pairs). Two uses of one password can never both
  succeed.
- **Later logins**: the endpoint asks for the live keys at every login, so a key revoked on the page opens nothing from
  then on. Where `ENROLL_AUTHORIZED_FILE` names a file, the plugin also writes a managed authorized_keys file there
  (`.ssh/authorized_keys.liminal`, read beside the account's own, which is never touched).
- **The Droplet's side**: `droplet_user_data` (asked by a plugin named in `ENROLL_ISSUERS`) writes the cloud-config a
  new Droplet gets. It holds the pinned host key as `[host]:2222`, the one-time password and the agent (`agent.py`).
  The agent makes the Droplet's own key pair, checks the scanned host key against the pinned one, then enrolls with
  ssh checking strictly against the pinned file alone. A wrong host key stops it before the password is sent.
- **WireGuard**: a Droplet's WireGuard public key, sent over its enrolled channel, waits for approval on the page. Once
  approved it is a peer, with a tunnel address from the pool (`ENROLL_WG_POOL`, 10.77.0.0/24 by default) and AllowedIPs
  of that one address. `wireguard_peers` gives the `[Peer]` entries the firewall plugin would serve. Nothing installs
  or starts WireGuard here.
- **The ports are the user's decision**: `publish_endpoint` (2222/TCP) and `open_wireguard_port` (51820/UDP) are
  refused until `ENROLL_ALLOW_PORT_2222` or `ENROLL_ALLOW_PORT_51820` is exactly `yes`. Even then each is asked twice,
  and 51820 is only asked of a firewall plugin offering `wireguard_listen`. By default nothing is published.

Its settings are login pairs only. It keeps three things through the login: the password records, the broker's token
and the pinned host key. The ledger holds no secret.

## What other parts would add

- **The DigitalOcean plugin**: when it creates a Droplet, it asks `droplet_user_data(account, minutes, wireguard, name)`
  through the platform, sends the answer's `user_data` in its POST /v2/droplets body, and shows `confirm_words` in its
  confirmation.
- **The firewall plugins**: they read `wireguard_peers`, write the `[Interface]` above those peers (their own private
  key, the server's address, ListenPort), offer `wireguard_listen(port)` with their own confirmation, and route and
  name the endpoint's container segment.
- **The platform**: a broker route that calls `broker(token, request)` for the endpoint's container. `broker` is
  plugin-only, so the platform's generic ask over HTTP refuses it.

## Tests

`python -m pytest -q`. Nothing runs a program, starts a container or reaches the network. The container plugin, the
login, ssh, ssh-keyscan, ssh-keygen and wg are all stand-ins. The endpoint's real gate script is driven against the
plugin's real broker.
