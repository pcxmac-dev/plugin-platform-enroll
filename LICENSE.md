# Licence requirements: plugin-platform-enroll

What the licences of this repository, and of what it uses, ask of anyone who copies, ships or runs it.

## This repository's code

Everything in this repository that is not listed under the next heading is Liminal's own code, released under the
BSD Zero Clause License (0BSD, SPDX `0BSD`). The full text is in [LICENSE](LICENSE). In short: use it for anything,
copy it, change it, ship it or sell it, with or without credit. There are no conditions, and there is no warranty.

The copyright holder (the Liminal authors, pcxmac-dev) may release future versions under a stricter licence if that
is ever needed. Every version already released stays 0BSD: what you have under 0BSD, you keep under 0BSD.

Outside contributions are accepted only under 0BSD, on terms that keep that freedom: by sending one, you release it
under 0BSD and agree that the copyright holder may release later versions, your contribution included, under a
stricter licence.

## Third-party parts in this repository

None. The image files under `src/plugin_platform_enroll/image/` (`Dockerfile`, `entrypoint.sh`, `sshd_config`) and `enroll_gate.py` are Liminal's own.

## Dependencies (installed, not included)

- **liminal-libs** (`liminal-libs>=1.86.0`): Liminal's own library (pcxmac-dev/liminal-libs). It is 0BSD under the same decision (D21) as this repository. Its own bundled parts and dependencies are listed in its LICENSE.md.
- **pytest** (the `dev` extra, for the tests only; not needed to run the plugin): MIT.

These are installed by pip beside this package. None of them is included in this repository. They are notice-only: if you redistribute one, keep its licence notice with it.

## Software and services it drives

- **Alpine Linux 3.22** (`docker.io/library/alpine`, pinned by digest), the base of the enrollment endpoint's image, which your chosen container plugin pulls and builds on your machine. The image's build files (alpinelinux/docker-alpine) are MIT; the packages inside it are each under their own licence, among them BusyBox and apk-tools (GPL-2.0). The plugin's own label, "MIT (Alpine's base files)", covers only the build files.
- **OpenSSH** (`openssh-server`, added by apk): BSD-style. **Python 3** (added by apk): the PSF License.
- **cloud-init** (Canonical), which reads the file the plugin gives a new Droplet: GPL-3.0 OR Apache-2.0, as upstream publishes it (not read here).
- **WireGuard tools** (`wireguard-tools`), installed on your Droplet by its own package manager: GPL-2.0.
- The Droplet itself is DigitalOcean's service, confirmed and paid through the DigitalOcean plugin.

The image is built and run only on your machine and is never pushed. If you push or share the built image, its GPL parts (BusyBox, apk-tools) need their source offered.

None of this is shipped by Liminal. You install it, or the plugin installs it on your machine when you ask, and you accept its licence or terms. Liminal runs it as a separate program or talks to it through its API; nothing of it is copied into this repository or linked into its code. So its licence puts no requirement on this repository's code. It binds whoever installs, runs or redistributes that software.

Liminal's master licence summary: https://github.com/pcxmac-dev/liminal/blob/main/LICENSES.md
