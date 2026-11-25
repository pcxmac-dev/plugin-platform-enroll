"""The enrollment endpoint as a container: what the plugin hands the container plugin the user picks (Docker on Windows
or Linux, Kubernetes, Windows containers, LXD), as the services design of 2026-11-23 has every service plugin do: a
spec (§3.3 of service-containers-design-2026-11-23.md, plain JSON), asked through the platform's ask of that plugin's
standard hooks (`service_plan`, then `apply_plan` once the user approved the plan on that plugin's page), never the
docker command from here.

Its one part, `sshd`, is an image built from this package's image/ folder (the Dockerfile and its three files) on the
Alpine base pinned by its digest. Its one volume keeps the host key. Its port 22 is published as the host's 2222 only
in the spec `spec(publish=True)` makes, which only `EnrollPlugin.publish_endpoint` asks for, and only once a setting
allows it and the user confirmed it: by default the spec publishes nothing."""
from __future__ import annotations

import re
from importlib import resources

OWNER = "enroll"
NAME = "endpoint"
SID = f"{OWNER}/{NAME}"
PART = "sshd"
VOLUME = "hostkeys"
HOST_KEY_FILE = "ssh_host_ed25519_key.pub"
HOST_PORT = 2222
CONTAINER_PORT = 22
MEMORY = 256 << 20  # the services design's least (MEMORY_LEAST): sshd and one Python process use far less
BASE_REF = "docker.io/library/alpine:3.22"
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_FILES = ("Dockerfile", "sshd_config", "enroll_gate.py", "entrypoint.sh")
TOKEN_VARIABLE = "ENROLL_BROKER_TOKEN"  # the broker's token, a pair kept through the login, handed by environment only
BROKER_URL = "http://host.docker.internal:8775/api/plugins/enroll/broker"  # the platform's own port, no other
RUNTIMES = ("docker", "kubernetes", "lxd")  # a Linux image: Windows containers take it only on a Linux engine


class EndpointRefused(ValueError):
    pass


def image_files() -> dict[str, str]:
    """The build's files by name, as this package has them, with Unix line ends (the image is Linux's)."""
    folder = resources.files(__package__).joinpath("image")
    return {n: folder.joinpath(n).read_text(encoding="utf-8").replace("\r\n", "\n") for n in IMAGE_FILES}


def spec(*, base_digest: str, publish: bool = False, broker_url: str = BROKER_URL) -> dict:
    """The endpoint's spec. `publish` True adds the one port, the host's 2222 to the container's 22, on every address
    (the user's rule for services: LAN-reachable; past the router it is the DMZ rule's); False, the default, publishes
    nothing at all."""
    if not DIGEST.match(str(base_digest or "")):
        raise EndpointRefused("the base image is not pinned: ENROLL_BASE_DIGEST (sha256:<64 hex>, the digest of "
                              f"{BASE_REF} as its registry gives it) is not set, and a tag alone is never built")
    files = image_files()
    dockerfile = files.pop("Dockerfile")
    ports = [{"name": "ssh", "container": CONTAINER_PORT, "host": HOST_PORT, "protocol": "tcp", "lan": True,
              "about": "the enrollment endpoint: Droplets enroll here, then send their WireGuard keys"}] if publish is True else []
    part = {
        "name": PART,
        "image": {"build": {"system": "linux", "runtimes": list(RUNTIMES),
                            "base": {"ref": BASE_REF, "digest": base_digest, "system": "linux",
                                     "platforms": ["linux/amd64", "linux/arm64"],
                                     "version": "Alpine Linux 3.22", "licence": "MIT (Alpine's base files)",
                                     "page": "https://hub.docker.com/_/alpine"},
                            "dockerfile": dockerfile, "context": files, "args": {"BASE": f"{BASE_REF}@{base_digest}"},
                            "downloads": [], "version": "the enroll plugin's endpoint",
                            "licence": "OpenSSH's (BSD), Python's (PSF)"}},
        "ports": ports,
        "volumes": [{"name": VOLUME, "path": "/etc/ssh/keys",
                     "holds": ("the endpoint's SSH host key, the one every Droplet pins: deleting it makes every pinned "
                               "Droplet refuse the endpoint until it is pinned again")}],
        "env": {"ENROLL_BROKER_URL": broker_url},
        "secrets": [{"variable": TOKEN_VARIABLE, "env": TOKEN_VARIABLE,
                     "about": "the token the endpoint's command proves itself to the plugin's broker with"}],
        "seeds": [],
        "readable": [{"name": "hostkey", "volume": VOLUME, "path": HOST_KEY_FILE,
                      "about": "the endpoint's public host key, pinned on every Droplet"}],
        "memory": MEMORY, "cpus": 0.5, "hostname": "enroll", "command": [],
        "health": None, "stop_s": 10,
    }
    return {"v": 1, "owner": OWNER, "name": NAME, "title": "Enrollment endpoint (SSH)", "system": "linux",
            "parts": [part]}


def published_ports(s: dict) -> list[dict]:
    """Every port a spec publishes on the host, whatever its part."""
    return [p for part in s.get("parts") or () for p in part.get("ports") or ()]
