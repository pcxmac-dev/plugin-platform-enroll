"""The stand-ins every test here uses: keys made of known bytes, a login that keeps its pairs in a dict, an app with a
container plugin that records what it is asked, a reading of authorized_keys as sshd reads it, and the endpoint's
gate loaded from the image folder. Nothing here runs a program or reaches the network."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import inspect
from pathlib import Path

from liminal_libs.apps.authorization import EnvironmentLogin

import plugin_platform_enroll as module

IMAGE = Path(module.__file__).parent / "image"


def _string(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def ed25519(seed: str, comment: str = "test") -> str:
    """An ed25519 public key's line made of known bytes (32 of them, from the seed): what ssh-keygen would print."""
    blob = _string(b"ssh-ed25519") + _string(hashlib.sha256(seed.encode()).digest())
    return f"ssh-ed25519 {base64.b64encode(blob).decode()} {comment}"


def rsa(bits: int) -> str:
    n = (1 << (bits - 1)) | 1
    blob = _string(b"ssh-rsa") + _string(b"\x01\x00\x01") + _string(b"\x00" + n.to_bytes((bits + 7) // 8, "big"))
    return f"ssh-rsa {base64.b64encode(blob).decode()} r"


def wg_key(seed: str) -> str:
    raw = bytearray(hashlib.sha256(("wg" + seed).encode()).digest())
    return base64.b64encode(bytes(raw)).decode()


def login() -> EnvironmentLogin:
    return EnvironmentLogin(env={})


class FakeContainers:
    """A container plugin answering the services design's hooks, recording each ask; it runs nothing."""

    HOOKS = ("service_plan", "apply_plan", "hosted_file")

    def __init__(self, host_key: str = ""):
        self.asked: list[tuple] = []
        self.host_key = host_key

    def service_plan(self, action, sid, spec, target, options):
        self.asked.append(("service_plan", action, sid, spec, target, options))
        return {"plan": f"p-{len(self.asked)}", "action": action, "sid": sid, "target": target, "approved": False}

    def apply_plan(self, plan):
        self.asked.append(("apply_plan", plan))
        return {"work": "w-1"}

    def hosted_file(self, sid, part, readable):
        self.asked.append(("hosted_file", sid, part, readable))
        return self.host_key.encode("ascii")


class FakeApp:
    """The platform as a plugin sees it: its plugins' interfaces, and ask(name, hook, args)."""

    NAME = "platform"

    def __init__(self, **plugins):
        self.others = plugins

    def plugins(self):
        out = {}
        for name, p in self.others.items():
            out[name] = {"hooks": {h: str(inspect.signature(getattr(p, h))) for h in p.HOOKS}}
        return out

    def ask(self, name, hook, args):
        return getattr(self.others[name], hook)(*args)


def authorizes(path: Path, key_line: str) -> bool:
    """Whether an authorized_keys file lets `key_line` in, as sshd reads it: each line's options (when it has some),
    then its type and key; a comment line or a blank one lets nothing in."""
    want = key_line.split()[:2]
    if not path.exists():
        return False
    for line in path.read_text(encoding="ascii").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if parts[0] not in ("ssh-ed25519", "ssh-rsa") and len(parts) >= 3:
            parts = parts[1:]  # its options first
        if parts[:2] == want:
            return True
    return False


def gate():
    """The endpoint's enroll-gate, loaded from the image folder (it runs in the container, not from this package)."""
    spec = importlib.util.spec_from_file_location("enroll_gate_under_test", IMAGE / "enroll_gate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
