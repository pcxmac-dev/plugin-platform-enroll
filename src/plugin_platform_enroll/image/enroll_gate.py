#!/usr/bin/python3 -I
"""enroll-gate: the one command each of the enrollment endpoint's sessions runs (sshd's ForceCommand), and its
AuthorizedKeysCommand. It decides nothing: it reads what the session sent, asks the plugin's broker, and says the
answer. The standard library alone (the image has python3 and nothing else of Python).

    enroll-gate enroll       the enrollment (user enroll): one JSON line in, {"account", "password", "public_key"}
    enroll-gate channel      the enrolled channel (user channel): one JSON line in, {"op": "wireguard", "public_key"}
                             or {"op": "peer"}; which key came in is read from sshd's own record (ExposeAuthInfo)
    enroll-gate keys USER    sshd's AuthorizedKeysCommand: the live enrolled keys' lines for USER (channel alone)
    enroll-gate refuse       any other session

A failure to reach the broker refuses: no key is taken and no key authorizes (it fails closed)."""
from __future__ import annotations

import json
import sys
import urllib.request

BROKER_FILE = "/run/enroll/broker"  # its address, then its token (written by the entrypoint, read by group enrollgate)
LINE_MOST = 16 << 10
TIMEOUT_S = 15.0


def broker(path: str = BROKER_FILE) -> tuple[str, str]:
    with open(path, encoding="ascii") as f:
        url, token = (f.read().splitlines() + ["", ""])[:2]
    if not url.startswith(("http://", "https://")) or not token:
        raise OSError("the broker is not set")
    return url, token


def post(request: dict, path: str = BROKER_FILE) -> dict:
    """The request asked of the broker: its JSON answer."""
    url, token = broker(path)
    req = urllib.request.Request(url, data=json.dumps(request).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as answer:
        got = json.loads(answer.read(1 << 20).decode("utf-8"))
    return got if isinstance(got, dict) else {"ok": False, "why": "the broker's answer was not understood"}


def one_line(stdin) -> dict:
    text = stdin.readline(LINE_MOST + 1)
    if len(text) > LINE_MOST:
        raise ValueError("too long")
    got = json.loads(text or "{}")
    if not isinstance(got, dict):
        raise ValueError("not an object")
    return got


def auth_key(environ, opener=open) -> str:
    """The public key this session came in with, as sshd recorded it (ExposeAuthInfo: the file SSH_USER_AUTH names
    holds `publickey <type> <base64>`): never a key the client names."""
    path = environ.get("SSH_USER_AUTH") or ""
    if not path:
        return ""
    with opener(path, encoding="ascii") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "publickey":
                return f"{parts[1]} {parts[2]}"
    return ""


def main(argv=None, stdin=None, stdout=None, environ=None, asker=None, opener=open) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    environ = environ if environ is not None else {}
    asker = asker or post
    mode = argv[0] if argv else ""

    def say(answer: dict) -> int:
        stdout.write(json.dumps(answer) + "\n")
        return 0 if answer.get("ok") else 1

    try:
        if mode == "keys":
            if argv[1:2] != ["channel"]:
                return 0  # no other account has keys
            answer = asker({"op": "keys", "user": "channel"})
            for line in answer.get("lines") or () if answer.get("ok") else ():
                if "\n" not in str(line) and "\r" not in str(line):
                    stdout.write(str(line) + "\n")
            return 0 if answer.get("ok") else 1
        if mode == "enroll":
            sent = one_line(stdin)
            return say(asker({"op": "enroll", "account": str(sent.get("account") or ""),
                              "password": str(sent.get("password") or ""),
                              "public_key": str(sent.get("public_key") or "")}))
        if mode == "channel":
            key = auth_key(environ, opener)
            if not key:
                return say({"ok": False, "why": "no key is recorded for this session"})
            sent = one_line(stdin)
            op = str(sent.get("op") or "")
            if op == "wireguard":
                return say(asker({"op": "wireguard", "key": key, "public_key": str(sent.get("public_key") or "")}))
            if op == "peer":
                return say(asker({"op": "peer", "key": key}))
            return say({"ok": False, "why": "the channel takes wireguard or peer"})
        return say({"ok": False, "why": "nothing to do here"})
    except Exception:  # noqa: BLE001 - whatever failed, nothing is taken and nothing authorizes
        if mode == "keys":
            return 1
        return say({"ok": False, "why": "the enrollment could not be asked now: try again later"})


if __name__ == "__main__":
    sys.exit(main(environ=__import__("os").environ))
