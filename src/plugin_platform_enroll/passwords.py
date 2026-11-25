"""The enrollment passwords: single use, short lived, each scoped to one account, shown once when issued and kept after
that only as a hash with its expiry, through the login (the user's rule: settings and secrets only through the Login,
never in a file).

A password is `<id>.<secret>`: the id names its record, so the one record is found without trying every hash; the
secret is 18 random bytes (144 bits, secrets.token_urlsafe), so guessing one before it expires is out of reach even
without a limit on tries. The record kept is {id, account, salt, hash, scrypt's n, r and p, issued, expires}: scrypt
(RFC 7914) of the secret with a salt of its own, compared in constant time.

All records are one pair, ENROLL_PASSWORDS (`enroll-passwords`), a JSON object by id: read, changed and saved back under
the plugin's lock. Which use of a password wins is not this pair's to decide: the ledger's transaction decides it
(ledger.py: the password's id is spent there, once, in the same transaction that records the key). A record whose
password was spent is forgotten after the ledger's commit; one that expired, at the next change."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections.abc import Callable

from liminal_libs.apps.authorization import Unauthorized, pair_name

VARIABLE = "ENROLL_PASSWORDS"
MINUTES = (1, 15, 60)  # a password's life: at least, by default, at most
SCRYPT = {"n": 1 << 14, "r": 8, "p": 1}  # RFC 7914's interactive figures; about 16 MB and a few hundredths of a second
ACCOUNT = re.compile(r"^[a-z][a-z0-9-]{0,31}$")  # an account a password is scoped to: a Droplet's name, as a user name
PASSWORD = re.compile(r"^([0-9a-f]{12})\.([A-Za-z0-9_-]{24})$")
REFUSED = "the enrollment password was refused"  # all a sender is told, whatever the reason (the page says which)


class PasswordRefused(Exception):
    """A password that does not enroll: `why` is for the page alone; the sender is told REFUSED."""

    def __init__(self, why: str):
        super().__init__(why)
        self.why = why


def account_of(value) -> str:
    a = str(value or "").strip().lower()
    if not ACCOUNT.match(a):
        raise ValueError("not an account: a lowercase letter, then lowercase letters, digits and dashes, 32 at most")
    return a


def minutes_of(value) -> int:
    try:
        m = int(value) if value not in (None, "") else MINUTES[1]
    except (TypeError, ValueError):
        raise ValueError(f"not a number of minutes: {MINUTES[0]} to {MINUTES[2]}") from None
    if not MINUTES[0] <= m <= MINUTES[2]:
        raise ValueError(f"a password lives {MINUTES[0]} to {MINUTES[2]} minutes, not {m}")
    return m


def _hash(secret: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(secret.encode("ascii"), salt=salt, n=n, r=r, p=p, maxmem=64 << 20, dklen=32)


def make(account: str, minutes: int, now: float) -> tuple[str, dict]:
    """A new password for `account`, living `minutes` from `now`: (the password, shown once; its record, kept)."""
    pid, secret = secrets.token_hex(6), secrets.token_urlsafe(18)
    salt = secrets.token_bytes(16)
    record = {"id": pid, "account": account_of(account), "salt": salt.hex(),
              "hash": _hash(secret, salt, **SCRYPT).hex(), **SCRYPT, "issued": now,
              "expires": now + 60 * minutes_of(minutes)}
    return f"{pid}.{secret}", record


def split(password) -> tuple[str, str]:
    """A password's id and secret; PasswordRefused when it is not one's form."""
    m = PASSWORD.match(str(password or "").strip())
    if not m:
        raise PasswordRefused("not an enrollment password's form")
    return m.group(1), m.group(2)


def check(record: dict | None, secret: str, account: str, now: float) -> None:
    """The password's secret against its record, for `account`, at `now`; PasswordRefused naming why when it fails. The
    hash is always computed when there is a record, so a wrong account and a wrong secret take the same time."""
    if not record:
        raise PasswordRefused("no such password: never issued, spent already, or forgotten")
    try:
        want = bytes.fromhex(record["hash"])
        got = _hash(secret, bytes.fromhex(record["salt"]), int(record["n"]), int(record["r"]), int(record["p"]))
    except (KeyError, TypeError, ValueError):
        raise PasswordRefused("its record is not one this plugin wrote") from None
    right = hmac.compare_digest(want, got)
    if not right:
        raise PasswordRefused("wrong password")
    if record.get("account") != account:
        raise PasswordRefused(f"issued for the account {record.get('account')}, not {account}")
    if not now < float(record.get("expires") or 0):
        raise PasswordRefused("expired")


class Vault:
    """The password records, kept through the login as one pair. `login` gives the login to ask each time (the plugin's
    held_login: its app's, which may change between asks)."""

    def __init__(self, login: Callable[[], object], clock: Callable[[], float] = time.time):
        self._login = login
        self._clock = clock
        self.lock = threading.Lock()

    def _read(self) -> dict:
        try:
            raw = self._login().vector(pair_name(VARIABLE))
        except Unauthorized:
            return {}
        try:
            got = json.loads(raw)
        except ValueError:
            return {}
        return got if isinstance(got, dict) else {}

    def _write(self, records: dict) -> None:
        self._login().save(VARIABLE, json.dumps(records, sort_keys=True, separators=(",", ":")) if records else None)

    def records(self) -> dict:
        """The records as kept, the expired ones left out (not forgotten: that is a change's)."""
        now = self._clock()
        return {k: v for k, v in self._read().items() if float(v.get("expires") or 0) > now}

    def get(self, pid: str) -> dict | None:
        return self._read().get(pid)

    def issue(self, account: str, minutes) -> tuple[str, dict]:
        """A new password kept (its hash, its expiry); the password itself is returned and kept nowhere."""
        password, record = make(account, minutes_of(minutes), self._clock())
        with self.lock:
            now = self._clock()
            kept = {k: v for k, v in self._read().items() if float(v.get("expires") or 0) > now}
            kept[record["id"]] = record
            self._write(kept)
        return password, record

    def forget(self, pid: str) -> bool:
        """A record forgotten (spent, withdrawn on the page), with those that expired; whether it was there."""
        with self.lock:
            now = self._clock()
            held = self._read()
            was = held.pop(pid, None) is not None
            self._write({k: v for k, v in held.items() if float(v.get("expires") or 0) > now})
        return was
