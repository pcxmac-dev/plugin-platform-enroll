"""The ledger: one SQLite file in the plugin's own data folder (enroll.db; the platform's folder's enroll/), holding what
was granted and what was spent. No secret is in it: a spent password's id (never its secret or hash), the enrolled
public keys, the WireGuard public keys asked for and the peers approved.

Why SQLite here and not the login: a password must be spent and its key recorded in one transaction, so that two
uses of one password can never both succeed, and the login's pairs are values set one at a time, with no transaction
across them. So the ledger decides: `enroll` opens an IMMEDIATE transaction (SQLite's write lock, taken before
anything is read), inserts the password's id into `spent`, whose primary key refuses it a second time, and inserts the
key; both are committed together or neither is. The password's hash stays in the login until that commit, then is
forgotten there; a use that comes after the commit finds the id spent here even if the login was not yet told.

Every call opens its own connection (one per thread, as sqlite3 wants), waits up to BUSY_S for another's write lock,
and closes it."""
from __future__ import annotations

import ipaddress
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

from .keys import PublicKey

FILE = "enroll.db"
BUSY_S = 10.0
SCHEMA = """
CREATE TABLE IF NOT EXISTS spent (pid TEXT PRIMARY KEY, account TEXT NOT NULL, key_id TEXT NOT NULL, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS keys (
    id TEXT PRIMARY KEY, account TEXT NOT NULL, type TEXT NOT NULL, b64 TEXT NOT NULL, comment TEXT NOT NULL,
    fingerprint TEXT NOT NULL, pid TEXT NOT NULL, added REAL NOT NULL, removed REAL);
CREATE UNIQUE INDEX IF NOT EXISTS keys_live ON keys (fingerprint) WHERE removed IS NULL;
CREATE TABLE IF NOT EXISTS wg_requests (
    id TEXT PRIMARY KEY, key_id TEXT NOT NULL, account TEXT NOT NULL, public_key TEXT NOT NULL, at REAL NOT NULL,
    state TEXT NOT NULL, decided REAL);
CREATE TABLE IF NOT EXISTS peers (
    id TEXT PRIMARY KEY, request_id TEXT NOT NULL, key_id TEXT NOT NULL, account TEXT NOT NULL, public_key TEXT NOT NULL,
    address TEXT NOT NULL, allowed_ips TEXT NOT NULL, access TEXT NOT NULL, approved REAL NOT NULL, revoked REAL);
CREATE UNIQUE INDEX IF NOT EXISTS peers_address ON peers (address) WHERE revoked IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS peers_key ON peers (public_key) WHERE revoked IS NULL;
"""
WAITING, APPROVED, DENIED, DROPPED = "waiting", "approved", "denied", "dropped"
WAITING_MOST = 64  # WireGuard requests waiting for an answer at most (a key asks once at a time)


class Spent(Exception):
    """The password was spent already: this use lost."""


class LedgerRefused(Exception):
    """Something the ledger does not do, in words."""


class Ledger:
    def __init__(self, folder, clock=time.time):
        self.folder = Path(folder)
        self.path = self.folder / FILE
        self._clock = clock
        self._made = False

    @contextmanager
    def _db(self):
        if not self._made:
            self.folder.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(str(self.path), timeout=BUSY_S, isolation_level=None)) as db:
            db.row_factory = sqlite3.Row
            if not self._made:
                db.executescript(SCHEMA)
                self._made = True
            yield db

    @contextmanager
    def _write(self):
        """A write transaction: BEGIN IMMEDIATE takes the write lock first, so what it reads stays so until it commits."""
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")

    # -- SSH keys ------------------------------------------------------------------------------------------------------
    def enroll(self, pid: str, account: str, key: PublicKey) -> dict:
        """The password `pid` spent and `key` recorded for `account`, in one transaction. Spent when the password was
        spent already (by another use, even one that began at the same moment); LedgerRefused when the key is enrolled
        already (for any account): then nothing is spent either."""
        key_id, now = secrets.token_hex(8), self._clock()
        with self._write() as db:
            if db.execute("SELECT 1 FROM spent WHERE pid = ?", (pid,)).fetchone():
                raise Spent(pid)
            live = db.execute("SELECT account FROM keys WHERE fingerprint = ? AND removed IS NULL",
                              (key.fingerprint,)).fetchone()
            if live:
                raise LedgerRefused(f"that key is enrolled already (for {live['account']}): a Droplet makes a key of its own")
            try:
                db.execute("INSERT INTO spent (pid, account, key_id, at) VALUES (?, ?, ?, ?)", (pid, account, key_id, now))
            except sqlite3.IntegrityError:
                raise Spent(pid) from None
            db.execute("INSERT INTO keys (id, account, type, b64, comment, fingerprint, pid, added) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                       (key_id, account, key.type, key.b64, key.comment, key.fingerprint, pid, now))
        return {"key_id": key_id, "account": account, "fingerprint": key.fingerprint, "added": now}

    def spent(self, pid: str) -> bool:
        with self._db() as db:
            return db.execute("SELECT 1 FROM spent WHERE pid = ?", (pid,)).fetchone() is not None

    def keys(self, live_only: bool = True) -> list[dict]:
        with self._db() as db:
            rows = db.execute("SELECT * FROM keys" + (" WHERE removed IS NULL" if live_only else "") + " ORDER BY added, rowid")
            return [dict(r) for r in rows]

    def key(self, key_id: str) -> dict | None:
        with self._db() as db:
            r = db.execute("SELECT * FROM keys WHERE id = ?", (key_id,)).fetchone()
            return dict(r) if r else None

    def key_of(self, fingerprint: str) -> dict | None:
        """The live key with this fingerprint (what sshd says was used), None when none is."""
        with self._db() as db:
            r = db.execute("SELECT * FROM keys WHERE fingerprint = ? AND removed IS NULL", (fingerprint,)).fetchone()
            return dict(r) if r else None

    def remove_key(self, key_id: str) -> bool:
        """A key removed: no later login proves it. Its waiting WireGuard requests are dropped with it (they came over a
        channel it no longer opens); a peer approved before stays, a grant of its own, until it is revoked itself."""
        now = self._clock()
        with self._write() as db:
            done = db.execute("UPDATE keys SET removed = ? WHERE id = ? AND removed IS NULL", (now, key_id)).rowcount
            db.execute("UPDATE wg_requests SET state = ?, decided = ? WHERE key_id = ? AND state = ?",
                       (DROPPED, now, key_id, WAITING))
        return bool(done)

    # -- WireGuard -----------------------------------------------------------------------------------------------------
    def ask_peer(self, key_id: str, public_key: str) -> dict:
        """A WireGuard public key asked for by the enrolled key `key_id` (over its channel): waiting for the page's
        answer. One waiting request per key: a new one replaces the one before."""
        now = self._clock()
        with self._write() as db:
            k = db.execute("SELECT * FROM keys WHERE id = ? AND removed IS NULL", (key_id,)).fetchone()
            if not k:
                raise LedgerRefused("no such enrolled key")
            if db.execute("SELECT 1 FROM peers WHERE public_key = ? AND revoked IS NULL", (public_key,)).fetchone():
                raise LedgerRefused("that WireGuard key is a peer already")
            if db.execute("SELECT COUNT(*) FROM wg_requests WHERE state = ?", (WAITING,)).fetchone()[0] >= WAITING_MOST:
                raise LedgerRefused("too many WireGuard requests are waiting for an answer")
            db.execute("UPDATE wg_requests SET state = ?, decided = ? WHERE key_id = ? AND state = ?",
                       (DROPPED, now, key_id, WAITING))
            rid = secrets.token_hex(8)
            db.execute("INSERT INTO wg_requests (id, key_id, account, public_key, at, state) VALUES (?, ?, ?, ?, ?, ?)",
                       (rid, key_id, k["account"], public_key, now, WAITING))
        return {"request": rid, "account": k["account"], "state": WAITING, "at": now}

    def requests(self, state: str | None = WAITING) -> list[dict]:
        with self._db() as db:
            q = "SELECT * FROM wg_requests" + (" WHERE state = ?" if state else "") + " ORDER BY at, rowid"
            return [dict(r) for r in db.execute(q, (state,) if state else ())]

    def request(self, rid: str) -> dict | None:
        with self._db() as db:
            r = db.execute("SELECT * FROM wg_requests WHERE id = ?", (rid,)).fetchone()
            return dict(r) if r else None

    def approve_peer(self, rid: str, pool: str, reserved: tuple[str, ...], access: str) -> dict:
        """A waiting request made a peer: the lowest free address of `pool` (its network, its broadcast and `reserved`
        never given), AllowedIPs that address alone (/32 or /128: what the peer may send from), `access` what it may
        reach (its own AllowedIPs, for the Droplet's side). Its key must still be enrolled."""
        net = ipaddress.ip_network(pool, strict=True)
        now = self._clock()
        with self._write() as db:
            r = db.execute("SELECT * FROM wg_requests WHERE id = ?", (rid,)).fetchone()
            if not r or r["state"] != WAITING:
                raise LedgerRefused("no such request waiting")
            if not db.execute("SELECT 1 FROM keys WHERE id = ? AND removed IS NULL", (r["key_id"],)).fetchone():
                raise LedgerRefused("the key that asked was removed: its request is dropped")
            taken = {row[0] for row in db.execute("SELECT address FROM peers WHERE revoked IS NULL")} | set(reserved)
            hosts = net.hosts()
            address = next((str(a) for a in hosts if str(a) not in taken), None)
            if address is None:
                raise LedgerRefused(f"the pool {net} has no address left")
            width = 32 if net.version == 4 else 128
            pid = secrets.token_hex(8)
            db.execute("INSERT INTO peers (id, request_id, key_id, account, public_key, address, allowed_ips, access, "
                       "approved) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (pid, rid, r["key_id"], r["account"], r["public_key"], address, f"{address}/{width}", access, now))
            db.execute("UPDATE wg_requests SET state = ?, decided = ? WHERE id = ?", (APPROVED, now, rid))
        return self.peer(pid)

    def deny_peer(self, rid: str) -> bool:
        with self._write() as db:
            return bool(db.execute("UPDATE wg_requests SET state = ?, decided = ? WHERE id = ? AND state = ?",
                                   (DENIED, self._clock(), rid, WAITING)).rowcount)

    def peers(self, live_only: bool = True) -> list[dict]:
        with self._db() as db:
            q = "SELECT * FROM peers" + (" WHERE revoked IS NULL" if live_only else "") + " ORDER BY approved, rowid"
            return [dict(r) for r in db.execute(q)]

    def peer(self, pid: str) -> dict | None:
        with self._db() as db:
            r = db.execute("SELECT * FROM peers WHERE id = ?", (pid,)).fetchone()
            return dict(r) if r else None

    def peer_of_key(self, key_id: str) -> dict | None:
        with self._db() as db:
            r = db.execute("SELECT * FROM peers WHERE key_id = ? AND revoked IS NULL", (key_id,)).fetchone()
            return dict(r) if r else None

    def revoke_peer(self, pid: str) -> bool:
        with self._write() as db:
            return bool(db.execute("UPDATE peers SET revoked = ? WHERE id = ? AND revoked IS NULL",
                                   (self._clock(), pid)).rowcount)
