"""v303 candidate: offline checkpoint fork evidence, never release authority."""
import hashlib
import sqlite3
from contextlib import closing
from pathlib import Path

from pp_recovery_strict_ci_runner import (
    _v286_anchor, _v296_pins, _v299_verify_pair,
    v302_checkpoint_message, v302_checkpoint_digest,
)

_DOMAIN = b"PALACO-PP:CHECKPOINT-FORK:v303\x00"
_WIDTH = 256
_LIMIT = 4096
_SQL = (
    "CREATE TABLE conflict (singleton INTEGER PRIMARY KEY CHECK(singleton=1), left_history BLOB NOT NULL, right_history BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, sig1 BLOB NOT NULL, sig2 BLOB NOT NULL, seal BLOB NOT NULL)",
    "CREATE TRIGGER conflict_no_replace BEFORE INSERT ON conflict WHEN EXISTS (SELECT 1 FROM conflict) BEGIN SELECT RAISE(ABORT, 'permanent conflict'); END",
    "CREATE TRIGGER conflict_no_update BEFORE UPDATE ON conflict BEGIN SELECT RAISE(ABORT, 'permanent conflict'); END",
    "CREATE TRIGGER conflict_no_delete BEFORE DELETE ON conflict BEGIN SELECT RAISE(ABORT, 'permanent conflict'); END",
)

def _hash(value):
    return hashlib.sha256(value).digest()

def _digest(value):
    return type(value) is bytes and len(value) == 32

def _history(genesis, pins, history):
    if (not _digest(genesis) or not _v296_pins(pins)
            or type(history) is not bytes or len(history) % _WIDTH
            or len(history) > _LIMIT * _WIDTH):
        raise ValueError("invalid history")
    heads = [genesis]
    observations = set()
    for offset in range(0, len(history), _WIDTH):
        row = history[offset:offset + _WIDTH]
        observation, digest = row[:32], row[32:64]
        keys = (row[64:96], row[96:128])
        signatures = (row[128:192], row[192:256])
        message = v302_checkpoint_message(genesis, len(heads), heads[-1], observation)
        if (observation in observations
                or not _v299_verify_pair(message, pins, keys, signatures)
                or v302_checkpoint_digest(message, keys, signatures) != digest):
            raise ValueError("invalid signed receipt")
        observations.add(observation)
        heads.append(digest)
    return tuple(heads)

def _contains(heads, anchor):
    return (_v286_anchor(anchor) and anchor[0] < len(heads)
            and heads[anchor[0]] == anchor[1])

def conflict_message(genesis, pins, minimum, left, right, left_head, right_head):
    """Authenticate both histories; a prefix is not a split view.

    The externally retained minimum must occur in at least one history.
    Both exact heads must be independently supplied by the caller.
    """
    a, b = _history(genesis, pins, left), _history(genesis, pins, right)
    if (not _contains(a, left_head) or left_head[0] != len(a)-1
            or not _contains(b, right_head) or right_head[0] != len(b)-1
            or not (_contains(a, minimum) or _contains(b, minimum))):
        raise ValueError("external anchor mismatch")
    fork = next((i for i in range(1, min(len(a), len(b))) if a[i] != b[i]), None)
    if fork is None:
        return None
    h1, h2 = sorted((_hash(left), _hash(right)))
    return (_DOMAIN + genesis + b"".join(pins) + minimum[0].to_bytes(8, "big")
            + minimum[1] + fork.to_bytes(8, "big") + a[fork-1] + h1 + h2)

def empty_anchor(genesis, pins, witnesses, minimum):
    if (not _digest(genesis) or not _v296_pins(pins)
            or not _v296_pins(witnesses) or set(pins).intersection(witnesses)
            or not _v286_anchor(minimum)):
        raise ValueError("invalid custody scope")
    return _hash(_DOMAIN + b"EMPTY\x00" + genesis + b"".join(pins + witnesses)
                 + minimum[0].to_bytes(8, "big") + minimum[1])

def seal_message(scope, message):
    if not _digest(scope) or type(message) is not bytes or not message.startswith(_DOMAIN):
        raise ValueError("invalid conflict seal")
    return _DOMAIN + b"SEAL\x00" + scope + _hash(message)

def _seal(scope, message, witnesses, keys, signatures):
    statement = seal_message(scope, message)
    if not _v299_verify_pair(statement, witnesses, keys, signatures):
        raise ValueError("invalid independent witness seal")
    return _hash(statement + b"".join(keys + signatures))

def _catalog(db):
    expected = sorted(("table" if i == 0 else "trigger", sql.split()[2], sql)
                      for i, sql in enumerate(_SQL))
    return db.execute("SELECT type,name,sql FROM main.sqlite_schema ORDER BY type,name,sql LIMIT 5").fetchall() == expected

def _connect(path, mode):
    if type(path) is not str or not path or path == ":memory:":
        raise ValueError("invalid custody path")
    p = Path(path)
    if p.is_symlink():
        raise ValueError("symlink custody")
    return sqlite3.connect(p.resolve().as_uri() + "?mode=" + mode,
                           uri=True, timeout=5, isolation_level=None)

def initialize(path, *, genesis, pins, witnesses, minimum, expected):
    """Explicit local bootstrap only; never recreate a missing sealed conflict."""
    try:
        if expected != empty_anchor(genesis, pins, witnesses, minimum):
            return False
        with closing(_connect(path, "rwc")) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT name FROM main.sqlite_schema LIMIT 1").fetchone():
                return False
            for sql in _SQL:
                db.execute(sql)
            if not _catalog(db):
                return False
            db.commit()
            return True
    except Exception:
        return False

def custody(path, *, genesis, pins, witnesses, minimum, expected,
            left_head=None, right_head=None, evidence=None):
    """Return (observation, anchor) or DENY. No result grants authority.

    Evidence is (left_history, right_history, witness_keys, witness_signatures).
    The scope and both exact branch heads must be retained externally.
    Store the returned seal externally before relying on future audits.
    This candidate is not yet a dispatcher gate.
    """
    try:
        scope = empty_anchor(genesis, pins, witnesses, minimum)
        if not _digest(expected):
            return ("DENY", None)
        with closing(_connect(path, "rw")) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA recursive_triggers=ON")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            if not _catalog(db):
                return ("DENY", None)
            sizes = db.execute("SELECT length(left_history),length(right_history) FROM main.conflict LIMIT 2").fetchall()
            if len(sizes) > 1 or any(type(n) is not int or not 0 <= n <= _WIDTH*_LIMIT
                                   for row in sizes for n in row):
                return ("DENY", None)
            rows = db.execute("SELECT * FROM main.conflict LIMIT 2").fetchall()
            if rows:
                _, left, right, k1, k2, s1, s2, stored = rows[0]
                message = conflict_message(genesis, pins, minimum, left, right, left_head, right_head)
                if message is None or evidence is not None:
                    return ("DENY", None)
                seal = _seal(scope, message, witnesses, (k1,k2), (s1,s2))
                if seal != stored or seal != expected:
                    return ("DENY", None)
                return ("CONFLICT_FROZEN", seal)
            if expected != scope:
                return ("DENY", None)
            if evidence is None:
                return ("EMPTY_OBSERVATION", scope)
            if type(evidence) is not tuple or len(evidence) != 4:
                return ("DENY", None)
            left, right, keys, signatures = evidence
            message = conflict_message(genesis, pins, minimum, left, right, left_head, right_head)
            if message is None:
                return ("DENY", None)
            seal = _seal(scope, message, witnesses, keys, signatures)
            db.execute("INSERT INTO main.conflict VALUES (1,?,?,?,?,?,?,?)",
                       (left, right, *keys, *signatures, seal))
            db.commit()
            return ("CONFLICT_FROZEN", seal)
    except Exception:
        return ("DENY", None)
