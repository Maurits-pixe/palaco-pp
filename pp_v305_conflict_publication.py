"""v305 offline publication/consumption candidate, never release authority.

Expected head, historical minimum, issuer pins and challenge must be obtained
from independent trusted custody. This module does not implement a remote
witness service, wall-clock freshness or integration with checkpoint writes.
"""
import hashlib
import sqlite3
from contextlib import closing

from pp_recovery_strict_ci_runner import _v286_anchor, _v296_pins, _v299_verify_pair
from pp_v303_checkpoint_conflict import _connect

_DOMAIN = b"PALACO-PP:CONFLICT-ANCHOR-PUBLICATION:v305\x00"
_LIMIT = 4096
_SQL = (
    "CREATE TABLE publication_root (singleton INTEGER PRIMARY KEY CHECK(singleton=1), scope BLOB NOT NULL, empty_anchor BLOB NOT NULL, pins BLOB NOT NULL)",
    "CREATE TABLE publication_history (sequence INTEGER PRIMARY KEY, predecessor BLOB NOT NULL, checkpoint_sequence INTEGER NOT NULL, checkpoint_digest BLOB NOT NULL, challenge BLOB NOT NULL UNIQUE, frozen INTEGER NOT NULL CHECK(frozen IN (0,1)), anchor BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, sig1 BLOB NOT NULL, sig2 BLOB NOT NULL, digest BLOB NOT NULL)",
    "CREATE TRIGGER publication_root_no_replace BEFORE INSERT ON publication_root WHEN EXISTS (SELECT 1 FROM publication_root) BEGIN SELECT RAISE(ABORT, 'immutable root'); END",
    "CREATE TRIGGER publication_history_no_replace BEFORE INSERT ON publication_history WHEN EXISTS (SELECT 1 FROM publication_history WHERE sequence=NEW.sequence OR challenge=NEW.challenge) BEGIN SELECT RAISE(ABORT, 'immutable publication'); END",
) + tuple("CREATE TRIGGER " + table + "_" + op.lower() + " BEFORE " + op +
          " ON " + table + " BEGIN SELECT RAISE(ABORT, 'immutable publication'); END"
          for table in ("publication_root", "publication_history") for op in ("UPDATE", "DELETE"))

def _digest(x):
    return type(x) is bytes and len(x) == 32

def _hash(x):
    return hashlib.sha256(x).digest()

def genesis(scope, empty, pins, forbidden):
    if (not _digest(scope) or not _digest(empty) or not _v296_pins(pins)
            or type(forbidden) is not tuple or not forbidden
            or any(not _digest(x) for x in forbidden)
            or set(pins).intersection(forbidden)):
        raise ValueError("invalid publication scope")
    return _hash(_DOMAIN + b"ROOT\x00" + scope + empty + b"".join(pins))

def message(root, previous, checkpoint, challenge, frozen, anchor, empty):
    if (not _digest(root) or not _v286_anchor(previous) or previous[0] >= _LIMIT
            or not _v286_anchor(checkpoint) or not _digest(challenge)
            or challenge == bytes(32) or type(frozen) is not bool
            or not _digest(anchor) or not _digest(empty)
            or (anchor == empty) == frozen):
        raise ValueError("invalid publication message")
    return (_DOMAIN + b"RECEIPT\x00" + root + (previous[0]+1).to_bytes(8,"big")
            + previous[1] + checkpoint[0].to_bytes(8,"big") + checkpoint[1]
            + challenge + bytes((int(frozen),)) + anchor)

def receipt_digest(statement, keys, signatures):
    if (type(statement) is not bytes or len(statement) > 1024
            or type(keys) is not tuple or len(keys) != 2
            or any(not _digest(k) for k in keys)
            or type(signatures) is not tuple or len(signatures) != 2
            or any(type(s) is not bytes or len(s) != 64 for s in signatures)):
        raise ValueError("invalid receipt")
    return _hash(_DOMAIN + b"DIGEST\x00" + statement + b"".join(keys + signatures))

def _catalog(db):
    expected = [("table" if sql.startswith("CREATE TABLE") else "trigger",
                 sql.split()[2], sql) for sql in _SQL]
    expected.append(("index","sqlite_autoindex_publication_history_1",None))
    return sorted(expected) == sorted(db.execute(
        "SELECT type,name,sql FROM main.sqlite_schema LIMIT 32").fetchall())

def initialize(path, *, scope, empty, pins, forbidden, expected):
    try:
        root = genesis(scope, empty, pins, forbidden)
        if expected != (0,root):
            return False
        with closing(_connect(path,"rwc")) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT name FROM main.sqlite_schema LIMIT 1").fetchone():
                return False
            for sql in _SQL:
                db.execute(sql)
            db.execute("INSERT INTO main.publication_root VALUES (1,?,?,?)",
                       (scope,empty,b"".join(pins)))
            if not _catalog(db):
                return False
            db.commit()
            return True
    except Exception:
        return False

def _locked(db, scope, empty, pins, forbidden, minimum, expected):
    root = genesis(scope,empty,pins,forbidden)
    if (not db.in_transaction or not _v286_anchor(minimum)
            or not _v286_anchor(expected) or minimum[0] > expected[0]
            or not _catalog(db)
            or db.execute("SELECT * FROM main.publication_root LIMIT 2").fetchall()
                != [(1,scope,empty,b"".join(pins))]):
        raise ValueError("invalid publication ledger")
    head = (0,root)
    heads = [root]
    seen = set()
    checkpoint = None
    frozen = False
    anchor = empty
    # Bound variable-width data before materializing rows.
    bad = db.execute("SELECT 1 FROM main.publication_history WHERE "
                     "length(predecessor)!=32 OR length(checkpoint_digest)!=32 OR "
                     "length(challenge)!=32 OR length(anchor)!=32 OR length(key1)!=32 OR "
                     "length(key2)!=32 OR length(sig1)!=64 OR length(sig2)!=64 OR "
                     "length(digest)!=32 LIMIT 1").fetchone()
    if bad:
        raise ValueError("invalid receipt size")
    for seq,prev,cs,cd,nonce,flag,new_anchor,k1,k2,s1,s2,digest in db.execute(
            "SELECT * FROM main.publication_history ORDER BY sequence LIMIT 4097"):
        new_checkpoint = (cs,cd)
        if (seq != head[0]+1 or prev != head[1] or nonce in seen
                or flag not in (0,1) or frozen
                or (checkpoint is not None and
                    (cs < checkpoint[0] or (cs == checkpoint[0] and cd != checkpoint[1])))):
            raise ValueError("invalid publication succession")
        statement = message(root,head,new_checkpoint,nonce,bool(flag),new_anchor,empty)
        keys,sigs = (k1,k2),(s1,s2)
        if (not _v299_verify_pair(statement,pins,keys,sigs)
                or receipt_digest(statement,keys,sigs) != digest):
            raise ValueError("invalid publication signature")
        seen.add(nonce)
        head = (seq,digest)
        heads.append(digest)
        checkpoint,frozen,anchor = new_checkpoint,bool(flag),new_anchor
    if head != expected or heads[minimum[0]] != minimum[1]:
        raise ValueError("external publication anchor mismatch")
    return head,seen,checkpoint,frozen,anchor

def observe(path, *, scope, empty, pins, forbidden, minimum, expected,
            challenge=None, checkpoint=None, receipt=None):
    """Audit or consume a signed publication once under one reservation.

    receipt=(challenge, frozen, conflict_anchor, keys, signatures).
    A frozen receipt is a terminal independently attested observation, not
    proof of a v303 fork unless separately reconciled against that evidence.
    A returned anchor must be durably retained outside this database.
    """
    try:
        with closing(_connect(path,"rw")) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA recursive_triggers=ON")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            head,seen,prior,frozen,anchor = _locked(db,scope,empty,pins,forbidden,minimum,expected)
            if receipt is None:
                if challenge is not None or checkpoint is not None:
                    return ("DENY",None)
                return ("FROZEN_OBSERVATION" if frozen else "AUDIT_OBSERVATION",head)
            if (frozen or type(receipt) is not tuple or len(receipt)!=5
                    or not _digest(challenge) or challenge in seen
                    or not _v286_anchor(checkpoint)
                    or (prior is not None and (checkpoint[0]<prior[0] or
                        (checkpoint[0]==prior[0] and checkpoint[1]!=prior[1])))):
                return ("DENY",None)
            nonce,flag,new_anchor,keys,sigs = receipt
            if nonce != challenge:
                return ("DENY",None)
            root = genesis(scope,empty,pins,forbidden)
            statement = message(root,head,checkpoint,challenge,flag,new_anchor,empty)
            if not _v299_verify_pair(statement,pins,keys,sigs):
                return ("DENY",None)
            digest = receipt_digest(statement,keys,sigs)
            next_head = (head[0]+1,digest)
            db.execute("INSERT INTO main.publication_history VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                       (next_head[0],head[1],*checkpoint,challenge,int(flag),new_anchor,*keys,*sigs,digest))
            _locked(db,scope,empty,pins,forbidden,minimum,next_head)
            db.commit()
            return ("FROZEN_OBSERVATION" if flag else "CONSUMED_OBSERVATION",next_head)
    except Exception:
        return ("DENY",None)
