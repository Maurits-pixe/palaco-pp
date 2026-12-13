"""Synthetic v303 conflict custody regressions."""
import hashlib
import sqlite3
import unittest
from contextlib import closing
from tempfile import TemporaryDirectory
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pp_recovery_strict_ci_runner import v302_checkpoint_message, v302_checkpoint_digest
from pp_v303_checkpoint_conflict import (
    conflict_message, empty_anchor, seal_message, initialize, custody,
)

class CheckpointConflictV303Tests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = str(Path(self.temp.name) / "conflict.db")
        self.genesis = hashlib.sha256(b"v303 synthetic genesis").digest()
        self.minimum = (0, self.genesis)
        self.pins, self.keys, self.private = self.pair()
        self.witnesses, self.wkeys, self.wprivate = self.pair()
        self.args = dict(genesis=self.genesis, pins=self.pins,
                         witnesses=self.witnesses, minimum=self.minimum)
        self.empty = empty_anchor(**self.args)
        self.assertTrue(initialize(self.path, expected=self.empty, **self.args))
        self.left, self.lhead = self.branch(b"left")
        self.right, self.rhead = self.branch(b"right")

    def pair(self):
        items = []
        for _ in range(2):
            private = Ed25519PrivateKey.generate()
            key = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            items.append((hashlib.sha256(key).digest(), key, private))
        return tuple(zip(*sorted(items)))

    def branch(self, label, prefix=b"", previous=None):
        observation = hashlib.sha256(label).digest()
        if previous is None:
            previous = (0, self.genesis)
        seq = previous[0]+1
        message = v302_checkpoint_message(self.genesis, seq, previous[1], observation)
        signatures = tuple(p.sign(message) for p in self.private)
        digest = v302_checkpoint_digest(message, self.keys, signatures)
        return prefix + observation + digest + b"".join(self.keys + signatures), (seq,digest)

    def proof(self):
        message = conflict_message(self.genesis, self.pins, self.minimum,
                                   self.left,self.right,self.lhead,self.rhead)
        signatures = tuple(p.sign(seal_message(self.empty,message)) for p in self.wprivate)
        return (self.left,self.right,self.wkeys,signatures)

    def check(self, expected, evidence=None, **changes):
        args = dict(self.args, left_head=self.lhead,right_head=self.rhead,
                    expected=expected,evidence=evidence)
        args.update(changes)
        return custody(self.path, **args)

    def test_authentic_fork_persists_and_audits(self):
        status, seal = self.check(self.empty,self.proof())
        self.assertEqual(status,"CONFLICT_FROZEN")
        self.assertEqual(self.check(seal), (status,seal))

    def test_prefix_is_not_fork(self):
        longer, head = self.branch(b"extension",self.left,self.lhead)
        self.assertIsNone(conflict_message(self.genesis,self.pins,self.minimum,
                                          self.left,longer,self.lhead,head))

    def test_swapped_branch_order_is_canonical(self):
        a = conflict_message(self.genesis,self.pins,self.minimum,
                             self.left,self.right,self.lhead,self.rhead)
        b = conflict_message(self.genesis,self.pins,self.minimum,
                             self.right,self.left,self.rhead,self.lhead)
        self.assertEqual(a,b)

    def test_forged_history_does_not_freeze(self):
        left,right,keys,sigs = self.proof()
        forged = left[:-1] + bytes([left[-1]^1])
        self.assertEqual(self.check(self.empty,(forged,right,keys,sigs)),("DENY",None))
        self.assertEqual(self.check(self.empty),("EMPTY_OBSERVATION",self.empty))

    def test_wrong_witness_signatures_denied(self):
        left,right,keys,sigs = self.proof()
        self.assertEqual(self.check(self.empty,(left,right,keys,(bytes(64),sigs[1]))),("DENY",None))

    def test_wrong_head_or_minimum_denied(self):
        self.assertEqual(self.check(self.empty,self.proof(),right_head=self.lhead),("DENY",None))
        with self.assertRaises(ValueError):
            conflict_message(self.genesis,self.pins,(1,bytes(32)),
                             self.left,self.right,self.lhead,self.rhead)

    def test_writer_cannot_be_witness(self):
        with self.assertRaises(ValueError):
            empty_anchor(self.genesis,self.pins,self.pins,self.minimum)

    def test_permanent_conflict_and_rollback_detection(self):
        status,seal = self.check(self.empty,self.proof())
        self.assertEqual(status,"CONFLICT_FROZEN")
        self.assertEqual(self.check(self.empty),("DENY",None))
        with closing(sqlite3.connect(self.path)) as db:
            for sql in ("DELETE FROM conflict","UPDATE conflict SET seal=zeroblob(32)",
                        "INSERT OR REPLACE INTO conflict SELECT * FROM conflict"):
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(sql)
        Path(self.path).unlink()
        self.assertFalse(initialize(self.path,expected=seal,**self.args))
        self.assertEqual(self.check(seal),("DENY",None))

    def test_schema_tampering_denied(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("DROP TRIGGER conflict_no_delete")
        self.assertEqual(self.check(self.empty,self.proof()),("DENY",None))
