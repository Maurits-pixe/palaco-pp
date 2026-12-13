"""Synthetic tests for the v305 independent publication protocol."""
import hashlib
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pp_v305_conflict_publication import genesis, initialize, message, observe

def h(x):
    return hashlib.sha256(x).digest()

class ConflictPublicationV305Tests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = str(Path(tmp.name)/"publication.sqlite")
        pairs = []
        for _ in range(2):
            k = Ed25519PrivateKey.generate()
            raw = k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
            pairs.append((h(raw),raw,k))
        self.pins,self.keys,self.private = tuple(zip(*sorted(pairs)))
        self.args = dict(scope=h(b"scope"),empty=h(b"empty"),pins=self.pins,
                         forbidden=(h(b"prior role"),))
        self.root = genesis(**self.args)
        self.initial = (0,self.root)
        self.checkpoint = (1,h(b"checkpoint"))
        self.nonce = h(b"challenge")
        self.assertTrue(initialize(self.path,expected=self.initial,**self.args))

    def proof(self, previous=None, nonce=None, checkpoint=None, frozen=False):
        previous = self.initial if previous is None else previous
        nonce = self.nonce if nonce is None else nonce
        checkpoint = self.checkpoint if checkpoint is None else checkpoint
        anchor = h(b"conflict") if frozen else self.args["empty"]
        msg = message(self.root,previous,checkpoint,nonce,frozen,anchor,self.args["empty"])
        return nonce,frozen,anchor,self.keys,tuple(k.sign(msg) for k in self.private)

    def call(self, expected=None, **changes):
        args = dict(self.args,minimum=self.initial,
                    expected=self.initial if expected is None else expected)
        args.update(changes)
        return observe(self.path,**args)

    def consume(self, expected=None, nonce=None, checkpoint=None, frozen=False):
        nonce = self.nonce if nonce is None else nonce
        checkpoint = self.checkpoint if checkpoint is None else checkpoint
        return self.call(expected,challenge=nonce,checkpoint=checkpoint,
                         receipt=self.proof(expected,nonce,checkpoint,frozen))

    def test_signed_consumption_and_audit(self):
        status,head = self.consume()
        self.assertEqual(status,"CONSUMED_OBSERVATION")
        self.assertEqual(self.call(head),("AUDIT_OBSERVATION",head))

    def test_replay_even_with_new_signature_denied(self):
        _,head = self.consume()
        self.assertEqual(self.consume(head),("DENY",None))
        self.assertEqual(self.consume(),("DENY",None))

    def test_wrong_challenge_and_checkpoint_denied(self):
        for changes in (dict(challenge=h(b"wrong")),dict(checkpoint=(2,h(b"other")))):
            args = dict(challenge=self.nonce,checkpoint=self.checkpoint,receipt=self.proof())
            args.update(changes)
            self.assertEqual(self.call(**args),("DENY",None))

    def test_forged_signature_denied(self):
        nonce,flag,anchor,keys,sigs = self.proof()
        self.assertEqual(self.call(challenge=nonce,checkpoint=self.checkpoint,
            receipt=(nonce,flag,anchor,keys,(bytes(64),sigs[1]))),("DENY",None))

    def test_terminal_frozen_observation(self):
        status,head = self.consume(frozen=True)
        self.assertEqual(status,"FROZEN_OBSERVATION")
        self.assertEqual(self.call(head),("FROZEN_OBSERVATION",head))
        self.assertEqual(self.consume(head,nonce=h(b"next")),("DENY",None))

    def test_checkpoint_rollback_and_same_height_divergence_denied(self):
        _,head = self.consume()
        for checkpoint in ((0,h(b"older")),(1,h(b"other"))):
            self.assertEqual(self.consume(head,nonce=h(b"next"),checkpoint=checkpoint),("DENY",None))

    def test_external_minimum_and_restored_database(self):
        backup = str(Path(self.path).with_name("before.sqlite"))
        with closing(sqlite3.connect(self.path)) as src, closing(sqlite3.connect(backup)) as dst:
            src.backup(dst)
        _,head = self.consume()
        self.assertEqual(self.call(head,minimum=(1,bytes(32))),("DENY",None))
        self.assertEqual(observe(backup,minimum=head,expected=head,**self.args),("DENY",None))
        self.assertFalse(initialize(backup,expected=head,**self.args))

    def test_immutable_rows_and_schema(self):
        _,head = self.consume()
        with closing(sqlite3.connect(self.path,isolation_level=None)) as db:
            for sql in ("DELETE FROM publication_history",
                        "UPDATE publication_history SET digest=digest",
                        "INSERT OR REPLACE INTO publication_history SELECT * FROM publication_history"):
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(sql)
            db.execute("DROP TRIGGER publication_history_delete")
        self.assertEqual(self.call(head),("DENY",None))

    def test_role_overlap_denied(self):
        with self.assertRaises(ValueError):
            genesis(**dict(self.args,forbidden=self.pins))

    def test_concurrent_consumption_once(self):
        barrier = Barrier(2,timeout=10)
        def submit():
            barrier.wait()
            return self.consume()
        with ThreadPoolExecutor(max_workers=2) as pool:
            a,b = pool.submit(submit),pool.submit(submit)
            results = (a.result(timeout=15),b.result(timeout=15))
        self.assertEqual(sorted(r[0] for r in results),["CONSUMED_OBSERVATION","DENY"])
