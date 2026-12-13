"""Synthetic reconciliation and interrupted publication regressions."""
import hashlib
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import pp_v303_checkpoint_conflict as c
import pp_v304_checkpoint_fence as f
import pp_v305_conflict_publication as p
from pp_v306_publication_reconciliation import reconcile_and_consume
from pp_recovery_strict_ci_runner import v302_checkpoint_message, v302_checkpoint_digest

def h(x):
    return hashlib.sha256(x).digest()

def pair():
    items = []
    for _ in range(2):
        k=Ed25519PrivateKey.generate()
        raw=k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        items.append((h(raw),raw,k))
    return tuple(zip(*sorted(items)))

class PublicationReconciliationV306Tests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cpath=str(Path(tmp.name)/"conflict.sqlite")
        self.ppath=str(Path(tmp.name)/"publication.sqlite")
        self.genesis=h(b"v306 genesis")
        self.writer,self.wraw,self.wkeys=pair()
        self.custody,self.craw,self.ckeys=pair()
        self.publisher,self.praw,self.pkeys=pair()
        self.scope=c.empty_anchor(self.genesis,self.writer,self.custody,(0,self.genesis))
        self.forbidden=(h(b"prior role"),)
        self.roles=tuple(sorted(set(self.forbidden+self.writer+self.custody)))
        self.root=p.genesis(self.scope,self.scope,self.publisher,self.roles)
        self.initial=(0,self.root)
        self.nonce=h(b"v306 challenge")
        self.checkpoint=(0,self.genesis)
        self.assertTrue(c.initialize(self.cpath,genesis=self.genesis,pins=self.writer,
            witnesses=self.custody,minimum=self.checkpoint,expected=self.scope))
        self.assertTrue(p.initialize(self.ppath,scope=self.scope,empty=self.scope,
            pins=self.publisher,forbidden=self.roles,expected=self.initial))

    def status(self,checkpoint=None):
        msg=f.status_message(self.genesis,self.writer,self.custody,
                             self.checkpoint if checkpoint is None else checkpoint,self.scope)
        return self.craw,tuple(k.sign(msg) for k in self.ckeys)

    def receipt(self,anchor=None,frozen=False,checkpoint=None,previous=None,nonce=None):
        anchor=self.scope if anchor is None else anchor
        checkpoint=self.checkpoint if checkpoint is None else checkpoint
        previous=self.initial if previous is None else previous
        nonce=self.nonce if nonce is None else nonce
        msg=p.message(self.root,previous,checkpoint,nonce,frozen,anchor,self.scope)
        return nonce,frozen,anchor,self.praw,tuple(k.sign(msg) for k in self.pkeys)

    def call(self,**changes):
        args=dict(conflict_path=self.cpath,publication_path=self.ppath,
            genesis=self.genesis,writer_pins=self.writer,custody_pins=self.custody,
            publication_pins=self.publisher,forbidden_pins=self.forbidden,
            checkpoint=self.checkpoint,expected_conflict_anchor=self.scope,
            expected_publication_head=self.initial,minimum_publication_head=self.initial,
            challenge=self.nonce,receipt=self.receipt(),custody_status=self.status())
        args.update(changes)
        return reconcile_and_consume(**args)

    def rows(self):
        with closing(sqlite3.connect(self.ppath)) as db:
            return db.execute("SELECT count(*) FROM publication_history").fetchone()[0]

    def fork(self):
        histories=[]
        heads=[]
        for label in (b"left",b"right"):
            obs=h(label)
            msg=v302_checkpoint_message(self.genesis,1,self.genesis,obs)
            sigs=tuple(k.sign(msg) for k in self.wkeys)
            digest=v302_checkpoint_digest(msg,self.wraw,sigs)
            histories.append(obs+digest+b"".join(self.wraw+sigs))
            heads.append((1,digest))
        msg=c.conflict_message(self.genesis,self.writer,self.checkpoint,*histories,*heads)
        sigs=tuple(k.sign(c.seal_message(self.scope,msg)) for k in self.ckeys)
        status,seal=c.custody(self.cpath,genesis=self.genesis,pins=self.writer,
            witnesses=self.custody,minimum=self.checkpoint,expected=self.scope,
            left_head=heads[0],right_head=heads[1],
            evidence=(*histories,self.craw,sigs))
        self.assertEqual(status,"CONFLICT_FROZEN")
        return seal,heads

    def test_empty_status_consumed_once(self):
        status,head=self.call()
        self.assertEqual(status,"CONSUMED_OBSERVATION")
        self.assertEqual(self.call(expected_publication_head=head,
            receipt=self.receipt(previous=head)),("DENY",None))
        self.assertEqual(self.rows(),1)

    def test_publisher_cannot_invent_conflict(self):
        anchor=h(b"false conflict")
        self.assertEqual(self.call(receipt=self.receipt(anchor,True)),("DENY",None))
        self.assertEqual(self.rows(),0)

    def test_authenticated_fork_reconciles(self):
        seal,heads=self.fork()
        status,head=self.call(expected_conflict_anchor=seal,custody_status=None,
            left_head=heads[0],right_head=heads[1],receipt=self.receipt(seal,True))
        self.assertEqual(status,"FROZEN_OBSERVATION")
        self.assertIsNotNone(head)
        self.assertEqual(self.rows(),1)

    def test_frozen_custody_cannot_be_reported_empty(self):
        self.fork()
        self.assertEqual(self.call(),("DENY",None))
        self.assertEqual(self.rows(),0)

    def test_wrong_fork_head_and_checkpoint_denied(self):
        seal,heads=self.fork()
        for lh,cp in ((heads[1],self.checkpoint),(heads[0],(1,h(b"unrelated")))):
            self.assertEqual(self.call(expected_conflict_anchor=seal,custody_status=None,
                left_head=lh,right_head=heads[1],checkpoint=cp,
                receipt=self.receipt(seal,True,cp)),("DENY",None))
        self.assertEqual(self.rows(),0)

    def test_wrong_empty_signature_and_role_overlap_denied(self):
        keys,sigs=self.status()
        self.assertEqual(self.call(custody_status=(keys,(bytes(64),sigs[1]))),("DENY",None))
        self.assertEqual(self.call(publication_pins=self.custody),("DENY",None))
        self.assertEqual(self.rows(),0)

    def test_database_alias_and_missing_custody_denied(self):
        self.assertEqual(self.call(publication_path=self.cpath),("DENY",None))
        Path(self.cpath).unlink()
        self.assertEqual(self.call(),("DENY",None))
        self.assertFalse(Path(self.cpath).exists())

    def test_interruption_after_insert_rolls_back(self):
        real=p._locked
        def interrupted(*args,**kwargs):
            result=real(*args,**kwargs)
            if result[0][0]==1:
                raise RuntimeError("synthetic interruption")
            return result
        with patch.object(p,"_locked",side_effect=interrupted):
            self.assertEqual(self.call(),("DENY",None))
        self.assertEqual(self.rows(),0)
        self.assertEqual(self.call()[0],"CONSUMED_OBSERVATION")

    def test_conflict_lock_held_at_publication_commit(self):
        real=p._connect
        seen=[]
        path=self.cpath
        class ObservedConnection(sqlite3.Connection):
            def commit(connection):
                with closing(sqlite3.connect(path,timeout=0,isolation_level=None)) as probe:
                    try:
                        probe.execute("BEGIN IMMEDIATE")
                    except sqlite3.OperationalError as exc:
                        seen.append(getattr(exc,"sqlite_errorcode",None))
                    else:
                        seen.append(None)
                        probe.rollback()
                return super().commit()
        def connect(path,mode):
            return sqlite3.connect(Path(path).resolve().as_uri()+"?mode="+mode,
                uri=True,timeout=5,isolation_level=None,factory=ObservedConnection)
        with patch.object(p,"_connect",side_effect=connect):
            self.assertEqual(self.call()[0],"CONSUMED_OBSERVATION")
        self.assertEqual(seen,[sqlite3.SQLITE_BUSY])
        with closing(sqlite3.connect(path,timeout=0,isolation_level=None)) as probe:
            probe.execute("BEGIN IMMEDIATE")
            probe.rollback()
