import hashlib
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pp_v260_receipt_protection import succession_message, verify_signed_receipt_protection

class SignedProtectionV260Tests(unittest.TestCase):
    def setUp(self):
        self.private = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        keys = tuple(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) for k in self.private)
        pins = tuple(hashlib.sha256(k).digest() for k in keys)
        self.args = dict(registry_id="synthetic", generation=7, checkpoint_digest=b"c"*32,
                         source_digest=b"s"*32, target_digest=b"t"*32,
                         lineage=tuple((i, bytes([i])*32) for i in range(1,8)),
                         governance_pins=pins)
        message = succession_message(**self.args)
        self.args.update(governance_keys=keys, signatures=tuple(k.sign(message) for k in self.private))
    def verify(self, **changes):
        return verify_signed_receipt_protection(**dict(self.args, **changes))
    def test_valid(self):
        self.assertTrue(self.verify())
    def test_registry(self):
        self.assertFalse(self.verify(registry_id="other"))
    def test_generation(self):
        self.assertFalse(self.verify(generation=8))
    def test_boolean_generation(self):
        self.assertFalse(self.verify(generation=True))
    def test_checkpoint(self):
        self.assertFalse(self.verify(checkpoint_digest=b"x"*32))
    def test_source(self):
        self.assertFalse(self.verify(source_digest=b"x"*32))
    def test_target(self):
        self.assertFalse(self.verify(target_digest=b"x"*32))
    def test_each_lineage_anchor(self):
        for i in range(7):
            with self.subTest(anchor=i):
                anchors = list(self.args["lineage"])
                anchors[i] = (i+1, b"x"*32)
                self.assertFalse(self.verify(lineage=tuple(anchors)))
    def test_reordered_lineage(self):
        self.assertFalse(self.verify(lineage=self.args["lineage"][::-1]))
    def test_missing_lineage(self):
        self.assertFalse(self.verify(lineage=self.args["lineage"][:-1]))
    def test_duplicate_keys(self):
        self.assertFalse(self.verify(governance_keys=(self.args["governance_keys"][0],)*2))
    def test_bad_signature(self):
        self.assertFalse(self.verify(signatures=(b"x"*64, self.args["signatures"][1])))
    def test_wrong_pins(self):
        self.assertFalse(self.verify(governance_pins=self.args["governance_pins"][::-1]))
    def test_domain_separation(self):
        from pp_v255_signed_fence import DOMAIN as old_domain
        from pp_v260_receipt_protection import DOMAIN
        args = {k: v for k, v in self.args.items() if k not in ("governance_keys", "signatures")}
        message = succession_message(**args)
        self.assertTrue(message.startswith(DOMAIN))
        old_message = old_domain + message[len(DOMAIN):]
        self.assertFalse(self.verify(signatures=tuple(k.sign(old_message) for k in self.private)))

    def test_protocol_binding(self):
        import json
        from pp_v260_receipt_protection import DOMAIN
        args = {k: v for k, v in self.args.items() if k not in ("governance_keys", "signatures")}
        record = json.loads(succession_message(**args)[len(DOMAIN):])
        self.assertEqual((record["source_fence"], record["target_fence"]), (254, 254))
        self.assertEqual([a[0] for a in record["lineage"]], [227, 232, 236, 240, 244, 250, 256])
        record["target_fence"] = 248
        message = DOMAIN + json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        self.assertFalse(self.verify(signatures=tuple(k.sign(message) for k in self.private)))

    def test_extra_anchor_rejected(self):
        self.assertFalse(self.verify(lineage=self.args["lineage"] + ((6, b"x"*32),)))

    def test_duplicate_governance_pins_rejected(self):
        self.assertFalse(self.verify(governance_pins=(self.args["governance_pins"][0],)*2))

    def test_equal_source_target_rejected(self):
        self.assertFalse(self.verify(target_digest=self.args["source_digest"]))

    def test_future_anchor_rejected(self):
        self.assertFalse(self.verify(lineage=self.args["lineage"][:-1] + ((8, b"x"*32),)))

    def test_policy_binding(self):
        import json
        from pp_v260_receipt_protection import DOMAIN
        args = {k: v for k, v in self.args.items() if k not in ("governance_keys", "signatures")}
        record = json.loads(succession_message(**args)[len(DOMAIN):])
        self.assertEqual(record["protection_policy"], "all-seven-singleton-before-insert-v1")
        record["protection_policy"] = "other"
        message = DOMAIN + json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        self.assertFalse(self.verify(signatures=tuple(k.sign(message) for k in self.private)))


class ReceiptGuardsV260Tests(unittest.TestCase):
    def test_all_seven_guards(self):
        import sqlite3
        from contextlib import closing
        from pp_v260_receipt_protection import RECEIPT_TABLES, REPLACEMENT_GUARD_SQL
        self.assertEqual(len(RECEIPT_TABLES), 7)
        self.assertEqual(len(set(RECEIPT_TABLES)), 7)
        self.assertEqual(len(REPLACEMENT_GUARD_SQL), 7)
        for recursive in (0, 1):
            with closing(sqlite3.connect(":memory:")) as db:
                db.execute("PRAGMA recursive_triggers=" + str(recursive))
                for table, sql in zip(RECEIPT_TABLES, REPLACEMENT_GUARD_SQL):
                    with self.subTest(table=table, recursive=recursive):
                        db.execute("CREATE TABLE " + table + " (singleton INTEGER PRIMARY KEY CHECK(singleton=1), payload BLOB NOT NULL)")
                        db.execute(sql)
                        db.execute("INSERT INTO " + table + " VALUES (1,?)", (b"original",))
                        for verb in ("INSERT", "INSERT OR REPLACE", "INSERT OR IGNORE", "REPLACE"):
                            with self.assertRaises(sqlite3.IntegrityError):
                                db.execute(verb + " INTO " + table + " VALUES (1,?)", (b"changed",))
                        with self.assertRaises(sqlite3.IntegrityError):
                            db.execute("INSERT INTO " + table + " VALUES (1,?) ON CONFLICT(singleton) DO UPDATE SET payload=excluded.payload", (b"changed",))
                        self.assertEqual(db.execute("SELECT * FROM " + table).fetchall(), [(1,b"original")])

