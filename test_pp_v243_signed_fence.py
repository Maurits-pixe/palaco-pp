import hashlib
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pp_v243_signed_fence import succession_message, verify_signed_quadruple_lineage_fence

class SignedFenceV243Tests(unittest.TestCase):
    def setUp(self):
        self.private = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        keys = tuple(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) for k in self.private)
        pins = tuple(hashlib.sha256(k).digest() for k in keys)
        self.args = dict(registry_id="synthetic", generation=5, checkpoint_digest=b"c"*32,
                         source_digest=b"s"*32, target_digest=b"t"*32,
                         lineage=tuple((i, bytes([i])*32) for i in range(1,5)),
                         governance_pins=pins)
        message = succession_message(**self.args)
        self.args.update(governance_keys=keys, signatures=tuple(k.sign(message) for k in self.private))
    def verify(self, **changes):
        return verify_signed_quadruple_lineage_fence(**dict(self.args, **changes))
    def test_valid(self):
        self.assertTrue(self.verify())
    def test_registry(self):
        self.assertFalse(self.verify(registry_id="other"))
    def test_generation(self):
        self.assertFalse(self.verify(generation=6))
    def test_boolean_generation(self):
        self.assertFalse(self.verify(generation=True))
    def test_checkpoint(self):
        self.assertFalse(self.verify(checkpoint_digest=b"x"*32))
    def test_source(self):
        self.assertFalse(self.verify(source_digest=b"x"*32))
    def test_target(self):
        self.assertFalse(self.verify(target_digest=b"x"*32))
    def test_each_lineage_anchor(self):
        for i in range(4):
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
