"""v255 detached succession statement; never grants authorization."""
import hashlib
import json
import re

DOMAIN = b"PALACO-PP:SEXTUPLE-LINEAGE-FENCE:v1\x00"

def succession_message(registry_id, generation, checkpoint_digest, source_digest,
                       target_digest, lineage, governance_pins):
    """Canonical statement binding six ordered historical receipt anchors."""
    if type(registry_id) is not str or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", registry_id) is None:
        raise ValueError("registry")
    if type(generation) is not int or not 1 <= generation <= 2**63-1:
        raise ValueError("generation")
    if type(lineage) is not tuple or len(lineage) != 6:
        raise ValueError("lineage")
    if type(governance_pins) is not tuple or len(governance_pins) != 2:
        raise ValueError("pins")
    def digest(value):
        if type(value) is not bytes or len(value) != 32:
            raise ValueError("digest")
        return value.hex()
    previous = 0
    anchors = []
    for protocol, pair in zip((227, 232, 236, 240, 244, 250), lineage):
        if type(pair) is not tuple or len(pair) != 2:
            raise ValueError("anchor")
        g, d = pair
        if type(g) is not int or not previous <= g <= generation or g < 1:
            raise ValueError("lineage generation")
        previous = g
        anchors.append([protocol, g, digest(d)])
    if source_digest == target_digest or governance_pins[0] == governance_pins[1]:
        raise ValueError("distinct anchors")
    record = dict(schema="palaco-pp-sextuple-lineage-fence-v1",
                  source_fence=248, target_fence=254, registry_id=registry_id,
                  generation=generation, checkpoint_sha256=digest(checkpoint_digest),
                  source_schema_sha256=digest(source_digest),
                  target_schema_sha256=digest(target_digest), lineage=anchors,
                  governance_sha256=sorted(digest(p) for p in governance_pins), threshold=2)
    return DOMAIN + json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")

def verify_signed_sextuple_lineage_fence(registry_id, generation, checkpoint_digest,
                                         source_digest, target_digest, lineage,
                                         governance_pins, governance_keys, signatures):
    """Fail closed. Verifies a statement, not execution or durable storage."""
    try:
        message = succession_message(registry_id, generation, checkpoint_digest,
                                     source_digest, target_digest, lineage, governance_pins)
        if any(type(x) is not tuple or len(x) != 2 for x in (governance_keys, signatures)):
            return False
        if governance_keys[0] == governance_keys[1]:
            return False
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        for key, pin, sig in zip(governance_keys, governance_pins, signatures):
            if (type(key) is not bytes or len(key) != 32 or hashlib.sha256(key).digest() != pin
                    or type(sig) is not bytes or len(sig) != 64):
                return False
            Ed25519PublicKey.from_public_bytes(key).verify(sig, message)
        return True
    except Exception:
        return False
