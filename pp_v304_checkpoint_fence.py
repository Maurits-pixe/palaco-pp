"""v304 candidate: hold the conflict reservation through checkpoint commit.

A signed empty observation is not a release authorization or proof of freshness.
The caller must provision the witness pins, custody path and external anchor
through an independent trusted channel. No production trust roots are installed.
"""
from pathlib import Path
from pp_recovery_strict_ci_runner import _v286_anchor, _v299_verify_pair
from pp_v303_checkpoint_conflict import empty_anchor, _catalog, _connect

_DOMAIN = b"PALACO-PP:CHECKPOINT-WRITER-FENCE:v304\x00"

def status_message(genesis, pins, witnesses, head, anchor):
    scope = empty_anchor(genesis, pins, witnesses, (0, genesis))
    if (not _v286_anchor(head) or type(anchor) is not bytes
            or anchor != scope or (head[0] == 0 and head[1] != genesis)):
        raise ValueError("invalid empty observation")
    return _DOMAIN + scope + head[0].to_bytes(8, "big") + head[1]

def reserve_empty(stack, *, path, genesis, pins, head, witness_pins,
                  witness_keys, signatures, expected_conflict_anchor,
                  forbidden_pins, reserved_paths):
    """Acquire seventh reservation in dispatcher order; hold until stack exits.

    Never initialize or repair a missing custody database on a write path.
    Any stored conflict, including an unauditable one, denies a write.
    """
    try:
        if (type(path) is not str or not path or path == ":memory:"
                or type(forbidden_pins) is not tuple
                or type(reserved_paths) is not tuple):
            return False
        message = status_message(genesis, pins, witness_pins, head,
                                 expected_conflict_anchor)
        if (set(witness_pins).intersection(forbidden_pins)
                or not _v299_verify_pair(message, witness_pins, witness_keys, signatures)):
            return False
        candidate = Path(path)
        if candidate.is_symlink():
            return False
        resolved = candidate.resolve(strict=True)
        if not resolved.is_file() or any(resolved.samefile(p) for p in reserved_paths):
            return False
        db = _connect(path, "rw")
        stack.callback(db.close)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA recursive_triggers=ON")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        stack.callback(db.rollback)
        return (_catalog(db)
                and db.execute("SELECT singleton FROM main.conflict LIMIT 1").fetchone() is None)
    except Exception:
        return False
