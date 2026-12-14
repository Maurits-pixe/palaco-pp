"""v307: prepublished, checkpoint-specific intent under an eighth reservation.

The publication is committed before the checkpoint write. A failed checkpoint
commit leaves a retryable intent, not an ambiguous two-database commit.
Only the exact receipt and predecessor can use the intent. External minimum
and exact heads, paths and pins must come from trusted independent custody.
"""
import hashlib
from pathlib import Path
from pp_recovery_strict_ci_runner import _v286_anchor
import pp_v305_conflict_publication as publication
import pp_v303_checkpoint_conflict as conflict

def intent_challenge(genesis, head, receipt_digest):
    if (type(genesis) is not bytes or len(genesis) != 32
            or not _v286_anchor(head) or head[0] >= 4096
            or type(receipt_digest) is not bytes or len(receipt_digest) != 32
            or (head[0] == 0 and head[1] != genesis)):
        raise ValueError("invalid checkpoint intent")
    return hashlib.sha256(b"PALACO-PP:CHECKPOINT-INTENT:v307\x00" +
        genesis + head[0].to_bytes(8,"big") + head[1] + receipt_digest).digest()

def reserve_intent(stack, *, path, genesis, writer_pins, custody_pins,
        checkpoint, receipt, pins, minimum, expected, forbidden_pins, reserved_paths,
        historical=False):
    """Hold the publication writer reservation until checkpoint commit exits."""
    try:
        if (type(path) is not str or not path or path == ":memory:"
                or type(receipt) is not tuple or len(receipt) != 4
                or type(forbidden_pins) is not tuple or type(reserved_paths) is not tuple):
            return False
        candidate = Path(path)
        if candidate.is_symlink() or not candidate.resolve(strict=True).is_file():
            return False
        if any(candidate.samefile(p) for p in reserved_paths):
            return False
        scope = conflict.empty_anchor(genesis,writer_pins,custody_pins,(0,genesis))
        forbidden = tuple(sorted(set(forbidden_pins).union(writer_pins,custody_pins)))
        challenge = intent_challenge(genesis,checkpoint,receipt[3])
        db = conflict._connect(path,"rw")
        stack.callback(db.close)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN IMMEDIATE")
        stack.callback(db.rollback)
        head,seen,prior,frozen,anchor = publication._locked(
            db,scope,scope,pins,forbidden,minimum,expected)
        if (type(historical) is not bool or frozen or anchor != scope
                or head[0] < 1 or challenge not in seen):
            return False
        if historical:
            row = db.execute("SELECT checkpoint_sequence,checkpoint_digest,frozen,anchor "
                             "FROM main.publication_history WHERE challenge=?",
                             (challenge,)).fetchone()
            return row == (*checkpoint,0,scope)
        if prior != checkpoint:
            return False
        row = db.execute("SELECT challenge FROM main.publication_history "
                         "WHERE sequence=?",(head[0],)).fetchone()
        return row == (challenge,)
    except Exception:
        return False
