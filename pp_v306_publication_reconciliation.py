"""v306: reconcile authenticated conflict custody before consuming a publication.

Only the publication database is written. The conflict database remains
reserved through that commit. No checkpoint is appended here; this is not
a distributed transaction, a remote publication service or release authority.
All pins, paths, expected anchors and challenges require trusted provisioning.
"""
from pathlib import Path
from contextlib import closing
from pp_recovery_strict_ci_runner import _v286_anchor, _v299_verify_pair
import pp_v303_checkpoint_conflict as conflict
import pp_v304_checkpoint_fence as fence
import pp_v305_conflict_publication as publication

_DENY = ("DENY", None)

def reconcile_and_consume(*, conflict_path, publication_path, genesis,
        writer_pins, custody_pins, publication_pins, forbidden_pins,
        checkpoint, expected_conflict_anchor, expected_publication_head,
        minimum_publication_head, challenge, receipt, custody_status=None,
        left_head=None, right_head=None):
    """Consume one signed observation only after matching actual custody.

    custody_status=(keys, signatures) for a v304 empty-status statement.
    A frozen state requires both exact branch heads and the v303 seal.
    The returned publication head must be retained independently.
    """
    try:
        if (type(forbidden_pins) is not tuple
                or any(not conflict._digest(p) for p in forbidden_pins)
                or not _v286_anchor(checkpoint)
                or not conflict._digest(expected_conflict_anchor)
                or type(receipt) is not tuple or len(receipt) != 5
                or not conflict._digest(challenge) or challenge == bytes(32)):
            return _DENY
        scope = conflict.empty_anchor(genesis,writer_pins,custody_pins,(0,genesis))
        prior_roles = set(forbidden_pins)
        if prior_roles.intersection(writer_pins + custody_pins):
            return _DENY
        forbidden = tuple(sorted(prior_roles.union(writer_pins,custody_pins)))
        publication.genesis(scope,scope,publication_pins,forbidden)
        if checkpoint[0] == 0 and checkpoint[1] != genesis:
            return _DENY
        for path in (conflict_path,publication_path):
            if type(path) is not str or not path or path == ":memory:":
                return _DENY
            p = Path(path)
            if p.is_symlink() or not p.resolve(strict=True).is_file():
                return _DENY
        if Path(conflict_path).samefile(publication_path):
            return _DENY
        with closing(conflict._connect(conflict_path,"rw")) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA recursive_triggers=ON")
            db.execute("BEGIN IMMEDIATE")
            if not conflict._catalog(db):
                return _DENY
            sizes = db.execute(
                "SELECT length(left_history),length(right_history),"
                "length(key1),length(key2),length(sig1),length(sig2),length(seal) "
                "FROM main.conflict LIMIT 2").fetchall()
            if len(sizes)>1 or any(
                    any(type(n) is not int or not 0 <= n <= conflict._WIDTH*conflict._LIMIT
                        for n in row[:2]) or row[2:] != (32,32,64,64,32)
                    for row in sizes):
                return _DENY
            rows = db.execute("SELECT * FROM main.conflict LIMIT 2").fetchall()
            if rows:
                if custody_status is not None:
                    return _DENY
                _,left,right,k1,k2,s1,s2,stored = rows[0]
                statement = conflict.conflict_message(genesis,writer_pins,(0,genesis),
                                                       left,right,left_head,right_head)
                if statement is None:
                    return _DENY
                actual = conflict._seal(scope,statement,custody_pins,(k1,k2),(s1,s2))
                if (actual != stored or actual != expected_conflict_anchor
                        or not any(conflict._contains(conflict._history(genesis,writer_pins,h),checkpoint)
                                   for h in (left,right))):
                    return _DENY
                frozen = True
            else:
                if (left_head is not None or right_head is not None
                        or expected_conflict_anchor != scope
                        or type(custody_status) is not tuple or len(custody_status)!=2):
                    return _DENY
                keys,sigs = custody_status
                statement = fence.status_message(genesis,writer_pins,custody_pins,checkpoint,scope)
                if not _v299_verify_pair(statement,custody_pins,keys,sigs):
                    return _DENY
                actual,frozen = scope,False
            nonce,flag,anchor,_,_ = receipt
            if nonce != challenge or flag is not frozen or anchor != actual:
                return _DENY
            # Lock order: conflict first, publication second. The latter is
            # the sole writer and commits while the first lock is still held.
            return publication.observe(publication_path,scope=scope,empty=scope,
                pins=publication_pins,forbidden=forbidden,minimum=minimum_publication_head,
                expected=expected_publication_head,challenge=challenge,
                checkpoint=checkpoint,receipt=receipt)
    except Exception:
        return _DENY
