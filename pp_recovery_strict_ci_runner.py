"""Strict, synthetic-only PP recovery security test runner.

Missing suites, skipped tests, unexpected success, failures and errors all
produce nonzero exit status. Intended for CI; no production operations.
"""
from __future__ import annotations

import _thread
import asyncio
import argparse
import ast
import array
import bz2
import collections
import collections.abc
import concurrent.futures
import configparser
import contextlib
import contextvars
import csv
import decimal
import email.feedparser
import email.message
import functools
import hashlib
import hmac
import html.parser
import http.client
import http.cookiejar
import inspect
import io
import itertools
import json
import lzma
import logging
import multiprocessing.process
import pickle
import queue
import random
import re
import selectors
import socket
import sqlite3
import ssl
import subprocess
import sys
import tarfile
import threading
import types
import unittest
import unittest.mock
import urllib.request
import weakref
import zipfile
import zlib
import xml.dom.minidom
import xml.etree.ElementTree
from pathlib import Path

from pp_recovery_ci_inventory import CRITICAL_MODULES, ROOT, audit_security_inventory

# v211: externally supplied reference digest; never an authorization decision.
def verify_external_integrity_evidence(
    artifact: bytes, expected_digest: bytes, *, max_bytes: int = 16 * 1024 * 1024
) -> bool:
    """Compare exact artifact bytes against an independently provisioned SHA-256.

    The caller must establish the provenance of the reference outside this
    process. A matching digest proves neither signer identity nor authorization.
    No filesystem, network or key discovery is performed here.
    """
    if (type(artifact) is not bytes or type(expected_digest) is not bytes
            or type(max_bytes) is not int or not 1 <= max_bytes <= 16 * 1024 * 1024
            or not 1 <= len(artifact) <= max_bytes or len(expected_digest) != 32):
        return False
    try:
        return hmac.compare_digest(hashlib.sha256(artifact).digest(),
                                   expected_digest) is True
    except Exception:
        return False


# v212: bind a canonical evidence manifest to independently expected context.
def verify_external_evidence_manifest(
    artifact: bytes, manifest: bytes, expected_manifest_digest: bytes, *,
    expected_revision: str, expected_purpose: str, expected_artifact_id: str
) -> bool:
    """Verify exact canonical manifest bytes and artifact, never authorize.

    The expected manifest digest and context must be provisioned independently.
    A matching manifest does not prove signer identity, freshness or authority.
    """
    try:
        if (type(expected_revision) is not str
                or re.fullmatch(r"[0-9a-f]{40}", expected_revision) is None
                or type(expected_purpose) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", expected_purpose) is None
                or type(expected_artifact_id) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", expected_artifact_id) is None
                or type(artifact) is not bytes
                or not 1 <= len(artifact) <= 16 * 1024 * 1024):
            return False
        if verify_external_integrity_evidence(
                manifest, expected_manifest_digest, max_bytes=4096) is not True:
            return False
        record = json.loads(manifest.decode("ascii"))
        if type(record) is not dict or set(record) != {
                "schema", "revision", "purpose", "artifact_id", "size", "sha256"}:
            return False
        if (type(record["schema"]) is not str
                or record["schema"] != "palaco-pp-evidence-v1"
                or type(record["revision"]) is not str
                or record["revision"] != expected_revision
                or type(record["purpose"]) is not str
                or record["purpose"] != expected_purpose
                or type(record["artifact_id"]) is not str
                or record["artifact_id"] != expected_artifact_id
                or type(record["size"]) is not int
                or record["size"] != len(artifact)
                or type(record["sha256"]) is not str
                or re.fullmatch(r"[0-9a-f]{64}", record["sha256"]) is None):
            return False
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=True, allow_nan=False).encode("ascii")
        if canonical != manifest:
            return False
        return verify_external_integrity_evidence(
            artifact, bytes.fromhex(record["sha256"])) is True
    except Exception:
        return False


# v213: authenticate a canonical manifest under a separately pinned Ed25519 key.
def verify_signed_external_evidence_manifest(
    artifact: bytes, manifest: bytes, expected_manifest_digest: bytes,
    signature: bytes, public_key: bytes, expected_signer_digest: bytes, *,
    expected_revision: str, expected_purpose: str, expected_artifact_id: str
) -> bool:
    """Verify domain-separated signature and pinned key, never authorize.

    The expected signer digest and manifest context must be provisioned
    independently. The optional cryptography backend is required here.
    """
    try:
        if (type(signature) is not bytes or len(signature) != 64
                or type(public_key) is not bytes or len(public_key) != 32
                or type(expected_signer_digest) is not bytes
                or len(expected_signer_digest) != 32
                or type(manifest) is not bytes or not 1 <= len(manifest) <= 4096):
            return False
        if verify_external_integrity_evidence(
                public_key, expected_signer_digest, max_bytes=32) is not True:
            return False
        if verify_external_evidence_manifest(
                artifact, manifest, expected_manifest_digest,
                expected_revision=expected_revision,
                expected_purpose=expected_purpose,
                expected_artifact_id=expected_artifact_id) is not True:
            return False
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        key = Ed25519PublicKey.from_public_bytes(public_key)
        return key.verify(
            signature, b"PALACO-PP:EXTERNAL-EVIDENCE-MANIFEST:v1\x00" + manifest
        ) is None
    except Exception:
        return False


# v214: independently pinned registry snapshot, with explicit revocation.
def verify_registered_external_evidence(
    artifact: bytes, manifest: bytes, expected_manifest_digest: bytes,
    signature: bytes, public_key: bytes, registry: bytes,
    expected_registry_digest: bytes, *, expected_generation: int,
    expected_revision: str, expected_purpose: str, expected_artifact_id: str
) -> bool:
    """Require a registered, active, purpose-bound signer; never authorize."""
    try:
        if (type(expected_generation) is not int
                or not 1 <= expected_generation <= 2**63 - 1
                or type(public_key) is not bytes or len(public_key) != 32
                or type(expected_purpose) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", expected_purpose) is None):
            return False
        if verify_external_integrity_evidence(
                registry, expected_registry_digest, max_bytes=65536) is not True:
            return False
        record = json.loads(registry.decode("ascii"))
        if (type(record) is not dict or set(record) != {"schema", "generation", "signers"}
                or record["schema"] != "palaco-pp-signer-registry-v1"
                or type(record["generation"]) is not int
                or record["generation"] != expected_generation
                or type(record["signers"]) is not list
                or not 1 <= len(record["signers"]) <= 256):
            return False
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=True, allow_nan=False).encode("ascii")
        if canonical != registry:
            return False
        signer_digest = hashlib.sha256(public_key).digest()
        seen = set()
        eligible = False
        for entry in record["signers"]:
            if (type(entry) is not dict or set(entry) != {"sha256", "status", "purposes"}
                    or type(entry["sha256"]) is not str
                    or re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]) is None
                    or entry["sha256"] in seen
                    or type(entry["status"]) is not str
                    or entry["status"] not in ("active", "revoked")
                    or type(entry["purposes"]) is not list
                    or not 1 <= len(entry["purposes"]) <= 32):
                return False
            purposes = entry["purposes"]
            if any(type(purpose) is not str
                   or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", purpose) is None
                   for purpose in purposes):
                return False
            if len(set(purposes)) != len(purposes):
                return False
            seen.add(entry["sha256"])
            if hmac.compare_digest(bytes.fromhex(entry["sha256"]), signer_digest):
                eligible = entry["status"] == "active" and expected_purpose in purposes
        if eligible is not True:
            return False
        return verify_signed_external_evidence_manifest(
            artifact, manifest, expected_manifest_digest, signature, public_key,
            signer_digest, expected_revision=expected_revision,
            expected_purpose=expected_purpose,
            expected_artifact_id=expected_artifact_id) is True
    except Exception:
        return False


# v215: validate both snapshots before evaluating a consecutive transition.
def _decode_transition_registry(raw: bytes, digest: bytes, generation: int):
    if (type(generation) is not int or not 1 <= generation <= 2**63 - 1
            or verify_external_integrity_evidence(raw, digest, max_bytes=65536) is not True):
        raise ValueError("invalid registry anchor")
    record = json.loads(raw.decode("ascii"))
    if (type(record) is not dict or set(record) != {"schema", "generation", "signers"}
            or record["schema"] != "palaco-pp-signer-registry-v1"
            or type(record["generation"]) is not int or record["generation"] != generation
            or type(record["signers"]) is not list
            or not 1 <= len(record["signers"]) <= 256
            or json.dumps(record, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii") != raw):
        raise ValueError("invalid registry schema")
    entries = {}
    for entry in record["signers"]:
        if (type(entry) is not dict or set(entry) != {"sha256", "status", "purposes"}
                or type(entry["sha256"]) is not str
                or re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]) is None
                or entry["sha256"] in entries
                or type(entry["status"]) is not str
                or entry["status"] not in ("active", "revoked")
                or type(entry["purposes"]) is not list
                or not 1 <= len(entry["purposes"]) <= 32):
            raise ValueError("invalid signer entry")
        purposes = entry["purposes"]
        if (any(type(value) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", value) is None
                for value in purposes) or len(set(purposes)) != len(purposes)):
            raise ValueError("invalid signer purposes")
        entries[entry["sha256"]] = (entry["status"], frozenset(purposes))
    return entries


def verify_signer_registry_transition(
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, *, previous_generation: int,
    successor_generation: int
) -> bool:
    """Check anchored adjacent snapshots, preserving all historical key IDs.

    No persistence or authorization: callers must independently authenticate
    both anchors and retain the accepted head outside this process.
    """
    try:
        if (type(previous_generation) is not int
                or type(successor_generation) is not int
                or not 1 <= previous_generation < 2**63 - 1
                or successor_generation != previous_generation + 1):
            return False
        old = _decode_transition_registry(previous, previous_digest, previous_generation)
        new = _decode_transition_registry(successor, successor_digest, successor_generation)
        for fingerprint, (status, purposes) in old.items():
            if fingerprint not in new:
                return False
            new_status, new_purposes = new[fingerprint]
            if status == "revoked" and (new_status != "revoked" or new_purposes != purposes):
                return False
            if not new_purposes.issubset(purposes):
                return False
        return True
    except Exception:
        return False


# v216: authenticate the exact transition under a separately pinned governance key.
def verify_signed_signer_registry_transition(
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signature: bytes, governance_key: bytes,
    expected_governance_digest: bytes, *, previous_generation: int,
    successor_generation: int, expected_registry_id: str
) -> bool:
    """Verify a governance-bound adjacent transition; never authorize issuance.

    Registry identity, prior head and governance pin must be independently
    provisioned. No persistence or external trust discovery is performed.
    """
    try:
        if (type(signature) is not bytes or len(signature) != 64
                or type(governance_key) is not bytes or len(governance_key) != 32
                or type(expected_registry_id) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", expected_registry_id) is None):
            return False
        if verify_external_integrity_evidence(
                governance_key, expected_governance_digest, max_bytes=32) is not True:
            return False
        if verify_signer_registry_transition(
                previous, successor, previous_digest, successor_digest,
                previous_generation=previous_generation,
                successor_generation=successor_generation) is not True:
            return False
        # Keep governance and evidence signing roles disjoint, including tombstones.
        fingerprint = expected_governance_digest.hex()
        for raw, digest, generation in (
                (previous, previous_digest, previous_generation),
                (successor, successor_digest, successor_generation)):
            if fingerprint in _decode_transition_registry(raw, digest, generation):
                return False
        record = {
            "schema": "palaco-pp-registry-transition-v1",
            "registry_id": expected_registry_id,
            "governance_sha256": fingerprint,
            "previous_generation": previous_generation,
            "successor_generation": successor_generation,
            "previous_sha256": previous_digest.hex(),
            "successor_sha256": successor_digest.hex(),
        }
        message = json.dumps(record, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode("ascii")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        key = Ed25519PublicKey.from_public_bytes(governance_key)
        return key.verify(
            signature, b"PALACO-PP:SIGNER-REGISTRY-TRANSITION:v1\x00" + message
        ) is None
    except Exception:
        return False


# v217: both independently pinned governance keys sign the same quorum contract.
def verify_dual_governance_registry_transition(
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, previous_generation: int,
    successor_generation: int, expected_registry_id: str
) -> bool:
    """Verify a fixed 2-of-2 quorum without granting operational authority."""
    try:
        if (type(signatures) is not tuple or len(signatures) != 2
                or type(governance_keys) is not tuple or len(governance_keys) != 2
                or type(expected_governance_digests) is not tuple
                or len(expected_governance_digests) != 2
                or type(expected_registry_id) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", expected_registry_id) is None):
            return False
        for signature, key, pin in zip(signatures, governance_keys, expected_governance_digests):
            if (type(signature) is not bytes or len(signature) != 64
                    or type(key) is not bytes or len(key) != 32
                    or type(pin) is not bytes or len(pin) != 32
                    or verify_external_integrity_evidence(key, pin, max_bytes=32) is not True):
                return False
        if (governance_keys[0] == governance_keys[1]
                or expected_governance_digests[0] == expected_governance_digests[1]):
            return False
        if verify_signer_registry_transition(
                previous, successor, previous_digest, successor_digest,
                previous_generation=previous_generation,
                successor_generation=successor_generation) is not True:
            return False
        pins = sorted(pin.hex() for pin in expected_governance_digests)
        for raw, digest, generation in (
                (previous, previous_digest, previous_generation),
                (successor, successor_digest, successor_generation)):
            entries = _decode_transition_registry(raw, digest, generation)
            if any(pin in entries for pin in pins):
                return False
        record = {
            "schema": "palaco-pp-registry-quorum-v1",
            "registry_id": expected_registry_id,
            "governance_sha256": pins,
            "threshold": 2,
            "previous_generation": previous_generation,
            "successor_generation": successor_generation,
            "previous_sha256": previous_digest.hex(),
            "successor_sha256": successor_digest.hex(),
        }
        message = b"PALACO-PP:SIGNER-REGISTRY-QUORUM:v1\x00" + json.dumps(
            record, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
            allow_nan=False).encode("ascii")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        for signature, key in zip(signatures, governance_keys):
            if Ed25519PublicKey.from_public_bytes(key).verify(signature, message) is not None:
                return False
        return True
    except Exception:
        return False


# v218: dedicated local checkpoint store, never a production admission database.
def initialize_governance_checkpoint(
    database: str, registry_id: str, registry: bytes, digest: bytes, *,
    generation: int, governance_pins: tuple
) -> bool:
    """Explicit bootstrap from independently authenticated anchors; no overwrite."""
    try:
        if (type(database) is not str or not database or database == ":memory:"
                or type(registry_id) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", registry_id) is None
                or type(governance_pins) is not tuple or len(governance_pins) != 2
                or any(type(pin) is not bytes or len(pin) != 32 for pin in governance_pins)
                or governance_pins[0] == governance_pins[1]):
            return False
        entries = _decode_transition_registry(registry, digest, generation)
        if any(pin.hex() in entries for pin in governance_pins):
            return False
        pins = sorted(governance_pins)
        connection = sqlite3.connect(database, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS pp_governance_checkpoint_v218 ("
                "registry_id TEXT PRIMARY KEY, generation INTEGER NOT NULL, "
                "digest BLOB NOT NULL, registry BLOB NOT NULL, "
                "pin_a BLOB NOT NULL, pin_b BLOB NOT NULL)")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS pp_governance_journal_v219 ("
                "registry_id TEXT NOT NULL, generation INTEGER NOT NULL, "
                "previous_digest BLOB NOT NULL, successor_digest BLOB NOT NULL, "
                "previous_registry BLOB NOT NULL, successor_registry BLOB NOT NULL, "
                "key_a BLOB NOT NULL, key_b BLOB NOT NULL, "
                "signature_a BLOB NOT NULL, signature_b BLOB NOT NULL, "
                "PRIMARY KEY (registry_id, generation))")
            connection.execute(
                "INSERT INTO pp_governance_checkpoint_v218 VALUES (?, ?, ?, ?, ?, ?)",
                (registry_id, generation, digest, registry, *pins))
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


def advance_governance_checkpoint(
    database: str, previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, previous_generation: int,
    successor_generation: int, expected_registry_id: str
) -> bool:
    """Verify quorum and atomically compare/update the dedicated local head."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation,
                successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        pins = sorted(expected_governance_digests)
        # Existing file only; avoid creating an empty store on a failed advance.
        from pathlib import Path
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?, digest=?, registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? "
                "AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                connection.rollback()
                return False
            connection.execute(
                "CREATE TABLE IF NOT EXISTS pp_governance_journal_v219 ("
                "registry_id TEXT NOT NULL, generation INTEGER NOT NULL, "
                "previous_digest BLOB NOT NULL, successor_digest BLOB NOT NULL, "
                "previous_registry BLOB NOT NULL, successor_registry BLOB NOT NULL, "
                "key_a BLOB NOT NULL, key_b BLOB NOT NULL, "
                "signature_a BLOB NOT NULL, signature_b BLOB NOT NULL, "
                "PRIMARY KEY (registry_id, generation))")
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (expected_registry_id, successor_generation, previous_digest,
                 successor_digest, previous, successor, pairs[0][1], pairs[1][1],
                 pairs[0][2], pairs[1][2]))
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v219: conservative read-only reconciliation of the exact attempted transition.
def reconcile_governance_transition(
    database: str, previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, previous_generation: int,
    successor_generation: int, expected_registry_id: str
) -> str:
    """Return COMMITTED, NOT_COMMITTED, or UNKNOWN; never grant authority.

    Only reconcile an exact attempted transition against the current head.
    A later head, missing proof, or inconsistent storage is UNKNOWN.
    """
    try:
        if type(database) is not str or not database or database == ":memory:":
            return "UNKNOWN"
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation,
                successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return "UNKNOWN"
        pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
        pins = tuple(item[0] for item in pairs)
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("BEGIN")
            head = connection.execute(
                "SELECT generation, digest, registry, pin_a, pin_b "
                "FROM pp_governance_checkpoint_v218 WHERE registry_id=?",
                (expected_registry_id,)).fetchone()
            exists = connection.execute(
                "SELECT type FROM sqlite_master WHERE name='pp_governance_journal_v219'"
            ).fetchone()
            if exists is None:
                # A pre-journal store cannot establish whether a proof was lost.
                return "UNKNOWN"
            if exists != ("table",):
                return "UNKNOWN"
            row = connection.execute(
                "SELECT previous_digest, successor_digest, previous_registry, "
                "successor_registry, key_a, key_b, signature_a, signature_b "
                "FROM pp_governance_journal_v219 WHERE registry_id=? AND generation=?",
                (expected_registry_id, successor_generation)).fetchone()
            expected_row = (previous_digest, successor_digest, previous, successor,
                            pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2])
            if head == (successor_generation, successor_digest, successor, *pins):
                return "COMMITTED" if row == expected_row else "UNKNOWN"
            if head == (previous_generation, previous_digest, previous, *pins) and row is None:
                return "NOT_COMMITTED"
            return "UNKNOWN"
        finally:
            connection.close()
    except Exception:
        return "UNKNOWN"


# v220: read-only historical replay from externally supplied start and end anchors.
def audit_governance_journal(
    database: str, initial_registry: bytes, initial_digest: bytes, *,
    initial_generation: int, expected_final_generation: int,
    expected_final_digest: bytes, expected_registry_id: str,
    governance_pins: tuple
) -> bool:
    """Verify a bounded complete journal against independently supplied anchors."""
    try:
        if (type(database) is not str or not database or database == ":memory:"
                or type(expected_registry_id) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", expected_registry_id) is None
                or type(initial_generation) is not int
                or type(expected_final_generation) is not int
                or not 1 <= initial_generation <= expected_final_generation <= 2**63 - 1
                or expected_final_generation - initial_generation > 4096
                or type(expected_final_digest) is not bytes or len(expected_final_digest) != 32
                or type(governance_pins) is not tuple or len(governance_pins) != 2
                or any(type(pin) is not bytes or len(pin) != 32 for pin in governance_pins)
                or governance_pins[0] == governance_pins[1]):
            return False
        pins = tuple(sorted(governance_pins))
        entries = _decode_transition_registry(initial_registry, initial_digest, initial_generation)
        if any(pin.hex() in entries for pin in pins):
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("BEGIN")
            head = connection.execute(
                "SELECT generation, digest, registry, pin_a, pin_b "
                "FROM pp_governance_checkpoint_v218 WHERE registry_id=?",
                (expected_registry_id,)).fetchone()
            if head is None or head[0] != expected_final_generation or head[1] != expected_final_digest:
                return False
            cursor = connection.execute(
                "SELECT generation, previous_digest, successor_digest, previous_registry, "
                "successor_registry, key_a, key_b, signature_a, signature_b "
                "FROM pp_governance_journal_v219 WHERE registry_id=? ORDER BY generation",
                (expected_registry_id,))
            generation, digest, registry = initial_generation, initial_digest, initial_registry
            for row in cursor:
                next_generation, od, nd, old, new, ka, kb, sa, sb = row
                if (generation >= expected_final_generation
                        or next_generation != generation + 1
                        or od != digest or old != registry):
                    return False
                if verify_dual_governance_registry_transition(
                        old, new, od, nd, (sa, sb), (ka, kb), pins,
                        previous_generation=generation,
                        successor_generation=next_generation,
                        expected_registry_id=expected_registry_id) is not True:
                    return False
                generation, digest, registry = next_generation, nd, new
            return (generation == expected_final_generation
                    and digest == expected_final_digest
                    and head == (generation, digest, registry, *pins))
        finally:
            connection.close()
    except Exception:
        return False


# v221: gate evidence on a complete audited history and the exact anchored registry.
def verify_historically_audited_external_evidence(
    database: str, initial_registry: bytes, initial_digest: bytes,
    registry: bytes, expected_registry_digest: bytes,
    artifact: bytes, manifest: bytes, expected_manifest_digest: bytes,
    signature: bytes, public_key: bytes, *, initial_generation: int,
    expected_generation: int, expected_registry_id: str, governance_pins: tuple,
    expected_revision: str, expected_purpose: str, expected_artifact_id: str
) -> bool:
    """Require historical replay before evidence verification; never authorize.

    Exact externally pinned registry bytes are used for evidence verification,
    not a second database read. This is a snapshot verdict, not a live lease.
    """
    try:
        if verify_external_integrity_evidence(
                registry, expected_registry_digest, max_bytes=65536) is not True:
            return False
        if audit_governance_journal(
                database, initial_registry, initial_digest,
                initial_generation=initial_generation,
                expected_final_generation=expected_generation,
                expected_final_digest=expected_registry_digest,
                expected_registry_id=expected_registry_id,
                governance_pins=governance_pins) is not True:
            return False
        return verify_registered_external_evidence(
            artifact, manifest, expected_manifest_digest, signature, public_key,
            registry, expected_registry_digest,
            expected_generation=expected_generation,
            expected_revision=expected_revision, expected_purpose=expected_purpose,
            expected_artifact_id=expected_artifact_id) is True
    except Exception:
        return False


# v222: opt-in storage fence for a verified existing checkpoint.
# A connection-local function is deliberately absent from legacy writers.
_V222_FENCE_SQL = (
    "CREATE TRIGGER pp_v222_head_update BEFORE UPDATE ON pp_governance_checkpoint_v218 "
    "BEGIN SELECT CASE WHEN pp_v222_writer() IS NOT 1 THEN RAISE(ABORT, 'writer fenced') END; END",
    "CREATE TRIGGER pp_v222_head_insert BEFORE INSERT ON pp_governance_checkpoint_v218 "
    "BEGIN SELECT CASE WHEN pp_v222_writer() IS NOT 1 THEN RAISE(ABORT, 'writer fenced') END; END",
    "CREATE TRIGGER pp_v222_head_delete BEFORE DELETE ON pp_governance_checkpoint_v218 "
    "BEGIN SELECT RAISE(ABORT, 'checkpoint deletion forbidden'); END",
    "CREATE TRIGGER pp_v222_journal_insert BEFORE INSERT ON pp_governance_journal_v219 "
    "BEGIN SELECT CASE WHEN pp_v222_writer() IS NOT 1 THEN RAISE(ABORT, 'writer fenced') END; END",
    "CREATE TRIGGER pp_v222_journal_update BEFORE UPDATE ON pp_governance_journal_v219 "
    "BEGIN SELECT RAISE(ABORT, 'journal immutable'); END",
    "CREATE TRIGGER pp_v222_journal_delete BEFORE DELETE ON pp_governance_journal_v219 "
    "BEGIN SELECT RAISE(ABORT, 'journal immutable'); END",
)


def _v222_fence_intact(connection):
    expected = {sql.split()[2]: sql for sql in _V222_FENCE_SQL}
    rows = connection.execute(
        "SELECT name, sql FROM sqlite_master WHERE type='trigger' "
        "AND name GLOB 'pp_v222_*'").fetchall()
    return dict(rows) == expected


def _v222_audit_locked(connection, registry_id, initial_registry, initial_digest,
                       initial_generation, final_generation, final_digest, pins):
    """Replay using the very connection holding the write reservation."""
    if (type(initial_generation) is not int or type(final_generation) is not int
            or not 1 <= initial_generation <= final_generation <= 2**63 - 1
            or final_generation - initial_generation > 4096
            or type(pins) is not tuple or len(pins) != 2
            or any(type(pin) is not bytes or len(pin) != 32 for pin in pins)
            or pins[0] == pins[1]):
        return False
    pins = tuple(sorted(pins))
    entries = _decode_transition_registry(initial_registry, initial_digest, initial_generation)
    if any(pin.hex() in entries for pin in pins):
        return False
    head = connection.execute(
        "SELECT generation,digest,registry,pin_a,pin_b FROM pp_governance_checkpoint_v218 "
        "WHERE registry_id=?", (registry_id,)).fetchone()
    generation, digest, registry = initial_generation, initial_digest, initial_registry
    for g, od, nd, old, new, ka, kb, sa, sb in connection.execute(
            "SELECT generation,previous_digest,successor_digest,previous_registry,"
            "successor_registry,key_a,key_b,signature_a,signature_b "
            "FROM pp_governance_journal_v219 WHERE registry_id=? ORDER BY generation",
            (registry_id,)):
        if generation >= final_generation or g != generation + 1 or od != digest or old != registry:
            return False
        if verify_dual_governance_registry_transition(
                old, new, od, nd, (sa, sb), (ka, kb), pins,
                previous_generation=generation, successor_generation=g,
                expected_registry_id=registry_id) is not True:
            return False
        generation, digest, registry = g, nd, new
    return (generation == final_generation and digest == final_digest
            and head == (generation, digest, registry, *pins))


def install_governance_writer_fence(
    database: str, initial_registry: bytes, initial_digest: bytes, *,
    initial_generation: int, expected_final_generation: int,
    expected_final_digest: bytes, expected_registry_id: str, governance_pins: tuple
) -> bool:
    """Explicit, database-wide migration after auditing its sole registry."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if type(expected_registry_id) is not str or re.fullmatch(
                r"[a-z0-9][a-z0-9._-]{0,127}", expected_registry_id) is None:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute(
                    "SELECT registry_id FROM pp_governance_checkpoint_v218").fetchall() != [(expected_registry_id,)]:
                return False
            if connection.execute(
                    "SELECT 1 FROM pp_governance_journal_v219 WHERE registry_id<>? LIMIT 1",
                    (expected_registry_id,)).fetchone() is not None:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_final_generation,
                                  expected_final_digest, governance_pins) is not True:
                return False
            for sql in _V222_FENCE_SQL:
                connection.execute(sql)
            if _v222_fence_intact(connection) is not True:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


def advance_fenced_governance_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str
) -> bool:
    """Audit and advance under one write reservation; no authorization."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v222_fence_intact(connection) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            connection.create_function("pp_v222_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v223: exact catalog contract, independently pinned by a trusted caller.
def _v223_storage_schema_manifest(connection):
    rows = connection.execute(
        "SELECT type,name,tbl_name,sql FROM main.sqlite_schema "
        "ORDER BY type,name,tbl_name LIMIT 33").fetchall()
    if not 1 <= len(rows) <= 32:
        raise ValueError("schema object count outside policy")
    for kind, name, table, sql in rows:
        if (kind not in ("table", "index", "trigger")
                or type(name) is not str or type(table) is not str
                or not 1 <= len(name) <= 128 or not 1 <= len(table) <= 128
                or (sql is not None and (type(sql) is not str or len(sql) > 8192))):
            raise ValueError("schema object outside policy")
    manifest = json.dumps(
        {"schema": "palaco-pp-storage-catalog-v1", "objects": rows},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False).encode("ascii")
    if len(manifest) > 65536:
        raise ValueError("schema manifest exceeds limit")
    return manifest



# v247: bounded catalog extension for the fifth receipt generation.
def _v247_storage_schema_manifest(connection):
    rows = connection.execute(
        "SELECT type,name,tbl_name,sql FROM main.sqlite_schema "
        "ORDER BY type,name,tbl_name LIMIT 36").fetchall()
    if not 1 <= len(rows) <= 35:
        raise ValueError("schema object count outside policy")
    for kind, name, table, sql in rows:
        if (kind not in ("table", "index", "trigger")
                or type(name) is not str or type(table) is not str
                or not 1 <= len(name) <= 128 or not 1 <= len(table) <= 128
                or (sql is not None and (type(sql) is not str or len(sql) > 8192))):
            raise ValueError("schema object outside policy")
    manifest = json.dumps(
        {"schema": "palaco-pp-storage-catalog-v1", "objects": rows},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False).encode("ascii")
    if len(manifest) > 65536:
        raise ValueError("schema manifest exceeds limit")
    return manifest


def attest_governance_storage_schema(
    database: str, expected_schema_digest: bytes, *,
    initial_registry: bytes, initial_digest: bytes, initial_generation: int,
    expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple
) -> bool:
    """Check exact catalog, writer fence and replay in one read-only snapshot.

    Expected digest and history anchors must come from an independently
    authenticated reference, not from the database under examination.
    This is not a signed attestation or a live authorization lease.
    """
    try:
        if (type(database) is not str or not database or database == ":memory:"
                or type(expected_registry_id) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", expected_registry_id) is None):
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            manifest = _v223_storage_schema_manifest(connection)
            if verify_external_integrity_evidence(
                    manifest, expected_schema_digest, max_bytes=65536) is not True:
                return False
            if _v222_fence_intact(connection) is not True:
                return False
            if connection.execute(
                    "SELECT registry_id FROM pp_governance_checkpoint_v218 LIMIT 2"
                    ).fetchall() != [(expected_registry_id,)]:
                return False
            if connection.execute(
                    "SELECT 1 FROM pp_governance_journal_v219 WHERE registry_id<>? LIMIT 1",
                    (expected_registry_id,)).fetchone() is not None:
                return False
            return _v222_audit_locked(
                connection, expected_registry_id, initial_registry, initial_digest,
                initial_generation, expected_final_generation, expected_final_digest,
                governance_pins) is True
        finally:
            connection.close()
    except Exception:
        return False


# v224: mandatory schema binding in the new writer and evidence interfaces.
def _v224_schema_locked(connection, expected_schema_digest, registry_id):
    return (verify_external_integrity_evidence(
                _v223_storage_schema_manifest(connection), expected_schema_digest,
                max_bytes=65536) is True
            and _v222_fence_intact(connection) is True
            and connection.execute(
                "SELECT registry_id FROM pp_governance_checkpoint_v218 LIMIT 2"
                ).fetchall() == [(registry_id,)]
            and connection.execute(
                "SELECT 1 FROM pp_governance_journal_v219 WHERE registry_id<>? LIMIT 1",
                (registry_id,)).fetchone() is None)


def verify_schema_attested_external_evidence(
    database: str, initial_registry: bytes, initial_digest: bytes,
    registry: bytes, expected_registry_digest: bytes,
    artifact: bytes, manifest: bytes, expected_manifest_digest: bytes,
    signature: bytes, public_key: bytes, *, initial_generation: int,
    expected_generation: int, expected_registry_id: str, governance_pins: tuple,
    expected_revision: str, expected_purpose: str, expected_artifact_id: str,
    expected_schema_digest: bytes
) -> bool:
    """Verify evidence against an anchored schema and history snapshot."""
    try:
        if verify_external_integrity_evidence(
                registry, expected_registry_digest, max_bytes=65536) is not True:
            return False
        if attest_governance_storage_schema(
                database, expected_schema_digest, initial_registry=initial_registry,
                initial_digest=initial_digest, initial_generation=initial_generation,
                expected_final_generation=expected_generation,
                expected_final_digest=expected_registry_digest,
                expected_registry_id=expected_registry_id,
                governance_pins=governance_pins) is not True:
            return False
        return verify_registered_external_evidence(
            artifact, manifest, expected_manifest_digest, signature, public_key,
            registry, expected_registry_digest, expected_generation=expected_generation,
            expected_revision=expected_revision, expected_purpose=expected_purpose,
            expected_artifact_id=expected_artifact_id) is True
    except Exception:
        return False


def advance_attested_governance_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes
) -> bool:
    """Require pinned schema and history before and after the atomic write."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v224_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            connection.create_function("pp_v222_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v224_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v225: migrate the existing fence to a distinct connection-local protocol.
_V225_FENCE_SQL = tuple(sql.replace("pp_v222_", "pp_v225_") for sql in _V222_FENCE_SQL)


def _v225_schema_locked(connection, expected_schema_digest, registry_id):
    expected = {sql.split()[2]: sql for sql in _V225_FENCE_SQL}
    rows = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' "
        "AND (name GLOB 'pp_v225_*' OR name GLOB 'pp_v222_*')").fetchall()
    return (dict(rows) == expected
            and verify_external_integrity_evidence(
                _v223_storage_schema_manifest(connection), expected_schema_digest,
                max_bytes=65536) is True
            and connection.execute(
                "SELECT registry_id FROM pp_governance_checkpoint_v218 LIMIT 2"
                ).fetchall() == [(registry_id,)]
            and connection.execute(
                "SELECT 1 FROM pp_governance_journal_v219 WHERE registry_id<>? LIMIT 1",
                (registry_id,)).fetchone() is None)


def migrate_governance_writer_protocol(
    database: str, previous_schema_digest: bytes, successor_schema_digest: bytes, *,
    initial_registry: bytes, initial_digest: bytes, initial_generation: int,
    expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple
) -> bool:
    """Explicit atomic fence migration between independently pinned catalogs."""
    try:
        if (type(database) is not str or not database or database == ":memory:"
                or type(expected_registry_id) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", expected_registry_id) is None):
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v224_schema_locked(connection, previous_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_final_generation,
                                  expected_final_digest, governance_pins) is not True:
                return False
            for sql in _V222_FENCE_SQL:
                connection.execute("DROP TRIGGER " + sql.split()[2])
            for sql in _V225_FENCE_SQL:
                connection.execute(sql)
            if _v225_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_final_generation,
                                  expected_final_digest, governance_pins) is not True:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


def advance_protocol_bound_governance_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes
) -> bool:
    """Advance only under the explicitly migrated v225 protocol."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v225_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            connection.create_function("pp_v225_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v225_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v226: authenticate the protocol migration separately from registry transitions.
def verify_signed_protocol_migration(
    previous_schema_digest: bytes, successor_schema_digest: bytes,
    checkpoint_digest: bytes, signatures: tuple, governance_keys: tuple,
    governance_pins: tuple, *, checkpoint_generation: int, registry_id: str
) -> bool:
    """Verify a fixed 2-of-2 migration statement, not proof of execution."""
    try:
        if (any(type(d) is not bytes or len(d) != 32 for d in
                (previous_schema_digest, successor_schema_digest, checkpoint_digest))
                or previous_schema_digest == successor_schema_digest
                or type(checkpoint_generation) is not int
                or not 1 <= checkpoint_generation <= 2**63 - 1
                or type(registry_id) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", registry_id) is None
                or any(type(v) is not tuple or len(v) != 2 for v in
                       (signatures, governance_keys, governance_pins))):
            return False
        for sig, key, pin in zip(signatures, governance_keys, governance_pins):
            if (type(sig) is not bytes or len(sig) != 64
                    or type(key) is not bytes or len(key) != 32
                    or verify_external_integrity_evidence(key, pin, max_bytes=32) is not True):
                return False
        if governance_keys[0] == governance_keys[1] or governance_pins[0] == governance_pins[1]:
            return False
        record = {"schema": "palaco-pp-protocol-migration-v1",
                  "source_protocol": 222, "target_protocol": 225,
                  "registry_id": registry_id, "generation": checkpoint_generation,
                  "checkpoint_sha256": checkpoint_digest.hex(),
                  "source_schema_sha256": previous_schema_digest.hex(),
                  "target_schema_sha256": successor_schema_digest.hex(),
                  "governance_sha256": sorted(p.hex() for p in governance_pins),
                  "threshold": 2}
        message = b"PALACO-PP:PROTOCOL-MIGRATION:v1\x00" + json.dumps(
            record, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
            allow_nan=False).encode("ascii")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        return all(Ed25519PublicKey.from_public_bytes(key).verify(sig, message) is None
                   for sig, key in zip(signatures, governance_keys))
    except Exception:
        return False


def verify_protocol_bound_external_evidence(
    database: str, initial_registry: bytes, initial_digest: bytes,
    registry: bytes, expected_registry_digest: bytes,
    artifact: bytes, manifest: bytes, expected_manifest_digest: bytes,
    signature: bytes, public_key: bytes, *, initial_generation: int,
    expected_generation: int, expected_registry_id: str, governance_pins: tuple,
    expected_revision: str, expected_purpose: str, expected_artifact_id: str,
    expected_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    migration_signatures: tuple, migration_keys: tuple
) -> bool:
    """Require signed migration statement and anchored v225 history snapshot."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_signed_protocol_migration(
                previous_schema_digest, expected_schema_digest, migration_digest,
                migration_signatures, migration_keys, governance_pins,
                checkpoint_generation=migration_generation,
                registry_id=expected_registry_id) is not True:
            return False
        if (type(initial_generation) is not int or type(expected_generation) is not int
                or not initial_generation <= migration_generation <= expected_generation):
            return False
        if verify_external_integrity_evidence(
                registry, expected_registry_digest, max_bytes=65536) is not True:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v225_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_generation,
                                  expected_registry_digest, governance_pins) is not True:
                return False
            if migration_generation == initial_generation:
                if migration_digest != initial_digest:
                    return False
            elif connection.execute(
                    "SELECT successor_digest FROM pp_governance_journal_v219 "
                    "WHERE registry_id=? AND generation=?",
                    (expected_registry_id, migration_generation)).fetchone() != (migration_digest,):
                return False
            return verify_registered_external_evidence(
                artifact, manifest, expected_manifest_digest, signature, public_key,
                registry, expected_registry_digest, expected_generation=expected_generation,
                expected_revision=expected_revision, expected_purpose=expected_purpose,
                expected_artifact_id=expected_artifact_id) is True
        finally:
            connection.close()
    except Exception:
        return False


# v227: atomically retain the signed migration statement alongside its execution.
# A distinct catalog pin covers the receipt table and its immutable-row triggers.
_V227_RECEIPT_SQL = (
    "CREATE TABLE pp_protocol_migration_v227 (registry_id TEXT PRIMARY KEY, "
    "generation INTEGER NOT NULL, checkpoint BLOB NOT NULL, source_schema BLOB NOT NULL, "
    "target_schema BLOB NOT NULL, key_a BLOB NOT NULL, key_b BLOB NOT NULL, "
    "signature_a BLOB NOT NULL, signature_b BLOB NOT NULL)",
    "CREATE TRIGGER pp_v227_receipt_update BEFORE UPDATE ON pp_protocol_migration_v227 "
    "BEGIN SELECT RAISE(ABORT, 'migration receipt immutable'); END",
    "CREATE TRIGGER pp_v227_receipt_delete BEFORE DELETE ON pp_protocol_migration_v227 "
    "BEGIN SELECT RAISE(ABORT, 'migration receipt immutable'); END",
    "CREATE TRIGGER pp_v227_receipt_insert BEFORE INSERT ON pp_protocol_migration_v227 "
    "BEGIN SELECT CASE WHEN pp_v227_migration() IS NOT 1 THEN RAISE(ABORT, 'migration fenced') END; END",
)


def migrate_with_signed_execution_receipt(
    database: str, previous_schema_digest: bytes, successor_schema_digest: bytes,
    signatures: tuple, governance_keys: tuple, *, initial_registry: bytes,
    initial_digest: bytes, initial_generation: int, expected_final_generation: int,
    expected_final_digest: bytes, expected_registry_id: str, governance_pins: tuple
) -> bool:
    """Atomically migrate and store the exact signed statement; never authorize."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_signed_protocol_migration(
                previous_schema_digest, successor_schema_digest, expected_final_digest,
                signatures, governance_keys, governance_pins,
                checkpoint_generation=expected_final_generation,
                registry_id=expected_registry_id) is not True:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v224_schema_locked(connection, previous_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_final_generation,
                                  expected_final_digest, governance_pins) is not True:
                return False
            for sql in _V222_FENCE_SQL:
                connection.execute("DROP TRIGGER " + sql.split()[2])
            for sql in _V225_FENCE_SQL + _V227_RECEIPT_SQL:
                connection.execute(sql)
            if _v225_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True:
                return False
            pairs = sorted(zip(governance_pins, governance_keys, signatures))
            connection.create_function("pp_v227_migration", 0, lambda: 1)
            connection.execute(
                "INSERT INTO pp_protocol_migration_v227 VALUES (?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, expected_final_generation, expected_final_digest,
                 previous_schema_digest, successor_schema_digest, pairs[0][1], pairs[1][1],
                 pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_final_generation,
                                  expected_final_digest, governance_pins) is not True:
                return False
            if _v225_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


def audit_signed_migration_execution_receipt(
    database: str, previous_schema_digest: bytes, successor_schema_digest: bytes, *,
    initial_registry: bytes, initial_digest: bytes, initial_generation: int,
    expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    migration_generation: int, migration_digest: bytes
) -> bool:
    """Read-only receipt, catalog and history reconciliation in one snapshot."""
    try:
        if (type(database) is not str or not database or database == ":memory:"
                or type(initial_generation) is not int
                or type(expected_final_generation) is not int
                or type(migration_generation) is not int
                or not initial_generation <= migration_generation <= expected_final_generation):
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v225_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True:
                return False
            rows = connection.execute(
                "SELECT registry_id,generation,checkpoint,source_schema,target_schema,"
                "key_a,key_b,signature_a,signature_b FROM pp_protocol_migration_v227 LIMIT 2"
                ).fetchall()
            if len(rows) != 1:
                return False
            rid, generation, checkpoint, source, target, ka, kb, sa, sb = rows[0]
            if (rid, generation, checkpoint, source, target) != (
                    expected_registry_id, migration_generation, migration_digest,
                    previous_schema_digest, successor_schema_digest):
                return False
            if verify_signed_protocol_migration(
                    source, target, checkpoint, (sa, sb), (ka, kb),
                    tuple(sorted(governance_pins)), checkpoint_generation=generation,
                    registry_id=rid) is not True:
                return False
            if _v222_audit_locked(connection, rid, initial_registry, initial_digest,
                                  initial_generation, expected_final_generation,
                                  expected_final_digest, governance_pins) is not True:
                return False
            if generation == initial_generation:
                return checkpoint == initial_digest
            return connection.execute(
                "SELECT successor_digest FROM pp_governance_journal_v219 "
                "WHERE registry_id=? AND generation=?", (rid, generation)
                ).fetchone() == (checkpoint,)
        finally:
            connection.close()
    except Exception:
        return False


# v228: require durable migration execution evidence in the same read snapshot.
def _v228_receipt_locked(connection, previous_schema_digest, successor_schema_digest, *,
                         initial_digest, initial_generation, expected_generation,
                         expected_registry_id, governance_pins, migration_generation,
                         migration_digest):
    if (type(initial_generation) is not int or type(expected_generation) is not int
            or type(migration_generation) is not int
            or not initial_generation <= migration_generation <= expected_generation):
        return False
    expected = {sql.split()[2]: sql for sql in _V227_RECEIPT_SQL}
    objects = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE name='pp_protocol_migration_v227' "
        "OR name GLOB 'pp_v227_receipt_*'").fetchall()
    if dict(objects) != expected:
        return False
    rows = connection.execute(
        "SELECT registry_id,generation,checkpoint,source_schema,target_schema,"
        "key_a,key_b,signature_a,signature_b FROM pp_protocol_migration_v227 LIMIT 2"
        ).fetchall()
    if len(rows) != 1:
        return False
    rid, generation, checkpoint, source, target, ka, kb, sa, sb = rows[0]
    if (rid, generation, checkpoint, source, target) != (
            expected_registry_id, migration_generation, migration_digest,
            previous_schema_digest, successor_schema_digest):
        return False
    if verify_signed_protocol_migration(
            source, target, checkpoint, (sa, sb), (ka, kb),
            tuple(sorted(governance_pins)), checkpoint_generation=generation,
            registry_id=rid) is not True:
        return False
    if generation == initial_generation:
        return checkpoint == initial_digest
    return connection.execute(
        "SELECT successor_digest FROM pp_governance_journal_v219 "
        "WHERE registry_id=? AND generation=?", (rid, generation)
        ).fetchone() == (checkpoint,)


def verify_receipt_bound_external_evidence(
    database: str, initial_registry: bytes, initial_digest: bytes,
    registry: bytes, expected_registry_digest: bytes,
    artifact: bytes, manifest: bytes, expected_manifest_digest: bytes,
    signature: bytes, public_key: bytes, *, initial_generation: int,
    expected_generation: int, expected_registry_id: str, governance_pins: tuple,
    expected_revision: str, expected_purpose: str, expected_artifact_id: str,
    expected_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes
) -> bool:
    """Require the stored receipt, schema and history in a single snapshot."""
    try:
        if (type(database) is not str or not database or database == ":memory:"
                or type(expected_registry_id) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", expected_registry_id) is None):
            return False
        if verify_external_integrity_evidence(
                registry, expected_registry_digest, max_bytes=65536) is not True:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v225_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_generation,
                                  expected_registry_digest, governance_pins) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, expected_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=expected_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest) is not True:
                return False
            return verify_registered_external_evidence(
                artifact, manifest, expected_manifest_digest, signature, public_key,
                registry, expected_registry_digest, expected_generation=expected_generation,
                expected_revision=expected_revision, expected_purpose=expected_purpose,
                expected_artifact_id=expected_artifact_id) is True
        finally:
            connection.close()
    except Exception:
        return False


# v229: receipt continuity under the same write reservation.
def advance_receipt_bound_governance_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes
) -> bool:
    """Require migration receipt continuity before and after the atomic write."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v225_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, expected_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=previous_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            receipt_before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            connection.create_function("pp_v225_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v225_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, expected_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=successor_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != receipt_before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v230: preserve the historical migration receipt while rotating the writer epoch.
_V230_FENCE_SQL = tuple(sql.replace("pp_v225_", "pp_v230_") for sql in _V225_FENCE_SQL)


def _v230_schema_locked(connection, expected_schema_digest, registry_id):
    expected = {sql.split()[2]: sql for sql in _V230_FENCE_SQL}
    rows = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' "
        "AND (name GLOB 'pp_v222_*' OR name GLOB 'pp_v225_*' OR name GLOB 'pp_v230_*')"
    ).fetchall()
    return (dict(rows) == expected
            and verify_external_integrity_evidence(
                _v223_storage_schema_manifest(connection), expected_schema_digest,
                max_bytes=65536) is True
            and connection.execute(
                "SELECT registry_id FROM pp_governance_checkpoint_v218 LIMIT 2"
                ).fetchall() == [(registry_id,)]
            and connection.execute(
                "SELECT 1 FROM pp_governance_journal_v219 WHERE registry_id<>? LIMIT 1",
                (registry_id,)).fetchone() is None)


def migrate_receipt_writer_epoch(
    database: str, receipt_schema_digest: bytes, successor_schema_digest: bytes, *,
    previous_schema_digest: bytes, initial_registry: bytes, initial_digest: bytes,
    initial_generation: int, expected_final_generation: int,
    expected_final_digest: bytes, expected_registry_id: str, governance_pins: tuple,
    migration_generation: int, migration_digest: bytes
) -> bool:
    """Rotate compatibility fence atomically without rewriting historical receipts."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v225_schema_locked(connection, receipt_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_final_generation,
                                  expected_final_digest, governance_pins) is not True:
                return False
            def receipt_valid():
                return _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest) is True
            if not receipt_valid():
                return False
            before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            for sql in _V225_FENCE_SQL:
                connection.execute("DROP TRIGGER " + sql.split()[2])
            for sql in _V230_FENCE_SQL:
                connection.execute(sql)
            if _v230_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_final_generation,
                                  expected_final_digest, governance_pins) is not True:
                return False
            if not receipt_valid() or connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


def advance_epoch_bound_governance_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes
) -> bool:
    """Require migration receipt continuity before and after the atomic write."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v230_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=previous_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            receipt_before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            connection.create_function("pp_v230_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v230_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=successor_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != receipt_before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v231: separately signed epoch succession and epoch-aware evidence reader.
def verify_signed_writer_epoch(
    source_digest: bytes, target_digest: bytes, checkpoint_digest: bytes,
    migration_digest: bytes, signatures: tuple, governance_keys: tuple,
    governance_pins: tuple, *, checkpoint_generation: int,
    migration_generation: int, registry_id: str
) -> bool:
    """Verify a statement of succession, not independent proof of execution."""
    try:
        if (any(type(d) is not bytes or len(d) != 32 for d in
                (source_digest, target_digest, checkpoint_digest, migration_digest))
                or source_digest == target_digest
                or type(checkpoint_generation) is not int
                or type(migration_generation) is not int
                or not 1 <= migration_generation <= checkpoint_generation <= 2**63 - 1
                or type(registry_id) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", registry_id) is None
                or any(type(v) is not tuple or len(v) != 2 for v in
                       (signatures, governance_keys, governance_pins))):
            return False
        for sig, key, pin in zip(signatures, governance_keys, governance_pins):
            if (type(sig) is not bytes or len(sig) != 64
                    or type(key) is not bytes or len(key) != 32
                    or verify_external_integrity_evidence(key, pin, max_bytes=32) is not True):
                return False
        if governance_keys[0] == governance_keys[1] or governance_pins[0] == governance_pins[1]:
            return False
        record = {"schema": "palaco-pp-writer-epoch-v1",
                  "source_epoch": 225, "target_epoch": 230,
                  "registry_id": registry_id,
                  "generation": checkpoint_generation,
                  "checkpoint_sha256": checkpoint_digest.hex(),
                  "migration_generation": migration_generation,
                  "migration_sha256": migration_digest.hex(),
                  "source_schema_sha256": source_digest.hex(),
                  "target_schema_sha256": target_digest.hex(),
                  "governance_sha256": sorted(p.hex() for p in governance_pins),
                  "threshold": 2}
        message = b"PALACO-PP:WRITER-EPOCH:v1\x00" + json.dumps(
            record, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
            allow_nan=False).encode("ascii")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        return all(Ed25519PublicKey.from_public_bytes(key).verify(sig, message) is None
                   for sig, key in zip(signatures, governance_keys))
    except Exception:
        return False


def verify_epoch_bound_external_evidence(
    database: str, initial_registry: bytes, initial_digest: bytes,
    registry: bytes, expected_registry_digest: bytes,
    artifact: bytes, manifest: bytes, expected_manifest_digest: bytes,
    signature: bytes, public_key: bytes, *, initial_generation: int,
    expected_generation: int, expected_registry_id: str, governance_pins: tuple,
    expected_revision: str, expected_purpose: str, expected_artifact_id: str,
    expected_schema_digest: bytes, receipt_schema_digest: bytes,
    previous_schema_digest: bytes, migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes, epoch_signatures: tuple, epoch_keys: tuple
) -> bool:
    """Check receipt, epoch succession, schema and history in one read snapshot."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_signed_writer_epoch(
                receipt_schema_digest, expected_schema_digest, epoch_digest,
                migration_digest, epoch_signatures, epoch_keys, governance_pins,
                checkpoint_generation=epoch_generation, migration_generation=migration_generation,
                registry_id=expected_registry_id) is not True:
            return False
        if (type(initial_generation) is not int or type(expected_generation) is not int
                or not initial_generation <= migration_generation <= epoch_generation <= expected_generation):
            return False
        if verify_external_integrity_evidence(
                registry, expected_registry_digest, max_bytes=65536) is not True:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v230_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_generation,
                                  expected_registry_digest, governance_pins) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=expected_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest) is not True:
                return False
            if epoch_generation == initial_generation:
                if epoch_digest != initial_digest:
                    return False
            elif connection.execute(
                    "SELECT successor_digest FROM pp_governance_journal_v219 "
                    "WHERE registry_id=? AND generation=?",
                    (expected_registry_id, epoch_generation)).fetchone() != (epoch_digest,):
                return False
            return verify_registered_external_evidence(
                artifact, manifest, expected_manifest_digest, signature, public_key,
                registry, expected_registry_digest, expected_generation=expected_generation,
                expected_revision=expected_revision, expected_purpose=expected_purpose,
                expected_artifact_id=expected_artifact_id) is True
        finally:
            connection.close()
    except Exception:
        return False


# v232: durable signed epoch receipt; its catalog is independently pinned.
_V232_RECEIPT_SQL = (
    "CREATE TABLE pp_epoch_receipt_v232 (registry_id TEXT PRIMARY KEY, "
    "generation INTEGER NOT NULL, checkpoint BLOB NOT NULL, "
    "migration_generation INTEGER NOT NULL, migration_digest BLOB NOT NULL, "
    "source_schema BLOB NOT NULL, target_schema BLOB NOT NULL, "
    "key_a BLOB NOT NULL, key_b BLOB NOT NULL, signature_a BLOB NOT NULL, signature_b BLOB NOT NULL)",
    "CREATE TRIGGER pp_v232_epoch_update BEFORE UPDATE ON pp_epoch_receipt_v232 "
    "BEGIN SELECT RAISE(ABORT, 'epoch receipt immutable'); END",
    "CREATE TRIGGER pp_v232_epoch_delete BEFORE DELETE ON pp_epoch_receipt_v232 "
    "BEGIN SELECT RAISE(ABORT, 'epoch receipt immutable'); END",
    "CREATE TRIGGER pp_v232_epoch_insert BEFORE INSERT ON pp_epoch_receipt_v232 "
    "BEGIN SELECT CASE WHEN pp_v232_epoch() IS NOT 1 THEN RAISE(ABORT, 'epoch fenced') END; END",
)


def _v232_epoch_receipt_locked(connection, source_digest, target_digest, *,
                               initial_generation, initial_digest, final_generation,
                               registry_id, governance_pins, migration_generation,
                               migration_digest, epoch_generation, epoch_digest):
    if (any(type(g) is not int for g in
            (initial_generation, migration_generation, epoch_generation, final_generation))
            or not initial_generation <= migration_generation <= epoch_generation <= final_generation):
        return False
    expected = {sql.split()[2]: sql for sql in _V232_RECEIPT_SQL}
    objects = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE name='pp_epoch_receipt_v232' "
        "OR name GLOB 'pp_v232_epoch_*'").fetchall()
    if dict(objects) != expected:
        return False
    rows = connection.execute("SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall()
    if len(rows) != 1:
        return False
    rid, gen, digest, mg, md, source, target, ka, kb, sa, sb = rows[0]
    if (rid, gen, digest, mg, md, source, target) != (
            registry_id, epoch_generation, epoch_digest, migration_generation,
            migration_digest, source_digest, target_digest):
        return False
    if verify_signed_writer_epoch(
            source, target, digest, md, (sa, sb), (ka, kb),
            tuple(sorted(governance_pins)), checkpoint_generation=gen,
            migration_generation=mg, registry_id=rid) is not True:
        return False
    if gen == initial_generation:
        return digest == initial_digest
    return connection.execute(
        "SELECT successor_digest FROM pp_governance_journal_v219 "
        "WHERE registry_id=? AND generation=?", (rid, gen)).fetchone() == (digest,)


def audit_dual_migration_lineage(
    database: str, previous_schema_digest: bytes, receipt_schema_digest: bytes,
    expected_schema_digest: bytes, *, initial_registry: bytes, initial_digest: bytes,
    initial_generation: int, expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple, migration_generation: int,
    migration_digest: bytes, epoch_generation: int, epoch_digest: bytes
) -> bool:
    """Verify both durable receipts, schema and history in one read snapshot."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v230_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_final_generation,
                                  expected_final_digest, governance_pins) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest) is not True:
                return False
            return _v232_epoch_receipt_locked(
                connection, receipt_schema_digest, expected_schema_digest,
                initial_generation=initial_generation, initial_digest=initial_digest,
                final_generation=expected_final_generation, registry_id=expected_registry_id,
                governance_pins=governance_pins, migration_generation=migration_generation,
                migration_digest=migration_digest, epoch_generation=epoch_generation,
                epoch_digest=epoch_digest) is True
        finally:
            connection.close()
    except Exception:
        return False


def migrate_with_signed_epoch_receipt(
    database: str, receipt_schema_digest: bytes, successor_schema_digest: bytes, *,
    previous_schema_digest: bytes, initial_registry: bytes, initial_digest: bytes,
    initial_generation: int, expected_final_generation: int,
    expected_final_digest: bytes, expected_registry_id: str, governance_pins: tuple,
    migration_generation: int, migration_digest: bytes,
    epoch_signatures: tuple, epoch_keys: tuple
) -> bool:
    """Rotate fence and persist the signed epoch statement atomically."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_signed_writer_epoch(
                receipt_schema_digest, successor_schema_digest, expected_final_digest,
                migration_digest, epoch_signatures, epoch_keys, governance_pins,
                checkpoint_generation=expected_final_generation,
                migration_generation=migration_generation, registry_id=expected_registry_id) is not True:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v225_schema_locked(connection, receipt_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_final_generation,
                                  expected_final_digest, governance_pins) is not True:
                return False
            def receipt_valid():
                return _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest) is True
            if not receipt_valid():
                return False
            before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            for sql in _V225_FENCE_SQL:
                connection.execute("DROP TRIGGER " + sql.split()[2])
            for sql in _V230_FENCE_SQL + _V232_RECEIPT_SQL:
                connection.execute(sql)
            if _v230_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_final_generation,
                                  expected_final_digest, governance_pins) is not True:
                return False
            if not receipt_valid() or connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != before:
                return False
            pairs = sorted(zip(governance_pins, epoch_keys, epoch_signatures))
            connection.create_function("pp_v232_epoch", 0, lambda: 1)
            connection.execute(
                "INSERT INTO pp_epoch_receipt_v232 VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, expected_final_generation, expected_final_digest,
                 migration_generation, migration_digest, receipt_schema_digest,
                 successor_schema_digest, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, successor_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_final_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=expected_final_generation,
                    epoch_digest=expected_final_digest) is not True:
                return False
            if _v230_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True:
                return False
            if not receipt_valid() or connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v233: mandatory dual lineage gates.
def verify_dual_lineage_external_evidence(
    database: str, initial_registry: bytes, initial_digest: bytes,
    registry: bytes, expected_registry_digest: bytes,
    artifact: bytes, manifest: bytes, expected_manifest_digest: bytes,
    signature: bytes, public_key: bytes, *, initial_generation: int,
    expected_generation: int, expected_registry_id: str, governance_pins: tuple,
    expected_revision: str, expected_purpose: str, expected_artifact_id: str,
    expected_schema_digest: bytes, receipt_schema_digest: bytes,
    previous_schema_digest: bytes, migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes
) -> bool:
    """Require both durable signed receipts in one read snapshot."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if (type(initial_generation) is not int or type(expected_generation) is not int
                or not initial_generation <= migration_generation <= epoch_generation <= expected_generation):
            return False
        if verify_external_integrity_evidence(
                registry, expected_registry_digest, max_bytes=65536) is not True:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v230_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_generation,
                                  expected_registry_digest, governance_pins) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=expected_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, expected_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest) is not True:
                return False
            return verify_registered_external_evidence(
                artifact, manifest, expected_manifest_digest, signature, public_key,
                registry, expected_registry_digest, expected_generation=expected_generation,
                expected_revision=expected_revision, expected_purpose=expected_purpose,
                expected_artifact_id=expected_artifact_id) is True
        finally:
            connection.close()
    except Exception:
        return False


def advance_dual_lineage_governance_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes
) -> bool:
    """Require both durable receipts before and after the atomic write."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v230_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=previous_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, expected_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            epoch_before = connection.execute(
                "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall()
            receipt_before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            connection.create_function("pp_v230_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v230_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=successor_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != receipt_before:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, expected_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall() != epoch_before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v234: rotate the writer fence without changing either historical receipt.
_V234_FENCE_SQL = tuple(sql.replace("pp_v230_", "pp_v234_") for sql in _V230_FENCE_SQL)


def _v234_schema_locked(connection, expected_schema_digest, registry_id):
    expected = {sql.split()[2]: sql for sql in _V234_FENCE_SQL}
    rows = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' "
        "AND (name GLOB 'pp_v222_*' OR name GLOB 'pp_v225_*' "
        "OR name GLOB 'pp_v230_*' OR name GLOB 'pp_v234_*')").fetchall()
    return (dict(rows) == expected
            and verify_external_integrity_evidence(
                _v223_storage_schema_manifest(connection), expected_schema_digest,
                max_bytes=65536) is True
            and connection.execute(
                "SELECT registry_id FROM pp_governance_checkpoint_v218 LIMIT 2"
                ).fetchall() == [(registry_id,)]
            and connection.execute(
                "SELECT 1 FROM pp_governance_journal_v219 WHERE registry_id<>? LIMIT 1",
                (registry_id,)).fetchone() is None)


def migrate_dual_lineage_writer_fence(
    database: str, epoch_schema_digest: bytes, successor_schema_digest: bytes, *,
    previous_schema_digest: bytes, receipt_schema_digest: bytes,
    initial_registry: bytes, initial_digest: bytes, initial_generation: int,
    expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes
) -> bool:
    """Explicit compatibility migration with exact dual receipt preservation."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")

            def history_valid():
                return (
                    _v222_audit_locked(
                        connection, expected_registry_id, initial_registry, initial_digest,
                        initial_generation, expected_final_generation, expected_final_digest,
                        governance_pins) is True
                    and _v228_receipt_locked(
                        connection, previous_schema_digest, receipt_schema_digest,
                        initial_digest=initial_digest, initial_generation=initial_generation,
                        expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest) is True
                    and _v232_epoch_receipt_locked(
                        connection, receipt_schema_digest, epoch_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest) is True)

            def receipts():
                return (connection.execute("SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall())

            if _v230_schema_locked(connection, epoch_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True:
                return False
            before = receipts()
            for sql in _V230_FENCE_SQL:
                connection.execute("DROP TRIGGER " + sql.split()[2])
            for sql in _V234_FENCE_SQL:
                connection.execute(sql)
            if _v234_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True or receipts() != before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


def advance_dual_lineage_fenced_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes
) -> bool:
    """Require both durable receipts before and after the atomic write."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v234_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=previous_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            epoch_before = connection.execute(
                "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall()
            receipt_before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            connection.create_function("pp_v234_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v234_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=successor_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != receipt_before:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall() != epoch_before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v235: authenticate succession of the dual-lineage writer fence.
def verify_signed_dual_lineage_fence(
    source_digest: bytes, target_digest: bytes, checkpoint_digest: bytes,
    migration_digest: bytes, epoch_digest: bytes, signatures: tuple,
    governance_keys: tuple, governance_pins: tuple, *, fence_generation: int,
    migration_generation: int, epoch_generation: int, registry_id: str
) -> bool:
    """Verify a signed succession statement, not an execution receipt."""
    try:
        if (any(type(d) is not bytes or len(d) != 32 for d in
                (source_digest, target_digest, checkpoint_digest, migration_digest, epoch_digest))
                or source_digest == target_digest
                or any(type(g) is not int for g in
                       (migration_generation, epoch_generation, fence_generation))
                or not 1 <= migration_generation <= epoch_generation <= fence_generation <= 2**63 - 1
                or type(registry_id) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", registry_id) is None
                or any(type(v) is not tuple or len(v) != 2 for v in
                       (signatures, governance_keys, governance_pins))):
            return False
        for sig, key, pin in zip(signatures, governance_keys, governance_pins):
            if (type(sig) is not bytes or len(sig) != 64
                    or type(key) is not bytes or len(key) != 32
                    or verify_external_integrity_evidence(key, pin, max_bytes=32) is not True):
                return False
        if governance_keys[0] == governance_keys[1] or governance_pins[0] == governance_pins[1]:
            return False
        record = {"schema": "palaco-pp-dual-lineage-fence-v1",
                  "source_fence": 230, "target_fence": 234, "registry_id": registry_id,
                  "generation": fence_generation, "checkpoint_sha256": checkpoint_digest.hex(),
                  "migration_generation": migration_generation, "migration_sha256": migration_digest.hex(),
                  "epoch_generation": epoch_generation, "epoch_sha256": epoch_digest.hex(),
                  "source_schema_sha256": source_digest.hex(), "target_schema_sha256": target_digest.hex(),
                  "governance_sha256": sorted(p.hex() for p in governance_pins), "threshold": 2}
        message = b"PALACO-PP:DUAL-LINEAGE-FENCE:v1\x00" + json.dumps(
            record, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
            allow_nan=False).encode("ascii")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        return all(Ed25519PublicKey.from_public_bytes(key).verify(sig, message) is None
                   for sig, key in zip(signatures, governance_keys))
    except Exception:
        return False


def verify_fence_succession_external_evidence(
    database: str, initial_registry: bytes, initial_digest: bytes,
    registry: bytes, expected_registry_digest: bytes,
    artifact: bytes, manifest: bytes, expected_manifest_digest: bytes,
    signature: bytes, public_key: bytes, *, initial_generation: int,
    expected_generation: int, expected_registry_id: str, governance_pins: tuple,
    expected_revision: str, expected_purpose: str, expected_artifact_id: str,
    expected_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes,
    previous_schema_digest: bytes, migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes, fence_signatures: tuple, fence_keys: tuple
) -> bool:
    """Verify signed fence succession and both durable receipts in one snapshot."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if (type(initial_generation) is not int or type(expected_generation) is not int
                or not initial_generation <= migration_generation <= epoch_generation <= expected_generation):
            return False
        if verify_external_integrity_evidence(
                registry, expected_registry_digest, max_bytes=65536) is not True:
            return False
        if verify_signed_dual_lineage_fence(
                epoch_schema_digest, expected_schema_digest, fence_digest,
                migration_digest, epoch_digest, fence_signatures, fence_keys,
                governance_pins, fence_generation=fence_generation,
                migration_generation=migration_generation, epoch_generation=epoch_generation,
                registry_id=expected_registry_id) is not True:
            return False
        if not initial_generation <= migration_generation <= epoch_generation <= fence_generation <= expected_generation:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v234_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_generation,
                                  expected_registry_digest, governance_pins) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=expected_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest) is not True:
                return False
            if fence_generation == initial_generation:
                if fence_digest != initial_digest:
                    return False
            elif connection.execute(
                    "SELECT successor_digest FROM pp_governance_journal_v219 "
                    "WHERE registry_id=? AND generation=?",
                    (expected_registry_id, fence_generation)).fetchone() != (fence_digest,):
                return False
            return verify_registered_external_evidence(
                artifact, manifest, expected_manifest_digest, signature, public_key,
                registry, expected_registry_digest, expected_generation=expected_generation,
                expected_revision=expected_revision, expected_purpose=expected_purpose,
                expected_artifact_id=expected_artifact_id) is True
        finally:
            connection.close()
    except Exception:
        return False


# v236: durable third signed migration receipt.
_V236_RECEIPT_SQL = (
    "CREATE TABLE pp_fence_receipt_v236 (registry_id TEXT PRIMARY KEY, "
    "generation INTEGER NOT NULL, checkpoint BLOB NOT NULL, "
    "migration_generation INTEGER NOT NULL, migration_digest BLOB NOT NULL, "
    "epoch_generation INTEGER NOT NULL, epoch_digest BLOB NOT NULL, "
    "source_schema BLOB NOT NULL, target_schema BLOB NOT NULL, "
    "key_a BLOB NOT NULL, key_b BLOB NOT NULL, signature_a BLOB NOT NULL, signature_b BLOB NOT NULL)",
    "CREATE TRIGGER pp_v236_fence_update BEFORE UPDATE ON pp_fence_receipt_v236 "
    "BEGIN SELECT RAISE(ABORT, 'fence receipt immutable'); END",
    "CREATE TRIGGER pp_v236_fence_delete BEFORE DELETE ON pp_fence_receipt_v236 "
    "BEGIN SELECT RAISE(ABORT, 'fence receipt immutable'); END",
    "CREATE TRIGGER pp_v236_fence_insert BEFORE INSERT ON pp_fence_receipt_v236 "
    "BEGIN SELECT CASE WHEN pp_v236_fence() IS NOT 1 THEN RAISE(ABORT, 'fence receipt fenced') END; END",
)


def _v236_fence_receipt_locked(connection, source_digest, target_digest, *,
                               initial_generation, initial_digest, final_generation,
                               registry_id, governance_pins, migration_generation,
                               migration_digest, epoch_generation, epoch_digest,
                               fence_generation, fence_digest):
    if (any(type(g) is not int for g in
            (initial_generation, migration_generation, epoch_generation, fence_generation, final_generation))
            or not initial_generation <= migration_generation <= epoch_generation <= fence_generation <= final_generation):
        return False
    expected = {sql.split()[2]: sql for sql in _V236_RECEIPT_SQL}
    objects = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE name='pp_fence_receipt_v236' "
        "OR name GLOB 'pp_v236_fence_*'").fetchall()
    if dict(objects) != expected:
        return False
    rows = connection.execute("SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall()
    if len(rows) != 1:
        return False
    rid, gen, digest, mg, md, eg, ed, source, target, ka, kb, sa, sb = rows[0]
    if (rid, gen, digest, mg, md, eg, ed, source, target) != (
            registry_id, fence_generation, fence_digest, migration_generation,
            migration_digest, epoch_generation, epoch_digest, source_digest, target_digest):
        return False
    if verify_signed_dual_lineage_fence(
            source, target, digest, md, ed, (sa, sb), (ka, kb),
            tuple(sorted(governance_pins)), fence_generation=gen,
            migration_generation=mg, epoch_generation=eg, registry_id=rid) is not True:
        return False
    if gen == initial_generation:
        return digest == initial_digest
    return connection.execute(
        "SELECT successor_digest FROM pp_governance_journal_v219 "
        "WHERE registry_id=? AND generation=?", (rid, gen)).fetchone() == (digest,)


def audit_triple_migration_lineage(
    database: str, previous_schema_digest: bytes, receipt_schema_digest: bytes,
    epoch_schema_digest: bytes, expected_schema_digest: bytes, *,
    initial_registry: bytes, initial_digest: bytes, initial_generation: int,
    expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple, migration_generation: int,
    migration_digest: bytes, epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes
) -> bool:
    """Verify all three durable receipts in one read-only historical snapshot."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v234_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_final_generation,
                                  expected_final_digest, governance_pins) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_final_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest) is not True:
                return False
            return _v236_fence_receipt_locked(
                connection, epoch_schema_digest, expected_schema_digest,
                initial_generation=initial_generation, initial_digest=initial_digest,
                final_generation=expected_final_generation, registry_id=expected_registry_id,
                governance_pins=governance_pins, migration_generation=migration_generation,
                migration_digest=migration_digest, epoch_generation=epoch_generation,
                epoch_digest=epoch_digest, fence_generation=fence_generation,
                fence_digest=fence_digest) is True
        finally:
            connection.close()
    except Exception:
        return False


def migrate_with_signed_fence_receipt(
    database: str, epoch_schema_digest: bytes, successor_schema_digest: bytes, *,
    previous_schema_digest: bytes, receipt_schema_digest: bytes,
    initial_registry: bytes, initial_digest: bytes, initial_generation: int,
    expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_signatures: tuple, fence_keys: tuple
) -> bool:
    """Atomically rotate fence and store the signed third receipt."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_signed_dual_lineage_fence(
                epoch_schema_digest, successor_schema_digest, expected_final_digest,
                migration_digest, epoch_digest, fence_signatures, fence_keys, governance_pins,
                fence_generation=expected_final_generation, migration_generation=migration_generation,
                epoch_generation=epoch_generation, registry_id=expected_registry_id) is not True:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")

            def history_valid():
                return (
                    _v222_audit_locked(
                        connection, expected_registry_id, initial_registry, initial_digest,
                        initial_generation, expected_final_generation, expected_final_digest,
                        governance_pins) is True
                    and _v228_receipt_locked(
                        connection, previous_schema_digest, receipt_schema_digest,
                        initial_digest=initial_digest, initial_generation=initial_generation,
                        expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest) is True
                    and _v232_epoch_receipt_locked(
                        connection, receipt_schema_digest, epoch_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest) is True)

            def receipts():
                return (connection.execute("SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall())

            if _v230_schema_locked(connection, epoch_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True:
                return False
            before = receipts()
            for sql in _V230_FENCE_SQL:
                connection.execute("DROP TRIGGER " + sql.split()[2])
            for sql in _V234_FENCE_SQL + _V236_RECEIPT_SQL:
                connection.execute(sql)
            if _v234_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True or receipts() != before:
                return False
            pairs = sorted(zip(governance_pins, fence_keys, fence_signatures))
            connection.create_function("pp_v236_fence", 0, lambda: 1)
            connection.execute(
                "INSERT INTO pp_fence_receipt_v236 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, expected_final_generation, expected_final_digest,
                 migration_generation, migration_digest, epoch_generation, epoch_digest,
                 epoch_schema_digest, successor_schema_digest,
                 pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, successor_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_final_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=expected_final_generation,
                    fence_digest=expected_final_digest) is not True:
                return False
            if (_v234_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True
                    or history_valid() is not True or receipts() != before):
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v237: mandatory triple lineage reader and writer.
def verify_triple_lineage_external_evidence(
    database: str, initial_registry: bytes, initial_digest: bytes,
    registry: bytes, expected_registry_digest: bytes,
    artifact: bytes, manifest: bytes, expected_manifest_digest: bytes,
    signature: bytes, public_key: bytes, *, initial_generation: int,
    expected_generation: int, expected_registry_id: str, governance_pins: tuple,
    expected_revision: str, expected_purpose: str, expected_artifact_id: str,
    expected_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes,
    previous_schema_digest: bytes, migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes
) -> bool:
    """Require all three durable signed receipts in one read snapshot."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if (type(initial_generation) is not int or type(expected_generation) is not int
                or not initial_generation <= migration_generation <= epoch_generation <= expected_generation):
            return False
        if verify_external_integrity_evidence(
                registry, expected_registry_digest, max_bytes=65536) is not True:
            return False
        if not initial_generation <= migration_generation <= epoch_generation <= fence_generation <= expected_generation:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v234_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_generation,
                                  expected_registry_digest, governance_pins) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=expected_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, expected_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            return verify_registered_external_evidence(
                artifact, manifest, expected_manifest_digest, signature, public_key,
                registry, expected_registry_digest, expected_generation=expected_generation,
                expected_revision=expected_revision, expected_purpose=expected_purpose,
                expected_artifact_id=expected_artifact_id) is True
        finally:
            connection.close()
    except Exception:
        return False


def advance_triple_lineage_governance_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes
) -> bool:
    """Require all three durable receipts before and after the atomic write."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v234_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=previous_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, expected_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            fence_before = connection.execute(
                "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall()
            epoch_before = connection.execute(
                "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall()
            receipt_before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            connection.create_function("pp_v234_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v234_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=successor_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != receipt_before:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall() != epoch_before:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, expected_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall() != fence_before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v238: rotate triple-lineage writer capability.
_V238_FENCE_SQL = tuple(sql.replace("pp_v234_", "pp_v238_") for sql in _V234_FENCE_SQL)


def _v238_schema_locked(connection, expected_schema_digest, registry_id):
    expected = {sql.split()[2]: sql for sql in _V238_FENCE_SQL}
    rows = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' "
        "AND (name GLOB 'pp_v222_*' OR name GLOB 'pp_v225_*' "
        "OR name GLOB 'pp_v230_*' OR name GLOB 'pp_v234_*' OR name GLOB 'pp_v238_*')").fetchall()
    return (dict(rows) == expected
            and verify_external_integrity_evidence(
                _v223_storage_schema_manifest(connection), expected_schema_digest,
                max_bytes=65536) is True
            and connection.execute(
                "SELECT registry_id FROM pp_governance_checkpoint_v218 LIMIT 2"
                ).fetchall() == [(registry_id,)]
            and connection.execute(
                "SELECT 1 FROM pp_governance_journal_v219 WHERE registry_id<>? LIMIT 1",
                (registry_id,)).fetchone() is None)


def migrate_triple_lineage_writer_fence(
    database: str, fence_schema_digest: bytes, successor_schema_digest: bytes, *,
    previous_schema_digest: bytes, receipt_schema_digest: bytes, epoch_schema_digest: bytes,
    initial_registry: bytes, initial_digest: bytes, initial_generation: int,
    expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes
) -> bool:
    """Explicit compatibility migration with exact triple receipt preservation."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")

            def history_valid():
                return (
                    _v222_audit_locked(
                        connection, expected_registry_id, initial_registry, initial_digest,
                        initial_generation, expected_final_generation, expected_final_digest,
                        governance_pins) is True
                    and _v228_receipt_locked(
                        connection, previous_schema_digest, receipt_schema_digest,
                        initial_digest=initial_digest, initial_generation=initial_generation,
                        expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest) is True
                    and _v232_epoch_receipt_locked(
                        connection, receipt_schema_digest, epoch_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest) is True
                    and _v236_fence_receipt_locked(
                        connection, epoch_schema_digest, fence_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest) is True)

            def receipts():
                return (connection.execute("SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall())

            if _v234_schema_locked(connection, fence_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True:
                return False
            before = receipts()
            for sql in _V234_FENCE_SQL:
                connection.execute("DROP TRIGGER " + sql.split()[2])
            for sql in _V238_FENCE_SQL:
                connection.execute(sql)
            if _v238_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True or receipts() != before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


def advance_triple_lineage_fenced_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes
) -> bool:
    """Require all three durable receipts before and after the atomic write."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v238_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=previous_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            fence_before = connection.execute(
                "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall()
            epoch_before = connection.execute(
                "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall()
            receipt_before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            connection.create_function("pp_v238_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v238_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=successor_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != receipt_before:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall() != epoch_before:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall() != fence_before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v239: signed succession of the triple-lineage fence.
def verify_signed_triple_lineage_fence(
    source_digest: bytes, target_digest: bytes, checkpoint_digest: bytes,
    migration_digest: bytes, epoch_digest: bytes, fence_digest: bytes,
    signatures: tuple, governance_keys: tuple, governance_pins: tuple, *,
    succession_generation: int, migration_generation: int, epoch_generation: int,
    fence_generation: int, registry_id: str
) -> bool:
    """Verify a signed protocol succession statement, not execution evidence."""
    try:
        if (any(type(d) is not bytes or len(d) != 32 for d in
                (source_digest, target_digest, checkpoint_digest,
                 migration_digest, epoch_digest, fence_digest))
                or source_digest == target_digest
                or any(type(g) is not int for g in
                       (migration_generation, epoch_generation, fence_generation, succession_generation))
                or not 1 <= migration_generation <= epoch_generation <= fence_generation <= succession_generation <= 2**63 - 1
                or type(registry_id) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", registry_id) is None
                or any(type(v) is not tuple or len(v) != 2 for v in
                       (signatures, governance_keys, governance_pins))):
            return False
        for sig, key, pin in zip(signatures, governance_keys, governance_pins):
            if (type(sig) is not bytes or len(sig) != 64
                    or type(key) is not bytes or len(key) != 32
                    or verify_external_integrity_evidence(key, pin, max_bytes=32) is not True):
                return False
        if governance_keys[0] == governance_keys[1] or governance_pins[0] == governance_pins[1]:
            return False
        record = {"schema": "palaco-pp-triple-lineage-fence-v1",
                  "source_fence": 234, "target_fence": 238, "registry_id": registry_id,
                  "generation": succession_generation, "checkpoint_sha256": checkpoint_digest.hex(),
                  "migration_generation": migration_generation, "migration_sha256": migration_digest.hex(),
                  "epoch_generation": epoch_generation, "epoch_sha256": epoch_digest.hex(),
                  "fence_generation": fence_generation, "fence_sha256": fence_digest.hex(),
                  "source_schema_sha256": source_digest.hex(), "target_schema_sha256": target_digest.hex(),
                  "governance_sha256": sorted(p.hex() for p in governance_pins), "threshold": 2}
        message = b"PALACO-PP:TRIPLE-LINEAGE-FENCE:v1\x00" + json.dumps(
            record, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
            allow_nan=False).encode("ascii")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        return all(Ed25519PublicKey.from_public_bytes(key).verify(sig, message) is None
                   for sig, key in zip(signatures, governance_keys))
    except Exception:
        return False


def verify_triple_fence_succession_external_evidence(
    database: str, initial_registry: bytes, initial_digest: bytes,
    registry: bytes, expected_registry_digest: bytes,
    artifact: bytes, manifest: bytes, expected_manifest_digest: bytes,
    signature: bytes, public_key: bytes, *, initial_generation: int,
    expected_generation: int, expected_registry_id: str, governance_pins: tuple,
    expected_revision: str, expected_purpose: str, expected_artifact_id: str,
    expected_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes,
    previous_schema_digest: bytes, migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    succession_signatures: tuple, succession_keys: tuple
) -> bool:
    """Require all three durable signed receipts in one read snapshot."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if (type(initial_generation) is not int or type(expected_generation) is not int
                or not initial_generation <= migration_generation <= epoch_generation <= expected_generation):
            return False
        if verify_external_integrity_evidence(
                registry, expected_registry_digest, max_bytes=65536) is not True:
            return False
        if not initial_generation <= migration_generation <= epoch_generation <= fence_generation <= expected_generation:
            return False
        if verify_signed_triple_lineage_fence(
                fence_schema_digest, expected_schema_digest, succession_digest,
                migration_digest, epoch_digest, fence_digest,
                succession_signatures, succession_keys, governance_pins,
                succession_generation=succession_generation,
                migration_generation=migration_generation, epoch_generation=epoch_generation,
                fence_generation=fence_generation, registry_id=expected_registry_id) is not True:
            return False
        if not initial_generation <= migration_generation <= epoch_generation <= fence_generation <= succession_generation <= expected_generation:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v238_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_generation,
                                  expected_registry_digest, governance_pins) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=expected_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if succession_generation == initial_generation:
                if succession_digest != initial_digest:
                    return False
            elif connection.execute(
                    "SELECT successor_digest FROM pp_governance_journal_v219 "
                    "WHERE registry_id=? AND generation=?",
                    (expected_registry_id, succession_generation)).fetchone() != (succession_digest,):
                return False
            return verify_registered_external_evidence(
                artifact, manifest, expected_manifest_digest, signature, public_key,
                registry, expected_registry_digest, expected_generation=expected_generation,
                expected_revision=expected_revision, expected_purpose=expected_purpose,
                expected_artifact_id=expected_artifact_id) is True
        finally:
            connection.close()
    except Exception:
        return False


# v240: durable fourth signed migration receipt.
_V240_RECEIPT_SQL = (
    "CREATE TABLE pp_succession_receipt_v240 (registry_id TEXT PRIMARY KEY, "
    "generation INTEGER NOT NULL, checkpoint BLOB NOT NULL, "
    "migration_generation INTEGER NOT NULL, migration_digest BLOB NOT NULL, "
    "epoch_generation INTEGER NOT NULL, epoch_digest BLOB NOT NULL, "
    "fence_generation INTEGER NOT NULL, fence_digest BLOB NOT NULL, "
    "source_schema BLOB NOT NULL, target_schema BLOB NOT NULL, "
    "key_a BLOB NOT NULL, key_b BLOB NOT NULL, signature_a BLOB NOT NULL, signature_b BLOB NOT NULL)",
    "CREATE TRIGGER pp_v240_succession_update BEFORE UPDATE ON pp_succession_receipt_v240 "
    "BEGIN SELECT RAISE(ABORT, 'succession receipt immutable'); END",
    "CREATE TRIGGER pp_v240_succession_delete BEFORE DELETE ON pp_succession_receipt_v240 "
    "BEGIN SELECT RAISE(ABORT, 'succession receipt immutable'); END",
    "CREATE TRIGGER pp_v240_succession_insert BEFORE INSERT ON pp_succession_receipt_v240 "
    "BEGIN SELECT CASE WHEN pp_v240_succession() IS NOT 1 THEN RAISE(ABORT, 'succession receipt fenced') END; END",
)


def _v240_succession_receipt_locked(connection, source_digest, target_digest, *,
                                    initial_generation, initial_digest, final_generation,
                                    registry_id, governance_pins, migration_generation,
                                    migration_digest, epoch_generation, epoch_digest,
                                    fence_generation, fence_digest, succession_generation,
                                    succession_digest):
    if (any(type(g) is not int for g in
            (initial_generation, migration_generation, epoch_generation, fence_generation,
             succession_generation, final_generation))
            or not initial_generation <= migration_generation <= epoch_generation <= fence_generation <= succession_generation <= final_generation):
        return False
    expected = {sql.split()[2]: sql for sql in _V240_RECEIPT_SQL}
    objects = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE name='pp_succession_receipt_v240' "
        "OR name GLOB 'pp_v240_succession_*'").fetchall()
    if dict(objects) != expected:
        return False
    rows = connection.execute("SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall()
    if len(rows) != 1:
        return False
    rid, gen, digest, mg, md, eg, ed, fg, fd, source, target, ka, kb, sa, sb = rows[0]
    if (rid, gen, digest, mg, md, eg, ed, fg, fd, source, target) != (
            registry_id, succession_generation, succession_digest, migration_generation,
            migration_digest, epoch_generation, epoch_digest, fence_generation, fence_digest,
            source_digest, target_digest):
        return False
    if verify_signed_triple_lineage_fence(
            source, target, digest, md, ed, fd, (sa, sb), (ka, kb),
            tuple(sorted(governance_pins)), succession_generation=gen,
            migration_generation=mg, epoch_generation=eg, fence_generation=fg,
            registry_id=rid) is not True:
        return False
    if gen == initial_generation:
        return digest == initial_digest
    return connection.execute(
        "SELECT successor_digest FROM pp_governance_journal_v219 "
        "WHERE registry_id=? AND generation=?", (rid, gen)).fetchone() == (digest,)


def audit_quadruple_migration_lineage(
    database: str, previous_schema_digest: bytes, receipt_schema_digest: bytes,
    epoch_schema_digest: bytes, fence_schema_digest: bytes, expected_schema_digest: bytes, *,
    initial_registry: bytes, initial_digest: bytes, initial_generation: int,
    expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple, migration_generation: int,
    migration_digest: bytes, epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes
) -> bool:
    """Verify all four durable receipts in one read-only historical snapshot."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v238_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_final_generation,
                                  expected_final_digest, governance_pins) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_final_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                connection, epoch_schema_digest, fence_schema_digest,
                initial_generation=initial_generation, initial_digest=initial_digest,
                final_generation=expected_final_generation, registry_id=expected_registry_id,
                governance_pins=governance_pins, migration_generation=migration_generation,
                migration_digest=migration_digest, epoch_generation=epoch_generation,
                epoch_digest=epoch_digest, fence_generation=fence_generation,
                fence_digest=fence_digest) is not True:
                return False
            return _v240_succession_receipt_locked(
                connection, fence_schema_digest, expected_schema_digest,
                initial_generation=initial_generation, initial_digest=initial_digest,
                final_generation=expected_final_generation, registry_id=expected_registry_id,
                governance_pins=governance_pins, migration_generation=migration_generation,
                migration_digest=migration_digest, epoch_generation=epoch_generation,
                epoch_digest=epoch_digest, fence_generation=fence_generation,
                fence_digest=fence_digest, succession_generation=succession_generation,
                succession_digest=succession_digest) is True
        finally:
            connection.close()
    except Exception:
        return False


def migrate_with_signed_succession_receipt(
    database: str, fence_schema_digest: bytes, successor_schema_digest: bytes, *,
    previous_schema_digest: bytes, receipt_schema_digest: bytes, epoch_schema_digest: bytes,
    initial_registry: bytes, initial_digest: bytes, initial_generation: int,
    expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_signatures: tuple, succession_keys: tuple
) -> bool:
    """Atomically rotate fence and store the signed fourth receipt."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_signed_triple_lineage_fence(
                fence_schema_digest, successor_schema_digest, expected_final_digest,
                migration_digest, epoch_digest, fence_digest,
                succession_signatures, succession_keys, governance_pins,
                succession_generation=expected_final_generation,
                migration_generation=migration_generation, epoch_generation=epoch_generation,
                fence_generation=fence_generation, registry_id=expected_registry_id) is not True:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")

            def history_valid():
                return (
                    _v222_audit_locked(
                        connection, expected_registry_id, initial_registry, initial_digest,
                        initial_generation, expected_final_generation, expected_final_digest,
                        governance_pins) is True
                    and _v228_receipt_locked(
                        connection, previous_schema_digest, receipt_schema_digest,
                        initial_digest=initial_digest, initial_generation=initial_generation,
                        expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest) is True
                    and _v232_epoch_receipt_locked(
                        connection, receipt_schema_digest, epoch_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest) is True
                    and _v236_fence_receipt_locked(
                        connection, epoch_schema_digest, fence_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest) is True)

            def receipts():
                return (connection.execute("SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall())

            if _v234_schema_locked(connection, fence_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True:
                return False
            before = receipts()
            for sql in _V234_FENCE_SQL:
                connection.execute("DROP TRIGGER " + sql.split()[2])
            for sql in _V238_FENCE_SQL + _V240_RECEIPT_SQL:
                connection.execute(sql)
            if _v238_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True or receipts() != before:
                return False
            pairs = sorted(zip(governance_pins, succession_keys, succession_signatures))
            connection.create_function("pp_v240_succession", 0, lambda: 1)
            connection.execute(
                "INSERT INTO pp_succession_receipt_v240 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, expected_final_generation, expected_final_digest,
                 migration_generation, migration_digest, epoch_generation, epoch_digest,
                 fence_generation, fence_digest, fence_schema_digest, successor_schema_digest,
                 pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, successor_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_final_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=expected_final_generation,
                    succession_digest=expected_final_digest) is not True:
                return False
            if (_v238_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True
                    or history_valid() is not True or receipts() != before):
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v241: mandatory quadruple lineage reader and writer.
def verify_quadruple_lineage_external_evidence(
    database: str, initial_registry: bytes, initial_digest: bytes,
    registry: bytes, expected_registry_digest: bytes,
    artifact: bytes, manifest: bytes, expected_manifest_digest: bytes,
    signature: bytes, public_key: bytes, *, initial_generation: int,
    expected_generation: int, expected_registry_id: str, governance_pins: tuple,
    expected_revision: str, expected_purpose: str, expected_artifact_id: str,
    expected_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes,
    previous_schema_digest: bytes, migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes
) -> bool:
    """Require all four durable signed receipts in one read snapshot."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if (type(initial_generation) is not int or type(expected_generation) is not int
                or not initial_generation <= migration_generation <= epoch_generation <= expected_generation):
            return False
        if verify_external_integrity_evidence(
                registry, expected_registry_digest, max_bytes=65536) is not True:
            return False
        if not initial_generation <= migration_generation <= epoch_generation <= fence_generation <= expected_generation:
            return False
        if not initial_generation <= migration_generation <= epoch_generation <= fence_generation <= succession_generation <= expected_generation:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v238_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_generation,
                                  expected_registry_digest, governance_pins) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=expected_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, expected_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            return verify_registered_external_evidence(
                artifact, manifest, expected_manifest_digest, signature, public_key,
                registry, expected_registry_digest, expected_generation=expected_generation,
                expected_revision=expected_revision, expected_purpose=expected_purpose,
                expected_artifact_id=expected_artifact_id) is True
        finally:
            connection.close()
    except Exception:
        return False


def advance_quadruple_lineage_governance_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes
) -> bool:
    """Require all four durable receipts before and after the atomic write."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v238_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=previous_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, expected_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            succession_before = connection.execute(
                "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall()
            fence_before = connection.execute(
                "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall()
            epoch_before = connection.execute(
                "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall()
            receipt_before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            connection.create_function("pp_v238_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v238_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=successor_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != receipt_before:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall() != epoch_before:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall() != fence_before:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, expected_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall() != succession_before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v242: rotate quadruple-lineage writer capability.
_V242_FENCE_SQL = tuple(sql.replace("pp_v238_", "pp_v242_") for sql in _V238_FENCE_SQL)


def _v242_schema_locked(connection, expected_schema_digest, registry_id):
    expected = {sql.split()[2]: sql for sql in _V242_FENCE_SQL}
    rows = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' "
        "AND (name GLOB 'pp_v222_*' OR name GLOB 'pp_v225_*' "
        "OR name GLOB 'pp_v230_*' OR name GLOB 'pp_v234_*' OR name GLOB 'pp_v238_*' OR name GLOB 'pp_v242_*')").fetchall()
    return (dict(rows) == expected
            and verify_external_integrity_evidence(
                (_v247_storage_schema_manifest(connection)
                 if connection.execute("SELECT 1 FROM main.sqlite_schema WHERE name='pp_fifth_receipt_v244' AND type='table'").fetchone()
                 else _v223_storage_schema_manifest(connection)), expected_schema_digest,
                max_bytes=65536) is True
            and connection.execute(
                "SELECT registry_id FROM pp_governance_checkpoint_v218 LIMIT 2"
                ).fetchall() == [(registry_id,)]
            and connection.execute(
                "SELECT 1 FROM pp_governance_journal_v219 WHERE registry_id<>? LIMIT 1",
                (registry_id,)).fetchone() is None)


def migrate_quadruple_lineage_writer_fence(
    database: str, succession_schema_digest: bytes, successor_schema_digest: bytes, *,
    previous_schema_digest: bytes, receipt_schema_digest: bytes, epoch_schema_digest: bytes,
    fence_schema_digest: bytes,
    initial_registry: bytes, initial_digest: bytes, initial_generation: int,
    expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes
) -> bool:
    """Explicit compatibility migration with exact quadruple receipt preservation."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")

            def history_valid():
                return (
                    _v222_audit_locked(
                        connection, expected_registry_id, initial_registry, initial_digest,
                        initial_generation, expected_final_generation, expected_final_digest,
                        governance_pins) is True
                    and _v228_receipt_locked(
                        connection, previous_schema_digest, receipt_schema_digest,
                        initial_digest=initial_digest, initial_generation=initial_generation,
                        expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest) is True
                    and _v232_epoch_receipt_locked(
                        connection, receipt_schema_digest, epoch_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest) is True
                    and _v236_fence_receipt_locked(
                        connection, epoch_schema_digest, fence_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest) is True
                    and _v240_succession_receipt_locked(
                        connection, fence_schema_digest, succession_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest, succession_generation=succession_generation,
                        succession_digest=succession_digest) is True)

            def receipts():
                return (connection.execute("SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall())

            if _v238_schema_locked(connection, succession_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True:
                return False
            before = receipts()
            for sql in _V238_FENCE_SQL:
                connection.execute("DROP TRIGGER " + sql.split()[2])
            for sql in _V242_FENCE_SQL:
                connection.execute(sql)
            if _v242_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True or receipts() != before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False



# v244: atomic fifth signed receipt, experimental draft path.
def migrate_with_signed_fifth_lineage_receipt(
    database: str, succession_schema_digest: bytes, successor_schema_digest: bytes, *,
    previous_schema_digest: bytes, receipt_schema_digest: bytes, epoch_schema_digest: bytes,
    fence_schema_digest: bytes,
    initial_registry: bytes, initial_digest: bytes, initial_generation: int,
    expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_keys: tuple, fifth_signatures: tuple
) -> bool:
    """Atomic fence rotation and signed statement persistence; not authorization."""
    try:
        from pp_v243_signed_fence import succession_message, verify_signed_quadruple_lineage_fence
        args = (expected_registry_id, expected_final_generation, expected_final_digest,
                succession_schema_digest, successor_schema_digest,
                ((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                 (fence_generation, fence_digest), (succession_generation, succession_digest)),
                governance_pins)
        if verify_signed_quadruple_lineage_fence(*args, fifth_keys, fifth_signatures) is not True:
            return False
        message = succession_message(*args)
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")

            def history_valid():
                return (
                    _v222_audit_locked(
                        connection, expected_registry_id, initial_registry, initial_digest,
                        initial_generation, expected_final_generation, expected_final_digest,
                        governance_pins) is True
                    and _v228_receipt_locked(
                        connection, previous_schema_digest, receipt_schema_digest,
                        initial_digest=initial_digest, initial_generation=initial_generation,
                        expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest) is True
                    and _v232_epoch_receipt_locked(
                        connection, receipt_schema_digest, epoch_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest) is True
                    and _v236_fence_receipt_locked(
                        connection, epoch_schema_digest, fence_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest) is True
                    and _v240_succession_receipt_locked(
                        connection, fence_schema_digest, succession_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest, succession_generation=succession_generation,
                        succession_digest=succession_digest) is True)

            def receipts():
                return (connection.execute("SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall())

            if _v238_schema_locked(connection, succession_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True:
                return False
            before = receipts()
            for sql in _V238_FENCE_SQL:
                connection.execute("DROP TRIGGER " + sql.split()[2])
            for sql in _V242_FENCE_SQL:
                connection.execute(sql)
            connection.execute("CREATE TABLE pp_fifth_receipt_v244 (singleton INTEGER PRIMARY KEY CHECK(singleton=1), statement BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, signature1 BLOB NOT NULL, signature2 BLOB NOT NULL)")
            connection.execute("CREATE TRIGGER pp_fifth_v244_no_update BEFORE UPDATE ON pp_fifth_receipt_v244 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END")
            connection.execute("CREATE TRIGGER pp_fifth_v244_no_delete BEFORE DELETE ON pp_fifth_receipt_v244 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END")
            expected = (1, message, *fifth_keys, *fifth_signatures)
            connection.execute("INSERT INTO pp_fifth_receipt_v244 VALUES (?,?,?,?,?,?)", expected)
            if connection.execute("SELECT * FROM pp_fifth_receipt_v244 LIMIT 2").fetchall() != [expected]:
                return False
            if _v242_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True or receipts() != before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


def advance_quadruple_lineage_fenced_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, succession_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes
) -> bool:
    """Require all four durable receipts before and after the atomic write."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            # v246: the four-receipt interface must never write a five-receipt store.
            if connection.execute(
                    "SELECT 1 FROM main.sqlite_schema WHERE name='pp_fifth_receipt_v244' COLLATE NOCASE LIMIT 1"
                    ).fetchone() is not None:
                return False
            if _v242_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=previous_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            succession_before = connection.execute(
                "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall()
            fence_before = connection.execute(
                "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall()
            epoch_before = connection.execute(
                "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall()
            receipt_before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            connection.create_function("pp_v242_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v242_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=successor_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != receipt_before:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall() != epoch_before:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall() != fence_before:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall() != succession_before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v245: fifth receipt verification on the caller's locked connection.
def _v245_fifth_receipt_locked(connection, *, registry_id, fifth_generation,
                               fifth_digest, succession_schema_digest,
                               fifth_schema_digest, lineage, governance_pins):
    from pp_v243_signed_fence import succession_message, verify_signed_quadruple_lineage_fence
    args = (registry_id, fifth_generation, fifth_digest, succession_schema_digest,
            fifth_schema_digest, lineage, governance_pins)
    rows = connection.execute("SELECT * FROM pp_fifth_receipt_v244 LIMIT 2").fetchall()
    if len(rows) != 1 or len(rows[0]) != 6:
        return None
    row = rows[0]
    if row[0] != 1 or row[1] != succession_message(*args):
        return None
    if verify_signed_quadruple_lineage_fence(*args, tuple(row[2:4]), tuple(row[4:6])) is not True:
        return None
    return row

def advance_quintuple_lineage_fenced_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, succession_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes
) -> bool:
    """Require five durable receipts on the same locked connection; draft only."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v242_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=previous_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= previous_generation:
                return False
            if fifth_schema_digest != expected_schema_digest:
                return False
            fifth_args = dict(registry_id=expected_registry_id, fifth_generation=fifth_generation,
                fifth_digest=fifth_digest, succession_schema_digest=succession_schema_digest,
                fifth_schema_digest=fifth_schema_digest,
                lineage=((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                         (fence_generation, fence_digest), (succession_generation, succession_digest)),
                governance_pins=expected_governance_digests)
            fifth_before = _v245_fifth_receipt_locked(connection, **fifth_args)
            if fifth_before is None:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, fifth_generation,
                                  fifth_digest, expected_governance_digests) is not True:
                return False
            succession_before = connection.execute(
                "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall()
            fence_before = connection.execute(
                "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall()
            epoch_before = connection.execute(
                "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall()
            receipt_before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            connection.create_function("pp_v242_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v242_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=successor_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != receipt_before:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall() != epoch_before:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall() != fence_before:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall() != succession_before:
                return False
            if _v245_fifth_receipt_locked(connection, **fifth_args) != fifth_before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False

# v248: independent compatibility fence for fresh five-receipt migrations.
_V248_FENCE_SQL = tuple(sql.replace('pp_v242_', 'pp_v248_') for sql in _V242_FENCE_SQL)

def _v248_schema_locked(connection, expected_schema_digest, registry_id):
    expected = {sql.split()[2]: sql for sql in _V248_FENCE_SQL}
    rows = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' "
        "AND (name GLOB 'pp_v222_*' OR name GLOB 'pp_v225_*' "
        "OR name GLOB 'pp_v230_*' OR name GLOB 'pp_v234_*' OR name GLOB 'pp_v238_*' OR name GLOB 'pp_v242_*' OR name GLOB 'pp_v248_*')").fetchall()
    return (dict(rows) == expected
            and verify_external_integrity_evidence(
                (_v247_storage_schema_manifest(connection)
                 if connection.execute("SELECT 1 FROM main.sqlite_schema WHERE name='pp_fifth_receipt_v244' AND type='table'").fetchone()
                 else _v223_storage_schema_manifest(connection)), expected_schema_digest,
                max_bytes=65536) is True
            and connection.execute(
                "SELECT registry_id FROM pp_governance_checkpoint_v218 LIMIT 2"
                ).fetchall() == [(registry_id,)]
            and connection.execute(
                "SELECT 1 FROM pp_governance_journal_v219 WHERE registry_id<>? LIMIT 1",
                (registry_id,)).fetchone() is None)


def migrate_v248_with_signed_fifth_lineage_receipt(
    database: str, succession_schema_digest: bytes, successor_schema_digest: bytes, *,
    previous_schema_digest: bytes, receipt_schema_digest: bytes, epoch_schema_digest: bytes,
    fence_schema_digest: bytes,
    initial_registry: bytes, initial_digest: bytes, initial_generation: int,
    expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_keys: tuple, fifth_signatures: tuple
) -> bool:
    """Atomic fence rotation and signed statement persistence; not authorization."""
    try:
        from pp_v243_signed_fence import succession_message, verify_signed_quadruple_lineage_fence
        args = (expected_registry_id, expected_final_generation, expected_final_digest,
                succession_schema_digest, successor_schema_digest,
                ((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                 (fence_generation, fence_digest), (succession_generation, succession_digest)),
                governance_pins)
        if verify_signed_quadruple_lineage_fence(*args, fifth_keys, fifth_signatures) is not True:
            return False
        message = succession_message(*args)
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")

            def history_valid():
                return (
                    _v222_audit_locked(
                        connection, expected_registry_id, initial_registry, initial_digest,
                        initial_generation, expected_final_generation, expected_final_digest,
                        governance_pins) is True
                    and _v228_receipt_locked(
                        connection, previous_schema_digest, receipt_schema_digest,
                        initial_digest=initial_digest, initial_generation=initial_generation,
                        expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest) is True
                    and _v232_epoch_receipt_locked(
                        connection, receipt_schema_digest, epoch_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest) is True
                    and _v236_fence_receipt_locked(
                        connection, epoch_schema_digest, fence_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest) is True
                    and _v240_succession_receipt_locked(
                        connection, fence_schema_digest, succession_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest, succession_generation=succession_generation,
                        succession_digest=succession_digest) is True)

            def receipts():
                return (connection.execute("SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall())

            if _v238_schema_locked(connection, succession_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True:
                return False
            before = receipts()
            for sql in _V238_FENCE_SQL:
                connection.execute("DROP TRIGGER " + sql.split()[2])
            for sql in _V248_FENCE_SQL:
                connection.execute(sql)
            connection.execute("CREATE TABLE pp_fifth_receipt_v244 (singleton INTEGER PRIMARY KEY CHECK(singleton=1), statement BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, signature1 BLOB NOT NULL, signature2 BLOB NOT NULL)")
            connection.execute("CREATE TRIGGER pp_fifth_v244_no_update BEFORE UPDATE ON pp_fifth_receipt_v244 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END")
            connection.execute("CREATE TRIGGER pp_fifth_v244_no_delete BEFORE DELETE ON pp_fifth_receipt_v244 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END")
            expected = (1, message, *fifth_keys, *fifth_signatures)
            connection.execute("INSERT INTO pp_fifth_receipt_v244 VALUES (?,?,?,?,?,?)", expected)
            if connection.execute("SELECT * FROM pp_fifth_receipt_v244 LIMIT 2").fetchall() != [expected]:
                return False
            if _v248_schema_locked(connection, successor_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True or receipts() != before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False

# v250: separate six-receipt catalog; historical manifests remain unchanged.
def _v250_storage_schema_manifest(connection):
    rows = connection.execute(
        "SELECT type,name,tbl_name,sql FROM main.sqlite_schema "
        "ORDER BY type,name,tbl_name LIMIT 39").fetchall()
    if not 1 <= len(rows) <= 38:
        raise ValueError("schema object count outside policy")
    for kind, name, table, sql in rows:
        if (kind not in ("table", "index", "trigger")
                or type(name) is not str or type(table) is not str
                or not 1 <= len(name) <= 128 or not 1 <= len(table) <= 128
                or (sql is not None and (type(sql) is not str or len(sql) > 8192))):
            raise ValueError("schema object outside policy")
    manifest = json.dumps(
        {"schema": "palaco-pp-storage-catalog-v1", "objects": rows},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False).encode("ascii")
    if len(manifest) > 65536:
        raise ValueError("schema manifest exceeds limit")
    return manifest

_V250_RECEIPT_SQL = (
    "CREATE TABLE pp_sixth_receipt_v250 (singleton INTEGER PRIMARY KEY CHECK(singleton=1), statement BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, signature1 BLOB NOT NULL, signature2 BLOB NOT NULL)",
    "CREATE TRIGGER pp_sixth_v250_no_update BEFORE UPDATE ON pp_sixth_receipt_v250 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END",
    "CREATE TRIGGER pp_sixth_v250_no_delete BEFORE DELETE ON pp_sixth_receipt_v250 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END",
)


def migrate_v250_with_signed_sixth_lineage_receipt(
    database: str, succession_schema_digest: bytes, fifth_schema_digest: bytes,
    successor_schema_digest: bytes, *,
    previous_schema_digest: bytes, receipt_schema_digest: bytes, epoch_schema_digest: bytes,
    fence_schema_digest: bytes,
    initial_registry: bytes, initial_digest: bytes, initial_generation: int,
    expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_receipt_digest: bytes,
    sixth_keys: tuple, sixth_signatures: tuple
) -> bool:
    """Rotate a legacy fifth-receipt store atomically; never grant authorization."""
    try:
        from pp_v249_signed_fence import succession_message, verify_signed_quintuple_lineage_fence
        if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= expected_final_generation:
            return False
        lineage = ((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                   (fence_generation, fence_digest), (succession_generation, succession_digest))
        args = (expected_registry_id, expected_final_generation, expected_final_digest,
                fifth_schema_digest, successor_schema_digest,
                lineage + ((fifth_generation, fifth_receipt_digest),), governance_pins)
        if verify_signed_quintuple_lineage_fence(*args, sixth_keys, sixth_signatures) is not True:
            return False
        message = succession_message(*args)
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")

            def history_valid():
                return (
                    _v222_audit_locked(
                        connection, expected_registry_id, initial_registry, initial_digest,
                        initial_generation, expected_final_generation, expected_final_digest,
                        governance_pins) is True
                    and _v228_receipt_locked(
                        connection, previous_schema_digest, receipt_schema_digest,
                        initial_digest=initial_digest, initial_generation=initial_generation,
                        expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest) is True
                    and _v232_epoch_receipt_locked(
                        connection, receipt_schema_digest, epoch_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest) is True
                    and _v236_fence_receipt_locked(
                        connection, epoch_schema_digest, fence_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest) is True
                    and _v240_succession_receipt_locked(
                        connection, fence_schema_digest, succession_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest, succession_generation=succession_generation,
                        succession_digest=succession_digest) is True)

            def receipts():
                return (connection.execute("SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall())


            def fifth():
                return _v245_fifth_receipt_locked(
                    connection, registry_id=expected_registry_id,
                    fifth_generation=fifth_generation, fifth_digest=fifth_digest,
                    succession_schema_digest=succession_schema_digest,
                    fifth_schema_digest=fifth_schema_digest, lineage=lineage,
                    governance_pins=governance_pins)

            if _v242_schema_locked(connection, fifth_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, fifth_generation,
                                  fifth_digest, governance_pins) is not True:
                return False
            before = receipts()
            fifth_before = fifth()
            if fifth_before is None:
                return False
            # Bind the complete stored statement, both keys and both signatures,
            # not merely the checkpoint digest. Canonical field lengths are explicit.
            encoded = b"PALACO-PP:FIFTH-RECEIPT-ROW:v1\x00"
            for field in fifth_before[1:]:
                if type(field) is not bytes:
                    return False
                encoded += len(field).to_bytes(4, "big") + field
            if hashlib.sha256(encoded).digest() != fifth_receipt_digest:
                return False
            for sql in _V242_FENCE_SQL:
                connection.execute("DROP TRIGGER " + sql.split()[2])
            for sql in _V248_FENCE_SQL + _V250_RECEIPT_SQL:
                connection.execute(sql)
            expected = (1, message, *sixth_keys, *sixth_signatures)
            connection.execute("INSERT INTO pp_sixth_receipt_v250 VALUES (?,?,?,?,?,?)", expected)
            if verify_external_integrity_evidence(
                    _v250_storage_schema_manifest(connection), successor_schema_digest,
                    max_bytes=65536) is not True:
                return False
            if connection.execute("SELECT * FROM pp_sixth_receipt_v250 LIMIT 2").fetchall() != [expected]:
                return False
            if history_valid() is not True or receipts() != before or fifth() != fifth_before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False



def advance_v248_quintuple_lineage_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, succession_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes
) -> bool:
    """Require five durable receipts on the same locked connection; draft only."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v248_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=previous_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= previous_generation:
                return False
            if fifth_schema_digest != expected_schema_digest:
                return False
            fifth_args = dict(registry_id=expected_registry_id, fifth_generation=fifth_generation,
                fifth_digest=fifth_digest, succession_schema_digest=succession_schema_digest,
                fifth_schema_digest=fifth_schema_digest,
                lineage=((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                         (fence_generation, fence_digest), (succession_generation, succession_digest)),
                governance_pins=expected_governance_digests)
            fifth_before = _v245_fifth_receipt_locked(connection, **fifth_args)
            if fifth_before is None:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, fifth_generation,
                                  fifth_digest, expected_governance_digests) is not True:
                return False
            succession_before = connection.execute(
                "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall()
            fence_before = connection.execute(
                "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall()
            epoch_before = connection.execute(
                "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall()
            receipt_before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            connection.create_function("pp_v248_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v248_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=successor_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != receipt_before:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall() != epoch_before:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall() != fence_before:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall() != succession_before:
                return False
            if _v245_fifth_receipt_locked(connection, **fifth_args) != fifth_before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False


# v251: six-receipt writer. No operational authorization.
def _v251_schema_locked(connection, expected_schema_digest, registry_id):
    expected = {sql.split()[2]: sql for sql in _V248_FENCE_SQL}
    rows = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' "
        "AND (name GLOB 'pp_v222_*' OR name GLOB 'pp_v225_*' "
        "OR name GLOB 'pp_v230_*' OR name GLOB 'pp_v234_*' OR name GLOB 'pp_v238_*' OR name GLOB 'pp_v242_*' OR name GLOB 'pp_v248_*')").fetchall()
    return (dict(rows) == expected
            and verify_external_integrity_evidence(
                _v250_storage_schema_manifest(connection), expected_schema_digest,
                max_bytes=65536) is True
            and connection.execute(
                "SELECT registry_id FROM pp_governance_checkpoint_v218 LIMIT 2"
                ).fetchall() == [(registry_id,)]
            and connection.execute(
                "SELECT 1 FROM pp_governance_journal_v219 WHERE registry_id<>? LIMIT 1",
                (registry_id,)).fetchone() is None)

def _v251_sixth_receipt_locked(connection, args, fifth_row, fifth_receipt_digest):
    from pp_v249_signed_fence import succession_message, verify_signed_quintuple_lineage_fence
    if type(fifth_row) is not tuple or len(fifth_row) != 6 or fifth_row[0] != 1:
        return None
    encoded = b"PALACO-PP:FIFTH-RECEIPT-ROW:v1\x00"
    for field in fifth_row[1:]:
        if type(field) is not bytes:
            return None
        encoded += len(field).to_bytes(4, "big") + field
    if hashlib.sha256(encoded).digest() != fifth_receipt_digest:
        return None
    rows = connection.execute("SELECT * FROM pp_sixth_receipt_v250 LIMIT 2").fetchall()
    if len(rows) != 1 or len(rows[0]) != 6:
        return None
    row = rows[0]
    if row[0] != 1 or row[1] != succession_message(*args):
        return None
    if verify_signed_quintuple_lineage_fence(*args, tuple(row[2:4]), tuple(row[4:6])) is not True:
        return None
    return row

def advance_v251_sextuple_lineage_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, succession_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes
) -> bool:
    """Require six durable receipts on the same locked connection; draft only."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v251_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=previous_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= previous_generation:
                return False
            if type(sixth_generation) is not int or not fifth_generation <= sixth_generation <= previous_generation:
                return False
            fifth_args = dict(registry_id=expected_registry_id, fifth_generation=fifth_generation,
                fifth_digest=fifth_digest, succession_schema_digest=succession_schema_digest,
                fifth_schema_digest=fifth_schema_digest,
                lineage=((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                         (fence_generation, fence_digest), (succession_generation, succession_digest)),
                governance_pins=expected_governance_digests)
            fifth_before = _v245_fifth_receipt_locked(connection, **fifth_args)
            if fifth_before is None:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, fifth_generation,
                                  fifth_digest, expected_governance_digests) is not True:
                return False
            sixth_args = (expected_registry_id, sixth_generation, sixth_digest,
                          fifth_schema_digest, expected_schema_digest,
                          fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),),
                          expected_governance_digests)
            sixth_before = _v251_sixth_receipt_locked(connection, sixth_args, fifth_before,
                                                    fifth_receipt_digest)
            if sixth_before is None:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, sixth_generation,
                                  sixth_digest, expected_governance_digests) is not True:
                return False
            succession_before = connection.execute(
                "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall()
            fence_before = connection.execute(
                "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall()
            epoch_before = connection.execute(
                "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall()
            receipt_before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            connection.create_function("pp_v248_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v251_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=successor_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != receipt_before:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall() != epoch_before:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall() != fence_before:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall() != succession_before:
                return False
            if _v245_fifth_receipt_locked(connection, **fifth_args) != fifth_before:
                return False
            if _v251_sixth_receipt_locked(connection, sixth_args,
                                          _v245_fifth_receipt_locked(connection, **fifth_args),
                                          fifth_receipt_digest) != sixth_before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False

# v253: historical anchors checked against an authenticated full journal replay.
def advance_v253_sextuple_lineage_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, succession_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes
) -> bool:
    """Require six durable receipts on the same locked connection; draft only."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v251_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=previous_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= previous_generation:
                return False
            if type(sixth_generation) is not int or not fifth_generation <= sixth_generation <= previous_generation:
                return False
            fifth_args = dict(registry_id=expected_registry_id, fifth_generation=fifth_generation,
                fifth_digest=fifth_digest, succession_schema_digest=succession_schema_digest,
                fifth_schema_digest=fifth_schema_digest,
                lineage=((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                         (fence_generation, fence_digest), (succession_generation, succession_digest)),
                governance_pins=expected_governance_digests)
            fifth_before = _v245_fifth_receipt_locked(connection, **fifth_args)
            if fifth_before is None:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, fifth_generation, fifth_digest) is not True:
                return False
            sixth_args = (expected_registry_id, sixth_generation, sixth_digest,
                          fifth_schema_digest, expected_schema_digest,
                          fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),),
                          expected_governance_digests)
            sixth_before = _v251_sixth_receipt_locked(connection, sixth_args, fifth_before,
                                                    fifth_receipt_digest)
            if sixth_before is None:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, sixth_generation, sixth_digest) is not True:
                return False
            succession_before = connection.execute(
                "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall()
            fence_before = connection.execute(
                "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall()
            epoch_before = connection.execute(
                "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall()
            receipt_before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            connection.create_function("pp_v248_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v251_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=successor_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != receipt_before:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall() != epoch_before:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall() != fence_before:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall() != succession_before:
                return False
            if _v245_fifth_receipt_locked(connection, **fifth_args) != fifth_before:
                return False
            if _v251_sixth_receipt_locked(connection, sixth_args,
                                          _v245_fifth_receipt_locked(connection, **fifth_args),
                                          fifth_receipt_digest) != sixth_before:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, fifth_generation, fifth_digest) is not True:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, sixth_generation, sixth_digest) is not True:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False

# v254: isolated capability for new six-receipt migrations; no authorization.
_V254_FENCE_SQL = tuple(sql.replace('pp_v248_', 'pp_v254_') for sql in _V248_FENCE_SQL)

def _v254_schema_locked(connection, expected_schema_digest, registry_id):
    expected = {sql.split()[2]: sql for sql in _V254_FENCE_SQL}
    rows = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' "
        "AND (name GLOB 'pp_v222_*' OR name GLOB 'pp_v225_*' "
        "OR name GLOB 'pp_v230_*' OR name GLOB 'pp_v234_*' OR name GLOB 'pp_v238_*' OR name GLOB 'pp_v242_*' OR name GLOB 'pp_v248_*' OR name GLOB 'pp_v254_*')").fetchall()
    return (dict(rows) == expected
            and verify_external_integrity_evidence(
                _v250_storage_schema_manifest(connection), expected_schema_digest,
                max_bytes=65536) is True
            and connection.execute(
                "SELECT registry_id FROM pp_governance_checkpoint_v218 LIMIT 2"
                ).fetchall() == [(registry_id,)]
            and connection.execute(
                "SELECT 1 FROM pp_governance_journal_v219 WHERE registry_id<>? LIMIT 1",
                (registry_id,)).fetchone() is None)

def migrate_v254_with_signed_sixth_lineage_receipt(
    database: str, succession_schema_digest: bytes, fifth_schema_digest: bytes,
    successor_schema_digest: bytes, *,
    previous_schema_digest: bytes, receipt_schema_digest: bytes, epoch_schema_digest: bytes,
    fence_schema_digest: bytes,
    initial_registry: bytes, initial_digest: bytes, initial_generation: int,
    expected_final_generation: int, expected_final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_receipt_digest: bytes,
    sixth_keys: tuple, sixth_signatures: tuple
) -> bool:
    """Rotate a legacy fifth-receipt store atomically; never grant authorization."""
    try:
        from pp_v249_signed_fence import succession_message, verify_signed_quintuple_lineage_fence
        if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= expected_final_generation:
            return False
        lineage = ((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                   (fence_generation, fence_digest), (succession_generation, succession_digest))
        args = (expected_registry_id, expected_final_generation, expected_final_digest,
                fifth_schema_digest, successor_schema_digest,
                lineage + ((fifth_generation, fifth_receipt_digest),), governance_pins)
        if verify_signed_quintuple_lineage_fence(*args, sixth_keys, sixth_signatures) is not True:
            return False
        message = succession_message(*args)
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")

            def history_valid():
                return (
                    _v222_audit_locked(
                        connection, expected_registry_id, initial_registry, initial_digest,
                        initial_generation, expected_final_generation, expected_final_digest,
                        governance_pins) is True
                    and _v228_receipt_locked(
                        connection, previous_schema_digest, receipt_schema_digest,
                        initial_digest=initial_digest, initial_generation=initial_generation,
                        expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest) is True
                    and _v232_epoch_receipt_locked(
                        connection, receipt_schema_digest, epoch_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest) is True
                    and _v236_fence_receipt_locked(
                        connection, epoch_schema_digest, fence_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest) is True
                    and _v240_succession_receipt_locked(
                        connection, fence_schema_digest, succession_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=expected_final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest, succession_generation=succession_generation,
                        succession_digest=succession_digest) is True)

            def receipts():
                return (connection.execute("SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall())


            def fifth():
                return _v245_fifth_receipt_locked(
                    connection, registry_id=expected_registry_id,
                    fifth_generation=fifth_generation, fifth_digest=fifth_digest,
                    succession_schema_digest=succession_schema_digest,
                    fifth_schema_digest=fifth_schema_digest, lineage=lineage,
                    governance_pins=governance_pins)

            if _v242_schema_locked(connection, fifth_schema_digest, expected_registry_id) is not True:
                return False
            if history_valid() is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, fifth_generation,
                                  fifth_digest, governance_pins) is not True:
                return False
            before = receipts()
            fifth_before = fifth()
            if fifth_before is None:
                return False
            # Bind the complete stored statement, both keys and both signatures,
            # not merely the checkpoint digest. Canonical field lengths are explicit.
            encoded = b"PALACO-PP:FIFTH-RECEIPT-ROW:v1\x00"
            for field in fifth_before[1:]:
                if type(field) is not bytes:
                    return False
                encoded += len(field).to_bytes(4, "big") + field
            if hashlib.sha256(encoded).digest() != fifth_receipt_digest:
                return False
            for sql in _V242_FENCE_SQL:
                connection.execute("DROP TRIGGER " + sql.split()[2])
            for sql in _V254_FENCE_SQL + _V250_RECEIPT_SQL:
                connection.execute(sql)
            expected = (1, message, *sixth_keys, *sixth_signatures)
            connection.execute("INSERT INTO pp_sixth_receipt_v250 VALUES (?,?,?,?,?,?)", expected)
            if verify_external_integrity_evidence(
                    _v250_storage_schema_manifest(connection), successor_schema_digest,
                    max_bytes=65536) is not True:
                return False
            if connection.execute("SELECT * FROM pp_sixth_receipt_v250 LIMIT 2").fetchall() != [expected]:
                return False
            if history_valid() is not True or receipts() != before or fifth() != fifth_before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False

def advance_v254_sextuple_lineage_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, succession_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes
) -> bool:
    """Require six durable receipts on the same locked connection; draft only."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if _v254_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=previous_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= previous_generation:
                return False
            if type(sixth_generation) is not int or not fifth_generation <= sixth_generation <= previous_generation:
                return False
            fifth_args = dict(registry_id=expected_registry_id, fifth_generation=fifth_generation,
                fifth_digest=fifth_digest, succession_schema_digest=succession_schema_digest,
                fifth_schema_digest=fifth_schema_digest,
                lineage=((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                         (fence_generation, fence_digest), (succession_generation, succession_digest)),
                governance_pins=expected_governance_digests)
            fifth_before = _v245_fifth_receipt_locked(connection, **fifth_args)
            if fifth_before is None:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, fifth_generation, fifth_digest) is not True:
                return False
            sixth_args = (expected_registry_id, sixth_generation, sixth_digest,
                          fifth_schema_digest, expected_schema_digest,
                          fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),),
                          expected_governance_digests)
            sixth_before = _v251_sixth_receipt_locked(connection, sixth_args, fifth_before,
                                                    fifth_receipt_digest)
            if sixth_before is None:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, sixth_generation, sixth_digest) is not True:
                return False
            succession_before = connection.execute(
                "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall()
            fence_before = connection.execute(
                "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall()
            epoch_before = connection.execute(
                "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall()
            receipt_before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            connection.create_function("pp_v254_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v254_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=successor_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != receipt_before:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall() != epoch_before:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall() != fence_before:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall() != succession_before:
                return False
            if _v245_fifth_receipt_locked(connection, **fifth_args) != fifth_before:
                return False
            if _v251_sixth_receipt_locked(connection, sixth_args,
                                          _v245_fifth_receipt_locked(connection, **fifth_args),
                                          fifth_receipt_digest) != sixth_before:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, fifth_generation, fifth_digest) is not True:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, sixth_generation, sixth_digest) is not True:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False

# v259: seven-receipt transactional writer; no issuance authority.
def advance_v259_septuple_lineage_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, succession_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes,
    sixth_schema_digest: bytes, sixth_receipt_digest: bytes,
    seventh_generation: int, seventh_digest: bytes
) -> bool:
    """Require seven durable receipts on the same locked connection; draft only."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA recursive_triggers=ON")
            connection.execute("BEGIN IMMEDIATE")
            if _v258_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, previous_generation,
                                  previous_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=previous_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=previous_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= previous_generation:
                return False
            if type(sixth_generation) is not int or not fifth_generation <= sixth_generation <= previous_generation:
                return False
            fifth_args = dict(registry_id=expected_registry_id, fifth_generation=fifth_generation,
                fifth_digest=fifth_digest, succession_schema_digest=succession_schema_digest,
                fifth_schema_digest=fifth_schema_digest,
                lineage=((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                         (fence_generation, fence_digest), (succession_generation, succession_digest)),
                governance_pins=expected_governance_digests)
            fifth_before = _v245_fifth_receipt_locked(connection, **fifth_args)
            if fifth_before is None:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, fifth_generation, fifth_digest) is not True:
                return False
            sixth_args = (expected_registry_id, sixth_generation, sixth_digest,
                          fifth_schema_digest, sixth_schema_digest,
                          fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),),
                          expected_governance_digests)
            sixth_before = _v251_sixth_receipt_locked(connection, sixth_args, fifth_before,
                                                    fifth_receipt_digest)
            if sixth_before is None:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, sixth_generation, sixth_digest) is not True:
                return False
            if type(seventh_generation) is not int or not sixth_generation <= seventh_generation <= previous_generation:
                return False
            if _v256_sixth_row_digest(sixth_before) != sixth_receipt_digest:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, seventh_generation, seventh_digest) is not True:
                return False
            seventh_args = (expected_registry_id, seventh_generation, seventh_digest,
                            sixth_schema_digest, expected_schema_digest,
                            fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),
                                                   (sixth_generation, sixth_receipt_digest)),
                            expected_governance_digests)
            seventh_before = _v258_seventh_receipt_locked(connection, seventh_args)
            if seventh_before is None:
                return False
            succession_before = connection.execute(
                "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall()
            fence_before = connection.execute(
                "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall()
            epoch_before = connection.execute(
                "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall()
            receipt_before = connection.execute(
                "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall()
            connection.create_function("pp_v254_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, successor_generation,
                                  successor_digest, expected_governance_digests) is not True:
                return False
            if _v258_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=successor_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall() != receipt_before:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall() != epoch_before:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall() != fence_before:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=successor_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if connection.execute(
                    "SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall() != succession_before:
                return False
            if _v245_fifth_receipt_locked(connection, **fifth_args) != fifth_before:
                return False
            if _v251_sixth_receipt_locked(connection, sixth_args,
                                          _v245_fifth_receipt_locked(connection, **fifth_args),
                                          fifth_receipt_digest) != sixth_before:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, fifth_generation, fifth_digest) is not True:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, sixth_generation, sixth_digest) is not True:
                return False
            if _v258_seventh_receipt_locked(connection, seventh_args) != seventh_before:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, seventh_generation, seventh_digest) is not True:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False



def verify_v254_sextuple_lineage_snapshot(
    database: str, initial_registry: bytes, initial_digest: bytes, *,
    initial_generation: int, final_generation: int, final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    expected_schema_digest: bytes, succession_schema_digest: bytes,
    fence_schema_digest: bytes, epoch_schema_digest: bytes,
    receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes
) -> bool:
    """Read-only authenticated snapshot; never grants authorization."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("BEGIN")
            if _v254_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, final_generation,
                                  final_digest, governance_pins) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=final_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=final_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=final_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=final_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= final_generation:
                return False
            if type(sixth_generation) is not int or not fifth_generation <= sixth_generation <= final_generation:
                return False
            fifth_args = dict(registry_id=expected_registry_id, fifth_generation=fifth_generation,
                fifth_digest=fifth_digest, succession_schema_digest=succession_schema_digest,
                fifth_schema_digest=fifth_schema_digest,
                lineage=((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                         (fence_generation, fence_digest), (succession_generation, succession_digest)),
                governance_pins=governance_pins)
            fifth_before = _v245_fifth_receipt_locked(connection, **fifth_args)
            if fifth_before is None:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, fifth_generation, fifth_digest) is not True:
                return False
            sixth_args = (expected_registry_id, sixth_generation, sixth_digest,
                          fifth_schema_digest, expected_schema_digest,
                          fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),),
                          governance_pins)
            sixth_before = _v251_sixth_receipt_locked(connection, sixth_args, fifth_before,
                                                    fifth_receipt_digest)
            if sixth_before is None:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, sixth_generation, sixth_digest) is not True:
                return False
            return True
        finally:
            connection.close()
    except Exception:
        return False

# v258: read-only verification of the signed v256 successor catalog.
def _v258_schema_locked(connection, expected_schema_digest, registry_id):
    expected = {sql.split()[2]: sql for sql in _V254_FENCE_SQL}
    rows = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' "
        "AND (name GLOB 'pp_v222_*' OR name GLOB 'pp_v225_*' "
        "OR name GLOB 'pp_v230_*' OR name GLOB 'pp_v234_*' OR name GLOB 'pp_v238_*' OR name GLOB 'pp_v242_*' OR name GLOB 'pp_v248_*' OR name GLOB 'pp_v254_*')").fetchall()
    return (dict(rows) == expected
            and verify_external_integrity_evidence(
                _v256_storage_schema_manifest(connection), expected_schema_digest,
                max_bytes=65536) is True
            and connection.execute(
                "SELECT registry_id FROM pp_governance_checkpoint_v218 LIMIT 2"
                ).fetchall() == [(registry_id,)]
            and connection.execute(
                "SELECT 1 FROM pp_governance_journal_v219 WHERE registry_id<>? LIMIT 1",
                (registry_id,)).fetchone() is None)

def _v258_seventh_receipt_locked(connection, args):
    from pp_v255_signed_fence import succession_message, verify_signed_sextuple_lineage_fence
    rows = connection.execute("SELECT * FROM main.pp_seventh_receipt_v256 LIMIT 2").fetchall()
    if len(rows) != 1 or len(rows[0]) != 6:
        return None
    row = rows[0]
    if row[0] != 1 or row[1] != succession_message(*args):
        return None
    if verify_signed_sextuple_lineage_fence(*args, tuple(row[2:4]), tuple(row[4:6])) is not True:
        return None
    return row


def verify_v258_septuple_lineage_snapshot(
    database: str, initial_registry: bytes, initial_digest: bytes, *,
    initial_generation: int, final_generation: int, final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    expected_schema_digest: bytes, succession_schema_digest: bytes,
    fence_schema_digest: bytes, epoch_schema_digest: bytes,
    receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes,
    sixth_schema_digest: bytes, sixth_receipt_digest: bytes,
    seventh_generation: int, seventh_digest: bytes
) -> bool:
    """Read-only authenticated snapshot; never grants authorization."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v258_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, final_generation,
                                  final_digest, governance_pins) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=final_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=final_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=final_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=final_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= final_generation:
                return False
            if type(sixth_generation) is not int or not fifth_generation <= sixth_generation <= final_generation:
                return False
            fifth_args = dict(registry_id=expected_registry_id, fifth_generation=fifth_generation,
                fifth_digest=fifth_digest, succession_schema_digest=succession_schema_digest,
                fifth_schema_digest=fifth_schema_digest,
                lineage=((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                         (fence_generation, fence_digest), (succession_generation, succession_digest)),
                governance_pins=governance_pins)
            fifth_before = _v245_fifth_receipt_locked(connection, **fifth_args)
            if fifth_before is None:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, fifth_generation, fifth_digest) is not True:
                return False
            sixth_args = (expected_registry_id, sixth_generation, sixth_digest,
                          fifth_schema_digest, sixth_schema_digest,
                          fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),),
                          governance_pins)
            sixth_before = _v251_sixth_receipt_locked(connection, sixth_args, fifth_before,
                                                    fifth_receipt_digest)
            if sixth_before is None:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, sixth_generation, sixth_digest) is not True:
                return False

            if type(seventh_generation) is not int or not sixth_generation <= seventh_generation <= final_generation:
                return False
            if _v256_sixth_row_digest(sixth_before) != sixth_receipt_digest:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, seventh_generation, seventh_digest) is not True:
                return False
            seventh_args = (expected_registry_id, seventh_generation, seventh_digest,
                            sixth_schema_digest, expected_schema_digest,
                            fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),
                                                   (sixth_generation, sixth_receipt_digest)),
                            governance_pins)
            if _v258_seventh_receipt_locked(connection, seventh_args) is None:
                return False
            return True
        finally:
            connection.close()
    except Exception:
        return False

# v262: independently authenticate the protected catalog and all eight receipts.
def _v262_schema_locked(connection, historical_schema_digest, protected_schema_digest, registry_id):
    from pp_v260_receipt_protection import REPLACEMENT_GUARD_SQL
    catalog = _v261_storage_schema_manifest(connection)
    if verify_external_integrity_evidence(catalog, protected_schema_digest, max_bytes=65536) is not True:
        return False
    manifest = json.loads(catalog)
    additions = {sql.split()[2]: sql for sql in REPLACEMENT_GUARD_SQL + _V261_PROTECTION_SQL}
    seen = set()
    historical = []
    for kind, name, table, sql in manifest["objects"]:
        if name in additions:
            expected_kind = "table" if name == "pp_protection_receipt_v261" else "trigger"
            if kind != expected_kind or sql != additions[name] or name in seen:
                return False
            seen.add(name)
        else:
            historical.append([kind, name, table, sql])
    if seen != set(additions) or not 1 <= len(historical) <= 41:
        return False
    original = json.dumps({"schema": "palaco-pp-storage-catalog-v1", "objects": historical},
                          sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                          allow_nan=False).encode("ascii")
    if verify_external_integrity_evidence(original, historical_schema_digest, max_bytes=65536) is not True:
        return False
    expected = {sql.split()[2]: sql for sql in _V254_FENCE_SQL}
    rows = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' "
        "AND (name GLOB 'pp_v222_*' OR name GLOB 'pp_v225_*' "
        "OR name GLOB 'pp_v230_*' OR name GLOB 'pp_v234_*' OR name GLOB 'pp_v238_*' "
        "OR name GLOB 'pp_v242_*' OR name GLOB 'pp_v248_*' OR name GLOB 'pp_v254_*')").fetchall()
    return (dict(rows) == expected
            and connection.execute(
                "SELECT registry_id FROM main.pp_governance_checkpoint_v218 LIMIT 2"
                ).fetchall() == [(registry_id,)]
            and connection.execute(
                "SELECT 1 FROM main.pp_governance_journal_v219 WHERE registry_id<>? LIMIT 1",
                (registry_id,)).fetchone() is None)


def _v262_protection_receipt_locked(connection, registry_id, generation, digest,
                                    historical_schema_digest, protected_schema_digest,
                                    generations, governance_pins):
    from pp_v260_receipt_protection import succession_message, verify_signed_receipt_protection
    rows = _v261_receipt_rows_locked(connection)
    protocols = (227, 232, 236, 240, 244, 250, 256)
    if type(generations) is not tuple or len(generations) != 7:
        return None
    lineage = tuple((g, _v261_receipt_row_digest(p, row))
                    for p, g, row in zip(protocols, generations, rows))
    args = (registry_id, generation, digest, historical_schema_digest,
            protected_schema_digest, lineage, governance_pins)
    stored = connection.execute("SELECT * FROM main.pp_protection_receipt_v261 LIMIT 2").fetchall()
    if len(stored) != 1 or len(stored[0]) != 6:
        return None
    row = stored[0]
    if row[0] != 1 or row[1] != succession_message(*args):
        return None
    if verify_signed_receipt_protection(*args, tuple(row[2:4]), tuple(row[4:6])) is not True:
        return None
    return row


def _v263_verify_locked(
    connection, initial_registry: bytes, initial_digest: bytes, *,
    initial_generation: int, final_generation: int, final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    expected_schema_digest: bytes, succession_schema_digest: bytes,
    fence_schema_digest: bytes, epoch_schema_digest: bytes,
    receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes,
    sixth_schema_digest: bytes, sixth_receipt_digest: bytes,
    seventh_generation: int, seventh_digest: bytes,
    protected_schema_digest: bytes, protection_generation: int, protection_digest: bytes
) -> bool:
    if _v262_schema_locked(connection, expected_schema_digest, protected_schema_digest, expected_registry_id) is not True:
        return False
    return _v267_history_locked(connection, initial_registry=initial_registry, initial_digest=initial_digest, initial_generation=initial_generation, final_generation=final_generation, final_digest=final_digest, expected_registry_id=expected_registry_id, governance_pins=governance_pins, expected_schema_digest=expected_schema_digest, succession_schema_digest=succession_schema_digest, fence_schema_digest=fence_schema_digest, epoch_schema_digest=epoch_schema_digest, receipt_schema_digest=receipt_schema_digest, previous_schema_digest=previous_schema_digest, migration_generation=migration_generation, migration_digest=migration_digest, epoch_generation=epoch_generation, epoch_digest=epoch_digest, fence_generation=fence_generation, fence_digest=fence_digest, succession_generation=succession_generation, succession_digest=succession_digest, fifth_generation=fifth_generation, fifth_digest=fifth_digest, fifth_schema_digest=fifth_schema_digest, sixth_generation=sixth_generation, sixth_digest=sixth_digest, fifth_receipt_digest=fifth_receipt_digest, sixth_schema_digest=sixth_schema_digest, sixth_receipt_digest=sixth_receipt_digest, seventh_generation=seventh_generation, seventh_digest=seventh_digest, protected_schema_digest=protected_schema_digest, protection_generation=protection_generation, protection_digest=protection_digest)


def verify_v262_octuple_lineage_snapshot(
    database: str, initial_registry: bytes, initial_digest: bytes, *,
    initial_generation: int, final_generation: int, final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    expected_schema_digest: bytes, succession_schema_digest: bytes,
    fence_schema_digest: bytes, epoch_schema_digest: bytes,
    receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes,
    sixth_schema_digest: bytes, sixth_receipt_digest: bytes,
    seventh_generation: int, seventh_digest: bytes,
    protected_schema_digest: bytes, protection_generation: int, protection_digest: bytes
) -> bool:
    """Read-only authenticated snapshot; never grants authorization."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            return _v263_verify_locked(connection, initial_registry=initial_registry, initial_digest=initial_digest, initial_generation=initial_generation, final_generation=final_generation, final_digest=final_digest, expected_registry_id=expected_registry_id, governance_pins=governance_pins, expected_schema_digest=expected_schema_digest, succession_schema_digest=succession_schema_digest, fence_schema_digest=fence_schema_digest, epoch_schema_digest=epoch_schema_digest, receipt_schema_digest=receipt_schema_digest, previous_schema_digest=previous_schema_digest, migration_generation=migration_generation, migration_digest=migration_digest, epoch_generation=epoch_generation, epoch_digest=epoch_digest, fence_generation=fence_generation, fence_digest=fence_digest, succession_generation=succession_generation, succession_digest=succession_digest, fifth_generation=fifth_generation, fifth_digest=fifth_digest, fifth_schema_digest=fifth_schema_digest, sixth_generation=sixth_generation, sixth_digest=sixth_digest, fifth_receipt_digest=fifth_receipt_digest, sixth_schema_digest=sixth_schema_digest, sixth_receipt_digest=sixth_receipt_digest, seventh_generation=seventh_generation, seventh_digest=seventh_digest, protected_schema_digest=protected_schema_digest, protection_generation=protection_generation, protection_digest=protection_digest)
        finally:
            connection.close()
    except Exception:
        return False



def advance_v263_octuple_lineage_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, succession_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes,
    sixth_schema_digest: bytes, sixth_receipt_digest: bytes,
    seventh_generation: int, seventh_digest: bytes,
    protected_schema_digest: bytes, protection_generation: int, protection_digest: bytes
) -> bool:
    """Atomic synthetic checkpoint update; never authorizes issuance."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA recursive_triggers=ON")
            connection.execute("BEGIN IMMEDIATE")
            anchors = dict(
                initial_registry=initial_registry,
                initial_digest=initial_digest,
                initial_generation=initial_generation,
                expected_registry_id=expected_registry_id,
                governance_pins=expected_governance_digests,
                expected_schema_digest=expected_schema_digest,
                succession_schema_digest=succession_schema_digest,
                fence_schema_digest=fence_schema_digest,
                epoch_schema_digest=epoch_schema_digest,
                receipt_schema_digest=receipt_schema_digest,
                previous_schema_digest=previous_schema_digest,
                migration_generation=migration_generation,
                migration_digest=migration_digest,
                epoch_generation=epoch_generation,
                epoch_digest=epoch_digest,
                fence_generation=fence_generation,
                fence_digest=fence_digest,
                succession_generation=succession_generation,
                succession_digest=succession_digest,
                fifth_generation=fifth_generation,
                fifth_digest=fifth_digest,
                fifth_schema_digest=fifth_schema_digest,
                sixth_generation=sixth_generation,
                sixth_digest=sixth_digest,
                fifth_receipt_digest=fifth_receipt_digest,
                sixth_schema_digest=sixth_schema_digest,
                sixth_receipt_digest=sixth_receipt_digest,
                seventh_generation=seventh_generation,
                seventh_digest=seventh_digest,
                protected_schema_digest=protected_schema_digest,
                protection_generation=protection_generation,
                protection_digest=protection_digest)
            if _v263_verify_locked(connection, final_generation=previous_generation,
                                   final_digest=previous_digest, **anchors) is not True:
                return False
            before = _v263_all_receipt_rows_locked(connection)
            connection.create_function("pp_v254_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE main.pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO main.pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v263_verify_locked(connection, final_generation=successor_generation,
                                   final_digest=successor_digest, **anchors) is not True:
                return False
            if _v263_all_receipt_rows_locked(connection) != before:
                return False
            connection.commit()
            return True
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
    except Exception:
        return False


def _v263_all_receipt_rows_locked(connection):
    rows = connection.execute("SELECT * FROM main.pp_protection_receipt_v261 LIMIT 2").fetchall()
    if len(rows) != 1:
        raise ValueError("protection receipt cardinality")
    return _v261_receipt_rows_locked(connection) + (rows[0],)


# v264: independently provisioned witness floor; no authorization.
def v264_witness_message(registry_id, generation, digest, protected_schema_digest,
                         receipt_digests, witness_pins):
    if (type(registry_id) is not str or not 1 <= len(registry_id) <= 256
            or type(generation) is not int or not 1 <= generation <= 2**63 - 1
            or type(receipt_digests) is not tuple or len(receipt_digests) != 8
            or type(witness_pins) is not tuple or len(witness_pins) != 2):
        raise ValueError("invalid witness context")
    values = (digest, protected_schema_digest) + receipt_digests + witness_pins
    if any(type(value) is not bytes or len(value) != 32 for value in values):
        raise ValueError("invalid witness digest")
    if witness_pins[0] >= witness_pins[1]:
        raise ValueError("noncanonical or duplicate witness pins")
    return b"PALACO-PP:EXTERNAL-CHECKPOINT:v264\x00" + json.dumps(
        [registry_id, generation, digest.hex(), protected_schema_digest.hex(),
         [value.hex() for value in receipt_digests],
         [value.hex() for value in witness_pins]],
        ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _v265_witness_locked(
        connection, initial_registry: bytes, initial_digest: bytes, *,
        witness_generation: int, witness_digest: bytes,
        minimum_generation: int, minimum_digest: bytes,
        witness_keys: tuple, witness_signatures: tuple, expected_witness_pins: tuple,
        **anchors) -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if (type(minimum_generation) is not int or type(witness_generation) is not int
                or type(anchors["initial_generation"]) is not int
                or type(anchors["final_generation"]) is not int
                or not anchors["initial_generation"] <= minimum_generation <= witness_generation <= anchors["final_generation"]
                or type(minimum_digest) is not bytes or len(minimum_digest) != 32):
            return False
        for items, size in ((witness_keys, 32), (witness_signatures, 64),
                            (expected_witness_pins, 32)):
            if (type(items) is not tuple or len(items) != 2
                    or any(type(item) is not bytes or len(item) != size for item in items)):
                return False
        if expected_witness_pins[0] >= expected_witness_pins[1]:
            return False
        if tuple(hashlib.sha256(key).digest() for key in witness_keys) != expected_witness_pins:
            return False
        if set(expected_witness_pins).intersection(anchors["governance_pins"]):
            return False
        if _v263_verify_locked(connection, initial_registry, initial_digest, **anchors) is not True:
            return False
        registry_id = anchors["expected_registry_id"]
        for generation, digest in ((minimum_generation, minimum_digest),
                                   (witness_generation, witness_digest)):
            if _v252_historical_anchor_locked(
                    connection, registry_id, anchors["initial_generation"],
                    initial_digest, generation, digest) is not True:
                return False
        if witness_generation < anchors["protection_generation"]:
            return False
        rows = _v263_all_receipt_rows_locked(connection)
        protocols = (227, 232, 236, 240, 244, 250, 256, 261)
        receipt_digests = tuple(_v261_receipt_row_digest(p, row)
                                for p, row in zip(protocols, rows))
        message = v264_witness_message(
            registry_id, witness_generation, witness_digest,
            anchors["protected_schema_digest"], receipt_digests, expected_witness_pins)
        for key, signature in zip(witness_keys, witness_signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        return True
    except Exception:
        return False


def verify_v264_external_checkpoint_snapshot(
        database: str, initial_registry: bytes, initial_digest: bytes, *,
        witness_generation: int, witness_digest: bytes,
        minimum_generation: int, minimum_digest: bytes,
        witness_keys: tuple, witness_signatures: tuple, expected_witness_pins: tuple,
        **anchors) -> bool:
    """Verify a caller-provisioned signed floor on one read-only SQLite snapshot.

    The caller must independently retain the minimum checkpoint and witness pins.
    This is not a trusted clock, witness publication service, or authorization gate.
    """
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            return _v265_witness_locked(connection, initial_registry, initial_digest,
                witness_generation=witness_generation, witness_digest=witness_digest, minimum_generation=minimum_generation, minimum_digest=minimum_digest, witness_keys=witness_keys, witness_signatures=witness_signatures, expected_witness_pins=expected_witness_pins, **anchors)
        finally:
            connection.close()
    except Exception:
        return False


def advance_v265_witness_bound_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, succession_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes,
    sixth_schema_digest: bytes, sixth_receipt_digest: bytes,
    seventh_generation: int, seventh_digest: bytes,
    protected_schema_digest: bytes, protection_generation: int, protection_digest: bytes,
    witness_generation: int, witness_digest: bytes,
    minimum_generation: int, minimum_digest: bytes,
    witness_keys: tuple, witness_signatures: tuple, expected_witness_pins: tuple
) -> bool:
    """Atomic synthetic update with independently provisioned witness floor."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA recursive_triggers=ON")
            connection.execute("BEGIN IMMEDIATE")
            anchors = dict(
                initial_registry=initial_registry,
                initial_digest=initial_digest,
                initial_generation=initial_generation,
                expected_registry_id=expected_registry_id,
                governance_pins=expected_governance_digests,
                expected_schema_digest=expected_schema_digest,
                succession_schema_digest=succession_schema_digest,
                fence_schema_digest=fence_schema_digest,
                epoch_schema_digest=epoch_schema_digest,
                receipt_schema_digest=receipt_schema_digest,
                previous_schema_digest=previous_schema_digest,
                migration_generation=migration_generation,
                migration_digest=migration_digest,
                epoch_generation=epoch_generation,
                epoch_digest=epoch_digest,
                fence_generation=fence_generation,
                fence_digest=fence_digest,
                succession_generation=succession_generation,
                succession_digest=succession_digest,
                fifth_generation=fifth_generation,
                fifth_digest=fifth_digest,
                fifth_schema_digest=fifth_schema_digest,
                sixth_generation=sixth_generation,
                sixth_digest=sixth_digest,
                fifth_receipt_digest=fifth_receipt_digest,
                sixth_schema_digest=sixth_schema_digest,
                sixth_receipt_digest=sixth_receipt_digest,
                seventh_generation=seventh_generation,
                seventh_digest=seventh_digest,
                protected_schema_digest=protected_schema_digest,
                protection_generation=protection_generation,
                protection_digest=protection_digest)
            witness = dict(witness_generation=witness_generation, witness_digest=witness_digest, minimum_generation=minimum_generation, minimum_digest=minimum_digest, witness_keys=witness_keys, witness_signatures=witness_signatures, expected_witness_pins=expected_witness_pins)
            if _v265_witness_locked(connection, final_generation=previous_generation,
                                     **witness,
                                   final_digest=previous_digest, **anchors) is not True:
                return False
            before = _v263_all_receipt_rows_locked(connection)
            connection.create_function("pp_v254_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE main.pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO main.pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v265_witness_locked(connection, final_generation=successor_generation,
                                     **witness,
                                   final_digest=successor_digest, **anchors) is not True:
                return False
            if _v263_all_receipt_rows_locked(connection) != before:
                return False
            connection.commit()
            return True
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
    except Exception:
        return False


# v266: additive, signed storage fence. Legacy catalog hashes are not rewritten.
_V266_ENFORCEMENT_SQL = (
    "CREATE TABLE pp_witness_receipt_v266 (singleton INTEGER PRIMARY KEY CHECK(singleton=1), statement BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, signature1 BLOB NOT NULL, signature2 BLOB NOT NULL)",
    "CREATE TRIGGER pp_witness_v266_no_update BEFORE UPDATE ON pp_witness_receipt_v266 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END",
    "CREATE TRIGGER pp_witness_v266_no_delete BEFORE DELETE ON pp_witness_receipt_v266 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END",
    "CREATE TRIGGER pp_witness_v266_no_replace BEFORE INSERT ON pp_witness_receipt_v266 WHEN EXISTS (SELECT 1 FROM pp_witness_receipt_v266) BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END",
) + tuple(
    "CREATE TRIGGER pp_witness_v266_" + label + "_" + operation.lower()
    + " BEFORE " + operation + " ON " + table
    + " WHEN pp_v266_writer() IS NOT 1 BEGIN SELECT RAISE(ABORT, 'witness writer required'); END"
    for label, table in (("checkpoint", "pp_governance_checkpoint_v218"),
                         ("journal", "pp_governance_journal_v219"))
    for operation in ("INSERT", "UPDATE", "DELETE")
)


def _v266_catalog_locked(connection):
    rows = connection.execute(
        "SELECT type,name,tbl_name,sql FROM main.sqlite_schema "
        "ORDER BY type,name,tbl_name LIMIT 63").fetchall()
    if not 1 <= len(rows) <= 62:
        raise ValueError("catalog cardinality")
    for kind, name, table, sql in rows:
        if (kind not in ("table", "index", "trigger")
                or type(name) is not str or type(table) is not str
                or not 1 <= len(name) <= 128 or not 1 <= len(table) <= 128
                or (sql is not None and (type(sql) is not str or len(sql) > 8192))):
            raise ValueError("catalog object")
    def encode(objects):
        result = json.dumps({"schema": "palaco-pp-storage-catalog-v1", "objects": objects},
                            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                            allow_nan=False).encode("ascii")
        if len(result) > 65536:
            raise ValueError("catalog size")
        return result
    additions = {sql.split()[2]: sql for sql in _V266_ENFORCEMENT_SQL}
    seen = set()
    historical = []
    for kind, name, table, sql in rows:
        if name in additions:
            expected_kind = "table" if name == "pp_witness_receipt_v266" else "trigger"
            if kind != expected_kind or sql != additions[name] or name in seen:
                raise ValueError("enforcement definition")
            seen.add(name)
        else:
            historical.append((kind, name, table, sql))
    if seen != set(additions) or not 1 <= len(historical) <= 52:
        raise ValueError("enforcement cardinality")
    return encode(historical), encode(rows)


def v266_enforcement_message(witness_message, previous_catalog_digest,
                             successor_catalog_digest, governance_pins):
    if (type(witness_message) is not bytes or not 1 <= len(witness_message) <= 8192
            or type(governance_pins) is not tuple or len(governance_pins) != 2):
        raise ValueError("enforcement context")
    values = (previous_catalog_digest, successor_catalog_digest) + governance_pins
    if any(type(value) is not bytes or len(value) != 32 for value in values):
        raise ValueError("enforcement digest")
    if governance_pins[0] >= governance_pins[1] or previous_catalog_digest == successor_catalog_digest:
        raise ValueError("enforcement pins or catalog")
    return b"PALACO-PP:WITNESS-ENFORCEMENT:v266\x00" + json.dumps(
        [hashlib.sha256(witness_message).hexdigest(),
         [value.hex() for value in values]], separators=(",", ":")).encode("ascii")


def install_v266_witness_enforcement(database, initial_registry, initial_digest, *,
                                      successor_catalog_digest, enforcement_keys,
                                      enforcement_signatures, witness_generation,
                                      witness_digest, minimum_generation, minimum_digest,
                                      witness_keys, witness_signatures, expected_witness_pins,
                                      **anchors):
    """Signed, atomic draft migration; intentionally freezes all legacy writers."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if type(database) is not str or not database or database == ":memory:":
            return False
        for items, size in ((enforcement_keys, 32), (enforcement_signatures, 64)):
            if (type(items) is not tuple or len(items) != 2
                    or any(type(item) is not bytes or len(item) != size for item in items)):
                return False
        pins = tuple(sorted(anchors["governance_pins"]))
        if tuple(hashlib.sha256(key).digest() for key in enforcement_keys) != pins:
            return False
        # The migration itself must be witnessed at the exact current head.
        if witness_generation != anchors["final_generation"] or witness_digest != anchors["final_digest"]:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA recursive_triggers=ON")
            connection.execute("BEGIN IMMEDIATE")
            if _v265_witness_locked(connection, initial_registry, initial_digest,
                    witness_generation=witness_generation, witness_digest=witness_digest,
                    minimum_generation=minimum_generation, minimum_digest=minimum_digest,
                    witness_keys=witness_keys, witness_signatures=witness_signatures,
                    expected_witness_pins=expected_witness_pins, **anchors) is not True:
                return False
            before = _v263_all_receipt_rows_locked(connection)
            previous_catalog = _v261_storage_schema_manifest(connection)
            protocols = (227, 232, 236, 240, 244, 250, 256, 261)
            row_digests = tuple(_v261_receipt_row_digest(p, row)
                                for p, row in zip(protocols, before))
            witness_message = v264_witness_message(
                anchors["expected_registry_id"], witness_generation, witness_digest,
                anchors["protected_schema_digest"], row_digests, expected_witness_pins)
            message = v266_enforcement_message(
                witness_message, anchors["protected_schema_digest"],
                successor_catalog_digest, pins)
            for key, signature in zip(enforcement_keys, enforcement_signatures):
                Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
            for sql in _V266_ENFORCEMENT_SQL:
                connection.execute(sql)
            receipt = (1, message, *enforcement_keys, *enforcement_signatures)
            connection.execute("INSERT INTO main.pp_witness_receipt_v266 VALUES (?,?,?,?,?,?)", receipt)
            historical, current = _v266_catalog_locked(connection)
            if historical != previous_catalog or verify_external_integrity_evidence(
                    current, successor_catalog_digest, max_bytes=65536) is not True:
                return False
            if _v263_all_receipt_rows_locked(connection) != before:
                return False
            if connection.execute("SELECT * FROM main.pp_witness_receipt_v266 LIMIT 2").fetchall() != [receipt]:
                return False
            if _v222_audit_locked(connection, anchors["expected_registry_id"], initial_registry,
                    initial_digest, anchors["initial_generation"], anchors["final_generation"],
                    anchors["final_digest"], anchors["governance_pins"]) is not True:
                return False
            connection.commit()
            return True
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
    except Exception:
        return False


# v267: read-only reconstruction of the pre-enforcement catalog.
def _v267_historical_schema_locked(connection, catalog, historical_schema_digest, protected_schema_digest, registry_id):
    from pp_v260_receipt_protection import REPLACEMENT_GUARD_SQL
    if verify_external_integrity_evidence(catalog, protected_schema_digest, max_bytes=65536) is not True:
        return False
    manifest = json.loads(catalog)
    additions = {sql.split()[2]: sql for sql in REPLACEMENT_GUARD_SQL + _V261_PROTECTION_SQL}
    seen = set()
    historical = []
    for kind, name, table, sql in manifest["objects"]:
        if name in additions:
            expected_kind = "table" if name == "pp_protection_receipt_v261" else "trigger"
            if kind != expected_kind or sql != additions[name] or name in seen:
                return False
            seen.add(name)
        else:
            historical.append([kind, name, table, sql])
    if seen != set(additions) or not 1 <= len(historical) <= 41:
        return False
    original = json.dumps({"schema": "palaco-pp-storage-catalog-v1", "objects": historical},
                          sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                          allow_nan=False).encode("ascii")
    if verify_external_integrity_evidence(original, historical_schema_digest, max_bytes=65536) is not True:
        return False
    expected = {sql.split()[2]: sql for sql in _V254_FENCE_SQL}
    rows = connection.execute(
        "SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' "
        "AND (name GLOB 'pp_v222_*' OR name GLOB 'pp_v225_*' "
        "OR name GLOB 'pp_v230_*' OR name GLOB 'pp_v234_*' OR name GLOB 'pp_v238_*' "
        "OR name GLOB 'pp_v242_*' OR name GLOB 'pp_v248_*' OR name GLOB 'pp_v254_*')").fetchall()
    return (dict(rows) == expected
            and connection.execute(
                "SELECT registry_id FROM main.pp_governance_checkpoint_v218 LIMIT 2"
                ).fetchall() == [(registry_id,)]
            and connection.execute(
                "SELECT 1 FROM main.pp_governance_journal_v219 WHERE registry_id<>? LIMIT 1",
                (registry_id,)).fetchone() is None)



def _v267_history_locked(
    connection, initial_registry: bytes, initial_digest: bytes, *,
    initial_generation: int, final_generation: int, final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    expected_schema_digest: bytes, succession_schema_digest: bytes,
    fence_schema_digest: bytes, epoch_schema_digest: bytes,
    receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes,
    sixth_schema_digest: bytes, sixth_receipt_digest: bytes,
    seventh_generation: int, seventh_digest: bytes,
    protected_schema_digest: bytes, protection_generation: int, protection_digest: bytes
) -> bool:
    if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                          initial_digest, initial_generation, final_generation,
                          final_digest, governance_pins) is not True:
        return False
    if _v228_receipt_locked(
            connection, previous_schema_digest, receipt_schema_digest,
            initial_digest=initial_digest, initial_generation=initial_generation,
            expected_generation=final_generation, expected_registry_id=expected_registry_id,
            governance_pins=governance_pins,
            migration_generation=migration_generation, migration_digest=migration_digest) is not True:
        return False
    if _v232_epoch_receipt_locked(
            connection, receipt_schema_digest, epoch_schema_digest,
            initial_generation=initial_generation, initial_digest=initial_digest,
            final_generation=final_generation, registry_id=expected_registry_id,
            governance_pins=governance_pins,
            migration_generation=migration_generation, migration_digest=migration_digest,
            epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
        return False
    if _v236_fence_receipt_locked(
            connection, epoch_schema_digest, fence_schema_digest,
            initial_generation=initial_generation, initial_digest=initial_digest,
            final_generation=final_generation, registry_id=expected_registry_id,
            governance_pins=governance_pins, migration_generation=migration_generation,
            migration_digest=migration_digest, epoch_generation=epoch_generation,
            epoch_digest=epoch_digest, fence_generation=fence_generation,
            fence_digest=fence_digest) is not True:
        return False
    if _v240_succession_receipt_locked(
            connection, fence_schema_digest, succession_schema_digest,
            initial_generation=initial_generation, initial_digest=initial_digest,
            final_generation=final_generation, registry_id=expected_registry_id,
            governance_pins=governance_pins, migration_generation=migration_generation,
            migration_digest=migration_digest, epoch_generation=epoch_generation,
            epoch_digest=epoch_digest, fence_generation=fence_generation,
            fence_digest=fence_digest, succession_generation=succession_generation,
            succession_digest=succession_digest) is not True:
        return False
    if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= final_generation:
        return False
    if type(sixth_generation) is not int or not fifth_generation <= sixth_generation <= final_generation:
        return False
    fifth_args = dict(registry_id=expected_registry_id, fifth_generation=fifth_generation,
        fifth_digest=fifth_digest, succession_schema_digest=succession_schema_digest,
        fifth_schema_digest=fifth_schema_digest,
        lineage=((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                 (fence_generation, fence_digest), (succession_generation, succession_digest)),
        governance_pins=governance_pins)
    fifth_before = _v245_fifth_receipt_locked(connection, **fifth_args)
    if fifth_before is None:
        return False
    if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                         initial_digest, fifth_generation, fifth_digest) is not True:
        return False
    sixth_args = (expected_registry_id, sixth_generation, sixth_digest,
                  fifth_schema_digest, sixth_schema_digest,
                  fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),),
                  governance_pins)
    sixth_before = _v251_sixth_receipt_locked(connection, sixth_args, fifth_before,
                                            fifth_receipt_digest)
    if sixth_before is None:
        return False
    if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                         initial_digest, sixth_generation, sixth_digest) is not True:
        return False

    if type(seventh_generation) is not int or not sixth_generation <= seventh_generation <= final_generation:
        return False
    if _v256_sixth_row_digest(sixth_before) != sixth_receipt_digest:
        return False
    if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                         initial_digest, seventh_generation, seventh_digest) is not True:
        return False
    seventh_args = (expected_registry_id, seventh_generation, seventh_digest,
                    sixth_schema_digest, expected_schema_digest,
                    fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),
                                           (sixth_generation, sixth_receipt_digest)),
                    governance_pins)
    if _v258_seventh_receipt_locked(connection, seventh_args) is None:
        return False

    if type(protection_generation) is not int or not seventh_generation <= protection_generation <= final_generation:
        return False
    if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                         initial_digest, protection_generation, protection_digest) is not True:
        return False
    if _v262_protection_receipt_locked(
            connection, expected_registry_id, protection_generation, protection_digest,
            expected_schema_digest, protected_schema_digest,
            (migration_generation, epoch_generation, fence_generation, succession_generation,
             fifth_generation, sixth_generation, seventh_generation), governance_pins) is None:
        return False
    return True



def _v267_nonuple_locked(connection, initial_registry, initial_digest, *,
                         successor_catalog_digest, enforcement_generation,
                         enforcement_digest, enforcement_witness_keys,
                         enforcement_witness_signatures, expected_witness_pins,
                         minimum_generation, minimum_digest, witness_generation,
                         witness_digest, witness_keys, witness_signatures, **anchors):
    """Authenticate all nine receipts and independent historical/current witness evidence."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        historical, current = _v266_catalog_locked(connection)
        if verify_external_integrity_evidence(current, successor_catalog_digest,
                                              max_bytes=65536) is not True:
            return False
        if _v267_historical_schema_locked(connection, historical,
                anchors["expected_schema_digest"], anchors["protected_schema_digest"],
                anchors["expected_registry_id"]) is not True:
            return False
        if _v267_history_locked(connection, initial_registry, initial_digest, **anchors) is not True:
            return False
        if any(type(g) is not int for g in (enforcement_generation, minimum_generation,
                                           witness_generation, anchors["final_generation"])):
            return False
        if not (anchors["protection_generation"] <= enforcement_generation <= witness_generation
                <= anchors["final_generation"] and
                anchors["initial_generation"] <= minimum_generation <= witness_generation):
            return False
        if type(expected_witness_pins) is not tuple or len(expected_witness_pins) != 2:
            return False
        if any(type(pin) is not bytes or len(pin) != 32 for pin in expected_witness_pins):
            return False
        if expected_witness_pins[0] >= expected_witness_pins[1]:
            return False
        governance_pins = tuple(sorted(anchors["governance_pins"]))
        if set(expected_witness_pins).intersection(governance_pins):
            return False
        registry = anchors["expected_registry_id"]
        for generation, digest in ((enforcement_generation, enforcement_digest),
                                   (minimum_generation, minimum_digest),
                                   (witness_generation, witness_digest)):
            if _v252_historical_anchor_locked(connection, registry,
                    anchors["initial_generation"], initial_digest, generation, digest) is not True:
                return False
        rows = _v263_all_receipt_rows_locked(connection)
        hashes = tuple(_v261_receipt_row_digest(p, row) for p, row in
                       zip((227, 232, 236, 240, 244, 250, 256, 261), rows))
        def verify_witness(generation, digest, keys, signatures):
            for values, size in ((keys, 32), (signatures, 64)):
                if (type(values) is not tuple or len(values) != 2
                        or any(type(value) is not bytes or len(value) != size for value in values)):
                    raise ValueError("witness shape")
            if tuple(hashlib.sha256(key).digest() for key in keys) != expected_witness_pins:
                raise ValueError("witness pins")
            message = v264_witness_message(registry, generation, digest,
                        anchors["protected_schema_digest"], hashes, expected_witness_pins)
            for key, signature in zip(keys, signatures):
                Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
            return message
        historical_witness = verify_witness(enforcement_generation, enforcement_digest,
                                            enforcement_witness_keys, enforcement_witness_signatures)
        verify_witness(witness_generation, witness_digest, witness_keys, witness_signatures)
        expected = v266_enforcement_message(historical_witness,
                    anchors["protected_schema_digest"], successor_catalog_digest, governance_pins)
        stored = connection.execute(
            "SELECT * FROM main.pp_witness_receipt_v266 LIMIT 2").fetchall()
        if len(stored) != 1 or len(stored[0]) != 6:
            return False
        row = stored[0]
        if row[0] != 1 or row[1] != expected:
            return False
        keys, signatures = row[2:4], row[4:6]
        if any(type(k) is not bytes or len(k) != 32 for k in keys):
            return False
        if any(type(sig) is not bytes or len(sig) != 64 for sig in signatures):
            return False
        if tuple(hashlib.sha256(key).digest() for key in keys) != governance_pins:
            return False
        for key, signature in zip(keys, signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, expected)
        return True
    except Exception:
        return False


def verify_v267_nonuple_lineage_snapshot(database, initial_registry, initial_digest, **anchors):
    """Independent read-only snapshot; caller retains historical witness evidence and floor."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            return _v267_nonuple_locked(connection, initial_registry, initial_digest, **anchors) is True
        finally:
            connection.close()
    except Exception:
        return False


# v268: immutable nine-receipt snapshot, including the signed storage transition.
def _v268_all_receipt_rows_locked(connection):
    rows = connection.execute(
        "SELECT * FROM main.pp_witness_receipt_v266 LIMIT 2").fetchall()
    if len(rows) != 1 or len(rows[0]) != 6:
        raise ValueError("enforcement receipt cardinality")
    return _v263_all_receipt_rows_locked(connection) + (rows[0],)


def advance_v268_nonuple_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, succession_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes,
    sixth_schema_digest: bytes, sixth_receipt_digest: bytes,
    seventh_generation: int, seventh_digest: bytes,
    protected_schema_digest: bytes, protection_generation: int, protection_digest: bytes,
    witness_generation: int, witness_digest: bytes,
    minimum_generation: int, minimum_digest: bytes,
    witness_keys: tuple, witness_signatures: tuple, expected_witness_pins: tuple,
    successor_catalog_digest: bytes, enforcement_generation: int, enforcement_digest: bytes,
    enforcement_witness_keys: tuple, enforcement_witness_signatures: tuple
) -> bool:
    """Atomic nine-receipt synthetic update; never authorizes issuance."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA recursive_triggers=ON")
            connection.execute("BEGIN IMMEDIATE")
            anchors = dict(
                initial_registry=initial_registry,
                initial_digest=initial_digest,
                initial_generation=initial_generation,
                expected_registry_id=expected_registry_id,
                governance_pins=expected_governance_digests,
                expected_schema_digest=expected_schema_digest,
                succession_schema_digest=succession_schema_digest,
                fence_schema_digest=fence_schema_digest,
                epoch_schema_digest=epoch_schema_digest,
                receipt_schema_digest=receipt_schema_digest,
                previous_schema_digest=previous_schema_digest,
                migration_generation=migration_generation,
                migration_digest=migration_digest,
                epoch_generation=epoch_generation,
                epoch_digest=epoch_digest,
                fence_generation=fence_generation,
                fence_digest=fence_digest,
                succession_generation=succession_generation,
                succession_digest=succession_digest,
                fifth_generation=fifth_generation,
                fifth_digest=fifth_digest,
                fifth_schema_digest=fifth_schema_digest,
                sixth_generation=sixth_generation,
                sixth_digest=sixth_digest,
                fifth_receipt_digest=fifth_receipt_digest,
                sixth_schema_digest=sixth_schema_digest,
                sixth_receipt_digest=sixth_receipt_digest,
                seventh_generation=seventh_generation,
                seventh_digest=seventh_digest,
                protected_schema_digest=protected_schema_digest,
                protection_generation=protection_generation,
                protection_digest=protection_digest)
            witness = dict(witness_generation=witness_generation, witness_digest=witness_digest, minimum_generation=minimum_generation, minimum_digest=minimum_digest, witness_keys=witness_keys, witness_signatures=witness_signatures, expected_witness_pins=expected_witness_pins,
                successor_catalog_digest=successor_catalog_digest,
                enforcement_generation=enforcement_generation, enforcement_digest=enforcement_digest,
                enforcement_witness_keys=enforcement_witness_keys,
                enforcement_witness_signatures=enforcement_witness_signatures)
            if _v267_nonuple_locked(connection, final_generation=previous_generation,
                                     **witness,
                                   final_digest=previous_digest, **anchors) is not True:
                return False
            before = _v268_all_receipt_rows_locked(connection)
            # Only expose capabilities after all nine receipts and witness evidence pass.
            connection.create_function("pp_v254_writer", 0, lambda: 1)
            connection.create_function("pp_v266_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE main.pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO main.pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v267_nonuple_locked(connection, final_generation=successor_generation,
                                     **witness,
                                   final_digest=successor_digest, **anchors) is not True:
                return False
            if _v268_all_receipt_rows_locked(connection) != before:
                return False
            connection.create_function("pp_v266_writer", 0, None)
            connection.create_function("pp_v254_writer", 0, None)
            connection.commit()
            return True
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
    except Exception:
        return False


# v269: externally anchored witness succession, independent of storage mutation.
def v269_witness_roster_digest(epoch, pins, previous_digest):
    if (type(epoch) is not int or not 1 <= epoch <= 2**63 - 1
            or type(pins) is not tuple or len(pins) != 2
            or any(type(pin) is not bytes or len(pin) != 32 for pin in pins)
            or pins[0] >= pins[1]
            or type(previous_digest) is not bytes or len(previous_digest) != 32):
        raise ValueError("invalid witness roster")
    return hashlib.sha256(b"PALACO-PP:WITNESS-ROSTER:v269\x00" + json.dumps(
        [epoch, [pin.hex() for pin in pins], previous_digest.hex()],
        separators=(",", ":")).encode("ascii")).digest()


def v269_witness_succession_message(registry_id, previous_epoch, previous_digest,
                                    successor_digest, effective_generation,
                                    effective_digest):
    if (type(registry_id) is not str or not 1 <= len(registry_id) <= 256
            or type(previous_epoch) is not int or not 1 <= previous_epoch < 2**63 - 1
            or type(effective_generation) is not int or not 1 <= effective_generation <= 2**63 - 1
            or any(type(value) is not bytes or len(value) != 32 for value in
                   (previous_digest, successor_digest, effective_digest))):
        raise ValueError("invalid succession context")
    return b"PALACO-PP:WITNESS-SUCCESSION:v269\x00" + json.dumps(
        [registry_id, previous_epoch, previous_digest.hex(), successor_digest.hex(),
         effective_generation, effective_digest.hex()], ensure_ascii=True,
        separators=(",", ":")).encode("ascii")


def verify_v269_witness_succession(*, registry_id, initial_epoch, initial_pins,
                                   expected_initial_roster_digest, transitions,
                                   governance_pins, minimum_epoch,
                                   minimum_roster_digest, expected_final_epoch,
                                   expected_final_roster_digest):
    """Offline roster verification; returns immutable epoch history or None.

    Root, minimum and final roster digests are independent caller anchors.
    Transition activation checkpoints still require authenticated ledger binding.
    Each transition requires both outgoing and both incoming signatures.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if (type(registry_id) is not str or not 1 <= len(registry_id) <= 256
                or type(transitions) is not tuple or len(transitions) > 1024
                or type(governance_pins) is not tuple or len(governance_pins) != 2
                or any(type(pin) is not bytes or len(pin) != 32 for pin in governance_pins)
                or len(set(governance_pins)) != 2
                or any(type(epoch) is not int for epoch in
                       (initial_epoch, minimum_epoch, expected_final_epoch))
                or not 1 <= initial_epoch <= minimum_epoch <= expected_final_epoch
                or expected_final_epoch != initial_epoch + len(transitions)
                or any(type(digest) is not bytes or len(digest) != 32 for digest in
                       (expected_initial_roster_digest, minimum_roster_digest,
                        expected_final_roster_digest))):
            return None
        digest = v269_witness_roster_digest(initial_epoch, initial_pins, bytes(32))
        if digest != expected_initial_roster_digest or set(initial_pins).intersection(governance_pins):
            return None
        epoch, pins = initial_epoch, initial_pins
        history = [(epoch, pins, digest, 0, bytes(32))]
        retired = set()
        last_generation = 0
        def verify_pair(keys, signatures, expected_pins, message):
            for values, size in ((keys, 32), (signatures, 64)):
                if (type(values) is not tuple or len(values) != 2
                        or any(type(value) is not bytes or len(value) != size for value in values)):
                    raise ValueError("invalid signature pair")
            if tuple(hashlib.sha256(key).digest() for key in keys) != expected_pins:
                raise ValueError("key pin mismatch")
            for key, signature in zip(keys, signatures):
                Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        for transition in transitions:
            if type(transition) is not tuple or len(transition) != 7:
                return None
            successor_pins, generation, checkpoint_digest, old_keys, old_sigs, new_keys, new_sigs = transition
            successor_digest = v269_witness_roster_digest(epoch + 1, successor_pins, digest)
            if (type(generation) is not int or generation <= last_generation
                    or successor_pins == pins
                    or set(successor_pins).intersection(retired)
                    or set(successor_pins).intersection(governance_pins)):
                return None
            message = v269_witness_succession_message(
                registry_id, epoch, digest, successor_digest, generation, checkpoint_digest)
            verify_pair(old_keys, old_sigs, pins, message)
            verify_pair(new_keys, new_sigs, successor_pins, message)
            retired.update(set(pins) - set(successor_pins))
            epoch, pins, digest = epoch + 1, successor_pins, successor_digest
            last_generation = generation
            history.append((epoch, pins, digest, generation, checkpoint_digest))
        if (history[minimum_epoch - initial_epoch][2] != minimum_roster_digest
                or epoch != expected_final_epoch or digest != expected_final_roster_digest):
            return None
        return tuple(history)
    except Exception:
        return None


# v270: roster activation is checked on the same authenticated SQLite snapshot.
def _v270_pins_at_generation(history, generation):
    if type(generation) is not int or generation < 0:
        raise ValueError("invalid witness generation")
    for _, pins, _, activation, _ in reversed(history):
        if activation <= generation:
            return pins
    raise ValueError("no active witness roster")


def _v270_nonuple_locked(connection, initial_registry, initial_digest, *,
                         successor_catalog_digest, enforcement_generation,
                         enforcement_digest, enforcement_witness_keys,
                         enforcement_witness_signatures, roster_initial_epoch,
                         roster_initial_pins, roster_initial_digest, roster_transitions,
                         roster_minimum_epoch, roster_minimum_digest, roster_final_epoch,
                         roster_final_digest,
                         minimum_generation, minimum_digest, witness_generation,
                         witness_digest, witness_keys, witness_signatures, **anchors):
    """Authenticate all nine receipts and independent historical/current witness evidence."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        historical, current = _v266_catalog_locked(connection)
        if verify_external_integrity_evidence(current, successor_catalog_digest,
                                              max_bytes=65536) is not True:
            return False
        if _v267_historical_schema_locked(connection, historical,
                anchors["expected_schema_digest"], anchors["protected_schema_digest"],
                anchors["expected_registry_id"]) is not True:
            return False
        if _v267_history_locked(connection, initial_registry, initial_digest, **anchors) is not True:
            return False
        if any(type(g) is not int for g in (enforcement_generation, minimum_generation,
                                           witness_generation, anchors["final_generation"])):
            return False
        if not (anchors["protection_generation"] <= enforcement_generation <= witness_generation
                <= anchors["final_generation"] and
                anchors["initial_generation"] <= minimum_generation <= witness_generation):
            return False
        governance_pins = tuple(sorted(anchors["governance_pins"]))
        registry = anchors["expected_registry_id"]
        history = verify_v269_witness_succession(
            registry_id=registry, initial_epoch=roster_initial_epoch,
            initial_pins=roster_initial_pins,
            expected_initial_roster_digest=roster_initial_digest,
            transitions=roster_transitions, governance_pins=anchors["governance_pins"],
            minimum_epoch=roster_minimum_epoch, minimum_roster_digest=roster_minimum_digest,
            expected_final_epoch=roster_final_epoch, expected_final_roster_digest=roster_final_digest)
        if history is None:
            return False
        for _, _, _, activation, digest in history[1:]:
            if not anchors["initial_generation"] <= activation <= anchors["final_generation"]:
                return False
            if _v252_historical_anchor_locked(connection, registry,
                    anchors["initial_generation"], initial_digest, activation, digest) is not True:
                return False
        # The successor pair is active inclusively at its signed activation checkpoint.
        # Historical enforcement may use an earlier epoch, but current evidence must
        # belong to the roster active at the authenticated final checkpoint.
        historical_pins = _v270_pins_at_generation(history, enforcement_generation)
        current_pins = _v270_pins_at_generation(history, witness_generation)
        if current_pins != history[-1][1] or witness_generation < history[-1][3]:
            return False
        if _v270_pins_at_generation(history, anchors["final_generation"]) != current_pins:
            return False
        for generation, digest in ((enforcement_generation, enforcement_digest),
                                   (minimum_generation, minimum_digest),
                                   (witness_generation, witness_digest)):
            if _v252_historical_anchor_locked(connection, registry,
                    anchors["initial_generation"], initial_digest, generation, digest) is not True:
                return False
        rows = _v263_all_receipt_rows_locked(connection)
        hashes = tuple(_v261_receipt_row_digest(p, row) for p, row in
                       zip((227, 232, 236, 240, 244, 250, 256, 261), rows))
        def verify_witness(generation, digest, keys, signatures, expected_witness_pins):
            for values, size in ((keys, 32), (signatures, 64)):
                if (type(values) is not tuple or len(values) != 2
                        or any(type(value) is not bytes or len(value) != size for value in values)):
                    raise ValueError("witness shape")
            if tuple(hashlib.sha256(key).digest() for key in keys) != expected_witness_pins:
                raise ValueError("witness pins")
            message = v264_witness_message(registry, generation, digest,
                        anchors["protected_schema_digest"], hashes, expected_witness_pins)
            for key, signature in zip(keys, signatures):
                Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
            return message
        historical_witness = verify_witness(enforcement_generation, enforcement_digest,
                                            enforcement_witness_keys, enforcement_witness_signatures, historical_pins)
        verify_witness(witness_generation, witness_digest, witness_keys, witness_signatures, current_pins)
        expected = v266_enforcement_message(historical_witness,
                    anchors["protected_schema_digest"], successor_catalog_digest, governance_pins)
        stored = connection.execute(
            "SELECT * FROM main.pp_witness_receipt_v266 LIMIT 2").fetchall()
        if len(stored) != 1 or len(stored[0]) != 6:
            return False
        row = stored[0]
        if row[0] != 1 or row[1] != expected:
            return False
        keys, signatures = row[2:4], row[4:6]
        if any(type(k) is not bytes or len(k) != 32 for k in keys):
            return False
        if any(type(sig) is not bytes or len(sig) != 64 for sig in signatures):
            return False
        if tuple(hashlib.sha256(key).digest() for key in keys) != governance_pins:
            return False
        for key, signature in zip(keys, signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, expected)
        return True
    except Exception:
        return False


def verify_v270_ledger_bound_nonuple_snapshot(database, initial_registry, initial_digest, **anchors):
    """Read-only roster-bound proof; external roster anchors remain mandatory."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            return _v270_nonuple_locked(connection, initial_registry, initial_digest, **anchors) is True
        finally:
            connection.close()
    except Exception:
        return False


# v271: succession-aware atomic writer; roster activation must precede mutation.
def advance_v271_succession_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, succession_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes,
    sixth_schema_digest: bytes, sixth_receipt_digest: bytes,
    seventh_generation: int, seventh_digest: bytes,
    protected_schema_digest: bytes, protection_generation: int, protection_digest: bytes,
    witness_generation: int, witness_digest: bytes,
    minimum_generation: int, minimum_digest: bytes,
    witness_keys: tuple, witness_signatures: tuple,
    roster_initial_epoch: int, roster_initial_pins: tuple, roster_initial_digest: bytes,
    roster_transitions: tuple, roster_minimum_epoch: int, roster_minimum_digest: bytes,
    roster_final_epoch: int, roster_final_digest: bytes,
    successor_catalog_digest: bytes, enforcement_generation: int, enforcement_digest: bytes,
    enforcement_witness_keys: tuple, enforcement_witness_signatures: tuple
) -> bool:
    """Atomic roster-bound synthetic update; never authorizes issuance."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        # Require a current-head witness, not merely a historical valid signature.
        if (type(witness_generation) is not int or witness_generation != previous_generation
                or type(witness_digest) is not bytes or witness_digest != previous_digest):
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA recursive_triggers=ON")
            connection.execute("BEGIN IMMEDIATE")
            anchors = dict(
                initial_registry=initial_registry,
                initial_digest=initial_digest,
                initial_generation=initial_generation,
                expected_registry_id=expected_registry_id,
                governance_pins=expected_governance_digests,
                expected_schema_digest=expected_schema_digest,
                succession_schema_digest=succession_schema_digest,
                fence_schema_digest=fence_schema_digest,
                epoch_schema_digest=epoch_schema_digest,
                receipt_schema_digest=receipt_schema_digest,
                previous_schema_digest=previous_schema_digest,
                migration_generation=migration_generation,
                migration_digest=migration_digest,
                epoch_generation=epoch_generation,
                epoch_digest=epoch_digest,
                fence_generation=fence_generation,
                fence_digest=fence_digest,
                succession_generation=succession_generation,
                succession_digest=succession_digest,
                fifth_generation=fifth_generation,
                fifth_digest=fifth_digest,
                fifth_schema_digest=fifth_schema_digest,
                sixth_generation=sixth_generation,
                sixth_digest=sixth_digest,
                fifth_receipt_digest=fifth_receipt_digest,
                sixth_schema_digest=sixth_schema_digest,
                sixth_receipt_digest=sixth_receipt_digest,
                seventh_generation=seventh_generation,
                seventh_digest=seventh_digest,
                protected_schema_digest=protected_schema_digest,
                protection_generation=protection_generation,
                protection_digest=protection_digest)
            witness = dict(witness_generation=witness_generation, witness_digest=witness_digest, minimum_generation=minimum_generation, minimum_digest=minimum_digest, witness_keys=witness_keys, witness_signatures=witness_signatures, roster_initial_epoch=roster_initial_epoch, roster_initial_pins=roster_initial_pins,
                roster_initial_digest=roster_initial_digest, roster_transitions=roster_transitions,
                roster_minimum_epoch=roster_minimum_epoch, roster_minimum_digest=roster_minimum_digest,
                roster_final_epoch=roster_final_epoch, roster_final_digest=roster_final_digest,
                successor_catalog_digest=successor_catalog_digest,
                enforcement_generation=enforcement_generation, enforcement_digest=enforcement_digest,
                enforcement_witness_keys=enforcement_witness_keys,
                enforcement_witness_signatures=enforcement_witness_signatures)
            if _v270_nonuple_locked(connection, final_generation=previous_generation,
                                     **witness,
                                   final_digest=previous_digest, **anchors) is not True:
                return False
            before = _v268_all_receipt_rows_locked(connection)
            before_catalog = _v266_catalog_locked(connection)
            # Only expose capabilities after all nine receipts and witness evidence pass.
            connection.create_function("pp_v254_writer", 0, lambda: 1)
            connection.create_function("pp_v266_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE main.pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO main.pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v270_nonuple_locked(connection, final_generation=successor_generation,
                                     **witness,
                                   final_digest=successor_digest, **anchors) is not True:
                return False
            if (_v268_all_receipt_rows_locked(connection) != before
                    or _v266_catalog_locked(connection) != before_catalog):
                return False
            connection.create_function("pp_v266_writer", 0, None)
            connection.create_function("pp_v254_writer", 0, None)
            connection.commit()
            return True
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
    except Exception:
        return False



# v272: additive succession fence; preserve the complete v266 catalog.
_V272_SUCCESSION_SQL = (
    "CREATE TABLE pp_succession_receipt_v272 (singleton INTEGER PRIMARY KEY CHECK(singleton=1), statement BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, signature1 BLOB NOT NULL, signature2 BLOB NOT NULL, witness_key1 BLOB NOT NULL, witness_key2 BLOB NOT NULL, witness_signature1 BLOB NOT NULL, witness_signature2 BLOB NOT NULL)",
    "CREATE TRIGGER pp_succession_v272_no_update BEFORE UPDATE ON pp_succession_receipt_v272 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END",
    "CREATE TRIGGER pp_succession_v272_no_delete BEFORE DELETE ON pp_succession_receipt_v272 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END",
    "CREATE TRIGGER pp_succession_v272_no_replace BEFORE INSERT ON pp_succession_receipt_v272 WHEN EXISTS (SELECT 1 FROM pp_succession_receipt_v272) BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END",
) + tuple(
    "CREATE TRIGGER pp_succession_v272_" + label + "_" + operation.lower()
    + " BEFORE " + operation + " ON " + table
    + " WHEN pp_v272_writer() IS NOT 1 BEGIN SELECT RAISE(ABORT, 'succession writer required'); END"
    for label, table in (("checkpoint", "pp_governance_checkpoint_v218"),
                         ("journal", "pp_governance_journal_v219"))
    for operation in ("INSERT", "UPDATE", "DELETE")
)


def _v272_catalog_locked(connection):
    rows = connection.execute(
        "SELECT type,name,tbl_name,sql FROM main.sqlite_schema "
        "ORDER BY type,name,tbl_name LIMIT 73").fetchall()
    if not 1 <= len(rows) <= 72:
        raise ValueError("catalog cardinality")
    for kind, name, table, sql in rows:
        if (kind not in ("table", "index", "trigger")
                or type(name) is not str or type(table) is not str
                or not 1 <= len(name) <= 128 or not 1 <= len(table) <= 128
                or (sql is not None and (type(sql) is not str or len(sql) > 8192))):
            raise ValueError("catalog object")
    def encode(objects):
        result = json.dumps({"schema": "palaco-pp-storage-catalog-v1", "objects": objects},
                            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                            allow_nan=False).encode("ascii")
        if len(result) > 65536:
            raise ValueError("catalog size")
        return result
    additions = {sql.split()[2]: sql for sql in _V272_SUCCESSION_SQL}
    seen = set()
    historical = []
    for kind, name, table, sql in rows:
        if name in additions:
            expected_kind = "table" if name == "pp_succession_receipt_v272" else "trigger"
            if kind != expected_kind or sql != additions[name] or name in seen:
                raise ValueError("enforcement definition")
            seen.add(name)
        else:
            historical.append((kind, name, table, sql))
    if seen != set(additions) or not 1 <= len(historical) <= 62:
        raise ValueError("enforcement cardinality")
    return encode(historical), encode(rows)



def v272_succession_enforcement_message(registry_id, generation, checkpoint_digest,
                                        previous_catalog_digest, successor_catalog_digest,
                                        roster_epoch, roster_digest, activation_digest,
                                        receipt_digests, governance_pins, witness_pins):
    """Canonical signed migration binds all prior receipts and roster activation history."""
    if (type(registry_id) is not str or not 1 <= len(registry_id) <= 256
            or any(type(n) is not int or not 1 <= n <= 2**63 - 1
                   for n in (generation, roster_epoch))
            or type(receipt_digests) is not tuple or len(receipt_digests) != 9):
        raise ValueError("migration context")
    for pins in (governance_pins, witness_pins):
        if (type(pins) is not tuple or len(pins) != 2
                or any(type(p) is not bytes or len(p) != 32 for p in pins)
                or pins[0] >= pins[1]):
            raise ValueError("migration pins")
    values = (checkpoint_digest, previous_catalog_digest, successor_catalog_digest,
              roster_digest, activation_digest) + receipt_digests
    if (any(type(d) is not bytes or len(d) != 32 for d in values)
            or previous_catalog_digest == successor_catalog_digest
            or set(governance_pins).intersection(witness_pins)):
        raise ValueError("migration digest")
    return b"PALACO-PP:SUCCESSION-ENFORCEMENT:v272\x00" + json.dumps(
        [registry_id, generation, roster_epoch, [d.hex() for d in values],
         [p.hex() for p in governance_pins], [p.hex() for p in witness_pins]],
        ensure_ascii=True, separators=(",", ":")).encode("ascii")


def _v272_activation_digest(history):
    # v269 roster digests bind keys, not activation times; bind those separately.
    return hashlib.sha256(b"PALACO-PP:ACTIVATION-HISTORY:v272\x00" + json.dumps(
        [[epoch, [p.hex() for p in pins], digest.hex(), generation, checkpoint.hex()]
         for epoch, pins, digest, generation, checkpoint in history],
        separators=(",", ":")).encode("ascii")).digest()


def install_v272_succession_enforcement(database, initial_registry, initial_digest, *,
                                         decuple_catalog_digest, migration_keys,
                                         migration_signatures, migration_witness_signatures,
                                         **anchors):
    """Atomic signed migration, intentionally freezes every pre-v272 writer."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if type(database) is not str or not database or database == ":memory:":
            return False
        for items, size in ((migration_keys, 32), (migration_signatures, 64),
                            (migration_witness_signatures, 64)):
            if (type(items) is not tuple or len(items) != 2
                    or any(type(item) is not bytes or len(item) != size for item in items)):
                return False
        pins = tuple(sorted(anchors["governance_pins"]))
        if tuple(hashlib.sha256(key).digest() for key in migration_keys) != pins:
            return False
        if (anchors["witness_generation"] != anchors["final_generation"]
                or anchors["witness_digest"] != anchors["final_digest"]):
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA recursive_triggers=ON")
            connection.execute("BEGIN IMMEDIATE")
            if _v270_nonuple_locked(connection, initial_registry, initial_digest, **anchors) is not True:
                return False
            before = _v268_all_receipt_rows_locked(connection)
            previous_catalog = _v266_catalog_locked(connection)[1]
            history = verify_v269_witness_succession(
                registry_id=anchors["expected_registry_id"],
                initial_epoch=anchors["roster_initial_epoch"],
                initial_pins=anchors["roster_initial_pins"],
                expected_initial_roster_digest=anchors["roster_initial_digest"],
                transitions=anchors["roster_transitions"], governance_pins=anchors["governance_pins"],
                minimum_epoch=anchors["roster_minimum_epoch"],
                minimum_roster_digest=anchors["roster_minimum_digest"],
                expected_final_epoch=anchors["roster_final_epoch"],
                expected_final_roster_digest=anchors["roster_final_digest"])
            if history is None:
                return False
            hashes = tuple(_v261_receipt_row_digest(p, row) for p, row in
                           zip((227, 232, 236, 240, 244, 250, 256, 261, 266), before))
            message = v272_succession_enforcement_message(
                anchors["expected_registry_id"], anchors["final_generation"], anchors["final_digest"],
                anchors["successor_catalog_digest"], decuple_catalog_digest,
                history[-1][0], history[-1][2], _v272_activation_digest(history),
                hashes, pins, history[-1][1])
            for key, signature in zip(migration_keys, migration_signatures):
                Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
            for key, signature in zip(anchors["witness_keys"], migration_witness_signatures):
                Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
            for sql in _V272_SUCCESSION_SQL:
                connection.execute(sql)
            receipt = (1, message, *migration_keys, *migration_signatures,
                       *anchors["witness_keys"], *migration_witness_signatures)
            connection.execute("INSERT INTO main.pp_succession_receipt_v272 VALUES (?,?,?,?,?,?,?,?,?,?)", receipt)
            historical, current = _v272_catalog_locked(connection)
            if historical != previous_catalog or verify_external_integrity_evidence(
                    current, decuple_catalog_digest, max_bytes=65536) is not True:
                return False
            if _v268_all_receipt_rows_locked(connection) != before:
                return False
            if connection.execute("SELECT * FROM main.pp_succession_receipt_v272 LIMIT 2").fetchall() != [receipt]:
                return False
            if _v222_audit_locked(connection, anchors["expected_registry_id"], initial_registry,
                    initial_digest, anchors["initial_generation"], anchors["final_generation"],
                    anchors["final_digest"], anchors["governance_pins"]) is not True:
                return False
            connection.commit()
            return True
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
    except Exception:
        return False


# v273: independent decuple verification on one authenticated snapshot.
def _v273_reconstruct_v266_catalog(catalog):
    rows = json.loads(catalog)["objects"]
    if not 1 <= len(rows) <= 62:
        raise ValueError("catalog cardinality")
    for kind, name, table, sql in rows:
        if (kind not in ("table", "index", "trigger")
                or type(name) is not str or type(table) is not str
                or not 1 <= len(name) <= 128 or not 1 <= len(table) <= 128
                or (sql is not None and (type(sql) is not str or len(sql) > 8192))):
            raise ValueError("catalog object")
    def encode(objects):
        result = json.dumps({"schema": "palaco-pp-storage-catalog-v1", "objects": objects},
                            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                            allow_nan=False).encode("ascii")
        if len(result) > 65536:
            raise ValueError("catalog size")
        return result
    additions = {sql.split()[2]: sql for sql in _V266_ENFORCEMENT_SQL}
    seen = set()
    historical = []
    for kind, name, table, sql in rows:
        if name in additions:
            expected_kind = "table" if name == "pp_witness_receipt_v266" else "trigger"
            if kind != expected_kind or sql != additions[name] or name in seen:
                raise ValueError("enforcement definition")
            seen.add(name)
        else:
            historical.append((kind, name, table, sql))
    if seen != set(additions) or not 1 <= len(historical) <= 52:
        raise ValueError("enforcement cardinality")
    return encode(historical), encode(rows)


def _v273_decuple_locked(connection, initial_registry, initial_digest, *,
                         decuple_catalog_digest, migration_generation_v272,
                         migration_digest_v272, migration_roster_epoch,
                         successor_catalog_digest, enforcement_generation,
                         enforcement_digest, enforcement_witness_keys,
                         enforcement_witness_signatures, roster_initial_epoch,
                         roster_initial_pins, roster_initial_digest, roster_transitions,
                         roster_minimum_epoch, roster_minimum_digest, roster_final_epoch,
                         roster_final_digest,
                         minimum_generation, minimum_digest, witness_generation,
                         witness_digest, witness_keys, witness_signatures, **anchors):
    """Authenticate ten receipts, historical activation history and current witness evidence."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        previous_catalog, decuple_catalog = _v272_catalog_locked(connection)
        if verify_external_integrity_evidence(decuple_catalog, decuple_catalog_digest,
                                              max_bytes=65536) is not True:
            return False
        historical, current = _v273_reconstruct_v266_catalog(previous_catalog)
        if current != previous_catalog:
            return False
        if verify_external_integrity_evidence(current, successor_catalog_digest,
                                              max_bytes=65536) is not True:
            return False
        if _v267_historical_schema_locked(connection, historical,
                anchors["expected_schema_digest"], anchors["protected_schema_digest"],
                anchors["expected_registry_id"]) is not True:
            return False
        if _v267_history_locked(connection, initial_registry, initial_digest, **anchors) is not True:
            return False
        if any(type(g) is not int for g in (enforcement_generation, minimum_generation,
                                           witness_generation, anchors["final_generation"])):
            return False
        if not (anchors["protection_generation"] <= enforcement_generation <= witness_generation
                <= anchors["final_generation"] and
                anchors["initial_generation"] <= minimum_generation <= witness_generation):
            return False
        governance_pins = tuple(sorted(anchors["governance_pins"]))
        registry = anchors["expected_registry_id"]
        history = verify_v269_witness_succession(
            registry_id=registry, initial_epoch=roster_initial_epoch,
            initial_pins=roster_initial_pins,
            expected_initial_roster_digest=roster_initial_digest,
            transitions=roster_transitions, governance_pins=anchors["governance_pins"],
            minimum_epoch=roster_minimum_epoch, minimum_roster_digest=roster_minimum_digest,
            expected_final_epoch=roster_final_epoch, expected_final_roster_digest=roster_final_digest)
        if history is None:
            return False
        for _, _, _, activation, digest in history[1:]:
            if not anchors["initial_generation"] <= activation <= anchors["final_generation"]:
                return False
            if _v252_historical_anchor_locked(connection, registry,
                    anchors["initial_generation"], initial_digest, activation, digest) is not True:
                return False
        # The successor pair is active inclusively at its signed activation checkpoint.
        # Historical enforcement may use an earlier epoch, but current evidence must
        # belong to the roster active at the authenticated final checkpoint.
        historical_pins = _v270_pins_at_generation(history, enforcement_generation)
        current_pins = _v270_pins_at_generation(history, witness_generation)
        if current_pins != history[-1][1] or witness_generation < history[-1][3]:
            return False
        if _v270_pins_at_generation(history, anchors["final_generation"]) != current_pins:
            return False
        for generation, digest in ((enforcement_generation, enforcement_digest),
                                   (minimum_generation, minimum_digest),
                                   (witness_generation, witness_digest)):
            if _v252_historical_anchor_locked(connection, registry,
                    anchors["initial_generation"], initial_digest, generation, digest) is not True:
                return False
        rows = _v263_all_receipt_rows_locked(connection)
        hashes = tuple(_v261_receipt_row_digest(p, row) for p, row in
                       zip((227, 232, 236, 240, 244, 250, 256, 261), rows))
        def verify_witness(generation, digest, keys, signatures, expected_witness_pins):
            for values, size in ((keys, 32), (signatures, 64)):
                if (type(values) is not tuple or len(values) != 2
                        or any(type(value) is not bytes or len(value) != size for value in values)):
                    raise ValueError("witness shape")
            if tuple(hashlib.sha256(key).digest() for key in keys) != expected_witness_pins:
                raise ValueError("witness pins")
            message = v264_witness_message(registry, generation, digest,
                        anchors["protected_schema_digest"], hashes, expected_witness_pins)
            for key, signature in zip(keys, signatures):
                Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
            return message
        historical_witness = verify_witness(enforcement_generation, enforcement_digest,
                                            enforcement_witness_keys, enforcement_witness_signatures, historical_pins)
        verify_witness(witness_generation, witness_digest, witness_keys, witness_signatures, current_pins)
        expected = v266_enforcement_message(historical_witness,
                    anchors["protected_schema_digest"], successor_catalog_digest, governance_pins)
        stored = connection.execute(
            "SELECT * FROM main.pp_witness_receipt_v266 LIMIT 2").fetchall()
        if len(stored) != 1 or len(stored[0]) != 6:
            return False
        row = stored[0]
        if row[0] != 1 or row[1] != expected:
            return False
        keys, signatures = row[2:4], row[4:6]
        if any(type(k) is not bytes or len(k) != 32 for k in keys):
            return False
        if any(type(sig) is not bytes or len(sig) != 64 for sig in signatures):
            return False
        if tuple(hashlib.sha256(key).digest() for key in keys) != governance_pins:
            return False
        for key, signature in zip(keys, signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, expected)
        # Reconstruct the precise historical roster prefix at the signed migration.
        if (type(migration_generation_v272) is not int
                or type(migration_roster_epoch) is not int
                or not enforcement_generation <= migration_generation_v272 <= witness_generation
                or not roster_initial_epoch <= migration_roster_epoch <= roster_final_epoch):
            return False
        if _v252_historical_anchor_locked(connection, registry,
                anchors["initial_generation"], initial_digest, migration_generation_v272,
                migration_digest_v272) is not True:
            return False
        prefix = tuple(entry for entry in history if entry[3] <= migration_generation_v272)
        if not prefix or prefix[-1][0] != migration_roster_epoch:
            return False
        prior_rows = _v268_all_receipt_rows_locked(connection)
        receipt_digests = tuple(_v261_receipt_row_digest(p, item) for p, item in
                                zip((227, 232, 236, 240, 244, 250, 256, 261, 266), prior_rows))
        expected_migration = v272_succession_enforcement_message(
            registry, migration_generation_v272, migration_digest_v272,
            successor_catalog_digest, decuple_catalog_digest,
            migration_roster_epoch, prefix[-1][2], _v272_activation_digest(prefix),
            receipt_digests, governance_pins, prefix[-1][1])
        receipts = connection.execute(
            "SELECT * FROM main.pp_succession_receipt_v272 LIMIT 2").fetchall()
        if len(receipts) != 1 or len(receipts[0]) != 10:
            return False
        receipt = receipts[0]
        if receipt[0] != 1 or receipt[1] != expected_migration:
            return False
        for keys, signatures, pins in ((receipt[2:4], receipt[4:6], governance_pins),
                                      (receipt[6:8], receipt[8:10], prefix[-1][1])):
            if (any(type(key) is not bytes or len(key) != 32 for key in keys)
                    or any(type(sig) is not bytes or len(sig) != 64 for sig in signatures)):
                return False
            if tuple(hashlib.sha256(key).digest() for key in keys) != pins:
                return False
            for key, signature in zip(keys, signatures):
                Ed25519PublicKey.from_public_bytes(key).verify(signature, expected_migration)
        return True
    except Exception:
        return False


def verify_v273_decuple_snapshot(database, initial_registry, initial_digest, **anchors):
    """Read-only ten-receipt verification; no authorization or network access."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            return _v273_decuple_locked(connection, initial_registry, initial_digest, **anchors) is True
        finally:
            connection.close()
    except Exception:
        return False


# v274: atomic decuple writer; all three storage capabilities are scoped to one transaction.
def _v274_all_receipt_rows_locked(connection):
    rows = connection.execute(
        "SELECT * FROM main.pp_succession_receipt_v272 LIMIT 2").fetchall()
    if len(rows) != 1 or len(rows[0]) != 10:
        raise ValueError("succession receipt cardinality")
    return _v268_all_receipt_rows_locked(connection) + (rows[0],)


def advance_v274_decuple_checkpoint(
    database: str, initial_registry: bytes, initial_digest: bytes,
    previous: bytes, successor: bytes, previous_digest: bytes,
    successor_digest: bytes, signatures: tuple, governance_keys: tuple,
    expected_governance_digests: tuple, *, initial_generation: int,
    previous_generation: int, successor_generation: int, expected_registry_id: str,
    expected_schema_digest: bytes, succession_schema_digest: bytes, fence_schema_digest: bytes, epoch_schema_digest: bytes, receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes,
    sixth_schema_digest: bytes, sixth_receipt_digest: bytes,
    seventh_generation: int, seventh_digest: bytes,
    protected_schema_digest: bytes, protection_generation: int, protection_digest: bytes,
    witness_generation: int, witness_digest: bytes,
    minimum_generation: int, minimum_digest: bytes,
    witness_keys: tuple, witness_signatures: tuple,
    roster_initial_epoch: int, roster_initial_pins: tuple, roster_initial_digest: bytes,
    roster_transitions: tuple, roster_minimum_epoch: int, roster_minimum_digest: bytes,
    roster_final_epoch: int, roster_final_digest: bytes,
    successor_catalog_digest: bytes, enforcement_generation: int, enforcement_digest: bytes,
    enforcement_witness_keys: tuple, enforcement_witness_signatures: tuple,
    decuple_catalog_digest: bytes, migration_generation_v272: int,
    migration_digest_v272: bytes, migration_roster_epoch: int
) -> bool:
    """Atomic ten-receipt synthetic update; never authorizes issuance."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if verify_dual_governance_registry_transition(
                previous, successor, previous_digest, successor_digest,
                signatures, governance_keys, expected_governance_digests,
                previous_generation=previous_generation, successor_generation=successor_generation,
                expected_registry_id=expected_registry_id) is not True:
            return False
        if type(initial_generation) is not int or successor_generation - initial_generation > 4096:
            return False
        # Require a current-head witness, not merely a historical valid signature.
        if (type(witness_generation) is not int or witness_generation != previous_generation
                or type(witness_digest) is not bytes or witness_digest != previous_digest):
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA recursive_triggers=ON")
            connection.execute("BEGIN IMMEDIATE")
            anchors = dict(
                initial_registry=initial_registry,
                initial_digest=initial_digest,
                initial_generation=initial_generation,
                expected_registry_id=expected_registry_id,
                governance_pins=expected_governance_digests,
                expected_schema_digest=expected_schema_digest,
                succession_schema_digest=succession_schema_digest,
                fence_schema_digest=fence_schema_digest,
                epoch_schema_digest=epoch_schema_digest,
                receipt_schema_digest=receipt_schema_digest,
                previous_schema_digest=previous_schema_digest,
                migration_generation=migration_generation,
                migration_digest=migration_digest,
                epoch_generation=epoch_generation,
                epoch_digest=epoch_digest,
                fence_generation=fence_generation,
                fence_digest=fence_digest,
                succession_generation=succession_generation,
                succession_digest=succession_digest,
                fifth_generation=fifth_generation,
                fifth_digest=fifth_digest,
                fifth_schema_digest=fifth_schema_digest,
                sixth_generation=sixth_generation,
                sixth_digest=sixth_digest,
                fifth_receipt_digest=fifth_receipt_digest,
                sixth_schema_digest=sixth_schema_digest,
                sixth_receipt_digest=sixth_receipt_digest,
                seventh_generation=seventh_generation,
                seventh_digest=seventh_digest,
                protected_schema_digest=protected_schema_digest,
                protection_generation=protection_generation,
                protection_digest=protection_digest)
            witness = dict(witness_generation=witness_generation, witness_digest=witness_digest, minimum_generation=minimum_generation, minimum_digest=minimum_digest, witness_keys=witness_keys, witness_signatures=witness_signatures, roster_initial_epoch=roster_initial_epoch, roster_initial_pins=roster_initial_pins,
                roster_initial_digest=roster_initial_digest, roster_transitions=roster_transitions,
                roster_minimum_epoch=roster_minimum_epoch, roster_minimum_digest=roster_minimum_digest,
                roster_final_epoch=roster_final_epoch, roster_final_digest=roster_final_digest,
                successor_catalog_digest=successor_catalog_digest,
                enforcement_generation=enforcement_generation, enforcement_digest=enforcement_digest,
                enforcement_witness_keys=enforcement_witness_keys,
                enforcement_witness_signatures=enforcement_witness_signatures,
                decuple_catalog_digest=decuple_catalog_digest,
                migration_generation_v272=migration_generation_v272,
                migration_digest_v272=migration_digest_v272,
                migration_roster_epoch=migration_roster_epoch)
            if _v273_decuple_locked(connection, final_generation=previous_generation,
                                     **witness,
                                   final_digest=previous_digest, **anchors) is not True:
                return False
            before = _v274_all_receipt_rows_locked(connection)
            before_catalog = _v272_catalog_locked(connection)
            # Only expose capabilities after all ten receipts and witness evidence pass.
            connection.create_function("pp_v254_writer", 0, lambda: 1)
            connection.create_function("pp_v266_writer", 0, lambda: 1)
            connection.create_function("pp_v272_writer", 0, lambda: 1)
            pairs = sorted(zip(expected_governance_digests, governance_keys, signatures))
            pins = tuple(item[0] for item in pairs)
            result = connection.execute(
                "UPDATE main.pp_governance_checkpoint_v218 SET generation=?,digest=?,registry=? "
                "WHERE registry_id=? AND generation=? AND digest=? AND registry=? AND pin_a=? AND pin_b=?",
                (successor_generation, successor_digest, successor, expected_registry_id,
                 previous_generation, previous_digest, previous, *pins))
            if result.rowcount != 1:
                return False
            connection.execute(
                "INSERT INTO main.pp_governance_journal_v219 VALUES (?,?,?,?,?,?,?,?,?,?)",
                (expected_registry_id, successor_generation, previous_digest, successor_digest,
                 previous, successor, pairs[0][1], pairs[1][1], pairs[0][2], pairs[1][2]))
            if _v273_decuple_locked(connection, final_generation=successor_generation,
                                     **witness,
                                   final_digest=successor_digest, **anchors) is not True:
                return False
            if (_v274_all_receipt_rows_locked(connection) != before
                    or _v272_catalog_locked(connection) != before_catalog):
                return False
            connection.create_function("pp_v272_writer", 0, None)
            connection.create_function("pp_v266_writer", 0, None)
            connection.create_function("pp_v254_writer", 0, None)
            connection.commit()
            return True
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
    except Exception:
        return False



# v275: independently signed, portable checkpoint publication evidence.
def v275_publication_message(registry_id, generation, checkpoint_digest,
                             catalog_digest, roster_epoch, roster_digest,
                             activation_digest, receipt_digests, witness_pins,
                             previous_publication_digest):
    if (type(registry_id) is not str or not 1 <= len(registry_id) <= 256
            or any(type(n) is not int or not 1 <= n <= 2**63 - 1
                   for n in (generation, roster_epoch))
            or type(receipt_digests) is not tuple or len(receipt_digests) != 10
            or type(witness_pins) is not tuple or len(witness_pins) != 2):
        raise ValueError("publication context")
    digests = (checkpoint_digest, catalog_digest, roster_digest, activation_digest,
               previous_publication_digest) + receipt_digests + witness_pins
    if (any(type(d) is not bytes or len(d) != 32 for d in digests)
            or witness_pins[0] >= witness_pins[1]):
        raise ValueError("publication digest")
    return b"PALACO-PP:CHECKPOINT-PUBLICATION:v275\x00" + json.dumps(
        [registry_id, generation, roster_epoch, [d.hex() for d in digests]],
        ensure_ascii=True, separators=(",", ":")).encode("ascii")


def v275_publication_receipt_digest(message, keys, signatures):
    if (type(message) is not bytes or not 1 <= len(message) <= 8192
            or type(keys) is not tuple or len(keys) != 2
            or type(signatures) is not tuple or len(signatures) != 2
            or any(type(k) is not bytes or len(k) != 32 for k in keys)
            or any(type(sig) is not bytes or len(sig) != 64 for sig in signatures)):
        raise ValueError("publication receipt")
    return hashlib.sha256(b"PALACO-PP:PUBLICATION-RECEIPT:v275\x00" +
                          len(message).to_bytes(4, "big") + message +
                          b"".join(keys + signatures)).digest()


def verify_v275_checkpoint_publication(database, initial_registry, initial_digest, *,
                                        publication_keys, publication_signatures,
                                        previous_publication_digest,
                                        expected_publication_digest,
                                        external_previous_generation,
                                        external_previous_checkpoint_digest,
                                        **anchors):
    """Authenticate a portable receipt against one exact read-only decuple snapshot.

    Prior publication digest and checkpoint floor must be supplied by independent
    custody. This function neither publishes nor persists external evidence.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if type(database) is not str or not database or database == ":memory:":
            return False
        for items, size in ((publication_keys, 32), (publication_signatures, 64)):
            if (type(items) is not tuple or len(items) != 2
                    or any(type(item) is not bytes or len(item) != size for item in items)):
                return False
        if any(type(d) is not bytes or len(d) != 32 for d in
               (previous_publication_digest, expected_publication_digest,
                external_previous_checkpoint_digest)):
            return False
        if (type(external_previous_generation) is not int
                or type(anchors["final_generation"]) is not int
                or not anchors["initial_generation"] <= external_previous_generation
                       < anchors["final_generation"]
                or anchors["final_generation"] != external_previous_generation + 1
                or anchors["witness_generation"] != anchors["final_generation"]
                or anchors["witness_digest"] != anchors["final_digest"]):
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v273_decuple_locked(connection, initial_registry, initial_digest, **anchors) is not True:
                return False
            registry = anchors["expected_registry_id"]
            if _v252_historical_anchor_locked(connection, registry,
                    anchors["initial_generation"], initial_digest, external_previous_generation,
                    external_previous_checkpoint_digest) is not True:
                return False
            history = verify_v269_witness_succession(
                registry_id=registry, initial_epoch=anchors["roster_initial_epoch"],
                initial_pins=anchors["roster_initial_pins"],
                expected_initial_roster_digest=anchors["roster_initial_digest"],
                transitions=anchors["roster_transitions"], governance_pins=anchors["governance_pins"],
                minimum_epoch=anchors["roster_minimum_epoch"],
                minimum_roster_digest=anchors["roster_minimum_digest"],
                expected_final_epoch=anchors["roster_final_epoch"],
                expected_final_roster_digest=anchors["roster_final_digest"])
            if history is None:
                return False
            pins = history[-1][1]
            if tuple(hashlib.sha256(key).digest() for key in publication_keys) != pins:
                return False
            rows = _v274_all_receipt_rows_locked(connection)
            if len(rows) != 10:
                return False
            hashes = tuple(_v261_receipt_row_digest(p, row) for p, row in
                           zip((227, 232, 236, 240, 244, 250, 256, 261, 266, 272), rows))
            message = v275_publication_message(
                registry, anchors["final_generation"], anchors["final_digest"],
                anchors["decuple_catalog_digest"], history[-1][0], history[-1][2],
                _v272_activation_digest(history), hashes, pins, previous_publication_digest)
            for key, signature in zip(publication_keys, publication_signatures):
                Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
            return v275_publication_receipt_digest(message, publication_keys,
                publication_signatures) == expected_publication_digest
        finally:
            connection.close()
    except Exception:
        return False


def _v276_verified_publication(database, initial_registry, initial_digest, *,
                                        publication_keys, publication_signatures,
                                        previous_publication_digest,
                                        expected_publication_digest,
                                        external_previous_generation,
                                        external_previous_checkpoint_digest,
                                        **anchors):
    """Authenticate a portable receipt against one exact read-only decuple snapshot.

    Prior publication digest and checkpoint floor must be supplied by independent
    custody. This function neither publishes nor persists external evidence.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if type(database) is not str or not database or database == ":memory:":
            return False
        for items, size in ((publication_keys, 32), (publication_signatures, 64)):
            if (type(items) is not tuple or len(items) != 2
                    or any(type(item) is not bytes or len(item) != size for item in items)):
                return False
        if any(type(d) is not bytes or len(d) != 32 for d in
               (previous_publication_digest, expected_publication_digest,
                external_previous_checkpoint_digest)):
            return False
        if (type(external_previous_generation) is not int
                or type(anchors["final_generation"]) is not int
                or not anchors["initial_generation"] <= external_previous_generation
                       < anchors["final_generation"]
                or anchors["final_generation"] != external_previous_generation + 1
                or anchors["witness_generation"] != anchors["final_generation"]
                or anchors["witness_digest"] != anchors["final_digest"]):
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v273_decuple_locked(connection, initial_registry, initial_digest, **anchors) is not True:
                return False
            registry = anchors["expected_registry_id"]
            if _v252_historical_anchor_locked(connection, registry,
                    anchors["initial_generation"], initial_digest, external_previous_generation,
                    external_previous_checkpoint_digest) is not True:
                return False
            history = verify_v269_witness_succession(
                registry_id=registry, initial_epoch=anchors["roster_initial_epoch"],
                initial_pins=anchors["roster_initial_pins"],
                expected_initial_roster_digest=anchors["roster_initial_digest"],
                transitions=anchors["roster_transitions"], governance_pins=anchors["governance_pins"],
                minimum_epoch=anchors["roster_minimum_epoch"],
                minimum_roster_digest=anchors["roster_minimum_digest"],
                expected_final_epoch=anchors["roster_final_epoch"],
                expected_final_roster_digest=anchors["roster_final_digest"])
            if history is None:
                return False
            pins = history[-1][1]
            if tuple(hashlib.sha256(key).digest() for key in publication_keys) != pins:
                return False
            rows = _v274_all_receipt_rows_locked(connection)
            if len(rows) != 10:
                return False
            hashes = tuple(_v261_receipt_row_digest(p, row) for p, row in
                           zip((227, 232, 236, 240, 244, 250, 256, 261, 266, 272), rows))
            message = v275_publication_message(
                registry, anchors["final_generation"], anchors["final_digest"],
                anchors["decuple_catalog_digest"], history[-1][0], history[-1][2],
                _v272_activation_digest(history), hashes, pins, previous_publication_digest)
            for key, signature in zip(publication_keys, publication_signatures):
                Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
            if v275_publication_receipt_digest(message, publication_keys,
                    publication_signatures) != expected_publication_digest:
                return False
            return message
        finally:
            connection.close()
    except Exception:
        return False


# v276: separate synthetic custody ledger; no production operations.
_V276_PUBLICATION_SQL = (
    "CREATE TABLE publication_root (singleton INTEGER PRIMARY KEY CHECK(singleton=1), registry TEXT NOT NULL, generation INTEGER NOT NULL, checkpoint BLOB NOT NULL, publication BLOB NOT NULL)",
    "CREATE TABLE publication_head (singleton INTEGER PRIMARY KEY CHECK(singleton=1), generation INTEGER NOT NULL, checkpoint BLOB NOT NULL, publication BLOB NOT NULL)",
    "CREATE TABLE publication_history (generation INTEGER PRIMARY KEY, checkpoint BLOB NOT NULL, predecessor BLOB NOT NULL, publication BLOB NOT NULL UNIQUE, message BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, sig1 BLOB NOT NULL, sig2 BLOB NOT NULL)",
) + tuple(
    "CREATE TRIGGER " + table + "_" + op.lower() + " BEFORE " + op +
    " ON " + table + " BEGIN SELECT RAISE(ABORT, 'immutable publication'); END"
    for table in ("publication_root", "publication_history")
    for op in ("UPDATE", "DELETE")
) + tuple(
    "CREATE TRIGGER " + table + "_no_replace BEFORE INSERT ON " + table +
    " WHEN EXISTS (SELECT 1 FROM " + table + " WHERE " + predicate +
    ") BEGIN SELECT RAISE(ABORT, 'immutable publication'); END"
    for table, predicate in (("publication_root", "singleton=NEW.singleton"),
                             ("publication_history", "generation=NEW.generation OR publication=NEW.publication"))
)


def _v276_anchor(generation, checkpoint, publication):
    return (type(generation) is int and 1 <= generation <= 2**63 - 1
            and all(type(d) is bytes and len(d) == 32 for d in (checkpoint, publication)))


def _v276_catalog_locked(connection, *, authority=False):
    rows = connection.execute("SELECT type,name,sql FROM main.sqlite_schema ORDER BY name LIMIT 32").fetchall()
    expected = sorted((("table" if sql.startswith("CREATE TABLE") else "trigger"),
                       sql.split()[2], sql) for sql in (_V276_PUBLICATION_SQL +
                       (_V278_AUTHORITY_SQL if authority else ())))
    actual = sorted(row for row in rows if row != ("index", "sqlite_autoindex_publication_history_1", None))
    return actual == expected and len(rows) == len(expected) + 1 and (
        "index", "sqlite_autoindex_publication_history_1", None) in rows


def initialize_v276_publication_ledger(ledger, *, registry, generation, checkpoint, publication):
    """Explicit bootstrap from externally trusted root; never overwrite existing schema."""
    try:
        if (type(ledger) is not str or not ledger or ledger == ":memory:"
                or type(registry) is not str or not 1 <= len(registry) <= 256
                or not _v276_anchor(generation, checkpoint, publication)):
            return False
        connection = sqlite3.connect(Path(ledger).resolve().as_uri() + "?mode=rwc",
                                     uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT name FROM main.sqlite_schema LIMIT 1").fetchone() is not None:
                return False
            for sql in _V276_PUBLICATION_SQL:
                connection.execute(sql)
            connection.execute("INSERT INTO main.publication_root VALUES (1,?,?,?,?)",
                               (registry, generation, checkpoint, publication))
            connection.execute("INSERT INTO main.publication_head VALUES (1,?,?,?)",
                               (generation, checkpoint, publication))
            if not _v276_catalog_locked(connection):
                return False
            connection.commit()
            return True
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
    except Exception:
        return False


def _v276_audit_locked(connection, registry, root, expected_head, *, authority=False):
    """Verify stored receipt bytes and chain; historical roster trust is established at admission."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not _v276_catalog_locked(connection, authority=authority):
        return False
    if connection.execute("SELECT * FROM main.publication_root LIMIT 2").fetchall() != [(1, registry, *root)]:
        return False
    if connection.execute("SELECT * FROM main.publication_head LIMIT 2").fetchall() != [(1, *expected_head)]:
        return False
    if not _v276_anchor(*root) or not _v276_anchor(*expected_head):
        return False
    if not 0 <= expected_head[0] - root[0] <= 4096:
        return False
    previous = root
    for generation, checkpoint, predecessor, publication, message, k1, k2, s1, s2 in connection.execute(
            "SELECT * FROM main.publication_history ORDER BY generation LIMIT 4097"):
        if (not _v276_anchor(generation, checkpoint, publication)
                or generation != previous[0] + 1 or predecessor != previous[2]
                or v275_publication_receipt_digest(message, (k1, k2), (s1, s2)) != publication):
            return False
        domain = b"PALACO-PP:CHECKPOINT-PUBLICATION:v275\x00"
        if not message.startswith(domain):
            return False
        value = json.loads(message[len(domain):])
        if (type(value) is not list or len(value) != 4 or value[0] != registry
                or type(value[1]) is not int or value[1] != generation
                or type(value[2]) is not int or type(value[3]) is not list or len(value[3]) != 17):
            return False
        digests = tuple(bytes.fromhex(d) for d in value[3])
        pins = tuple(hashlib.sha256(k).digest() for k in (k1, k2))
        if (digests[0] != checkpoint or digests[4] != predecessor or digests[-2:] != pins
                or v275_publication_message(registry, generation, checkpoint, digests[1],
                    value[2], digests[2], digests[3], digests[5:15], pins, predecessor) != message):
            return False
        for key, signature in ((k1, s1), (k2, s2)):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        previous = (generation, checkpoint, publication)
    return previous == expected_head


def append_v276_publication(ledger, database, initial_registry, initial_digest, *,
                             trusted_root, publication_keys, publication_signatures,
                             previous_publication_digest, expected_publication_digest,
                             external_previous_generation, external_previous_checkpoint_digest,
                             **anchors):
    """Atomically append verified evidence and advance independent custody head."""
    try:
        if (type(ledger) is not str or not ledger or ledger == ":memory:"
                or type(database) is not str or not database or database == ":memory:"
                or type(trusted_root) is not tuple or len(trusted_root) != 3):
            return False
        path = Path(ledger).resolve(strict=True)
        if path.samefile(Path(database).resolve(strict=True)):
            return False
        previous = (external_previous_generation, external_previous_checkpoint_digest,
                    previous_publication_digest)
        successor = (anchors["final_generation"], anchors["final_digest"],
                     expected_publication_digest)
        if not all(_v276_anchor(*a) for a in (trusted_root, previous, successor)):
            return False
        registry = anchors["expected_registry_id"]
        connection = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA recursive_triggers=ON")
            connection.execute("BEGIN IMMEDIATE")
            if not _v276_audit_locked(connection, registry, trusted_root, previous):
                return False
            message = _v276_verified_publication(database, initial_registry, initial_digest,
                publication_keys=publication_keys, publication_signatures=publication_signatures,
                previous_publication_digest=previous_publication_digest,
                expected_publication_digest=expected_publication_digest,
                external_previous_generation=external_previous_generation,
                external_previous_checkpoint_digest=external_previous_checkpoint_digest, **anchors)
            if type(message) is not bytes:
                return False
            connection.execute("INSERT INTO main.publication_history VALUES (?,?,?,?,?,?,?,?,?)",
                (successor[0], successor[1], previous[2], successor[2], message,
                 *publication_keys, *publication_signatures))
            result = connection.execute(
                "UPDATE main.publication_head SET generation=?,checkpoint=?,publication=? "
                "WHERE singleton=1 AND generation=? AND checkpoint=? AND publication=?",
                (*successor, *previous))
            if result.rowcount != 1 or not _v276_audit_locked(connection, registry, trusted_root, successor):
                return False
            connection.commit()
            return True
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
    except Exception:
        return False


def verify_v276_publication_ledger(ledger, *, registry, trusted_root, expected_head):
    """Read-only chain audit against external root and head anchors."""
    try:
        if (type(ledger) is not str or not ledger or ledger == ":memory:"
                or type(trusted_root) is not tuple or len(trusted_root) != 3
                or type(expected_head) is not tuple or len(expected_head) != 3):
            return False
        connection = sqlite3.connect(Path(ledger).resolve(strict=True).as_uri() + "?mode=ro",
                                     uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            return _v276_audit_locked(connection, registry, trusted_root, expected_head) is True
        finally:
            connection.close()
    except Exception:
        return False



def verify_v277_publication_authority(ledger, *, registry, trusted_root,
                                      expected_head, root_activation_digest,
                                      expected_activation_digest, initial_epoch,
                                      initial_pins, initial_roster_digest,
                                      transitions, governance_pins, minimum_epoch,
                                      minimum_roster_digest, final_epoch,
                                      final_roster_digest):
    """Read-only custody and historical authority audit on one SQLite snapshot.

    Root/head and activation digests are independent external inputs, never
    derived from the untrusted ledger. Pre-root activation checkpoints are
    covered by the externally trusted root activation digest. This does not
    retrieve external evidence or authorize issuance.
    """
    try:
        if (type(ledger) is not str or not ledger or ledger == ":memory:"
                or type(trusted_root) is not tuple or len(trusted_root) != 3
                or type(expected_head) is not tuple or len(expected_head) != 3
                or not _v276_anchor(*trusted_root) or not _v276_anchor(*expected_head)
                or any(type(d) is not bytes or len(d) != 32 for d in
                       (root_activation_digest, expected_activation_digest))):
            return False
        history = verify_v269_witness_succession(
            registry_id=registry, initial_epoch=initial_epoch, initial_pins=initial_pins,
            expected_initial_roster_digest=initial_roster_digest,
            transitions=transitions, governance_pins=governance_pins,
            minimum_epoch=minimum_epoch, minimum_roster_digest=minimum_roster_digest,
            expected_final_epoch=final_epoch,
            expected_final_roster_digest=final_roster_digest)
        if history is None or history[-1][3] > expected_head[0]:
            return False
        root_history = tuple(entry for entry in history if entry[3] <= trusted_root[0])
        if (not root_history
                or _v272_activation_digest(root_history) != root_activation_digest
                or _v272_activation_digest(history) != expected_activation_digest):
            return False
        connection = sqlite3.connect(Path(ledger).resolve(strict=True).as_uri() + "?mode=ro",
                                     uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v276_audit_locked(connection, registry, trusted_root, expected_head) is not True:
                return False
            return _v278_authority_rows_locked(connection, trusted_root, history, root_history,
                                               root_activation_digest)
        finally:
            connection.close()
    except Exception:
        return False



# v278: distinct catalog seals the historical-authority admission boundary.
_V278_AUTHORITY_SQL = (
    "CREATE TABLE publication_authority (singleton INTEGER PRIMARY KEY CHECK(singleton=1), policy BLOB NOT NULL)",
    "CREATE TRIGGER publication_authority_update BEFORE UPDATE ON publication_authority BEGIN SELECT RAISE(ABORT, 'immutable authority'); END",
    "CREATE TRIGGER publication_authority_delete BEFORE DELETE ON publication_authority BEGIN SELECT RAISE(ABORT, 'immutable authority'); END",
    "CREATE TRIGGER publication_authority_no_replace BEFORE INSERT ON publication_authority WHEN EXISTS (SELECT 1 FROM publication_authority) BEGIN SELECT RAISE(ABORT, 'immutable authority'); END",
)


def _v278_authority_rows_locked(connection, trusted_root, history, root_history,
                                root_activation_digest):
    # Every transition at or after the custody root must match the
    # authenticated checkpoint at exactly its activation generation.
    activations = {entry[3]: entry[4] for entry in history[1:]
                   if entry[3] >= trusted_root[0]}
    if (trusted_root[0] in activations
            and activations.pop(trusted_root[0]) != trusted_root[1]):
        return False
    index = len(root_history) - 1
    activation_digest = root_activation_digest
    domain = b"PALACO-PP:CHECKPOINT-PUBLICATION:v275\x00"
    for generation, checkpoint, message, k1, k2 in connection.execute(
            "SELECT generation,checkpoint,message,key1,key2 FROM "
            "main.publication_history ORDER BY generation LIMIT 4097"):
        if generation in activations and activations.pop(generation) != checkpoint:
            return False
        if index + 1 < len(history) and history[index + 1][3] <= generation:
            index += 1
            activation_digest = _v272_activation_digest(history[:index + 1])
        epoch, pins, roster_digest, _, _ = history[index]
        # The v276 audit already checked canonical message encoding,
        # both signatures, receipt digest and predecessor continuity.
        value = json.loads(message[len(domain):])
        if (value[2] != epoch
                or bytes.fromhex(value[3][2]) != roster_digest
                or bytes.fromhex(value[3][3]) != activation_digest
                or tuple(hashlib.sha256(key).digest() for key in (k1, k2)) != pins):
            return False
    return not activations and index == len(history) - 1


def _v278_policy_digest(registry, root, root_activation_digest, initial_roster_digest,
                        governance_pins):
    if (type(governance_pins) is not tuple or len(governance_pins) != 2
            or any(type(p) is not bytes or len(p) != 32 for p in governance_pins)
            or any(type(d) is not bytes or len(d) != 32 for d in
                   (root_activation_digest, initial_roster_digest))):
        raise ValueError("invalid authority policy")
    return hashlib.sha256(b"PALACO-PP:PUBLICATION-AUTHORITY-POLICY:v278\x00" +
        json.dumps([registry, root[0], root[1].hex(), root[2].hex(),
                    root_activation_digest.hex(), initial_roster_digest.hex(),
                    [p.hex() for p in governance_pins]],
                   ensure_ascii=True, separators=(",", ":")).encode("ascii")).digest()


def _v278_history(registry, anchors):
    return verify_v269_witness_succession(
        registry_id=registry, initial_epoch=anchors["roster_initial_epoch"],
        initial_pins=anchors["roster_initial_pins"],
        expected_initial_roster_digest=anchors["roster_initial_digest"],
        transitions=anchors["roster_transitions"], governance_pins=anchors["governance_pins"],
        minimum_epoch=anchors["roster_minimum_epoch"],
        minimum_roster_digest=anchors["roster_minimum_digest"],
        expected_final_epoch=anchors["roster_final_epoch"],
        expected_final_roster_digest=anchors["roster_final_digest"])


def _v278_audit_locked(connection, registry, root, head, history,
                       root_activation_digest, head_activation_digest, policy,
                       *, sealed):
    if (history is None or any(type(d) is not bytes or len(d) != 32 for d in
                              (root_activation_digest, head_activation_digest, policy))
            or not _v276_anchor(*root) or not _v276_anchor(*head)):
        return False
    root_history = tuple(e for e in history if e[3] <= root[0])
    head_history = tuple(e for e in history if e[3] <= head[0])
    if (not root_history or not head_history
            or _v272_activation_digest(root_history) != root_activation_digest
            or _v272_activation_digest(head_history) != head_activation_digest):
        return False
    if not _v276_audit_locked(connection, registry, root, head, authority=sealed):
        return False
    if sealed and connection.execute(
            "SELECT * FROM main.publication_authority LIMIT 2").fetchall() != [(1, policy)]:
        return False
    return _v278_authority_rows_locked(connection, root, head_history, root_history,
                                        root_activation_digest) is True


def seal_v278_publication_ledger(ledger, *, registry, trusted_root, expected_head,
                                 root_activation_digest, expected_activation_digest,
                                 **anchors):
    """Explicit synthetic migration; verify old evidence before sealing its catalog."""
    try:
        if (type(ledger) is not str or not ledger or ledger == ":memory:"
                or type(trusted_root) is not tuple or len(trusted_root) != 3
                or type(expected_head) is not tuple or len(expected_head) != 3
                or not _v276_anchor(*trusted_root) or not _v276_anchor(*expected_head)):
            return False
        history = _v278_history(registry, anchors)
        if history is None or history[-1][3] > expected_head[0]:
            return False
        policy = _v278_policy_digest(registry, trusted_root, root_activation_digest,
                                    anchors["roster_initial_digest"], anchors["governance_pins"])
        connection = sqlite3.connect(Path(ledger).resolve(strict=True).as_uri() + "?mode=rw",
                                     uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN IMMEDIATE")
            if not _v278_audit_locked(connection, registry, trusted_root, expected_head,
                    history, root_activation_digest, expected_activation_digest, policy, sealed=False):
                return False
            for sql in _V278_AUTHORITY_SQL:
                connection.execute(sql)
            connection.execute("INSERT INTO main.publication_authority VALUES (1,?)", (policy,))
            if not _v278_audit_locked(connection, registry, trusted_root, expected_head,
                    history, root_activation_digest, expected_activation_digest, policy, sealed=True):
                return False
            connection.commit()
            return True
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
    except Exception:
        return False


def append_v278_publication(ledger, database, initial_registry, initial_digest, *,
                             trusted_root, root_activation_digest,
                             previous_activation_digest, expected_activation_digest,
                             publication_keys, publication_signatures,
                             previous_publication_digest, expected_publication_digest,
                             external_previous_generation, external_previous_checkpoint_digest,
                             **anchors):
    """Mandatory historical authority pre/post audit within one write transaction."""
    try:
        if (type(ledger) is not str or not ledger or ledger == ":memory:"
                or type(database) is not str or not database or database == ":memory:"
                or type(trusted_root) is not tuple or len(trusted_root) != 3):
            return False
        path = Path(ledger).resolve(strict=True)
        if path.samefile(Path(database).resolve(strict=True)):
            return False
        previous = (external_previous_generation, external_previous_checkpoint_digest,
                    previous_publication_digest)
        successor = (anchors["final_generation"], anchors["final_digest"],
                     expected_publication_digest)
        if (not all(_v276_anchor(*a) for a in (trusted_root, previous, successor))
                or successor[0] != previous[0] + 1):
            return False
        registry = anchors["expected_registry_id"]
        history = _v278_history(registry, anchors)
        if history is None or history[-1][3] > successor[0]:
            return False
        policy = _v278_policy_digest(registry, trusted_root, root_activation_digest,
                                    anchors["roster_initial_digest"], anchors["governance_pins"])
        connection = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA recursive_triggers=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN IMMEDIATE")
            if not _v278_audit_locked(connection, registry, trusted_root, previous,
                    history, root_activation_digest, previous_activation_digest, policy, sealed=True):
                return False
            message = _v276_verified_publication(database, initial_registry, initial_digest,
                publication_keys=publication_keys, publication_signatures=publication_signatures,
                previous_publication_digest=previous_publication_digest,
                expected_publication_digest=expected_publication_digest,
                external_previous_generation=external_previous_generation,
                external_previous_checkpoint_digest=external_previous_checkpoint_digest, **anchors)
            if type(message) is not bytes:
                return False
            connection.execute("INSERT INTO main.publication_history VALUES (?,?,?,?,?,?,?,?,?)",
                (successor[0], successor[1], previous[2], successor[2], message,
                 *publication_keys, *publication_signatures))
            result = connection.execute(
                "UPDATE main.publication_head SET generation=?,checkpoint=?,publication=? "
                "WHERE singleton=1 AND generation=? AND checkpoint=? AND publication=?",
                (*successor, *previous))
            if result.rowcount != 1 or not _v278_audit_locked(
                    connection, registry, trusted_root, successor, history,
                    root_activation_digest, expected_activation_digest, policy, sealed=True):
                return False
            connection.commit()
            return True
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
    except Exception:
        return False


def verify_v278_publication_ledger(ledger, *, registry, trusted_root, expected_head,
                                   root_activation_digest, expected_activation_digest,
                                   **anchors):
    """Independent read-only audit requires the sealed v278 catalog."""
    try:
        if (type(ledger) is not str or not ledger or ledger == ":memory:"
                or type(trusted_root) is not tuple or len(trusted_root) != 3
                or type(expected_head) is not tuple or len(expected_head) != 3
                or not _v276_anchor(*trusted_root) or not _v276_anchor(*expected_head)):
            return False
        history = _v278_history(registry, anchors)
        if history is None or history[-1][3] > expected_head[0]:
            return False
        policy = _v278_policy_digest(registry, trusted_root, root_activation_digest,
                                    anchors["roster_initial_digest"], anchors["governance_pins"])
        connection = sqlite3.connect(Path(ledger).resolve(strict=True).as_uri() + "?mode=ro",
                                     uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            return _v278_audit_locked(connection, registry, trusted_root, expected_head,
                history, root_activation_digest, expected_activation_digest, policy, sealed=True) is True
        finally:
            connection.close()
    except Exception:
        return False



# v279: portable external authority seal; external custody is not simulated.
def v279_authority_seal_message(*, registry, trusted_root, expected_head,
                                policy_digest, activation_digest, protocol_version,
                                sequence, previous_seal_digest, signer_pins):
    """Canonical, domain-separated message for two independent external witnesses."""
    if (type(registry) is not str or not 1 <= len(registry) <= 256
            or type(trusted_root) is not tuple or len(trusted_root) != 3
            or type(expected_head) is not tuple or len(expected_head) != 3
            or not _v276_anchor(*trusted_root) or not _v276_anchor(*expected_head)
            or not 0 <= expected_head[0] - trusted_root[0] <= 4096
            or type(protocol_version) is not int or protocol_version != 279
            or type(sequence) is not int or not 1 <= sequence <= 2**63 - 1
            or type(signer_pins) is not tuple or len(signer_pins) != 2
            or any(type(d) is not bytes or len(d) != 32 for d in
                   (policy_digest, activation_digest, previous_seal_digest, *signer_pins))
            or signer_pins[0] >= signer_pins[1]):
        raise ValueError("invalid external authority seal context")
    return b"PALACO-PP:EXTERNAL-AUTHORITY-SEAL:v279\x00" + json.dumps(
        [registry, protocol_version, sequence,
         [trusted_root[0], trusted_root[1].hex(), trusted_root[2].hex()],
         [expected_head[0], expected_head[1].hex(), expected_head[2].hex()],
         policy_digest.hex(), activation_digest.hex(), previous_seal_digest.hex(),
         [p.hex() for p in signer_pins]], ensure_ascii=True,
        separators=(",", ":")).encode("ascii")


def v279_authority_seal_digest(message, keys, signatures):
    if (type(message) is not bytes or not 1 <= len(message) <= 8192
            or type(keys) is not tuple or len(keys) != 2
            or type(signatures) is not tuple or len(signatures) != 2
            or any(type(k) is not bytes or len(k) != 32 for k in keys)
            or any(type(sig) is not bytes or len(sig) != 64 for sig in signatures)):
        raise ValueError("invalid external authority seal")
    return hashlib.sha256(b"PALACO-PP:EXTERNAL-AUTHORITY-RECEIPT:v279\x00" +
        len(message).to_bytes(4, "big") + message + b"".join(keys + signatures)).digest()


def verify_v279_external_authority_seal(ledger, *, registry, trusted_root,
                                        expected_head, root_activation_digest,
                                        expected_activation_digest, protocol_version,
                                        minimum_protocol_version, seal_sequence,
                                        minimum_seal_sequence, previous_seal_digest,
                                        expected_seal_digest, external_signer_pins,
                                        seal_keys, seal_signatures, **anchors):
    """Verify an exact externally retained seal and v278 custody snapshot.

    Expected digest, version/sequence floors and signer pins MUST originate
    outside this ledger. A caller that rolls back all external inputs defeats
    this local check; no network, remote custody or issuance is performed.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if (type(ledger) is not str or not ledger or ledger == ":memory:"
                or type(minimum_protocol_version) is not int
                or type(protocol_version) is not int
                or not 279 <= minimum_protocol_version <= protocol_version
                or type(minimum_seal_sequence) is not int
                or type(seal_sequence) is not int
                or not 1 <= minimum_seal_sequence <= seal_sequence
                or type(expected_seal_digest) is not bytes or len(expected_seal_digest) != 32
                or type(seal_keys) is not tuple or len(seal_keys) != 2
                or type(seal_signatures) is not tuple or len(seal_signatures) != 2
                or any(type(k) is not bytes or len(k) != 32 for k in seal_keys)
                or any(type(sig) is not bytes or len(sig) != 64 for sig in seal_signatures)
                or type(trusted_root) is not tuple or len(trusted_root) != 3
                or type(expected_head) is not tuple or len(expected_head) != 3
                or not _v276_anchor(*trusted_root) or not _v276_anchor(*expected_head)):
            return False
        history = _v278_history(registry, anchors)
        if history is None or history[-1][3] > expected_head[0]:
            return False
        pins = tuple(hashlib.sha256(key).digest() for key in seal_keys)
        if pins != external_signer_pins:
            return False
        # External seal witnesses must be distinct from all historical custody
        # witnesses (including retired keys) and governance keys.
        internal = set(anchors["governance_pins"])
        for entry in history:
            internal.update(entry[1])
        if set(pins).intersection(internal):
            return False
        policy = _v278_policy_digest(registry, trusted_root, root_activation_digest,
                                    anchors["roster_initial_digest"], anchors["governance_pins"])
        message = v279_authority_seal_message(
            registry=registry, trusted_root=trusted_root, expected_head=expected_head,
            policy_digest=policy, activation_digest=expected_activation_digest,
            protocol_version=protocol_version, sequence=seal_sequence,
            previous_seal_digest=previous_seal_digest, signer_pins=pins)
        if v279_authority_seal_digest(message, seal_keys, seal_signatures) != expected_seal_digest:
            return False
        for key, signature in zip(seal_keys, seal_signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        connection = sqlite3.connect(Path(ledger).resolve(strict=True).as_uri() + "?mode=ro",
                                     uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            return _v278_audit_locked(connection, registry, trusted_root, expected_head,
                history, root_activation_digest, expected_activation_digest, policy, sealed=True) is True
        finally:
            connection.close()
    except Exception:
        return False



# v280: separate synthetic custody journal for a fixed external witness pair.
_V280_SQL = (
    "CREATE TABLE seal_root (singleton INTEGER PRIMARY KEY CHECK(singleton=1), context BLOB NOT NULL, sequence INTEGER NOT NULL, generation INTEGER NOT NULL, checkpoint BLOB NOT NULL, publication BLOB NOT NULL, seal BLOB NOT NULL)",
    "CREATE TABLE seal_head (singleton INTEGER PRIMARY KEY CHECK(singleton=1), sequence INTEGER NOT NULL, generation INTEGER NOT NULL, checkpoint BLOB NOT NULL, publication BLOB NOT NULL, seal BLOB NOT NULL)",
    "CREATE TABLE seal_history (sequence INTEGER PRIMARY KEY, generation INTEGER NOT NULL UNIQUE, checkpoint BLOB NOT NULL, publication BLOB NOT NULL, seal BLOB NOT NULL UNIQUE, activation BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, sig1 BLOB NOT NULL, sig2 BLOB NOT NULL)",
) + tuple(
    "CREATE TRIGGER " + table + "_" + op.lower() + " BEFORE " + op +
    " ON " + table + " BEGIN SELECT RAISE(ABORT, 'immutable seal custody'); END"
    for table in ("seal_root", "seal_history") for op in ("UPDATE", "DELETE")
) + tuple(
    "CREATE TRIGGER " + table + "_no_replace BEFORE INSERT ON " + table +
    " WHEN EXISTS (SELECT 1 FROM " + table + " WHERE " + predicate +
    ") BEGIN SELECT RAISE(ABORT, 'immutable seal custody'); END"
    for table, predicate in (("seal_root", "singleton=NEW.singleton"),
        ("seal_history", "sequence=NEW.sequence OR generation=NEW.generation OR seal=NEW.seal"))
)


def _v280_anchor(anchor):
    return (type(anchor) is tuple and len(anchor) == 5
            and type(anchor[0]) is int and 0 <= anchor[0] <= 2**63 - 1
            and _v276_anchor(*anchor[1:4])
            and type(anchor[4]) is bytes and len(anchor[4]) == 32)


def _v280_context(registry, trusted_root, policy, pins):
    # Reuse canonical validation but keep the context in its own hash domain.
    message = v279_authority_seal_message(
        registry=registry, trusted_root=trusted_root, expected_head=trusted_root,
        policy_digest=policy, activation_digest=bytes(32), protocol_version=279,
        sequence=1, previous_seal_digest=bytes(32), signer_pins=pins)
    return hashlib.sha256(b"PALACO-PP:SEAL-CUSTODY-CONTEXT:v280\x00" + message).digest()


def _v280_catalog(connection, *, succession=False, quarantine=False):
    rows = connection.execute(
        "SELECT type,name,sql FROM main.sqlite_schema ORDER BY name LIMIT 32").fetchall()
    expected = [("table" if sql.startswith("CREATE TABLE") else "trigger",
                 sql.split()[2], sql) for sql in (_V280_SQL +
                    (_V282_SQL if succession else ()) +
                    (_V284_SQL if quarantine else ()))]
    expected.extend(("index", name, None) for name in
                    ("sqlite_autoindex_seal_history_1", "sqlite_autoindex_seal_history_2"))
    if quarantine:
        expected.append(("index", "sqlite_autoindex_seal_conflict_1", None))
    return sorted(rows) == sorted(expected)


def initialize_v280_seal_journal(journal, *, registry, trusted_root, policy_digest,
                                  external_signer_pins, seal_root):
    """Bootstrap only from an independently trusted seal-custody checkpoint."""
    try:
        if (type(journal) is not str or not journal or journal == ":memory:"
                or not _v280_anchor(seal_root)
                or not 0 <= seal_root[1] - trusted_root[0] <= 4096):
            return False
        context = _v280_context(registry, trusted_root, policy_digest, external_signer_pins)
        db = sqlite3.connect(Path(journal).resolve().as_uri() + "?mode=rwc",
                             uri=True, timeout=5, isolation_level=None)
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT name FROM main.sqlite_schema LIMIT 1").fetchone() is not None:
                return False
            for sql in _V280_SQL:
                db.execute(sql)
            db.execute("INSERT INTO main.seal_root VALUES (1,?,?,?,?,?,?)", (context, *seal_root))
            db.execute("INSERT INTO main.seal_head VALUES (1,?,?,?,?,?)", seal_root)
            if not _v280_catalog(db):
                return False
            db.commit()
            return True
        finally:
            if db.in_transaction:
                db.rollback()
            db.close()
    except Exception:
        return False


def _v280_audit_locked(db, *, registry, trusted_root, policy, pins, seal_root, seal_head):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if (not _v280_anchor(seal_root) or not _v280_anchor(seal_head)
            or not 0 <= seal_head[0] - seal_root[0] <= 4096
            or seal_head[0] - seal_root[0] != seal_head[1] - seal_root[1]
            or not 0 <= seal_root[1] - trusted_root[0] <= 4096
            or not 0 <= seal_head[1] - trusted_root[0] <= 4096
            or not _v280_catalog(db)):
        return False
    context = _v280_context(registry, trusted_root, policy, pins)
    if db.execute("SELECT * FROM main.seal_root LIMIT 2").fetchall() != [(1, context, *seal_root)]:
        return False
    if db.execute("SELECT * FROM main.seal_head LIMIT 2").fetchall() != [(1, *seal_head)]:
        return False
    previous = seal_root
    for sequence, generation, checkpoint, publication, digest, activation, k1, k2, s1, s2 in db.execute(
            "SELECT * FROM main.seal_history ORDER BY sequence LIMIT 4097"):
        candidate = (sequence, generation, checkpoint, publication, digest)
        if (not _v280_anchor(candidate) or sequence != previous[0] + 1
                or generation != previous[1] + 1):
            return False
        keys, signatures = (k1, k2), (s1, s2)
        if tuple(hashlib.sha256(k).digest() for k in keys) != pins:
            return False
        message = v279_authority_seal_message(
            registry=registry, trusted_root=trusted_root, expected_head=candidate[1:4],
            policy_digest=policy, activation_digest=activation, protocol_version=279,
            sequence=sequence, previous_seal_digest=previous[4], signer_pins=pins)
        if v279_authority_seal_digest(message, keys, signatures) != digest:
            return False
        for key, sig in zip(keys, signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(sig, message)
        previous = candidate
    return previous == seal_head


def _v280_publications_locked(source, db, *, registry, trusted_root, policy, history,
                              root_activation_digest, seal_root, seal_head):
    head = seal_head[1:4]
    if history is None or history[-1][3] > head[0]:
        return False
    activation = _v272_activation_digest(history)
    if not _v278_audit_locked(source, registry, trusted_root, head, history,
            root_activation_digest, activation, policy, sealed=True):
        return False
    # Bind every retained seal, not merely the tip, to this exact verified
    # publication snapshot and the roster history active at its generation.
    checkpoints = {trusted_root[0]: trusted_root[1:]}
    for generation, checkpoint, publication in source.execute(
            "SELECT generation,checkpoint,publication FROM main.publication_history ORDER BY generation LIMIT 4097"):
        checkpoints[generation] = (checkpoint, publication)
    if checkpoints.get(seal_root[1]) != seal_root[2:4]:
        return False
    index = 0
    active_digest = _v272_activation_digest(history[:1])
    for generation, checkpoint, publication, activation in db.execute(
            "SELECT generation,checkpoint,publication,activation FROM main.seal_history ORDER BY sequence LIMIT 4097"):
        if checkpoints.get(generation) != (checkpoint, publication):
            return False
        while index + 1 < len(history) and history[index + 1][3] <= generation:
            index += 1
            active_digest = _v272_activation_digest(history[:index + 1])
        if activation != active_digest:
            return False
    return True


def _v280_paths(journal, ledger):
    if any(type(p) is not str or not p or p == ":memory:" for p in (journal, ledger)):
        raise ValueError("invalid custody path")
    j, l = Path(journal).resolve(strict=True), Path(ledger).resolve(strict=True)
    if j.samefile(l):
        raise ValueError("custody databases must differ")
    return j, l


def append_v280_seal(journal, ledger, *, registry, trusted_root, root_activation_digest,
                     seal_root, previous_seal_head, expected_seal_head,
                     minimum_protocol_version, minimum_seal_sequence,
                     external_signer_pins, seal_keys, seal_signatures, **anchors):
    """Atomically store one externally signed seal with independently supplied anchors."""
    try:
        if (not _v280_anchor(seal_root) or not _v280_anchor(previous_seal_head)
                or not _v280_anchor(expected_seal_head)
                or expected_seal_head[0] != previous_seal_head[0] + 1
                or expected_seal_head[1] != previous_seal_head[1] + 1
                or type(minimum_protocol_version) is not int or minimum_protocol_version != 279
                or type(minimum_seal_sequence) is not int
                or not 1 <= minimum_seal_sequence <= expected_seal_head[0]
                or type(seal_keys) is not tuple or len(seal_keys) != 2
                or type(seal_signatures) is not tuple or len(seal_signatures) != 2):
            return False
        j, l = _v280_paths(journal, ledger)
        history = _v278_history(registry, anchors)
        if history is None:
            return False
        internal = set(anchors["governance_pins"])
        for entry in history:
            internal.update(entry[1])
        if set(external_signer_pins).intersection(internal):
            return False
        policy = _v278_policy_digest(registry, trusted_root, root_activation_digest,
                                    anchors["roster_initial_digest"], anchors["governance_pins"])
        common = dict(registry=registry, trusted_root=trusted_root, policy=policy,
                      pins=external_signer_pins, seal_root=seal_root)
        db = sqlite3.connect(j.as_uri() + "?mode=rw", uri=True, timeout=5, isolation_level=None)
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA recursive_triggers=ON")
            db.execute("BEGIN IMMEDIATE")
            if not _v280_audit_locked(db, seal_head=previous_seal_head, **common):
                return False
            source = sqlite3.connect(l.as_uri() + "?mode=ro", uri=True, timeout=5, isolation_level=None)
            try:
                source.execute("PRAGMA query_only=ON")
                source.execute("PRAGMA trusted_schema=OFF")
                source.execute("BEGIN")
                db.execute("INSERT INTO main.seal_history VALUES (?,?,?,?,?,?,?,?,?,?)",
                           (*expected_seal_head, _v272_activation_digest(history),
                            *seal_keys, *seal_signatures))
                result = db.execute("UPDATE main.seal_head SET sequence=?,generation=?,checkpoint=?,"
                    "publication=?,seal=? WHERE singleton=1 AND sequence=? AND generation=? "
                    "AND checkpoint=? AND publication=? AND seal=?",
                    (*expected_seal_head, *previous_seal_head))
                if (result.rowcount != 1
                        or not _v280_audit_locked(db, seal_head=expected_seal_head, **common)
                        or not _v280_publications_locked(source, db, registry=registry,
                            trusted_root=trusted_root, policy=policy, history=history,
                            root_activation_digest=root_activation_digest,
                            seal_root=seal_root, seal_head=expected_seal_head)):
                    return False
                db.commit()
                return True
            finally:
                source.close()
        finally:
            if db.in_transaction:
                db.rollback()
            db.close()
    except Exception:
        return False


def verify_v280_seal_journal(journal, ledger, *, registry, trusted_root, root_activation_digest,
                              seal_root, expected_seal_head, minimum_protocol_version,
                              minimum_seal_sequence, external_signer_pins, **anchors):
    """Read-only cross-audit against external exact head and version/sequence floors."""
    try:
        if (not _v280_anchor(seal_root) or not _v280_anchor(expected_seal_head)
                or type(minimum_protocol_version) is not int or minimum_protocol_version != 279
                or type(minimum_seal_sequence) is not int
                or not 1 <= minimum_seal_sequence <= expected_seal_head[0]):
            return False
        j, l = _v280_paths(journal, ledger)
        history = _v278_history(registry, anchors)
        if history is None:
            return False
        internal = set(anchors["governance_pins"])
        for entry in history:
            internal.update(entry[1])
        if set(external_signer_pins).intersection(internal):
            return False
        policy = _v278_policy_digest(registry, trusted_root, root_activation_digest,
                                    anchors["roster_initial_digest"], anchors["governance_pins"])
        db = sqlite3.connect(j.as_uri() + "?mode=ro", uri=True, timeout=5, isolation_level=None)
        try:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN")
            if not _v280_audit_locked(db, registry=registry, trusted_root=trusted_root,
                    policy=policy, pins=external_signer_pins, seal_root=seal_root,
                    seal_head=expected_seal_head):
                return False
            source = sqlite3.connect(l.as_uri() + "?mode=ro", uri=True, timeout=5, isolation_level=None)
            try:
                source.execute("PRAGMA query_only=ON")
                source.execute("PRAGMA trusted_schema=OFF")
                source.execute("BEGIN")
                return _v280_publications_locked(source, db, registry=registry,
                    trusted_root=trusted_root, policy=policy, history=history,
                    root_activation_digest=root_activation_digest,
                    seal_root=seal_root, seal_head=expected_seal_head) is True
            finally:
                source.close()
        finally:
            db.close()
    except Exception:
        return False



# v281: external witness succession, in a domain distinct from internal rosters.
def v281_external_roster_digest(context, epoch, pins, previous_digest,
                                 effective_sequence, predecessor_seal):
    if (type(epoch) is not int or not 1 <= epoch <= 2**63 - 1
            or type(effective_sequence) is not int or not 1 <= effective_sequence <= 2**63 - 1
            or type(pins) is not tuple or len(pins) != 2
            or any(type(d) is not bytes or len(d) != 32 for d in
                   (context, previous_digest, predecessor_seal, *pins))
            or pins[0] >= pins[1]):
        raise ValueError("invalid external witness roster")
    return hashlib.sha256(b"PALACO-PP:EXTERNAL-WITNESS-ROSTER:v281\x00" +
        json.dumps([context.hex(), epoch, [p.hex() for p in pins],
                    previous_digest.hex(), effective_sequence, predecessor_seal.hex()],
                   separators=(",", ":")).encode("ascii")).digest()


def v281_external_succession_message(context, previous_epoch, previous_digest,
                                      successor_digest):
    if (type(previous_epoch) is not int or not 1 <= previous_epoch < 2**63 - 1
            or any(type(d) is not bytes or len(d) != 32 for d in
                   (context, previous_digest, successor_digest))):
        raise ValueError("invalid external witness succession")
    return (b"PALACO-PP:EXTERNAL-WITNESS-SUCCESSION:v281\x00" + context +
            previous_epoch.to_bytes(8, "big") + previous_digest + successor_digest)


def verify_v281_external_witness_succession(*, context, seal_root, initial_pins,
        initial_roster_digest, transitions, forbidden_pins, minimum_epoch,
        minimum_roster_digest, final_epoch, final_roster_digest):
    """Authenticate roster history; actual activation is checked in the seal audit."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if (not _v280_anchor(seal_root) or type(transitions) is not tuple
                or len(transitions) > 1024 or type(forbidden_pins) is not tuple
                or len(forbidden_pins) > 2050
                or any(type(p) is not bytes or len(p) != 32 for p in forbidden_pins)
                or type(minimum_epoch) is not int or type(final_epoch) is not int
                or not 1 <= minimum_epoch <= final_epoch == len(transitions) + 1
                or any(type(d) is not bytes or len(d) != 32 for d in
                       (initial_roster_digest, minimum_roster_digest, final_roster_digest))):
            return None
        forbidden = set(forbidden_pins)
        activation = seal_root[0] + 1
        digest = v281_external_roster_digest(context, 1, initial_pins, bytes(32),
                                             activation, seal_root[4])
        if digest != initial_roster_digest or set(initial_pins).intersection(forbidden):
            return None
        pins = initial_pins
        history = [(1, pins, digest, activation, seal_root[4])]
        retired = set()

        def verify_pair(keys, signatures, expected, message):
            if (type(keys) is not tuple or len(keys) != 2
                    or type(signatures) is not tuple or len(signatures) != 2
                    or any(type(k) is not bytes or len(k) != 32 for k in keys)
                    or any(type(s) is not bytes or len(s) != 64 for s in signatures)
                    or tuple(hashlib.sha256(k).digest() for k in keys) != expected):
                raise ValueError("external signature pair")
            for key, signature in zip(keys, signatures):
                Ed25519PublicKey.from_public_bytes(key).verify(signature, message)

        for epoch, transition in enumerate(transitions, start=2):
            if type(transition) is not tuple or len(transition) != 7:
                return None
            successor, sequence, predecessor, old_keys, old_sigs, new_keys, new_sigs = transition
            successor_digest = v281_external_roster_digest(
                context, epoch, successor, digest, sequence, predecessor)
            if (sequence <= activation or successor == pins
                    or set(successor).intersection(retired | forbidden)):
                return None
            message = v281_external_succession_message(context, epoch - 1, digest,
                                                       successor_digest)
            verify_pair(old_keys, old_sigs, pins, message)
            verify_pair(new_keys, new_sigs, successor, message)
            retired.update(set(pins) - set(successor))
            pins, digest, activation = successor, successor_digest, sequence
            history.append((epoch, pins, digest, activation, predecessor))
        if (history[minimum_epoch - 1][2] != minimum_roster_digest
                or digest != final_roster_digest):
            return None
        return tuple(history)
    except Exception:
        return None


def _v281_seals_locked(db, *, registry, trusted_root, policy, seal_root,
                       seal_head, witness_history, succession=False, quarantine=False):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if (not _v280_anchor(seal_root) or not _v280_anchor(seal_head)
            or not 0 <= seal_head[0] - seal_root[0] <= 4096
            or seal_head[0] - seal_root[0] != seal_head[1] - seal_root[1]
            or not 0 <= seal_root[1] - trusted_root[0] <= 4096
            or not 0 <= seal_head[1] - trusted_root[0] <= 4096
            or not _v280_catalog(db, succession=succession, quarantine=quarantine)):
        return False
    context = _v280_context(registry, trusted_root, policy, witness_history[0][1])
    if (db.execute("SELECT * FROM main.seal_root LIMIT 2").fetchall() != [(1, context, *seal_root)]
            or db.execute("SELECT * FROM main.seal_head LIMIT 2").fetchall() != [(1, *seal_head)]):
        return False
    index = 0
    previous = seal_root
    for sequence, generation, checkpoint, publication, digest, activation, k1, k2, s1, s2 in db.execute(
            "SELECT * FROM main.seal_history ORDER BY sequence LIMIT 4097"):
        candidate = (sequence, generation, checkpoint, publication, digest)
        if (not _v280_anchor(candidate) or sequence != previous[0] + 1
                or generation != previous[1] + 1):
            return False
        if index + 1 < len(witness_history) and witness_history[index + 1][3] == sequence:
            index += 1
            if witness_history[index][4] != previous[4]:
                return False
        pins = witness_history[index][1]
        keys, signatures = (k1, k2), (s1, s2)
        if tuple(hashlib.sha256(k).digest() for k in keys) != pins:
            return False
        message = v279_authority_seal_message(
            registry=registry, trusted_root=trusted_root, expected_head=candidate[1:4],
            policy_digest=policy, activation_digest=activation, protocol_version=279,
            sequence=sequence, previous_seal_digest=previous[4], signer_pins=pins)
        if v279_authority_seal_digest(message, keys, signatures) != digest:
            return False
        for key, sig in zip(keys, signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(sig, message)
        previous = candidate
    return previous == seal_head and index == len(witness_history) - 1


def verify_v281_external_seal_history(journal, ledger, *, registry, trusted_root,
        root_activation_digest, seal_root, expected_seal_head, minimum_protocol_version,
        minimum_seal_sequence, external_initial_pins, external_initial_roster_digest,
        external_transitions, external_minimum_epoch, external_minimum_roster_digest,
        external_final_epoch, external_final_roster_digest, **anchors):
    """Read-only rotation-aware audit with externally anchored roster and seal tips.

    Does not migrate v280 or enable a rotation-aware writer. External transition
    evidence and all floors are caller-retained, not obtained from the journal.
    """
    try:
        if (not _v280_anchor(seal_root) or not _v280_anchor(expected_seal_head)
                or type(minimum_protocol_version) is not int or minimum_protocol_version != 279
                or type(minimum_seal_sequence) is not int
                or not 1 <= minimum_seal_sequence <= expected_seal_head[0]):
            return False
        j, l = _v280_paths(journal, ledger)
        history = _v278_history(registry, anchors)
        if history is None:
            return False
        internal = set(anchors["governance_pins"])
        for entry in history:
            internal.update(entry[1])
        policy = _v278_policy_digest(registry, trusted_root, root_activation_digest,
                                    anchors["roster_initial_digest"], anchors["governance_pins"])
        context = _v280_context(registry, trusted_root, policy, external_initial_pins)
        witness_history = verify_v281_external_witness_succession(
            context=context, seal_root=seal_root, initial_pins=external_initial_pins,
            initial_roster_digest=external_initial_roster_digest, transitions=external_transitions,
            forbidden_pins=tuple(sorted(internal)), minimum_epoch=external_minimum_epoch,
            minimum_roster_digest=external_minimum_roster_digest,
            final_epoch=external_final_epoch, final_roster_digest=external_final_roster_digest)
        if witness_history is None or witness_history[-1][3] > expected_seal_head[0]:
            return False
        db = sqlite3.connect(j.as_uri() + "?mode=ro", uri=True, timeout=5, isolation_level=None)
        try:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN")
            if not _v281_seals_locked(db, registry=registry, trusted_root=trusted_root,
                    policy=policy, seal_root=seal_root, seal_head=expected_seal_head,
                    witness_history=witness_history):
                return False
            source = sqlite3.connect(l.as_uri() + "?mode=ro", uri=True, timeout=5, isolation_level=None)
            try:
                source.execute("PRAGMA query_only=ON")
                source.execute("PRAGMA trusted_schema=OFF")
                source.execute("BEGIN")
                return _v280_publications_locked(source, db, registry=registry,
                    trusted_root=trusted_root, policy=policy, history=history,
                    root_activation_digest=root_activation_digest,
                    seal_root=seal_root, seal_head=expected_seal_head) is True
            finally:
                source.close()
        finally:
            db.close()
    except Exception:
        return False



# v282: durable, append-only succession evidence in the same custody transaction.
_V282_SQL = (
    "CREATE TABLE seal_succession_root (singleton INTEGER PRIMARY KEY CHECK(singleton=1), digest BLOB NOT NULL)",
    "CREATE TABLE seal_succession (epoch INTEGER PRIMARY KEY, evidence BLOB NOT NULL)",
) + tuple(
    "CREATE TRIGGER " + table + "_" + op.lower() + " BEFORE " + op +
    " ON " + table + " BEGIN SELECT RAISE(ABORT, 'immutable succession'); END"
    for table in ("seal_succession_root", "seal_succession") for op in ("UPDATE", "DELETE")
) + tuple(
    "CREATE TRIGGER " + table + "_no_replace BEFORE INSERT ON " + table +
    " WHEN EXISTS (SELECT 1 FROM " + table + " WHERE " + predicate +
    ") BEGIN SELECT RAISE(ABORT, 'immutable succession'); END"
    for table, predicate in (("seal_succession_root", "singleton=NEW.singleton"),
                             ("seal_succession", "epoch=NEW.epoch"))
)


def _v282_transition_bytes(transition):
    # Input has already passed v281 cryptographic and strict type verification.
    pins, sequence, predecessor, old_keys, old_sigs, new_keys, new_sigs = transition
    return json.dumps([[p.hex() for p in pins], sequence, predecessor.hex(),
                       [k.hex() for k in old_keys], [s.hex() for s in old_sigs],
                       [k.hex() for k in new_keys], [s.hex() for s in new_sigs]],
                      separators=(",", ":")).encode("ascii")


def _v282_evidence_locked(db, initial_digest, transitions):
    expected = [(epoch, _v282_transition_bytes(t))
                for epoch, t in enumerate(transitions, start=2)]
    return (db.execute("SELECT * FROM main.seal_succession_root LIMIT 2").fetchall()
            == [(1, initial_digest)] and db.execute(
                "SELECT epoch,evidence FROM main.seal_succession ORDER BY epoch LIMIT 1025"
            ).fetchall() == expected)


def _v282_run(journal, ledger, *, operation, registry, trusted_root,
        root_activation_digest, seal_root, expected_seal_head, minimum_protocol_version,
        minimum_seal_sequence, external_initial_pins, external_initial_roster_digest,
        external_transitions, external_minimum_epoch, external_minimum_roster_digest,
        external_final_epoch, external_final_roster_digest, previous_seal_head=None,
        previous_roster_digest=None, seal_keys=None, seal_signatures=None,
        quarantine_pins=None, quarantine_origin=None, **anchors):
    """Single custody write transaction; publication source is independently read-only."""
    try:
        if (operation not in ("seal", "append", "verify", "seal_quarantine",
                                  "append_quarantine", "verify_quarantine")
                or not _v280_anchor(seal_root) or not _v280_anchor(expected_seal_head)
                or type(minimum_protocol_version) is not int or minimum_protocol_version != 279
                or type(minimum_seal_sequence) is not int
                or not 1 <= minimum_seal_sequence <= expected_seal_head[0]):
            return False
        j, l = _v280_paths(journal, ledger)
        history = _v278_history(registry, anchors)
        if history is None:
            return False
        internal = set(anchors["governance_pins"])
        for entry in history:
            internal.update(entry[1])
        policy = _v278_policy_digest(registry, trusted_root, root_activation_digest,
                                    anchors["roster_initial_digest"], anchors["governance_pins"])
        context = _v280_context(registry, trusted_root, policy, external_initial_pins)
        witnesses = verify_v281_external_witness_succession(
            context=context, seal_root=seal_root, initial_pins=external_initial_pins,
            initial_roster_digest=external_initial_roster_digest, transitions=external_transitions,
            forbidden_pins=tuple(sorted(internal)), minimum_epoch=external_minimum_epoch,
            minimum_roster_digest=external_minimum_roster_digest,
            final_epoch=external_final_epoch, final_roster_digest=external_final_roster_digest)
        if witnesses is None or witnesses[-1][3] > expected_seal_head[0]:
            return False
        common = dict(registry=registry, trusted_root=trusted_root, policy=policy,
                      seal_root=seal_root)
        quarantine = operation.endswith("_quarantine")
        read_only = operation in ("verify", "verify_quarantine")
        if quarantine:
            for entry in witnesses:
                internal.update(entry[1])
            qcontext = v283_attestation_context(context, seal_root,
                        external_initial_roster_digest, quarantine_pins)
            if (set(quarantine_pins).intersection(internal)
                    or type(quarantine_origin) is not bytes or len(quarantine_origin) != 32):
                return False
            qconfig = (1, qcontext, quarantine_origin, *quarantine_pins)
        mode = "ro" if read_only else "rw"
        db = sqlite3.connect(j.as_uri() + "?mode=" + mode, uri=True, timeout=5, isolation_level=None)
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            if read_only:
                db.execute("PRAGMA query_only=ON")
                db.execute("BEGIN")
            else:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("PRAGMA recursive_triggers=ON")
                db.execute("BEGIN IMMEDIATE")
            if operation == "seal":
                if not _v281_seals_locked(db, seal_head=expected_seal_head,
                        witness_history=witnesses, **common):
                    return False
                for sql in _V282_SQL:
                    db.execute(sql)
                db.execute("INSERT INTO main.seal_succession_root VALUES (1,?)",
                           (external_initial_roster_digest,))
                for epoch, transition in enumerate(external_transitions, start=2):
                    db.execute("INSERT INTO main.seal_succession VALUES (?,?)",
                               (epoch, _v282_transition_bytes(transition)))
            elif operation == "seal_quarantine":
                if (not _v281_seals_locked(db, seal_head=expected_seal_head,
                            witness_history=witnesses, succession=True, **common)
                        or not _v282_evidence_locked(db, external_initial_roster_digest,
                                                    external_transitions)):
                    return False
                for sql in _V284_SQL:
                    db.execute(sql)
                db.execute("INSERT INTO main.seal_quarantine_root VALUES (?,?,?,?,?)", qconfig)
            elif operation in ("append", "append_quarantine"):
                if quarantine and not _v284_clear_locked(db, qconfig):
                    return False
                if (not _v280_anchor(previous_seal_head)
                        or expected_seal_head[0] != previous_seal_head[0] + 1
                        or expected_seal_head[1] != previous_seal_head[1] + 1
                        or type(previous_roster_digest) is not bytes
                        or len(previous_roster_digest) != 32
                        or type(seal_keys) is not tuple or len(seal_keys) != 2
                        or type(seal_signatures) is not tuple or len(seal_signatures) != 2):
                    return False
                prior = tuple(e for e in witnesses if e[3] <= previous_seal_head[0])
                if (not prior or len(witnesses) - len(prior) not in (0, 1)
                        or prior[-1][2] != previous_roster_digest
                        or not _v281_seals_locked(db, seal_head=previous_seal_head,
                                witness_history=prior, succession=True, quarantine=quarantine, **common)
                        or not _v282_evidence_locked(db, external_initial_roster_digest,
                                                    external_transitions[:len(prior)-1])):
                    return False
                if len(witnesses) != len(prior):
                    db.execute("INSERT INTO main.seal_succession VALUES (?,?)",
                               (witnesses[-1][0], _v282_transition_bytes(external_transitions[-1])))
                db.execute("INSERT INTO main.seal_history VALUES (?,?,?,?,?,?,?,?,?,?)",
                           (*expected_seal_head, _v272_activation_digest(history),
                            *seal_keys, *seal_signatures))
                result = db.execute("UPDATE main.seal_head SET sequence=?,generation=?,checkpoint=?,"
                    "publication=?,seal=? WHERE singleton=1 AND sequence=? AND generation=? "
                    "AND checkpoint=? AND publication=? AND seal=?",
                    (*expected_seal_head, *previous_seal_head))
                if result.rowcount != 1:
                    return False
            if (not _v281_seals_locked(db, seal_head=expected_seal_head,
                        witness_history=witnesses, succession=True, quarantine=quarantine, **common)
                    or not _v282_evidence_locked(db, external_initial_roster_digest,
                                                external_transitions)):
                return False
            if quarantine and not _v284_clear_locked(db, qconfig):
                return False
            source = sqlite3.connect(l.as_uri() + "?mode=ro", uri=True, timeout=5, isolation_level=None)
            try:
                source.execute("PRAGMA query_only=ON")
                source.execute("PRAGMA trusted_schema=OFF")
                source.execute("BEGIN")
                if not _v280_publications_locked(source, db, registry=registry,
                        trusted_root=trusted_root, policy=policy, history=history,
                        root_activation_digest=root_activation_digest,
                        seal_root=seal_root, seal_head=expected_seal_head):
                    return False
                if not read_only:
                    db.commit()
                return True
            finally:
                source.close()
        finally:
            if db.in_transaction:
                db.rollback()
            db.close()
    except Exception:
        return False


def seal_v282_succession_journal(journal, ledger, **anchors):
    """Explicit migration; older writers reject the additional catalog objects."""
    return _v282_run(journal, ledger, operation="seal", **anchors)


def append_v282_external_seal(journal, ledger, **anchors):
    """Store optional successor evidence, new seal and head as one transaction."""
    return _v282_run(journal, ledger, operation="append", **anchors)


def verify_v282_succession_journal(journal, ledger, **anchors):
    """Require sealed catalog and independently anchored exact transition history."""
    return _v282_run(journal, ledger, operation="verify", **anchors)



# v283: independent checkpoint attestations; never an authorization verdict.
def v283_attestation_context(custody_context, seal_root, initial_roster_digest, pins):
    if (not _v280_anchor(seal_root) or type(pins) is not tuple or len(pins) != 2
            or any(type(d) is not bytes or len(d) != 32 for d in
                   (custody_context, initial_roster_digest, *pins))
            or pins[0] >= pins[1]):
        raise ValueError("attestation context")
    return hashlib.sha256(b"PALACO-PP:SUCCESSION-ATTESTATION-CONTEXT:v283\x00" +
        custody_context + seal_root[0].to_bytes(8, "big") +
        seal_root[1].to_bytes(8, "big") + b"".join(seal_root[2:]) +
        initial_roster_digest + b"".join(pins)).digest()


def v283_evidence_digest(initial_roster_digest, transitions):
    if (type(initial_roster_digest) is not bytes or len(initial_roster_digest) != 32
            or type(transitions) is not tuple or len(transitions) > 1024):
        raise ValueError("attestation evidence")
    digest = hashlib.sha256(b"PALACO-PP:SUCCESSION-EVIDENCE-ROOT:v283\x00" +
                            initial_roster_digest).digest()
    for transition in transitions:
        evidence = _v282_transition_bytes(transition)
        if len(evidence) > 4096:
            raise ValueError("attestation evidence bound")
        digest = hashlib.sha256(b"PALACO-PP:SUCCESSION-EVIDENCE-STEP:v283\x00" +
                                digest + len(evidence).to_bytes(4, "big") + evidence).digest()
    return digest


def v283_checkpoint_message(context, head, epoch, roster_digest, evidence_digest,
                             predecessor):
    if (not _v280_anchor(head) or head[0] < 1
            or type(epoch) is not int or not 1 <= epoch <= 1025
            or any(type(d) is not bytes or len(d) != 32 for d in
                   (context, roster_digest, evidence_digest, predecessor))):
        raise ValueError("attestation checkpoint")
    return (b"PALACO-PP:SUCCESSION-CHECKPOINT:v283\x00" + context +
            head[0].to_bytes(8, "big") + head[1].to_bytes(8, "big") +
            b"".join(head[2:]) + epoch.to_bytes(8, "big") +
            roster_digest + evidence_digest + predecessor)


def v283_checkpoint_digest(message, keys, signatures):
    if (type(message) is not bytes or not 1 <= len(message) <= 1024
            or type(keys) is not tuple or len(keys) != 2
            or type(signatures) is not tuple or len(signatures) != 2
            or any(type(k) is not bytes or len(k) != 32 for k in keys)
            or any(type(s) is not bytes or len(s) != 64 for s in signatures)):
        raise ValueError("attestation receipt")
    return hashlib.sha256(b"PALACO-PP:SUCCESSION-CHECKPOINT-RECEIPT:v283\x00" +
        len(message).to_bytes(4, "big") + message + b"".join(keys + signatures)).digest()


def _v283_view(context, seal_root, origin, pins, records):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if (type(origin) is not bytes or len(origin) != 32
            or type(records) is not tuple or not 1 <= len(records) <= 4096):
        return None
    sequence, generation, predecessor = seal_root[0], seal_root[1], origin
    result = []
    for record in records:
        if type(record) is not tuple or len(record) != 7:
            return None
        head, epoch, roster, evidence, previous, keys, signatures = record
        if (not _v280_anchor(head) or head[0] != sequence + 1
                or head[1] != generation + 1 or previous != predecessor):
            return None
        message = v283_checkpoint_message(context, head, epoch, roster, evidence, previous)
        digest = v283_checkpoint_digest(message, keys, signatures)
        if tuple(hashlib.sha256(k).digest() for k in keys) != pins:
            return None
        for key, signature in zip(keys, signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        result.append((head, epoch, roster, evidence, digest))
        sequence, generation, predecessor = head[0], head[1], digest
    return tuple(result)


def audit_v283_succession_checkpoints(journal, ledger, *, registry, trusted_root,
        root_activation_digest, seal_root, expected_seal_head, minimum_protocol_version,
        minimum_seal_sequence, external_initial_pins, external_initial_roster_digest,
        external_transitions, external_minimum_epoch, external_minimum_roster_digest,
        external_final_epoch, external_final_roster_digest, attestation_pins,
        attestation_origin, expected_attestation_digest, primary_view, observed_view,
        **anchors):
    """Return VERIFIED, QUARANTINE (signed conflict), or DENY; never authorize.

    Both views must be signed by the independently pinned checkpoint pair.
    Exact tip, origin and all minimum anchors are external trust inputs.
    A conflict proves incompatible signed claims, not two valid databases.
    """
    try:
        if (not _v280_anchor(seal_root) or not _v280_anchor(expected_seal_head)
                or type(minimum_protocol_version) is not int or minimum_protocol_version != 279
                or type(minimum_seal_sequence) is not int
                or not 1 <= minimum_seal_sequence <= expected_seal_head[0]
                or type(expected_attestation_digest) is not bytes
                or len(expected_attestation_digest) != 32):
            return "DENY"
        j, l = _v280_paths(journal, ledger)
        history = _v278_history(registry, anchors)
        if history is None:
            return "DENY"
        internal = set(anchors["governance_pins"])
        for entry in history:
            internal.update(entry[1])
        policy = _v278_policy_digest(registry, trusted_root, root_activation_digest,
                                    anchors["roster_initial_digest"], anchors["governance_pins"])
        custody_context = _v280_context(registry, trusted_root, policy, external_initial_pins)
        witnesses = verify_v281_external_witness_succession(
            context=custody_context, seal_root=seal_root, initial_pins=external_initial_pins,
            initial_roster_digest=external_initial_roster_digest, transitions=external_transitions,
            forbidden_pins=tuple(sorted(internal)), minimum_epoch=external_minimum_epoch,
            minimum_roster_digest=external_minimum_roster_digest,
            final_epoch=external_final_epoch, final_roster_digest=external_final_roster_digest)
        if witnesses is None or witnesses[-1][3] > expected_seal_head[0]:
            return "DENY"
        for entry in witnesses:
            internal.update(entry[1])
        context = v283_attestation_context(custody_context, seal_root,
                                           external_initial_roster_digest, attestation_pins)
        if set(attestation_pins).intersection(internal):
            return "DENY"
        primary = _v283_view(context, seal_root, attestation_origin, attestation_pins, primary_view)
        observed = _v283_view(context, seal_root, attestation_origin, attestation_pins, observed_view)
        if primary is None or observed is None:
            return "DENY"
        # Compare signed claims, not signature encodings alone.
        if any(a[:4] != b[:4] for a, b in zip(primary, observed)):
            return "QUARANTINE"
        if (len(primary) != len(observed) or primary[-1][0] != expected_seal_head
                or primary[-1][4] != expected_attestation_digest
                or observed[-1][4] != expected_attestation_digest):
            return "DENY"
        db = sqlite3.connect(j.as_uri() + "?mode=ro", uri=True, timeout=5, isolation_level=None)
        try:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN")
            if (not _v281_seals_locked(db, registry=registry, trusted_root=trusted_root,
                        policy=policy, seal_root=seal_root, seal_head=expected_seal_head,
                        witness_history=witnesses, succession=True)
                    or not _v282_evidence_locked(db, external_initial_roster_digest,
                                                external_transitions)):
                return "DENY"
            rows = db.execute("SELECT sequence,generation,checkpoint,publication,seal "
                              "FROM main.seal_history ORDER BY sequence LIMIT 4097").fetchall()
            if len(rows) != len(primary):
                return "DENY"
            index = 0
            evidence = v283_evidence_digest(external_initial_roster_digest, ())
            for row, claim in zip(rows, primary):
                while index + 1 < len(witnesses) and witnesses[index+1][3] <= row[0]:
                    index += 1
                    evidence = v283_evidence_digest(external_initial_roster_digest,
                                                    external_transitions[:index])
                if claim[:4] != (tuple(row), witnesses[index][0], witnesses[index][2], evidence):
                    return "DENY"
            source = sqlite3.connect(l.as_uri() + "?mode=ro", uri=True, timeout=5, isolation_level=None)
            try:
                source.execute("PRAGMA query_only=ON")
                source.execute("PRAGMA trusted_schema=OFF")
                source.execute("BEGIN")
                if not _v280_publications_locked(source, db, registry=registry,
                        trusted_root=trusted_root, policy=policy, history=history,
                        root_activation_digest=root_activation_digest,
                        seal_root=seal_root, seal_head=expected_seal_head):
                    return "DENY"
                return "VERIFIED"
            finally:
                source.close()
        finally:
            db.close()
    except Exception:
        return "DENY"



# v284: same-database quarantine latch; no release or deletion API.
_V284_SQL = (
    "CREATE TABLE seal_quarantine_root (singleton INTEGER PRIMARY KEY CHECK(singleton=1), context BLOB NOT NULL, origin BLOB NOT NULL, pin1 BLOB NOT NULL, pin2 BLOB NOT NULL)",
    "CREATE TABLE seal_conflict (digest BLOB PRIMARY KEY NOT NULL, evidence BLOB NOT NULL)",
) + tuple(
    "CREATE TRIGGER " + table + "_" + op.lower() + " BEFORE " + op +
    " ON " + table + " BEGIN SELECT RAISE(ABORT, 'immutable quarantine'); END"
    for table in ("seal_quarantine_root", "seal_conflict") for op in ("UPDATE", "DELETE")
) + tuple(
    "CREATE TRIGGER " + table + "_no_replace BEFORE INSERT ON " + table +
    " WHEN EXISTS (SELECT 1 FROM " + table + " WHERE " + predicate +
    ") BEGIN SELECT RAISE(ABORT, 'immutable quarantine'); END"
    for table, predicate in (("seal_quarantine_root", "singleton=NEW.singleton"),
                             ("seal_conflict", "digest=NEW.digest"))
) + tuple(
    "CREATE TRIGGER quarantine_block_" + table + " BEFORE " + op + " ON " + table +
    " WHEN EXISTS (SELECT 1 FROM seal_conflict) BEGIN SELECT RAISE(ABORT, 'active quarantine'); END"
    for table, op in (("seal_history", "INSERT"), ("seal_succession", "INSERT"),
                      ("seal_head", "UPDATE"))
)


def _v284_clear_locked(db, config):
    return (_v280_catalog(db, succession=True, quarantine=True)
            and db.execute("SELECT * FROM main.seal_quarantine_root LIMIT 2").fetchall() == [config]
            and db.execute("SELECT 1 FROM main.seal_conflict LIMIT 1").fetchone() is None)


def seal_v284_quarantine_journal(journal, ledger, **anchors):
    """Explicit synthetic migration of an existing v282 journal."""
    return _v282_run(journal, ledger, operation="seal_quarantine", **anchors)


def append_v284_external_seal(journal, ledger, **anchors):
    """Admission and quarantine check share the same BEGIN IMMEDIATE transaction."""
    return _v282_run(journal, ledger, operation="append_quarantine", **anchors)


def verify_v284_clear_journal(journal, ledger, **anchors):
    """Return False if quarantined, malformed, or not independently verified."""
    return _v282_run(journal, ledger, operation="verify_quarantine", **anchors)


def _v284_encode_view(records):
    return [[list(r[0][:2]) + [d.hex() for d in r[0][2:]],
             r[1], r[2].hex(), r[3].hex(), r[4].hex(),
             [k.hex() for k in r[5]], [sig.hex() for sig in r[6]]] for r in records]


def _v284_decode_view(records):
    if type(records) is not list or not 1 <= len(records) <= 4096:
        raise ValueError("conflict view")
    result = []
    for r in records:
        if type(r) is not list or len(r) != 7 or type(r[0]) is not list or len(r[0]) != 5:
            raise ValueError("conflict record")
        result.append((tuple(r[0][:2]) + tuple(bytes.fromhex(d) for d in r[0][2:]),
                       r[1], bytes.fromhex(r[2]), bytes.fromhex(r[3]), bytes.fromhex(r[4]),
                       tuple(bytes.fromhex(k) for k in r[5]),
                       tuple(bytes.fromhex(sig) for sig in r[6])))
    return tuple(result)


def _v284_conflict_evidence(context, root, origin, pins, primary_view, observed_view):
    primary = _v283_view(context, root, origin, pins, primary_view)
    observed = _v283_view(context, root, origin, pins, observed_view)
    if primary is None or observed is None:
        return None
    for index, (a, b) in enumerate(zip(primary, observed)):
        if a[:4] != b[:4]:
            # Preserve the complete signed prefixes up to the earliest conflict.
            # Sort the pair so reversing observation order is idempotent.
            views = [_v284_encode_view(v[:index+1]) for v in (primary_view, observed_view)]
            views.sort(key=lambda v: json.dumps(v, separators=(",", ":")))
            encoded = json.dumps(views, separators=(",", ":")).encode("ascii")
            if len(encoded) > 8 * 1024 * 1024:
                return None
            return encoded
    return None


def _v284_conflict_digest(context, origin, evidence):
    return hashlib.sha256(b"PALACO-PP:QUARANTINE-CONFLICT:v284\x00" +
        context + origin + evidence).digest()


def _v284_conflicts_locked(db, context, root, origin, pins):
    if (not _v280_catalog(db, succession=True, quarantine=True)
            or db.execute("SELECT * FROM main.seal_quarantine_root LIMIT 2").fetchall()
                != [(1, context, origin, *pins)]
            or db.execute("SELECT sequence,generation,checkpoint,publication,seal "
                          "FROM main.seal_root LIMIT 2").fetchall() != [root]):
        return None
    rows = db.execute("SELECT digest,length(evidence) FROM main.seal_conflict "
                      "ORDER BY digest LIMIT 17").fetchall()
    if len(rows) > 16:
        return None
    digests = []
    for digest, size in rows:
        if (type(digest) is not bytes or len(digest) != 32
                or type(size) is not int or not 1 <= size <= 8 * 1024 * 1024):
            return None
        evidence = db.execute("SELECT evidence FROM main.seal_conflict WHERE digest=?",
                              (digest,)).fetchone()[0]
        if type(evidence) is not bytes or _v284_conflict_digest(context, origin, evidence) != digest:
            return None
        value = json.loads(evidence)
        if type(value) is not list or len(value) != 2:
            return None
        if _v284_conflict_evidence(context, root, origin, pins,
                _v284_decode_view(value[0]), _v284_decode_view(value[1])) != evidence:
            return None
        digests.append(digest)
    return tuple(digests)


def _v284_conflict_store(journal, *, context, seal_root, attestation_origin,
                         attestation_pins, primary_view=None, observed_view=None, write=False):
    """Return a tuple of durable conflict digests, or None on invalid evidence/storage."""
    try:
        if (type(journal) is not str or not journal or journal == ":memory:"
                or not _v280_anchor(seal_root)
                or type(attestation_pins) is not tuple or len(attestation_pins) != 2
                or any(type(d) is not bytes or len(d) != 32 for d in
                       (context, attestation_origin, *attestation_pins))
                or attestation_pins[0] >= attestation_pins[1]):
            return None
        origin, pins = attestation_origin, attestation_pins
        mode = "rw" if write else "ro"
        db = sqlite3.connect(Path(journal).resolve(strict=True).as_uri() + "?mode=" + mode,
                             uri=True, timeout=5, isolation_level=None)
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            if write:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("PRAGMA recursive_triggers=ON")
                db.execute("BEGIN IMMEDIATE")
            else:
                db.execute("PRAGMA query_only=ON")
                db.execute("BEGIN")
            existing = _v284_conflicts_locked(db, context, seal_root, origin, pins)
            if existing is None or not write:
                return existing
            evidence = _v284_conflict_evidence(context, seal_root, origin, pins,
                                               primary_view, observed_view)
            if evidence is None:
                return None
            digest = _v284_conflict_digest(context, origin, evidence)
            if digest not in existing:
                if len(existing) >= 16:
                    return None
                db.execute("INSERT INTO main.seal_conflict VALUES (?,?)", (digest, evidence))
            current = _v284_conflicts_locked(db, context, seal_root, origin, pins)
            if current != tuple(sorted(set(existing) | {digest})):
                return None
            db.commit()
            return current
        finally:
            if db.in_transaction:
                db.rollback()
            db.close()
    except Exception:
        return None


def record_v284_signed_conflict(journal, **anchors):
    """Retain authenticated conflicting claims; no authorization or release."""
    return _v284_conflict_store(journal, write=True, **anchors)


def audit_v284_conflict_register(journal, **anchors):
    """Independently replay retained evidence; None is fail-closed."""
    return _v284_conflict_store(journal, write=False, **anchors)



# v285: independently signed recovery decisions; never release quarantine.
def v285_recovery_message(context, seal_head, roster_digest, conflict_digests,
                          decision, plan_digest, sequence, predecessor, tribunal_pins):
    if (not _v280_anchor(seal_head) or seal_head[0] < 1
            or type(sequence) is not int or not 1 <= sequence <= 2**63 - 1
            or type(decision) is not str
            or decision not in ("KEEP_QUARANTINE", "RECOMMEND_RECOVERY")
            or type(conflict_digests) is not tuple or not 1 <= len(conflict_digests) <= 16
            or type(tribunal_pins) is not tuple or len(tribunal_pins) != 2
            or any(type(d) is not bytes or len(d) != 32 for d in
                   (context, roster_digest, plan_digest, predecessor,
                    *conflict_digests, *tribunal_pins))
            or tuple(sorted(set(conflict_digests))) != conflict_digests
            or tribunal_pins[0] >= tribunal_pins[1]):
        raise ValueError("invalid recovery decision")
    return b"PALACO-PP:RECOVERY-TRIBUNAL:v285\x00" + json.dumps(
        [context.hex(), [seal_head[0], seal_head[1], *[d.hex() for d in seal_head[2:]]],
         roster_digest.hex(), [d.hex() for d in conflict_digests], decision,
         plan_digest.hex(), sequence, predecessor.hex(), [d.hex() for d in tribunal_pins]],
        separators=(",", ":")).encode("ascii")


def v285_recovery_digest(message, keys, signatures):
    if (type(message) is not bytes or not 1 <= len(message) <= 4096
            or type(keys) is not tuple or len(keys) != 2
            or type(signatures) is not tuple or len(signatures) != 2
            or any(type(k) is not bytes or len(k) != 32 for k in keys)
            or any(type(s) is not bytes or len(s) != 64 for s in signatures)):
        raise ValueError("invalid recovery receipt")
    return hashlib.sha256(b"PALACO-PP:RECOVERY-RECEIPT:v285\x00" +
        len(message).to_bytes(4, "big") + message + b"".join(keys + signatures)).digest()


def verify_v285_recovery_decision(journal, ledger, *, registry, trusted_root,
        root_activation_digest, seal_root, expected_seal_head, minimum_protocol_version,
        minimum_seal_sequence, external_initial_pins, external_initial_roster_digest,
        external_transitions, external_minimum_epoch, external_minimum_roster_digest,
        external_final_epoch, external_final_roster_digest, quarantine_pins,
        quarantine_origin, tribunal_pins, tribunal_keys, tribunal_signatures,
        conflict_digests, decision, plan_digest, decision_sequence, minimum_decision_sequence,
        previous_decision_digest, expected_decision_digest, **anchors):
    """Read-only recovery recommendation bound to a complete quarantined snapshot.

    Expected digest, predecessor, sequence floor and tribunal pins are independently
    retained trust inputs. The plan digest is a commitment, not execution proof.
    No verdict here permits a write, release, migration or identity issuance.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if (not _v280_anchor(seal_root) or not _v280_anchor(expected_seal_head)
                or type(minimum_protocol_version) is not int or minimum_protocol_version != 279
                or type(minimum_seal_sequence) is not int
                or not 1 <= minimum_seal_sequence <= expected_seal_head[0]
                or type(minimum_decision_sequence) is not int
                or type(decision_sequence) is not int
                or not 1 <= minimum_decision_sequence <= decision_sequence
                or type(expected_decision_digest) is not bytes or len(expected_decision_digest) != 32
                or type(quarantine_origin) is not bytes or len(quarantine_origin) != 32):
            return "DENY"
        j, l = _v280_paths(journal, ledger)
        history = _v278_history(registry, anchors)
        if history is None:
            return "DENY"
        internal = set(anchors["governance_pins"])
        for entry in history:
            internal.update(entry[1])
        policy = _v278_policy_digest(registry, trusted_root, root_activation_digest,
                                    anchors["roster_initial_digest"], anchors["governance_pins"])
        context = _v280_context(registry, trusted_root, policy, external_initial_pins)
        witnesses = verify_v281_external_witness_succession(
            context=context, seal_root=seal_root, initial_pins=external_initial_pins,
            initial_roster_digest=external_initial_roster_digest, transitions=external_transitions,
            forbidden_pins=tuple(sorted(internal)), minimum_epoch=external_minimum_epoch,
            minimum_roster_digest=external_minimum_roster_digest,
            final_epoch=external_final_epoch, final_roster_digest=external_final_roster_digest)
        if witnesses is None or witnesses[-1][3] > expected_seal_head[0]:
            return "DENY"
        for entry in witnesses:
            internal.update(entry[1])
        qcontext = v283_attestation_context(context, seal_root,
                                           external_initial_roster_digest, quarantine_pins)
        if set(quarantine_pins).intersection(internal):
            return "DENY"
        internal.update(quarantine_pins)
        if set(tribunal_pins).intersection(internal):
            return "DENY"
        # Include the exact independently pinned quarantine origin in the decision domain.
        recovery_context = hashlib.sha256(b"PALACO-PP:RECOVERY-CONTEXT:v285\x00" +
                                          qcontext + quarantine_origin).digest()
        message = v285_recovery_message(recovery_context, expected_seal_head,
            external_final_roster_digest, conflict_digests, decision, plan_digest,
            decision_sequence, previous_decision_digest, tribunal_pins)
        if (v285_recovery_digest(message, tribunal_keys, tribunal_signatures)
                != expected_decision_digest
                or tuple(hashlib.sha256(k).digest() for k in tribunal_keys) != tribunal_pins):
            return "DENY"
        for key, signature in zip(tribunal_keys, tribunal_signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        db = sqlite3.connect(j.as_uri() + "?mode=ro", uri=True, timeout=5, isolation_level=None)
        try:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN")
            if (_v284_conflicts_locked(db, qcontext, seal_root, quarantine_origin,
                                       quarantine_pins) != conflict_digests
                    or not _v281_seals_locked(db, registry=registry, trusted_root=trusted_root,
                        policy=policy, seal_root=seal_root, seal_head=expected_seal_head,
                        witness_history=witnesses, succession=True, quarantine=True)
                    or not _v282_evidence_locked(db, external_initial_roster_digest,
                                                external_transitions)):
                return "DENY"
            source = sqlite3.connect(l.as_uri() + "?mode=ro", uri=True, timeout=5, isolation_level=None)
            try:
                source.execute("PRAGMA query_only=ON")
                source.execute("PRAGMA trusted_schema=OFF")
                source.execute("BEGIN")
                if not _v280_publications_locked(source, db, registry=registry,
                        trusted_root=trusted_root, policy=policy, history=history,
                        root_activation_digest=root_activation_digest,
                        seal_root=seal_root, seal_head=expected_seal_head):
                    return "DENY"
                return decision
            finally:
                source.close()
        finally:
            db.close()
    except Exception:
        return "DENY"



# v286: separate append-only recovery advice custody, not execution authority.
_V286_SQL = (
    "CREATE TABLE recovery_root (singleton INTEGER PRIMARY KEY CHECK(singleton=1), context BLOB NOT NULL, origin BLOB NOT NULL)",
    "CREATE TABLE recovery_head (singleton INTEGER PRIMARY KEY CHECK(singleton=1), sequence INTEGER NOT NULL, digest BLOB NOT NULL)",
    "CREATE TABLE recovery_history (sequence INTEGER PRIMARY KEY, digest BLOB NOT NULL UNIQUE, predecessor BLOB NOT NULL, conflicts BLOB NOT NULL, decision TEXT NOT NULL, plan BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, sig1 BLOB NOT NULL, sig2 BLOB NOT NULL)",
) + tuple(
    "CREATE TRIGGER " + table + "_" + op.lower() + " BEFORE " + op +
    " ON " + table + " BEGIN SELECT RAISE(ABORT, 'immutable recovery'); END"
    for table in ("recovery_root", "recovery_history") for op in ("UPDATE", "DELETE")
) + tuple(
    "CREATE TRIGGER " + table + "_no_replace BEFORE INSERT ON " + table +
    " WHEN EXISTS (SELECT 1 FROM " + table + " WHERE " + predicate +
    ") BEGIN SELECT RAISE(ABORT, 'immutable recovery'); END"
    for table, predicate in (("recovery_root", "singleton=NEW.singleton"),
                             ("recovery_history", "sequence=NEW.sequence OR digest=NEW.digest"))
)


def _v286_catalog(db, *, barrier=False, succession=False, conflict=False):
    expected = [("table" if sql.startswith("CREATE TABLE") else "trigger",
                 sql.split()[2], sql) for sql in (_V286_SQL +
                    (_V287_SQL if barrier else ()) +
                    (_V289_SQL if succession else ()) +
                    (_V291_SQL if conflict else ()))]
    expected.append(("index", "sqlite_autoindex_recovery_history_1", None))
    return sorted(expected) == sorted(db.execute(
        "SELECT type,name,sql FROM main.sqlite_schema ORDER BY name LIMIT 64").fetchall())


def _v286_anchor(anchor):
    return (type(anchor) is tuple and len(anchor) == 2
            and type(anchor[0]) is int and 0 <= anchor[0] <= 4096
            and type(anchor[1]) is bytes and len(anchor[1]) == 32)


def v286_recovery_context(context, seal_head, roster_digest, tribunal_pins):
    # Reuse v285 canonical validation; never interpret this sentinel as advice.
    message = v285_recovery_message(context, seal_head, roster_digest,
        (bytes(32),), "KEEP_QUARANTINE", bytes(32), 1, bytes(32), tribunal_pins)
    return hashlib.sha256(b"PALACO-PP:RECOVERY-CUSTODY-CONTEXT:v286\x00" + message).digest()


def _v293_legacy_recovery_writes_enabled():
    """GO-13: no runtime option, caller token or database can enable legacy writes."""
    return False


def initialize_v286_recovery_journal(recovery, *, recovery_context, seal_head,
        roster_digest, tribunal_pins, decision_origin):
    """Historical bootstrap; disabled in the v293 candidate runtime."""
    try:
        if _v293_legacy_recovery_writes_enabled() is not True:
            return False
        if (type(recovery) is not str or not recovery or recovery == ":memory:"
                or type(decision_origin) is not bytes or len(decision_origin) != 32):
            return False
        context = v286_recovery_context(recovery_context, seal_head, roster_digest,
                                        tribunal_pins)
        db = sqlite3.connect(Path(recovery).resolve().as_uri() + "?mode=rwc",
                             uri=True, timeout=5, isolation_level=None)
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT name FROM main.sqlite_schema LIMIT 1").fetchone() is not None:
                return False
            for sql in _V286_SQL:
                db.execute(sql)
            db.execute("INSERT INTO main.recovery_root VALUES (1,?,?)",
                       (context, decision_origin))
            db.execute("INSERT INTO main.recovery_head VALUES (1,0,?)", (decision_origin,))
            if not _v286_catalog(db):
                return False
            db.commit()
            return True
        finally:
            if db.in_transaction:
                db.rollback()
            db.close()
    except Exception:
        return False


def _v286_audit_locked(db, *, recovery_context, seal_head, roster_digest,
        tribunal_pins, origin, head, current_conflicts, exact, barrier=False):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if (not _v286_anchor(head) or type(origin) is not bytes or len(origin) != 32
            or not _v286_catalog(db, barrier=barrier)):
        return False
    context = v286_recovery_context(recovery_context, seal_head, roster_digest,
                                    tribunal_pins)
    if (db.execute("SELECT * FROM main.recovery_root LIMIT 2").fetchall() != [(1, context, origin)]
            or db.execute("SELECT * FROM main.recovery_head LIMIT 2").fetchall() != [(1, *head)]):
        return False
    if barrier and db.execute("SELECT * FROM main.recovery_barrier LIMIT 2").fetchall() != [
            (1, _v287_barrier_digest(context, origin))]:
        return False
    previous = (0, origin)
    prior_conflicts = set()
    for seq, digest, predecessor, packed, decision, plan, k1, k2, s1, s2 in db.execute(
            "SELECT * FROM main.recovery_history ORDER BY sequence LIMIT 4097"):
        if (not _v286_anchor((seq, digest)) or seq != previous[0]+1
                or predecessor != previous[1] or type(packed) is not bytes
                or not 32 <= len(packed) <= 512 or len(packed) % 32):
            return False
        conflicts = tuple(packed[i:i+32] for i in range(0, len(packed), 32))
        if not prior_conflicts <= set(conflicts) <= set(current_conflicts):
            return False
        keys, signatures = (k1, k2), (s1, s2)
        message = v285_recovery_message(recovery_context, seal_head, roster_digest,
            conflicts, decision, plan, seq, predecessor, tribunal_pins)
        if (v285_recovery_digest(message, keys, signatures) != digest
                or tuple(hashlib.sha256(k).digest() for k in keys) != tribunal_pins):
            return False
        for key, signature in zip(keys, signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        previous, prior_conflicts = (seq, digest), set(conflicts)
    return previous == head and (not exact or prior_conflicts == set(current_conflicts))


def _v286_run(recovery, journal, ledger, *, write, decision_origin,
              previous_recovery_head=None, barrier=False, migrate=False, **anchors):
    """Verify signed advice and append atomically in recovery custody only.

    The quarantine and publication snapshots remain read-only. This is not a
    distributed transaction: new conflicts can arrive after their verification.
    A later audit requires the exact current conflict set and external tip.
    """
    try:
        if (write is not False or migrate is not False) and (
                _v293_legacy_recovery_writes_enabled() is not True):
            return False
        if type(recovery) is not str or not recovery or recovery == ":memory:":
            return False
        j, l = _v280_paths(journal, ledger)
        path = Path(recovery).resolve(strict=True)
        if path.samefile(j) or path.samefile(l):
            return False
        registry = anchors["registry"]
        trusted_root = anchors["trusted_root"]
        policy = _v278_policy_digest(registry, trusted_root, anchors["root_activation_digest"],
                                    anchors["roster_initial_digest"], anchors["governance_pins"])
        custody = _v280_context(registry, trusted_root, policy, anchors["external_initial_pins"])
        qcontext = v283_attestation_context(custody, anchors["seal_root"],
                    anchors["external_initial_roster_digest"], anchors["quarantine_pins"])
        context = hashlib.sha256(
                    b"PALACO-PP:RECOVERY-CONTEXT:v285\x00" + qcontext +
                    anchors["quarantine_origin"]).digest()
        head = (anchors["decision_sequence"], anchors["expected_decision_digest"])
        if not _v286_anchor(head) or head[0] < 1:
            return False
        common = dict(recovery_context=context, seal_head=anchors["expected_seal_head"],
                      roster_digest=anchors["external_final_roster_digest"],
                      tribunal_pins=anchors["tribunal_pins"], origin=decision_origin,
                      current_conflicts=anchors["conflict_digests"])
        if migrate and (write or not barrier):
            return False
        mode = "rw" if write or migrate else "ro"
        db = sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True, timeout=5, isolation_level=None)
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            if write or migrate:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("PRAGMA recursive_triggers=ON")
                db.execute("BEGIN IMMEDIATE")
                if write and (not _v286_anchor(previous_recovery_head)
                        or head[0] != previous_recovery_head[0]+1
                        or anchors["previous_decision_digest"] != previous_recovery_head[1]
                        or not _v286_audit_locked(db, head=previous_recovery_head,
                                                   exact=False, barrier=barrier, **common)):
                    return False
            else:
                db.execute("PRAGMA query_only=ON")
                db.execute("BEGIN")
            if verify_v285_recovery_decision(journal, ledger, **anchors) not in (
                    "KEEP_QUARANTINE", "RECOMMEND_RECOVERY"):
                return False
            if write:
                db.execute("INSERT INTO main.recovery_history VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (*head, previous_recovery_head[1], b"".join(anchors["conflict_digests"]),
                     anchors["decision"], anchors["plan_digest"],
                     *anchors["tribunal_keys"], *anchors["tribunal_signatures"]))
                result = db.execute("UPDATE main.recovery_head SET sequence=?,digest=? "
                    "WHERE singleton=1 AND sequence=? AND digest=?", (*head, *previous_recovery_head))
                if result.rowcount != 1:
                    return False
            if migrate:
                if not _v286_audit_locked(db, head=head, exact=True, **common):
                    return False
                for sql in _V287_SQL:
                    db.execute(sql)
                custody_context = v286_recovery_context(context, common["seal_head"],
                    common["roster_digest"], common["tribunal_pins"])
                db.execute("INSERT INTO main.recovery_barrier VALUES (1,?)",
                           (_v287_barrier_digest(custody_context, decision_origin),))
            if not _v286_audit_locked(db, head=head, exact=True, barrier=barrier, **common):
                return False
            if write or migrate:
                db.commit()
            return True
        finally:
            if db.in_transaction:
                db.rollback()
            db.close()
    except Exception:
        return False


def append_v286_recovery_decision(recovery, journal, ledger, **anchors):
    """Durably append one signed recommendation; quarantine remains active."""
    return _v286_run(recovery, journal, ledger, write=True, barrier=False, migrate=False, **anchors)


def verify_v286_recovery_journal(recovery, journal, ledger, **anchors):
    """Read-only replay against the independently supplied current advice receipt."""
    return _v286_run(recovery, journal, ledger, write=False, barrier=False, migrate=False, **anchors)



# v287: lock both source writers before recovery custody verification/commit.
_V287_SQL = (
    "CREATE TABLE recovery_barrier (singleton INTEGER PRIMARY KEY CHECK(singleton=1), digest BLOB NOT NULL)",
    "CREATE TRIGGER recovery_barrier_update BEFORE UPDATE ON recovery_barrier BEGIN SELECT RAISE(ABORT, 'immutable barrier'); END",
    "CREATE TRIGGER recovery_barrier_delete BEFORE DELETE ON recovery_barrier BEGIN SELECT RAISE(ABORT, 'immutable barrier'); END",
    "CREATE TRIGGER recovery_barrier_no_replace BEFORE INSERT ON recovery_barrier WHEN EXISTS (SELECT 1 FROM recovery_barrier) BEGIN SELECT RAISE(ABORT, 'immutable barrier'); END",
)


def _v287_barrier_digest(context, origin):
    if any(type(d) is not bytes or len(d) != 32 for d in (context, origin)):
        raise ValueError("invalid barrier context")
    return hashlib.sha256(b"PALACO-PP:RECOVERY-CONFLICT-BARRIER:v287\x00" +
                            context + origin).digest()


def _v287_guarded(recovery, journal, ledger, *, operation, **anchors):
    """Hold SQLite source writer reservations through the recovery commit.

    Lock order: quarantine, publication, recovery. Source transactions never
    mutate rows and are rolled back on exit. This is a local concurrency barrier,
    not a distributed transaction, external custody proof or release mechanism.
    Stable paths, SQLite locking semantics and cooperating storage are required.
    """
    try:
        if operation != "verify" and _v293_legacy_recovery_writes_enabled() is not True:
            return False
        if (operation not in ("seal", "append", "verify")
                or type(recovery) is not str or not recovery or recovery == ":memory:"
                or any(k in anchors for k in ("barrier", "migrate", "write"))):
            return False
        j, l = _v280_paths(journal, ledger)
        path = Path(recovery).resolve(strict=True)
        if path.samefile(j) or path.samefile(l):
            return False
        with contextlib.ExitStack() as stack:
            for source in (j, l):
                db = sqlite3.connect(source.as_uri() + "?mode=rw", uri=True,
                                     timeout=5, isolation_level=None)
                stack.callback(db.close)
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("BEGIN IMMEDIATE")
                stack.callback(db.rollback)
            return _v286_run(str(path), str(j), str(l), write=operation == "append",
                             barrier=True, migrate=operation == "seal", **anchors)
    except Exception:
        return False


def seal_v287_recovery_barrier(recovery, journal, ledger, **anchors):
    """Seal a verified nonempty recovery journal; reject legacy writers thereafter."""
    return _v287_guarded(recovery, journal, ledger, operation="seal", **anchors)


def append_v287_recovery_decision(recovery, journal, ledger, **anchors):
    """Append while both source write reservations are held."""
    return _v287_guarded(recovery, journal, ledger, operation="append", **anchors)


def verify_v287_recovery_barrier(recovery, journal, ledger, **anchors):
    """Verify all three journals under local writer reservations; no row changes."""
    return _v287_guarded(recovery, journal, ledger, operation="verify", **anchors)



# v288: tribunal-specific succession context, reusing the strict v281 four-signature protocol.
def v288_tribunal_succession_context(recovery_context, seal_head, roster_digest,
                                       initial_pins, decision_origin):
    if type(decision_origin) is not bytes or len(decision_origin) != 32:
        raise ValueError("invalid tribunal origin")
    custody = v286_recovery_context(recovery_context, seal_head, roster_digest, initial_pins)
    return hashlib.sha256(b"PALACO-PP:RECOVERY-TRIBUNAL-SUCCESSION:v288\x00" +
                            custody + decision_origin).digest()


def verify_v288_tribunal_succession(*, context, seal_head, decision_origin,
        initial_pins, initial_roster_digest, transitions, forbidden_pins,
        minimum_epoch, minimum_roster_digest, final_epoch, final_roster_digest):
    """Reuse the v281 transition grammar in a tribunal-specific trust context."""
    try:
        if not _v280_anchor(seal_head):
            return None
        root = (0, *seal_head[1:4], decision_origin)
        return verify_v281_external_witness_succession(
            context=context, seal_root=root, initial_pins=initial_pins,
            initial_roster_digest=initial_roster_digest, transitions=transitions,
            forbidden_pins=forbidden_pins, minimum_epoch=minimum_epoch,
            minimum_roster_digest=minimum_roster_digest, final_epoch=final_epoch,
            final_roster_digest=final_roster_digest)
    except Exception:
        return None


def _v288_recovery_locked(db, *, recovery_context, seal_head, roster_digest,
                           origin, head, current_conflicts, witnesses, succession=False, exact=True, conflict=False):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if (not _v286_anchor(head) or head[0] < 1
            or type(origin) is not bytes or len(origin) != 32
            or not _v286_catalog(db, barrier=True, succession=succession, conflict=conflict)):
        return False
    context = v286_recovery_context(recovery_context, seal_head, roster_digest, witnesses[0][1])
    if (db.execute("SELECT * FROM main.recovery_root LIMIT 2").fetchall() != [(1, context, origin)]
            or db.execute("SELECT * FROM main.recovery_head LIMIT 2").fetchall() != [(1, *head)]
            or db.execute("SELECT * FROM main.recovery_barrier LIMIT 2").fetchall()
                != [(1, _v287_barrier_digest(context, origin))]):
        return False
    previous = (0, origin)
    prior_conflicts = set()
    index = 0
    for seq, digest, predecessor, packed, decision, plan, k1, k2, s1, s2 in db.execute(
            "SELECT * FROM main.recovery_history ORDER BY sequence LIMIT 4097"):
        if (not _v286_anchor((seq, digest)) or seq != previous[0]+1
                or predecessor != previous[1] or type(packed) is not bytes
                or not 32 <= len(packed) <= 512 or len(packed) % 32):
            return False
        if index+1 < len(witnesses) and witnesses[index+1][3] == seq:
            index += 1
            if witnesses[index][4] != predecessor:
                return False
        pins = witnesses[index][1]
        conflicts = tuple(packed[i:i+32] for i in range(0, len(packed), 32))
        if not prior_conflicts <= set(conflicts) <= set(current_conflicts):
            return False
        keys, signatures = (k1, k2), (s1, s2)
        message = v285_recovery_message(recovery_context, seal_head, roster_digest,
            conflicts, decision, plan, seq, predecessor, pins)
        if (v285_recovery_digest(message, keys, signatures) != digest
                or tuple(hashlib.sha256(k).digest() for k in keys) != pins):
            return False
        for key, signature in zip(keys, signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        previous, prior_conflicts = (seq, digest), set(conflicts)
    return (previous == head and index == len(witnesses)-1
            and (not exact or prior_conflicts == set(current_conflicts)))


def _v289_run(recovery, journal, ledger, *, decision_origin, operation, 
        previous_recovery_head=None, previous_tribunal_roster_digest=None,
        tribunal_initial_pins, tribunal_initial_roster_digest, tribunal_transitions,
        tribunal_minimum_epoch, tribunal_minimum_roster_digest,
        tribunal_final_epoch, tribunal_final_roster_digest,
        checkpoint_pins=None, checkpoint_origin=None, expected_checkpoint_digest=None,
        primary_checkpoints=None, observed_checkpoints=None,
        expected_conflict_digest=None, custody_pins=None, custody_keys=None,
        custody_signatures=None, expected_custody_digest=None,
        runtime_evidence=None, challenge_ledger=None, challenge_origin=None,
        expected_challenge_head=None, publication_ledger=None, publication_origin=None,
        publication_pins=None, expected_publication_head=None, publication_receipt=None,
        minimum_publication_head=None, observed_publications=None,
        expected_observed_head=None, expected_publication_conflict=None,
        publication_status=None, publication_succession=None,
        expected_succession_digest=None, succession_checkpoint=None,
        checkpoint_ledger=None, checkpoint_origin_v302=None, checkpoint_pins_v302=None,
        minimum_checkpoint_head=None, expected_checkpoint_head_v302=None,
        checkpoint_receipt_v302=None, checkpoint_fence_v304=None,
        checkpoint_intent_v307=None, checkpoint_recovery_v308=None,
        checkpoint_historical_v309=False, checkpoint_manifest_v310=None,
        checkpoint_baseline_v313=None, **anchors):
    """Verify or persist tribunal authority under three local writer reservations."""
    try:
        checkpoint_dependencies = None
        if (operation == "checkpoint_ledger_append" or
                (operation == "checkpoint_ledger_audit" and checkpoint_recovery_v308 is not None)):
            checkpoint_dependencies = _v312_begin_dependencies()
            if checkpoint_dependencies is None:
                return "DENY"
        if operation in ("seal", "append") and _v293_legacy_recovery_writes_enabled() is not True:
            return False
        if operation == "runtime_challenge_consume" and _v298_legacy_consumption_enabled() is not True:
            return False
        if operation == "fenced_challenge_consume" and _v298_legacy_consumption_enabled() is not False:
            return False
        if (operation not in ("legacy_verify", "seal", "append", "verify", "checkpoint",
                                 "conflict_record", "conflict_verify", "external_conflict_verify",
                                 "external_conflict_restore", "runtime_conflict_verify", "runtime_challenge_consume",
                                 "challenge_publish", "challenge_publication_audit", "publication_split_review", "publication_split_audit", "fenced_challenge_consume", "publication_succession_audit", "succession_registry_seal", "succession_registry_audit", "succession_checkpoint_audit", "checkpoint_ledger_append", "checkpoint_ledger_audit")
                or type(recovery) is not str or not recovery or recovery == ":memory:"):
            return False
        j, l = _v280_paths(journal, ledger)
        path = Path(recovery).resolve(strict=True)
        if path.samefile(j) or path.samefile(l):
            return False
        registry = anchors["registry"]
        trusted_root = anchors["trusted_root"]
        history = _v278_history(registry, anchors)
        if history is None:
            return False
        forbidden = set(anchors["governance_pins"])
        for entry in history:
            forbidden.update(entry[1])
        policy = _v278_policy_digest(registry, trusted_root, anchors["root_activation_digest"],
                                    anchors["roster_initial_digest"], anchors["governance_pins"])
        custody = _v280_context(registry, trusted_root, policy, anchors["external_initial_pins"])
        external = verify_v281_external_witness_succession(
            context=custody, seal_root=anchors["seal_root"],
            initial_pins=anchors["external_initial_pins"],
            initial_roster_digest=anchors["external_initial_roster_digest"],
            transitions=anchors["external_transitions"], forbidden_pins=tuple(sorted(forbidden)),
            minimum_epoch=anchors["external_minimum_epoch"],
            minimum_roster_digest=anchors["external_minimum_roster_digest"],
            final_epoch=anchors["external_final_epoch"],
            final_roster_digest=anchors["external_final_roster_digest"])
        if external is None:
            return False
        for entry in external:
            forbidden.update(entry[1])
        qcontext = v283_attestation_context(custody, anchors["seal_root"],
                    anchors["external_initial_roster_digest"], anchors["quarantine_pins"])
        if set(anchors["quarantine_pins"]).intersection(forbidden):
            return False
        forbidden.update(anchors["quarantine_pins"])
        recovery_context = hashlib.sha256(b"PALACO-PP:RECOVERY-CONTEXT:v285\x00" +
                    qcontext + anchors["quarantine_origin"]).digest()
        seal_head = anchors["expected_seal_head"]
        roster = anchors["external_final_roster_digest"]
        context = v288_tribunal_succession_context(recovery_context, seal_head, roster,
                    tribunal_initial_pins, decision_origin)
        witnesses = verify_v288_tribunal_succession(
            context=context, seal_head=seal_head, decision_origin=decision_origin,
            initial_pins=tribunal_initial_pins, initial_roster_digest=tribunal_initial_roster_digest,
            transitions=tribunal_transitions, forbidden_pins=tuple(sorted(forbidden)),
            minimum_epoch=tribunal_minimum_epoch, minimum_roster_digest=tribunal_minimum_roster_digest,
            final_epoch=tribunal_final_epoch, final_roster_digest=tribunal_final_roster_digest)
        head = (anchors["decision_sequence"], anchors["expected_decision_digest"])
        if (witnesses is None or not _v286_anchor(head) or witnesses[-1][3] > head[0]
                or witnesses[-1][1] != anchors["tribunal_pins"]):
            return False
        with contextlib.ExitStack() as stack:
            for source in (j, l, path):
                db = sqlite3.connect(source.as_uri() + "?mode=rw", uri=True,
                                     timeout=5, isolation_level=None)
                stack.callback(db.close)
                db.execute("PRAGMA trusted_schema=OFF")
                if source == path and operation in ("seal", "append", "conflict_record",
                                                   "external_conflict_restore"):
                    db.execute("PRAGMA synchronous=FULL")
                    db.execute("PRAGMA recursive_triggers=ON")
                db.execute("BEGIN IMMEDIATE")
                stack.callback(db.rollback)
            if verify_v285_recovery_decision(str(j), str(l), **anchors) not in (
                    "KEEP_QUARANTINE", "RECOMMEND_RECOVERY"):
                return False
            common = dict(recovery_context=recovery_context, seal_head=seal_head,
                          roster_digest=roster, origin=decision_origin,
                          current_conflicts=anchors["conflict_digests"])
            if operation == "legacy_verify":
                return _v288_recovery_locked(db, head=head, witnesses=witnesses, **common) is True
            if operation == "seal":
                if not _v288_recovery_locked(db, head=head, witnesses=witnesses, **common):
                    return False
                for sql in _V289_SQL:
                    db.execute(sql)
                db.execute("INSERT INTO main.tribunal_succession_root VALUES (1,?)",
                           (tribunal_initial_roster_digest,))
                for epoch, transition in enumerate(tribunal_transitions, start=2):
                    db.execute("INSERT INTO main.tribunal_succession VALUES (?,?)",
                               (epoch, _v282_transition_bytes(transition)))
            elif operation == "append":
                if (not _v286_anchor(previous_recovery_head)
                        or head[0] != previous_recovery_head[0]+1
                        or anchors["previous_decision_digest"] != previous_recovery_head[1]
                        or type(previous_tribunal_roster_digest) is not bytes
                        or len(previous_tribunal_roster_digest) != 32):
                    return False
                prior = tuple(e for e in witnesses if e[3] <= previous_recovery_head[0])
                if (not prior or len(witnesses)-len(prior) not in (0, 1)
                        or prior[-1][2] != previous_tribunal_roster_digest
                        or not _v288_recovery_locked(db, head=previous_recovery_head,
                            witnesses=prior, succession=True, exact=False, **common)
                        or not _v289_evidence_locked(db, tribunal_initial_roster_digest,
                                                     tribunal_transitions[:len(prior)-1])):
                    return False
                if len(witnesses) != len(prior):
                    db.execute("INSERT INTO main.tribunal_succession VALUES (?,?)",
                               (witnesses[-1][0], _v282_transition_bytes(tribunal_transitions[-1])))
                db.execute("INSERT INTO main.recovery_history VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (*head, previous_recovery_head[1], b"".join(anchors["conflict_digests"]),
                     anchors["decision"], anchors["plan_digest"],
                     *anchors["tribunal_keys"], *anchors["tribunal_signatures"]))
                result = db.execute("UPDATE main.recovery_head SET sequence=?,digest=? "
                    "WHERE singleton=1 AND sequence=? AND digest=?", (*head, *previous_recovery_head))
                if result.rowcount != 1:
                    return False
            if (not _v288_recovery_locked(db, head=head, witnesses=witnesses,
                                        succession=True, conflict=operation in ("conflict_verify",
                                            "external_conflict_verify", "runtime_conflict_verify",
                                            "runtime_challenge_consume", "challenge_publish", "challenge_publication_audit", "publication_split_review", "publication_split_audit", "fenced_challenge_consume", "publication_succession_audit", "succession_registry_seal", "succession_registry_audit", "succession_checkpoint_audit", "checkpoint_ledger_append", "checkpoint_ledger_audit"), **common)
                    or not _v289_evidence_locked(db, tribunal_initial_roster_digest,
                                                tribunal_transitions)):
                return False
            if operation in ("checkpoint", "conflict_record", "conflict_verify",
                             "external_conflict_verify", "external_conflict_restore",
                             "runtime_conflict_verify", "runtime_challenge_consume",
                             "challenge_publish", "challenge_publication_audit", "publication_split_review", "publication_split_audit", "fenced_challenge_consume", "publication_succession_audit", "succession_registry_seal", "succession_registry_audit", "succession_checkpoint_audit", "checkpoint_ledger_append", "checkpoint_ledger_audit"):
                for entry in witnesses:
                    forbidden.update(entry[1])
                if set(checkpoint_pins).intersection(forbidden):
                    return "DENY"
                checkpoint_context = v290_checkpoint_context(context, checkpoint_pins,
                                                              checkpoint_origin)
                if operation in ("external_conflict_verify", "external_conflict_restore",
                                 "runtime_conflict_verify", "runtime_challenge_consume",
                                 "challenge_publish", "challenge_publication_audit", "publication_split_review", "publication_split_audit", "fenced_challenge_consume", "publication_succession_audit", "succession_registry_seal", "succession_registry_audit", "succession_checkpoint_audit", "checkpoint_ledger_append", "checkpoint_ledger_audit"):
                    forbidden.update(checkpoint_pins)
                    if not verify_v292_custody_receipt(
                            checkpoint_context, head, expected_checkpoint_digest,
                            expected_conflict_digest, custody_pins, custody_keys,
                            custody_signatures, expected_custody_digest,
                            forbidden_pins=tuple(sorted(forbidden))):
                        return "DENY"
                if operation in ("runtime_conflict_verify", "runtime_challenge_consume",
                                 "challenge_publish", "challenge_publication_audit", "publication_split_review", "publication_split_audit", "fenced_challenge_consume", "publication_succession_audit", "succession_registry_seal", "succession_registry_audit", "succession_checkpoint_audit", "checkpoint_ledger_append", "checkpoint_ledger_audit"):
                    if type(runtime_evidence) is not dict:
                        return "DENY"
                    runtime_evidence = dict(runtime_evidence)
                    forbidden.update(custody_pins)
                    if (type(runtime_evidence) is not dict or not verify_v294_runtime_attestation(
                            checkpoint_context, expected_custody_digest,
                            forbidden_pins=tuple(sorted(forbidden)), **runtime_evidence)):
                        return "DENY"
                if operation in ("conflict_verify", "external_conflict_verify", "runtime_conflict_verify",
                                 "runtime_challenge_consume", "challenge_publish", "challenge_publication_audit", "publication_split_review", "publication_split_audit", "fenced_challenge_consume", "publication_succession_audit", "succession_registry_seal", "succession_registry_audit", "succession_checkpoint_audit", "checkpoint_ledger_append", "checkpoint_ledger_audit"):
                    if (type(expected_conflict_digest) is not bytes
                            or len(expected_conflict_digest) != 32):
                        return "DENY"
                    rows = db.execute("SELECT singleton,digest,evidence FROM main.authority_conflict "
                                      "LIMIT 2").fetchall()
                    if len(rows) != 1 or rows[0][:2] != (1, expected_conflict_digest):
                        return "DENY"
                    evidence = rows[0][2]
                    if _v291_conflict_digest(checkpoint_context, evidence) != expected_conflict_digest:
                        return "DENY"
                    primary_checkpoints, observed_checkpoints = _v291_decode_conflict(evidence)
                verdict = _v290_checkpoints_locked(db, context=context, witnesses=witnesses,
                    transitions=tribunal_transitions, checkpoint_pins=checkpoint_pins,
                    checkpoint_origin=checkpoint_origin,
                    expected_checkpoint_digest=expected_checkpoint_digest,
                    primary_checkpoints=primary_checkpoints, observed_checkpoints=observed_checkpoints)
                if operation == "checkpoint":
                    return verdict
                if verdict != "QUARANTINE":
                    return "DENY"
                if operation in ("runtime_challenge_consume", "challenge_publish",
                                 "challenge_publication_audit", "publication_split_review",
                                 "publication_split_audit", "fenced_challenge_consume", "publication_succession_audit", "succession_registry_seal", "succession_registry_audit", "succession_checkpoint_audit", "checkpoint_ledger_append", "checkpoint_ledger_audit"):
                    if type(challenge_ledger) is not str or not challenge_ledger:
                        return "DENY"
                    cpath = Path(challenge_ledger).resolve(strict=True)
                    if any(cpath.samefile(p) for p in (j, l, path)):
                        return "DENY"
                    # All three source reservations remain held through the
                    # fourth database's single durable append.
                    cdb = sqlite3.connect(cpath.as_uri() + "?mode=rw", uri=True,
                                          timeout=5, isolation_level=None)
                    stack.callback(cdb.close)
                    cdb.execute("PRAGMA trusted_schema=OFF")
                    cdb.execute("PRAGMA synchronous=FULL")
                    cdb.execute("PRAGMA recursive_triggers=ON")
                    cdb.execute("BEGIN IMMEDIATE")
                    stack.callback(cdb.rollback)
                    if operation in ("challenge_publish", "challenge_publication_audit", "publication_split_review", "publication_split_audit", "fenced_challenge_consume", "publication_succession_audit", "succession_registry_seal", "succession_registry_audit", "succession_checkpoint_audit", "checkpoint_ledger_append", "checkpoint_ledger_audit"):
                        forbidden.update(runtime_evidence["pins"])
                        if (not _v296_pins(publication_pins)
                                or set(publication_pins).intersection(forbidden)
                                or type(publication_ledger) is not str or not publication_ledger):
                            return "DENY"
                        ppath = Path(publication_ledger).resolve(strict=True)
                        if any(ppath.samefile(p) for p in (j, l, path, cpath)):
                            return "DENY"
                        if _v295_replay_locked(cdb, checkpoint_context, challenge_origin,
                                               expected_challenge_head) is None:
                            return "DENY"
                        pdb = sqlite3.connect(ppath.as_uri() + "?mode=rw", uri=True,
                                              timeout=5, isolation_level=None)
                        stack.callback(pdb.close)
                        pdb.execute("PRAGMA trusted_schema=OFF")
                        pdb.execute("PRAGMA synchronous=FULL")
                        pdb.execute("PRAGMA recursive_triggers=ON")
                        pdb.execute("BEGIN IMMEDIATE")
                        stack.callback(pdb.rollback)
                        if operation in ("succession_registry_seal", "succession_registry_audit", "succession_checkpoint_audit", "checkpoint_ledger_append", "checkpoint_ledger_audit"):
                            if expected_publication_conflict is not None:
                                return "DENY"
                            result = _v300_registry_locked(cdb, pdb, checkpoint_context,
                                challenge_origin, publication_origin, publication_pins,
                                expected_publication_head, publication_succession,
                                expected_succession_digest, seal=operation == "succession_registry_seal",
                                forbidden_pins=tuple(sorted(forbidden)))
                            if result is None:
                                return "DENY"
                            if operation in ("succession_checkpoint_audit", "checkpoint_ledger_append", "checkpoint_ledger_audit"):
                                rows = pdb.execute("SELECT evidence FROM main.publication_succession_registry "
                                                   "WHERE singleton=1 LIMIT 2").fetchall()
                                if len(rows) != 1 or type(succession_checkpoint) is not dict:
                                    return "DENY"
                                transitions, _ = _v300_decode_evidence(rows[0][0])
                                retired = tuple(sorted(set(publication_pins).union(
                                    *(set(t[0]) for t in transitions[:-1]))))
                                active = transitions[-1][0]
                                forbidden.update(retired)
                                forbidden.update(active)
                                root = v299_succession_root(checkpoint_context, challenge_origin,
                                    publication_origin, publication_pins, expected_publication_head)
                                if not verify_v301_succession_checkpoint(root, expected_succession_digest,
                                        expected_challenge_head, result, publication_succession["final_epoch"],
                                        publication_succession["final_roster_digest"], retired, active,
                                        forbidden_pins=tuple(sorted(forbidden)), **succession_checkpoint):
                                    return "DENY"
                                if operation in ("checkpoint_ledger_append", "checkpoint_ledger_audit"):
                                    forbidden.update(succession_checkpoint["pins"])
                                    if (not _v296_pins(checkpoint_pins_v302)
                                            or set(checkpoint_pins_v302).intersection(forbidden)
                                            or type(checkpoint_ledger) is not str or not checkpoint_ledger):
                                        return "DENY"
                                    xpath = Path(checkpoint_ledger).resolve(strict=True)
                                    if any(xpath.samefile(p) for p in (j, l, path, cpath, ppath)):
                                        return "DENY"
                                    xdb = sqlite3.connect(xpath.as_uri() + "?mode=rw", uri=True,
                                                          timeout=5, isolation_level=None)
                                    stack.callback(xdb.close)
                                    xdb.execute("PRAGMA trusted_schema=OFF")
                                    xdb.execute("PRAGMA synchronous=FULL")
                                    xdb.execute("PRAGMA recursive_triggers=ON")
                                    xdb.execute("BEGIN IMMEDIATE")
                                    stack.callback(xdb.rollback)
                                    recovering = checkpoint_recovery_v308 is not None
                                    if (type(checkpoint_historical_v309) is not bool
                                            or (checkpoint_historical_v309 and not recovering)):
                                        return "DENY"
                                    if recovering and (operation != "checkpoint_ledger_audit"
                                            or checkpoint_receipt_v302 is not None
                                            or type(checkpoint_recovery_v308) is not tuple
                                            or len(checkpoint_recovery_v308) != 2):
                                        return "DENY"
                                    intent_head, intent_receipt = (checkpoint_recovery_v308 if recovering
                                        else (expected_checkpoint_head_v302, checkpoint_receipt_v302))
                                    if operation == "checkpoint_ledger_append" or recovering:
                                        if (not _v312_dependencies_match(checkpoint_dependencies)
                                                or not verify_v310_checkpoint_modules(checkpoint_manifest_v310)
                                                or not _v312_dependencies_match(checkpoint_dependencies)):
                                            return "DENY"
                                        from pp_v304_checkpoint_fence import reserve_empty
                                        if (type(checkpoint_fence_v304) is not dict
                                                or set(checkpoint_fence_v304) != {
                                                    "path", "witness_pins", "witness_keys",
                                                    "signatures", "expected_conflict_anchor"}):
                                            return "DENY"
                                        genesis_v304 = v302_checkpoint_genesis(root,
                                            expected_succession_digest, succession_checkpoint["expected_digest"],
                                            checkpoint_origin_v302, checkpoint_pins_v302)
                                        if not reserve_empty(stack, genesis=genesis_v304,
                                                pins=checkpoint_pins_v302, head=intent_head,
                                                forbidden_pins=tuple(sorted(forbidden)),
                                                reserved_paths=(j, l, path, cpath, ppath, xpath),
                                                **checkpoint_fence_v304):
                                            return "DENY"
                                        from pp_v307_checkpoint_intent import reserve_intent
                                        if (type(checkpoint_intent_v307) is not dict
                                                or set(checkpoint_intent_v307) != {
                                                    "path", "pins", "minimum", "expected"}):
                                            return "DENY"
                                        if not reserve_intent(stack, genesis=genesis_v304,
                                                writer_pins=checkpoint_pins_v302,
                                                custody_pins=checkpoint_fence_v304["witness_pins"],
                                                checkpoint=intent_head,
                                                receipt=intent_receipt,
                                                forbidden_pins=tuple(sorted(forbidden)),
                                                reserved_paths=(j,l,path,cpath,ppath,xpath,
                                                    Path(checkpoint_fence_v304["path"])),
                                                historical=checkpoint_historical_v309,
                                                **checkpoint_intent_v307):
                                            return "DENY"
                                        if type(checkpoint_baseline_v313) is not dict:
                                            return "DENY"
                                        baseline_v313 = dict(checkpoint_baseline_v313)
                                        roles_v313 = tuple(sorted(forbidden.union(
                                            checkpoint_pins_v302, checkpoint_fence_v304["witness_pins"],
                                            checkpoint_intent_v307["pins"])))
                                        if not verify_v313_baseline(genesis_v304,
                                                checkpoint_manifest_v310, runtime_evidence["expected_digest"],
                                                forbidden_pins=roles_v313, **baseline_v313):
                                            return "DENY"
                                    xhead = _v302_checkpoint_locked(xdb, root, expected_succession_digest,
                                        succession_checkpoint["expected_digest"], checkpoint_origin_v302,
                                        checkpoint_pins_v302, minimum_checkpoint_head,
                                        expected_checkpoint_head_v302, checkpoint_receipt_v302,
                                        append=operation == "checkpoint_ledger_append")
                                    if xhead is None:
                                        return "DENY"
                                    if recovering:
                                        result = _v308_recover_locked(xdb, genesis_v304,
                                            checkpoint_pins_v302, intent_head, intent_receipt, xhead,
                                            historical=checkpoint_historical_v309)
                                        if (not _v312_dependencies_match(checkpoint_dependencies)
                                                or not verify_v310_checkpoint_modules(checkpoint_manifest_v310)
                                                or not _v312_dependencies_match(checkpoint_dependencies)
                                                or not verify_v313_baseline(genesis_v304,
                                                    checkpoint_manifest_v310, runtime_evidence["expected_digest"],
                                                    forbidden_pins=roles_v313, **baseline_v313)
                                                or not _v312_dependencies_match(checkpoint_dependencies)):
                                            return "DENY"
                                        return result
                                    if operation == "checkpoint_ledger_append":
                                        if (not _v312_dependencies_match(checkpoint_dependencies)
                                                or not verify_v310_checkpoint_modules(checkpoint_manifest_v310)
                                                or not _v312_dependencies_match(checkpoint_dependencies)
                                                or not verify_v313_baseline(genesis_v304,
                                                    checkpoint_manifest_v310, runtime_evidence["expected_digest"],
                                                    forbidden_pins=roles_v313, **baseline_v313)
                                                or not _v312_dependencies_match(checkpoint_dependencies)):
                                            return "DENY"
                                        xdb.commit()
                                    return xhead
                            if operation == "succession_registry_seal":
                                pdb.commit()
                            return result
                        if operation == "publication_succession_audit":
                            if (expected_publication_conflict is not None
                                    or type(publication_succession) is not dict
                                    or not _v286_anchor(expected_publication_head)
                                    or _v296_publication_locked(cdb, pdb, checkpoint_context,
                                        challenge_origin, publication_origin, publication_pins,
                                        expected_publication_head, None, append=False) != expected_publication_head):
                                return "DENY"
                            consumptions = tuple(cdb.execute(
                                "SELECT sequence,digest FROM main.runtime_challenge_history "
                                "WHERE sequence>? ORDER BY sequence LIMIT 4097",
                                (expected_publication_head[0],)))
                            return _v299_verify_succession(checkpoint_context, challenge_origin,
                                publication_origin, publication_pins, expected_publication_head,
                                consumptions, forbidden_pins=tuple(sorted(forbidden)),
                                **publication_succession)
                        if operation == "fenced_challenge_consume":
                            if (expected_publication_conflict is not None
                                    or not _v286_anchor(expected_publication_head)
                                    or expected_publication_head[0] != expected_challenge_head[0]
                                    or _v296_publication_locked(cdb, pdb, checkpoint_context,
                                        challenge_origin, publication_origin, publication_pins,
                                        expected_publication_head, None, append=False) != expected_publication_head):
                                return "DENY"
                            forbidden.update(publication_pins)
                            if (type(publication_status) is not dict
                                    or not verify_v298_publication_status(
                                        checkpoint_context, challenge_origin, publication_origin,
                                        publication_pins, expected_challenge_head, expected_publication_head,
                                        runtime_evidence["expected_digest"],
                                        forbidden_pins=tuple(sorted(forbidden)), **publication_status)):
                                return "DENY"
                            result = _v295_consume_locked(cdb, checkpoint_context,
                                challenge_origin, expected_challenge_head,
                                runtime_evidence["challenge"], runtime_evidence["expected_digest"])
                            if result is None:
                                return "DENY"
                            cdb.commit()
                            return result
                        if operation in ("publication_split_review", "publication_split_audit"):
                            result = _v297_split_locked(cdb, pdb, checkpoint_context,
                                challenge_origin, publication_origin, publication_pins,
                                expected_publication_head, minimum_publication_head,
                                observed_publications, expected_observed_head,
                                expected_publication_conflict,
                                frozen=operation == "publication_split_audit")
                            if type(result) is bytes and operation == "publication_split_review":
                                pdb.commit()
                            return result
                        result = _v296_publication_locked(cdb, pdb, checkpoint_context,
                            challenge_origin, publication_origin, publication_pins,
                            expected_publication_head, publication_receipt,
                            append=operation == "challenge_publish")
                        if result is None:
                            return "DENY"
                        if operation == "challenge_publish":
                            pdb.commit()
                        return result
                    result = _v295_consume_locked(cdb, checkpoint_context,
                        challenge_origin, expected_challenge_head,
                        runtime_evidence["challenge"], runtime_evidence["expected_digest"])
                    if result is None:
                        return "DENY"
                    cdb.commit()
                    return result
                if operation in ("conflict_verify", "external_conflict_verify", "runtime_conflict_verify"):
                    return "QUARANTINE"
                evidence = _v291_encode_conflict(primary_checkpoints, observed_checkpoints)
                digest = _v291_conflict_digest(checkpoint_context, evidence)
                if operation == "external_conflict_restore" and digest != expected_conflict_digest:
                    return "DENY"
                for sql in _V291_SQL:
                    db.execute(sql)
                db.execute("INSERT INTO main.authority_conflict VALUES (1,?,?)", (digest, evidence))
                if not _v286_catalog(db, barrier=True, succession=True, conflict=True):
                    return "DENY"
                db.commit()
                return digest
            if operation in ("seal", "append"):
                db.commit()
            return True
    except Exception:
        return False



# v289: immutable tribunal transition evidence in recovery custody.
_V289_SQL = (
    "CREATE TABLE tribunal_succession_root (singleton INTEGER PRIMARY KEY CHECK(singleton=1), digest BLOB NOT NULL)",
    "CREATE TABLE tribunal_succession (epoch INTEGER PRIMARY KEY, evidence BLOB NOT NULL)",
) + tuple(
    "CREATE TRIGGER " + table + "_" + op.lower() + " BEFORE " + op +
    " ON " + table + " BEGIN SELECT RAISE(ABORT, 'immutable tribunal succession'); END"
    for table in ("tribunal_succession_root", "tribunal_succession") for op in ("UPDATE", "DELETE")
) + tuple(
    "CREATE TRIGGER " + table + "_no_replace BEFORE INSERT ON " + table +
    " WHEN EXISTS (SELECT 1 FROM " + table + " WHERE " + predicate +
    ") BEGIN SELECT RAISE(ABORT, 'immutable tribunal succession'); END"
    for table, predicate in (("tribunal_succession_root", "singleton=NEW.singleton"),
                             ("tribunal_succession", "epoch=NEW.epoch"))
)


def _v289_evidence_locked(db, initial_digest, transitions):
    expected = [(epoch, _v282_transition_bytes(t))
                for epoch, t in enumerate(transitions, start=2)]
    return (db.execute("SELECT * FROM main.tribunal_succession_root LIMIT 2").fetchall()
            == [(1, initial_digest)] and db.execute(
                "SELECT epoch,evidence FROM main.tribunal_succession ORDER BY epoch LIMIT 1025"
            ).fetchall() == expected)


def verify_v288_recovery_authority(recovery, journal, ledger, **anchors):
    """Legacy read-only audit; refuses the new v289 catalog."""
    return _v289_run(recovery, journal, ledger, operation="legacy_verify", **anchors)


def seal_v289_tribunal_journal(recovery, journal, ledger, **anchors):
    """Seal a verified nonempty v287 recovery journal; no quarantine release."""
    return _v289_run(recovery, journal, ledger, operation="seal", **anchors)


def append_v289_recovery_decision(recovery, journal, ledger, **anchors):
    """Atomically persist optional tribunal succession, advice, and head."""
    return _v289_run(recovery, journal, ledger, operation="append", **anchors)


def verify_v289_tribunal_journal(recovery, journal, ledger, **anchors):
    """Audit the sealed journal and exact externally anchored tribunal history."""
    return _v289_run(recovery, journal, ledger, operation="verify", **anchors)



# v290: independently pinned recovery-authority checkpoints, never execution authority.
def v290_checkpoint_context(tribunal_context, pins, origin):
    if (type(pins) is not tuple or len(pins) != 2
            or any(type(d) is not bytes or len(d) != 32 for d in
                   (tribunal_context, origin, *pins)) or pins[0] >= pins[1]):
        raise ValueError("invalid recovery checkpoint context")
    return hashlib.sha256(b"PALACO-PP:RECOVERY-AUTHORITY-CHECKPOINT-CONTEXT:v290\x00" +
                            tribunal_context + origin + b"".join(pins)).digest()


def v290_checkpoint_message(context, head, epoch, roster_digest, evidence_digest, predecessor):
    if (not _v286_anchor(head) or head[0] < 1
            or type(epoch) is not int or not 1 <= epoch <= 1025
            or any(type(d) is not bytes or len(d) != 32 for d in
                   (context, roster_digest, evidence_digest, predecessor))):
        raise ValueError("invalid recovery authority checkpoint")
    return (b"PALACO-PP:RECOVERY-AUTHORITY-CHECKPOINT:v290\x00" + context +
            head[0].to_bytes(8, "big") + head[1] + epoch.to_bytes(8, "big") +
            roster_digest + evidence_digest + predecessor)


def v290_checkpoint_digest(message, keys, signatures):
    if (type(message) is not bytes or not 1 <= len(message) <= 1024
            or type(keys) is not tuple or len(keys) != 2
            or type(signatures) is not tuple or len(signatures) != 2
            or any(type(k) is not bytes or len(k) != 32 for k in keys)
            or any(type(s) is not bytes or len(s) != 64 for s in signatures)):
        raise ValueError("invalid recovery checkpoint receipt")
    return hashlib.sha256(b"PALACO-PP:RECOVERY-AUTHORITY-RECEIPT:v290\x00" +
        len(message).to_bytes(4, "big") + message + b"".join(keys + signatures)).digest()


def _v290_view(context, origin, pins, records):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if type(records) is not tuple or not 1 <= len(records) <= 4096:
        return None
    previous = origin
    result = []
    for sequence, record in enumerate(records, start=1):
        if type(record) is not tuple or len(record) != 7:
            return None
        head, epoch, roster, evidence, predecessor, keys, signatures = record
        if not _v286_anchor(head) or head[0] != sequence or predecessor != previous:
            return None
        message = v290_checkpoint_message(context, head, epoch, roster, evidence, predecessor)
        digest = v290_checkpoint_digest(message, keys, signatures)
        if tuple(hashlib.sha256(k).digest() for k in keys) != pins:
            return None
        for key, signature in zip(keys, signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        result.append((head, epoch, roster, evidence, digest))
        previous = digest
    return tuple(result)


def v290_evidence_digest(initial_roster_digest, transitions):
    if (type(initial_roster_digest) is not bytes or len(initial_roster_digest) != 32
            or type(transitions) is not tuple or len(transitions) > 1024):
        raise ValueError("invalid tribunal evidence")
    digest = hashlib.sha256(b"PALACO-PP:TRIBUNAL-EVIDENCE-ROOT:v290\x00" +
                            initial_roster_digest).digest()
    for transition in transitions:
        digest = _v290_evidence_step(digest, transition)
    return digest


def _v290_evidence_step(digest, transition):
    evidence = _v282_transition_bytes(transition)
    if len(evidence) > 4096:
        raise ValueError("tribunal evidence bound")
    return hashlib.sha256(b"PALACO-PP:TRIBUNAL-EVIDENCE-STEP:v290\x00" +
                           digest + len(evidence).to_bytes(4, "big") + evidence).digest()


def _v290_checkpoints_locked(db, *, context, witnesses, transitions,
        checkpoint_pins, checkpoint_origin, expected_checkpoint_digest,
        primary_checkpoints, observed_checkpoints):
    """Compare signed views only after validating the primary against locked custody."""
    if type(expected_checkpoint_digest) is not bytes or len(expected_checkpoint_digest) != 32:
        return "DENY"
    context = v290_checkpoint_context(context, checkpoint_pins, checkpoint_origin)
    primary = _v290_view(context, checkpoint_origin, checkpoint_pins, primary_checkpoints)
    observed = _v290_view(context, checkpoint_origin, checkpoint_pins, observed_checkpoints)
    if primary is None or observed is None or primary[-1][4] != expected_checkpoint_digest:
        return "DENY"
    rows = db.execute("SELECT sequence,digest FROM main.recovery_history "
                      "ORDER BY sequence LIMIT 4097").fetchall()
    if len(rows) != len(primary):
        return "DENY"
    index = 0
    evidence = v290_evidence_digest(witnesses[0][2], ())
    for row, claim in zip(rows, primary):
        while index+1 < len(witnesses) and witnesses[index+1][3] <= row[0]:
            evidence = _v290_evidence_step(evidence, transitions[index])
            index += 1
        if claim[:4] != (tuple(row), witnesses[index][0], witnesses[index][2], evidence):
            return "DENY"
    # A shorter or longer observation is not itself equivocation.
    if any(a[:4] != b[:4] for a, b in zip(primary, observed)):
        return "QUARANTINE"
    if len(primary) != len(observed) or observed[-1][4] != expected_checkpoint_digest:
        return "DENY"
    return "VERIFIED"


def audit_v290_recovery_checkpoints(recovery, journal, ledger, **anchors):
    """Read-only audit under all three writer reservations; never releases quarantine."""
    verdict = _v289_run(recovery, journal, ledger, operation="checkpoint", **anchors)
    return verdict if verdict in ("VERIFIED", "QUARANTINE") else "DENY"



# v291: freeze the first authenticated split view in the recovery database.
# A local freeze is not proof against wholesale database rollback. An external
# custodian must retain the returned digest and the v290 primary checkpoint.
_V291_SQL = (
    "CREATE TABLE authority_conflict (singleton INTEGER PRIMARY KEY CHECK(singleton=1), digest BLOB NOT NULL, evidence BLOB NOT NULL)",
    "CREATE TRIGGER authority_conflict_no_replace BEFORE INSERT ON authority_conflict "
    "WHEN EXISTS (SELECT 1 FROM authority_conflict) "
    "BEGIN SELECT RAISE(ABORT, 'permanent authority conflict'); END",
) + tuple(
    "CREATE TRIGGER authority_conflict_" + op.lower() + " BEFORE " + op +
    " ON authority_conflict BEGIN SELECT RAISE(ABORT, 'permanent authority conflict'); END"
    for op in ("UPDATE", "DELETE")
) + tuple(
    "CREATE TRIGGER v291_freeze_" + table + "_" + op.lower() + " BEFORE " + op +
    " ON " + table + " BEGIN SELECT RAISE(ABORT, 'permanent authority conflict'); END"
    for table, op in (("recovery_head", "INSERT"), ("recovery_head", "UPDATE"),
                      ("recovery_head", "DELETE"), ("recovery_history", "INSERT"),
                      ("tribunal_succession", "INSERT"))
)

_V291_RECORD_SIZE = 336
_V291_MAX_EVIDENCE = 8 + 8192 * _V291_RECORD_SIZE


def _v291_encode_conflict(primary, observed):
    """Fixed-width representation of both complete, already verified v290 views."""
    parts = []
    for view in (primary, observed):
        if type(view) is not tuple or not 1 <= len(view) <= 4096:
            raise ValueError("invalid conflict view")
        parts.append(len(view).to_bytes(4, "big"))
        for head, epoch, roster, evidence, predecessor, keys, signatures in view:
            parts.append(head[0].to_bytes(8, "big") + head[1] +
                         epoch.to_bytes(8, "big") + roster + evidence + predecessor +
                         b"".join(keys + signatures))
    return b"".join(parts)


def _v291_decode_conflict(payload):
    if (type(payload) is not bytes or not 8 <= len(payload) <= _V291_MAX_EVIDENCE):
        raise ValueError("invalid conflict evidence")
    offset = 0
    views = []
    for _ in range(2):
        if offset + 4 > len(payload):
            raise ValueError("missing view count")
        count = int.from_bytes(payload[offset:offset+4], "big")
        offset += 4
        if not 1 <= count <= 4096 or offset + count * _V291_RECORD_SIZE > len(payload):
            raise ValueError("invalid view length")
        view = []
        for _ in range(count):
            r = payload[offset:offset+_V291_RECORD_SIZE]
            offset += _V291_RECORD_SIZE
            view.append(((int.from_bytes(r[:8], "big"), r[8:40]),
                         int.from_bytes(r[40:48], "big"), r[48:80], r[80:112],
                         r[112:144], (r[144:176], r[176:208]),
                         (r[208:272], r[272:336])))
        views.append(tuple(view))
    if offset != len(payload):
        raise ValueError("trailing conflict evidence")
    return tuple(views)


def _v291_conflict_digest(context, evidence):
    if (type(context) is not bytes or len(context) != 32
            or type(evidence) is not bytes or not 8 <= len(evidence) <= _V291_MAX_EVIDENCE):
        raise ValueError("invalid conflict digest input")
    return hashlib.sha256(b"PALACO-PP:PERMANENT-AUTHORITY-CONFLICT:v291\x00" +
                          context + len(evidence).to_bytes(4, "big") + evidence).digest()


def record_v291_authority_conflict(recovery, journal, ledger, **anchors):
    """Return a custody digest only after committing authentic conflicting views."""
    result = _v289_run(recovery, journal, ledger, operation="conflict_record", **anchors)
    return result if type(result) is bytes and len(result) == 32 else None


def audit_v291_authority_conflict(recovery, journal, ledger, **anchors):
    """Reconstruct signed views using independently retained conflict and primary anchors."""
    verdict = _v289_run(recovery, journal, ledger, operation="conflict_verify", **anchors)
    return "QUARANTINE" if verdict == "QUARANTINE" else "DENY"



# v292: external conflict-only custody. No clearance or execution receipt exists.
def v292_custody_message(context, head, primary_digest, conflict_digest, pins):
    if (not _v286_anchor(head) or head[0] < 1
            or type(pins) is not tuple or len(pins) != 2
            or any(type(d) is not bytes or len(d) != 32 for d in
                   (context, primary_digest, conflict_digest, *pins))
            or pins[0] >= pins[1]):
        raise ValueError("invalid external conflict custody")
    return (b"PALACO-PP:EXTERNAL-CONFLICT-CUSTODY:v292\x00" + context +
            head[0].to_bytes(8, "big") + head[1] + primary_digest +
            conflict_digest + b"".join(pins))


def v292_custody_digest(message, keys, signatures):
    if (type(message) is not bytes or not 1 <= len(message) <= 1024
            or type(keys) is not tuple or len(keys) != 2
            or type(signatures) is not tuple or len(signatures) != 2
            or any(type(k) is not bytes or len(k) != 32 for k in keys)
            or any(type(s) is not bytes or len(s) != 64 for s in signatures)):
        raise ValueError("invalid custody receipt")
    return hashlib.sha256(b"PALACO-PP:EXTERNAL-CONFLICT-RECEIPT:v292\x00" +
        len(message).to_bytes(4, "big") + message + b"".join(keys + signatures)).digest()


def verify_v292_custody_receipt(context, head, primary_digest, conflict_digest,
                                pins, keys, signatures, expected_digest, *,
                                forbidden_pins):
    """Authenticate a positive conflict receipt against independent trust inputs."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        message = v292_custody_message(context, head, primary_digest, conflict_digest, pins)
        if (type(expected_digest) is not bytes or len(expected_digest) != 32
                or type(forbidden_pins) is not tuple
                or any(type(p) is not bytes or len(p) != 32 for p in forbidden_pins)
                or set(pins).intersection(forbidden_pins)
                or v292_custody_digest(message, keys, signatures) != expected_digest
                or tuple(hashlib.sha256(k).digest() for k in keys) != pins):
            return False
        for key, signature in zip(keys, signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        return True
    except Exception:
        return False


def audit_v292_external_conflict(recovery, journal, ledger, **anchors):
    """Revalidate externally anchored permanent conflict under three reservations.

    Missing, altered or rolled-back local evidence is DENY, never clearance.
    External pins and receipt digest must come from independent trusted custody.
    """
    verdict = _v289_run(recovery, journal, ledger, operation="external_conflict_verify",
                        **anchors)
    return "QUARANTINE" if verdict == "QUARANTINE" else "DENY"


def restore_v292_external_conflict(recovery, journal, ledger, **anchors):
    """Reinstall only the exact externally anchored freeze on matching custody.

    A valid receipt alone is insufficient: both original signed checkpoint
    histories must be supplied and verified against the locked recovery journal.
    Never changes a recovery decision or authorizes execution.
    """
    result = _v289_run(recovery, journal, ledger, operation="external_conflict_restore",
                       **anchors)
    return result if type(result) is bytes and len(result) == 32 else None



# v293: an externally anchored, conflict-only decision boundary.
# Legacy decision writers are disabled before any database is opened.
def evaluate_v293_recovery_fence(recovery, journal, ledger, **anchors):
    """The only positive forensic result is QUARANTINE, never write authority.

    Missing or inconsistent external evidence remains DENY. Do not translate
    a local historical audit's successful replay into a current authorization.
    """
    try:
        verdict = audit_v292_external_conflict(recovery, journal, ledger, **anchors)
        return "QUARANTINE" if verdict == "QUARANTINE" else "DENY"
    except Exception:
        return "DENY"


def append_v293_recovery_decision(recovery, journal, ledger, **anchors):
    """GO-13 has no decision-writing authorization, even with valid custody."""
    return False



# v294: independent signed source attestation plus selected live-code reconciliation.
# This is a cooperative Python process check, not hardware remote attestation.
_V294_SOURCE_LIMIT = 4 * 1024 * 1024
_V294_FENCE_FUNCTIONS = (
    "_v293_legacy_recovery_writes_enabled", "initialize_v286_recovery_journal",
    "_v286_run", "_v287_guarded", "_v289_run",
    "append_v286_recovery_decision", "seal_v287_recovery_barrier",
    "append_v287_recovery_decision", "seal_v289_tribunal_journal",
    "append_v289_recovery_decision", "append_v293_recovery_decision",
    "evaluate_v293_recovery_fence", "verify_v292_custody_receipt",
    "audit_v292_external_conflict", "verify_v294_runtime_attestation",
    "_v294_active_source_matches", "evaluate_v294_attested_recovery_fence",
    "_v295_consume_locked", "_v295_replay_locked",
    "consume_v295_runtime_challenge", "_v296_publication_locked",
    "_v296_verify_receipt", "record_v296_challenge_publication",
    "audit_v296_challenge_publications", "_v297_split_locked",
    "_v297_publication_view", "review_v297_publication_split",
    "audit_v297_publication_conflict", "verify_v298_publication_status",
    "consume_v298_fenced_runtime_challenge", "v298_publication_status_message",
    "_v299_verify_succession", "_v299_verify_pair", "v299_roster_digest",
    "v299_succession_message", "v299_publication_message",
    "audit_v299_publication_succession", "_v300_registry_locked",
    "_v300_encode_evidence", "_v300_decode_evidence", "v300_succession_digest",
    "seal_v300_succession_registry", "audit_v300_succession_registry",
    "verify_v301_succession_checkpoint", "v301_succession_checkpoint_message",
    "v301_retirement_digest", "audit_v301_succession_checkpoint",
    "_v302_checkpoint_locked", "_v302_catalog", "v302_checkpoint_message",
    "append_v302_checkpoint_ledger", "audit_v302_checkpoint_ledger",
    "_v308_recover_locked", "recover_v308_checkpoint_receipt",
    "recover_v309_historical_receipt", "verify_v310_checkpoint_modules",
    "_v311_policy_value", "_v311_policy_equal",
    "_v286_anchor", "_v296_pins", "v302_checkpoint_genesis", "v302_checkpoint_digest",
    "_v312_capture_dependencies", "_v312_dependencies_match", "_v312_begin_dependencies",
    "v313_runtime_profile", "v313_baseline_message", "verify_v313_baseline",
)


def v294_runtime_message(context, custody_digest, revision, protocol, source_digest,
                         challenge, pins):
    if (type(protocol) is not int or protocol != 294
            or type(revision) is not str or re.fullmatch(r"[0-9a-f]{40}", revision) is None
            or type(pins) is not tuple or len(pins) != 2
            or any(type(d) is not bytes or len(d) != 32 for d in
                   (context, custody_digest, source_digest, challenge, *pins))
            or challenge == bytes(32) or pins[0] >= pins[1]):
        raise ValueError("invalid runtime attestation")
    return (b"PALACO-PP:RUNTIME-FENCE-ATTESTATION:v294\x00" + context +
            custody_digest + bytes.fromhex(revision) + protocol.to_bytes(4, "big") +
            source_digest + challenge + b"".join(pins))


def v294_runtime_digest(message, keys, signatures):
    if (type(message) is not bytes or not 1 <= len(message) <= 1024
            or type(keys) is not tuple or len(keys) != 2
            or type(signatures) is not tuple or len(signatures) != 2
            or any(type(k) is not bytes or len(k) != 32 for k in keys)
            or any(type(s) is not bytes or len(s) != 64 for s in signatures)):
        raise ValueError("invalid runtime receipt")
    return hashlib.sha256(b"PALACO-PP:RUNTIME-FENCE-RECEIPT:v294\x00" +
        len(message).to_bytes(4, "big") + message + b"".join(keys + signatures)).digest()


def _v294_active_source_matches(expected_source_digest):
    """Compare bounded source bytes and selected live functions without executing source."""
    try:
        path = Path(__file__).resolve(strict=True)
        with path.open("rb") as stream:
            source = stream.read(_V294_SOURCE_LIMIT + 1)
        if not verify_external_integrity_evidence(
                source, expected_source_digest, max_bytes=_V294_SOURCE_LIMIT):
            return False
        compiled = compile(source, str(path), "exec", dont_inherit=True,
                           optimize=sys.flags.optimize)
        syntax = ast.parse(source, filename=str(path))
        names = _V294_FENCE_FUNCTIONS
        if type(names) is not tuple or not names or len(set(names)) != len(names):
            return False
        for name in names:
            codes = [c for c in compiled.co_consts
                     if type(c) is types.CodeType and c.co_name == name]
            nodes = [n for n in syntax.body if type(n) is ast.FunctionDef and n.name == name]
            fn = globals().get(name)
            if (len(codes) != 1 or len(nodes) != 1 or type(fn) is not types.FunctionType
                    or fn.__globals__ is not globals() or fn.__closure__ is not None
                    or Path(fn.__code__.co_filename).resolve() != path
                    or fn.__code__ != codes[0]):
                return False
            args = nodes[0].args
            positional = tuple(ast.literal_eval(d) for d in args.defaults) or None
            keyword = {a.arg: ast.literal_eval(d) for a, d in
                       zip(args.kwonlyargs, args.kw_defaults) if d is not None} or None
            if fn.__defaults__ != positional or fn.__kwdefaults__ != keyword:
                return False
        return _v293_legacy_recovery_writes_enabled() is False
    except Exception:
        return False


def verify_v294_runtime_attestation(context, custody_digest, *, revision, protocol,
        source_digest, challenge, pins, keys, signatures, expected_digest, forbidden_pins):
    """External pins, revision, digest and one-use challenge are trusted inputs.

    No remote challenge service or replay store is implemented here.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        message = v294_runtime_message(context, custody_digest, revision, protocol,
                                       source_digest, challenge, pins)
        if (type(expected_digest) is not bytes or len(expected_digest) != 32
                or type(forbidden_pins) is not tuple
                or any(type(p) is not bytes or len(p) != 32 for p in forbidden_pins)
                or set(pins).intersection(forbidden_pins)
                or v294_runtime_digest(message, keys, signatures) != expected_digest
                or tuple(hashlib.sha256(k).digest() for k in keys) != pins):
            return False
        for key, signature in zip(keys, signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        return _v294_active_source_matches(source_digest) is True
    except Exception:
        return False


def evaluate_v294_attested_recovery_fence(recovery, journal, ledger, **anchors):
    """Reconcile signed runtime evidence and permanent custody under local reservations."""
    try:
        verdict = _v289_run(recovery, journal, ledger, operation="runtime_conflict_verify",
                            **anchors)
        return "QUARANTINE" if verdict == "QUARANTINE" else "DENY"
    except Exception:
        return "DENY"



# v295: separately anchored, append-only local challenge consumption.
# The trusted expected head must be retained outside this database; a hash
# chain alone cannot detect rollback of both the ledger and its trust inputs.
_V295_SQL = (
    "CREATE TABLE runtime_challenge_root (singleton INTEGER PRIMARY KEY CHECK(singleton=1), context BLOB NOT NULL, origin BLOB NOT NULL)",
    "CREATE TABLE runtime_challenge_history (sequence INTEGER PRIMARY KEY, challenge BLOB NOT NULL UNIQUE, attestation BLOB NOT NULL, predecessor BLOB NOT NULL, digest BLOB NOT NULL)",
    "CREATE TRIGGER runtime_challenge_root_no_replace BEFORE INSERT ON runtime_challenge_root WHEN EXISTS (SELECT 1 FROM runtime_challenge_root) BEGIN SELECT RAISE(ABORT, 'immutable challenge root'); END",
    "CREATE TRIGGER runtime_challenge_history_no_replace BEFORE INSERT ON runtime_challenge_history WHEN EXISTS (SELECT 1 FROM runtime_challenge_history WHERE sequence=NEW.sequence OR challenge=NEW.challenge) BEGIN SELECT RAISE(ABORT, 'challenge replay'); END",
) + tuple(
    "CREATE TRIGGER " + table + "_" + op.lower() + " BEFORE " + op +
    " ON " + table + " BEGIN SELECT RAISE(ABORT, 'immutable challenge history'); END"
    for table in ("runtime_challenge_root", "runtime_challenge_history")
    for op in ("UPDATE", "DELETE")
)


def _v295_catalog(db):
    expected = [("table" if sql.startswith("CREATE TABLE") else "trigger",
                 sql.split()[2], sql) for sql in _V295_SQL]
    expected.append(("index", "sqlite_autoindex_runtime_challenge_history_1", None))
    return sorted(expected) == sorted(db.execute(
        "SELECT type,name,sql FROM main.sqlite_schema ORDER BY name LIMIT 32").fetchall())


def v295_challenge_genesis(context, origin):
    if any(type(d) is not bytes or len(d) != 32 for d in (context, origin)):
        raise ValueError("invalid challenge root")
    return hashlib.sha256(b"PALACO-PP:RUNTIME-CHALLENGE-ROOT:v295\x00" +
                          context + origin).digest()


def v295_challenge_receipt(context, sequence, predecessor, challenge, attestation):
    if (type(sequence) is not int or not 1 <= sequence <= 4096
            or any(type(d) is not bytes or len(d) != 32
                   for d in (context, predecessor, challenge, attestation))
            or challenge == bytes(32)):
        raise ValueError("invalid challenge receipt")
    return hashlib.sha256(b"PALACO-PP:RUNTIME-CHALLENGE-CONSUMPTION:v295\x00" +
        context + sequence.to_bytes(8, "big") + predecessor + challenge + attestation).digest()


def initialize_v295_challenge_ledger(challenge_ledger, *, context, origin):
    """Explicit synthetic bootstrap; never creates a recovery or authority record."""
    try:
        if type(challenge_ledger) is not str or not challenge_ledger or challenge_ledger == ":memory:":
            return False
        v295_challenge_genesis(context, origin)
        with contextlib.closing(sqlite3.connect(
                Path(challenge_ledger).resolve().as_uri() + "?mode=rwc", uri=True,
                timeout=5, isolation_level=None)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT name FROM main.sqlite_schema LIMIT 1").fetchone() is not None:
                return False
            for sql in _V295_SQL:
                db.execute(sql)
            db.execute("INSERT INTO main.runtime_challenge_root VALUES (1,?,?)",
                       (context, origin))
            if not _v295_catalog(db):
                return False
            db.commit()
            return True
    except Exception:
        return False


def _v295_replay_locked(db, context, origin, expected_head):
    if (not _v286_anchor(expected_head) or not _v295_catalog(db)
            or db.execute("SELECT * FROM main.runtime_challenge_root LIMIT 2").fetchall()
               != [(1, context, origin)]):
        return None
    head = (0, v295_challenge_genesis(context, origin))
    seen = set()
    for seq, challenge, attestation, predecessor, digest in db.execute(
            "SELECT sequence,challenge,attestation,predecessor,digest "
            "FROM main.runtime_challenge_history ORDER BY sequence LIMIT 4097"):
        if (seq != head[0]+1 or predecessor != head[1]
                or challenge in seen or not _v286_anchor((seq, digest))
                or digest != v295_challenge_receipt(context, seq, predecessor, challenge, attestation)):
            return None
        seen.add(challenge)
        head = (seq, digest)
    return seen if head == expected_head else None


def _v295_consume_locked(db, context, origin, expected_head, challenge, attestation):
    if not db.in_transaction:
        return None
    seen = _v295_replay_locked(db, context, origin, expected_head)
    if seen is None or challenge in seen or expected_head[0] >= 4096:
        return None
    seq = expected_head[0]+1
    digest = v295_challenge_receipt(context, seq, expected_head[1], challenge, attestation)
    db.execute("INSERT INTO main.runtime_challenge_history VALUES (?,?,?,?,?)",
               (seq, challenge, attestation, expected_head[1], digest))
    head = (seq, digest)
    if _v295_replay_locked(db, context, origin, head) != seen | {challenge}:
        return None
    return head


def consume_v295_runtime_challenge(recovery, journal, ledger, **anchors):
    """Consume only a fully verified conflict attestation, never authorize writes.

    A successful result is a receipt head for independent retention. It is
    not a release token. Read-only v294 audits remain non-consuming.
    """
    try:
        result = _v289_run(recovery, journal, ledger, operation="runtime_challenge_consume",
                           **anchors)
        return result if _v286_anchor(result) else None
    except Exception:
        return None



# v296: locally retain externally signed receipts for an exact challenge prefix.
# External pins and heads must be independently provisioned. No network
# publication or external witness operation is performed by this module.
_V296_SQL = (
    "CREATE TABLE challenge_publication_root (singleton INTEGER PRIMARY KEY CHECK(singleton=1), context BLOB NOT NULL, challenge_origin BLOB NOT NULL, origin BLOB NOT NULL, pins BLOB NOT NULL)",
    "CREATE TABLE challenge_publication_history (sequence INTEGER PRIMARY KEY, consumption BLOB NOT NULL, predecessor BLOB NOT NULL, digest BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, sig1 BLOB NOT NULL, sig2 BLOB NOT NULL)",
    "CREATE TRIGGER challenge_publication_root_no_replace BEFORE INSERT ON challenge_publication_root WHEN EXISTS (SELECT 1 FROM challenge_publication_root) BEGIN SELECT RAISE(ABORT, 'immutable publication root'); END",
    "CREATE TRIGGER challenge_publication_history_no_replace BEFORE INSERT ON challenge_publication_history WHEN EXISTS (SELECT 1 FROM challenge_publication_history WHERE sequence=NEW.sequence) BEGIN SELECT RAISE(ABORT, 'immutable publication sequence'); END",
) + tuple(
    "CREATE TRIGGER " + table + "_" + op.lower() + " BEFORE " + op +
    " ON " + table + " BEGIN SELECT RAISE(ABORT, 'immutable publication history'); END"
    for table in ("challenge_publication_root", "challenge_publication_history")
    for op in ("UPDATE", "DELETE")
)


def _v296_pins(pins):
    return (type(pins) is tuple and len(pins) == 2
            and all(type(p) is bytes and len(p) == 32 for p in pins)
            and pins[0] < pins[1])


def _v296_catalog(db, *, frozen=False, succession=False):
    if frozen and succession:
        return False
    expected = [("table" if sql.startswith("CREATE TABLE") else "trigger",
                 sql.split()[2], sql) for sql in (_V296_SQL + (_V297_SQL if frozen else ()) +
                                                   (_V300_SQL if succession else ()))]
    return sorted(expected) == sorted(db.execute(
        "SELECT type,name,sql FROM main.sqlite_schema ORDER BY name LIMIT 32").fetchall())


def v296_publication_genesis(context, challenge_origin, origin, pins):
    if (not _v296_pins(pins) or any(type(d) is not bytes or len(d) != 32
                                    for d in (context, challenge_origin, origin))):
        raise ValueError("invalid publication root")
    return hashlib.sha256(b"PALACO-PP:CHALLENGE-PUBLICATION-ROOT:v296\x00" +
                          context + challenge_origin + origin + b"".join(pins)).digest()


def v296_publication_message(context, challenge_origin, origin, pins, sequence,
                             consumption, predecessor):
    root = v296_publication_genesis(context, challenge_origin, origin, pins)
    if (type(sequence) is not int or not 1 <= sequence <= 4096
            or any(type(d) is not bytes or len(d) != 32 for d in (consumption, predecessor))):
        raise ValueError("invalid publication message")
    return (b"PALACO-PP:CHALLENGE-PUBLICATION:v296\x00" + root +
            sequence.to_bytes(8, "big") + consumption + predecessor)


def v296_publication_digest(message, keys, signatures):
    if (type(message) is not bytes or not 1 <= len(message) <= 1024
            or type(keys) is not tuple or len(keys) != 2
            or type(signatures) is not tuple or len(signatures) != 2
            or any(type(k) is not bytes or len(k) != 32 for k in keys)
            or any(type(s) is not bytes or len(s) != 64 for s in signatures)):
        raise ValueError("invalid publication receipt")
    return hashlib.sha256(b"PALACO-PP:CHALLENGE-PUBLICATION-RECEIPT:v296\x00" +
        len(message).to_bytes(4, "big") + message + b"".join(keys + signatures)).digest()


def _v296_verify_receipt(message, pins, keys, signatures, digest):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if (not _v296_pins(pins) or type(digest) is not bytes or len(digest) != 32
                or v296_publication_digest(message, keys, signatures) != digest
                or tuple(hashlib.sha256(k).digest() for k in keys) != pins):
            return False
        for key, signature in zip(keys, signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        return True
    except Exception:
        return False


def initialize_v296_publication_ledger(publication_ledger, *, context, challenge_origin,
                                       origin, pins):
    try:
        if type(publication_ledger) is not str or not publication_ledger or publication_ledger == ":memory:":
            return False
        v296_publication_genesis(context, challenge_origin, origin, pins)
        with contextlib.closing(sqlite3.connect(
                Path(publication_ledger).resolve().as_uri() + "?mode=rwc", uri=True,
                timeout=5, isolation_level=None)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT name FROM main.sqlite_schema LIMIT 1").fetchone() is not None:
                return False
            for sql in _V296_SQL:
                db.execute(sql)
            db.execute("INSERT INTO main.challenge_publication_root VALUES (1,?,?,?,?)",
                       (context, challenge_origin, origin, b"".join(pins)))
            if not _v296_catalog(db):
                return False
            db.commit()
            return True
    except Exception:
        return False


def _v296_publication_locked(cdb, pdb, context, challenge_origin, origin, pins,
                              expected_head, receipt, *, append, frozen=False, succession=False):
    if (not cdb.in_transaction or not pdb.in_transaction or not _v286_anchor(expected_head)
            or (append and (frozen or succession))
            or not _v296_catalog(pdb, frozen=frozen, succession=succession)
            or pdb.execute("SELECT * FROM main.challenge_publication_root LIMIT 2").fetchall()
               != [(1, context, challenge_origin, origin, b"".join(pins))]):
        return None
    consumptions = cdb.execute("SELECT sequence,digest FROM main.runtime_challenge_history "
                               "ORDER BY sequence LIMIT 4097").fetchall()
    if len(consumptions) > 4096:
        return None
    head = (0, v296_publication_genesis(context, challenge_origin, origin, pins))
    rows = pdb.execute("SELECT * FROM main.challenge_publication_history "
                       "ORDER BY sequence LIMIT 4097").fetchall()
    if len(rows) > len(consumptions):
        return None
    for row, consumed in zip(rows, consumptions):
        seq, consumption, predecessor, digest, k1, k2, s1, s2 = row
        if (seq != head[0]+1 or (seq, consumption) != consumed
                or predecessor != head[1]):
            return None
        message = v296_publication_message(context, challenge_origin, origin, pins,
                                            seq, consumption, predecessor)
        if not _v296_verify_receipt(message, pins, (k1, k2), (s1, s2), digest):
            return None
        head = (seq, digest)
    if head != expected_head:
        return None
    if not append:
        return head if receipt is None else None
    if (head[0] >= len(consumptions) or type(receipt) is not tuple or len(receipt) != 3):
        return None
    keys, signatures, digest = receipt
    seq, consumption = consumptions[head[0]]
    message = v296_publication_message(context, challenge_origin, origin, pins,
                                        seq, consumption, head[1])
    if not _v296_verify_receipt(message, pins, keys, signatures, digest):
        return None
    pdb.execute("INSERT INTO main.challenge_publication_history VALUES (?,?,?,?,?,?,?,?)",
                (seq, consumption, head[1], digest, *keys, *signatures))
    new_head = (seq, digest)
    if _v296_publication_locked(cdb, pdb, context, challenge_origin, origin, pins,
                                 new_head, None, append=False) != new_head:
        return None
    return new_head


def record_v296_challenge_publication(recovery, journal, ledger, **anchors):
    """Retain the next independently signed receipt; never grant authority."""
    try:
        result = _v289_run(recovery, journal, ledger, operation="challenge_publish", **anchors)
        return result if _v286_anchor(result) else None
    except Exception:
        return None


def audit_v296_challenge_publications(recovery, journal, ledger, **anchors):
    """Replay the signed publication prefix against independently retained heads."""
    try:
        result = _v289_run(recovery, journal, ledger, operation="challenge_publication_audit", **anchors)
        return result if _v286_anchor(result) else None
    except Exception:
        return None



# v297: authenticate competing views and durably freeze the publication ledger.
# A minimum anchor is supplied by independent custody, not inferred locally.
_V297_SQL = (
    "CREATE TABLE challenge_publication_conflict (singleton INTEGER PRIMARY KEY CHECK(singleton=1), digest BLOB NOT NULL, evidence BLOB NOT NULL)",
    "CREATE TRIGGER challenge_publication_conflict_no_replace BEFORE INSERT ON challenge_publication_conflict WHEN EXISTS (SELECT 1 FROM challenge_publication_conflict) BEGIN SELECT RAISE(ABORT, 'permanent publication conflict'); END",
    "CREATE TRIGGER v297_freeze_publication BEFORE INSERT ON challenge_publication_history BEGIN SELECT RAISE(ABORT, 'permanent publication conflict'); END",
) + tuple(
    "CREATE TRIGGER challenge_publication_conflict_" + op.lower() + " BEFORE " + op +
    " ON challenge_publication_conflict BEGIN SELECT RAISE(ABORT, 'permanent publication conflict'); END"
    for op in ("UPDATE", "DELETE")
)
_V297_RECORD_SIZE = 296
_V297_MAX_EVIDENCE = 8 + 8192 * _V297_RECORD_SIZE


def _v297_publication_view(context, challenge_origin, origin, pins, records):
    if type(records) is not tuple or not 1 <= len(records) <= 4096:
        return None
    head = (0, v296_publication_genesis(context, challenge_origin, origin, pins))
    for row in records:
        if type(row) is not tuple or len(row) != 8:
            return None
        seq, consumption, predecessor, digest, k1, k2, s1, s2 = row
        if type(seq) is not int or seq != head[0]+1 or predecessor != head[1]:
            return None
        message = v296_publication_message(context, challenge_origin, origin, pins,
                                            seq, consumption, predecessor)
        if not _v296_verify_receipt(message, pins, (k1, k2), (s1, s2), digest):
            return None
        head = (seq, digest)
    return head


def _v297_encode_views(primary, observed):
    parts = []
    for view in (primary, observed):
        if type(view) is not tuple or not 1 <= len(view) <= 4096:
            raise ValueError("invalid publication view length")
        parts.append(len(view).to_bytes(4, "big"))
        for seq, *fields in view:
            if len(fields) != 7 or any(type(v) is not bytes for v in fields):
                raise ValueError("invalid publication evidence")
            record = seq.to_bytes(8, "big") + b"".join(fields)
            if len(record) != _V297_RECORD_SIZE:
                raise ValueError("invalid publication evidence size")
            parts.append(record)
    return b"".join(parts)


def _v297_decode_views(payload):
    if type(payload) is not bytes or not 8 <= len(payload) <= _V297_MAX_EVIDENCE:
        raise ValueError("invalid publication conflict evidence")
    offset = 0
    views = []
    for _ in range(2):
        count = int.from_bytes(payload[offset:offset+4], "big")
        offset += 4
        if not 1 <= count <= 4096 or offset + count * _V297_RECORD_SIZE > len(payload):
            raise ValueError("invalid publication conflict length")
        rows = []
        for _ in range(count):
            r = payload[offset:offset+_V297_RECORD_SIZE]
            offset += _V297_RECORD_SIZE
            rows.append((int.from_bytes(r[:8], "big"), r[8:40], r[40:72], r[72:104],
                         r[104:136], r[136:168], r[168:232], r[232:296]))
        views.append(tuple(rows))
    if offset != len(payload):
        raise ValueError("trailing publication evidence")
    return tuple(views)


def _v297_conflict_digest(root, evidence):
    if (type(root) is not bytes or len(root) != 32 or type(evidence) is not bytes
            or not 8 <= len(evidence) <= _V297_MAX_EVIDENCE):
        raise ValueError("invalid publication conflict")
    return hashlib.sha256(b"PALACO-PP:PUBLICATION-SPLIT-VIEW:v297\x00" +
        root + len(evidence).to_bytes(4, "big") + evidence).digest()


def _v297_split_locked(cdb, pdb, context, challenge_origin, origin, pins,
        expected_head, minimum_head, observed, observed_head, expected_conflict, *, frozen):
    if (not _v286_anchor(minimum_head) or minimum_head[0] < 1
            or _v296_publication_locked(cdb, pdb, context, challenge_origin, origin, pins,
                expected_head, None, append=False, frozen=frozen) != expected_head
            or not _v286_anchor(expected_head) or minimum_head[0] > expected_head[0]):
        return "DENY"
    primary = tuple(pdb.execute("SELECT * FROM main.challenge_publication_history "
                                "ORDER BY sequence LIMIT 4097"))
    if primary[minimum_head[0]-1][3] != minimum_head[1]:
        return "DENY"
    root = v296_publication_genesis(context, challenge_origin, origin, pins)
    if frozen:
        if type(expected_conflict) is not bytes or len(expected_conflict) != 32:
            return "DENY"
        rows = pdb.execute("SELECT * FROM main.challenge_publication_conflict LIMIT 2").fetchall()
        if len(rows) != 1 or rows[0][:2] != (1, expected_conflict):
            return "DENY"
        evidence = rows[0][2]
        if _v297_conflict_digest(root, evidence) != expected_conflict:
            return "DENY"
        stored_primary, observed = _v297_decode_views(evidence)
        if stored_primary != primary:
            return "DENY"
        observed_head = (len(observed), observed[-1][3])
    elif expected_conflict is not None:
        return "DENY"
    if (not _v286_anchor(observed_head) or observed_head[0] < 1
            or _v297_publication_view(context, challenge_origin, origin, pins, observed) != observed_head):
        return "DENY"
    # Compare signed claims, not potentially differing signature encodings.
    if any(a[:3] != b[:3] for a, b in zip(primary, observed)):
        if frozen:
            return "QUARANTINE"
        evidence = _v297_encode_views(primary, observed)
        digest = _v297_conflict_digest(root, evidence)
        for sql in _V297_SQL:
            pdb.execute(sql)
        pdb.execute("INSERT INTO main.challenge_publication_conflict VALUES (1,?,?)",
                    (digest, evidence))
        if _v297_split_locked(cdb, pdb, context, challenge_origin, origin, pins,
                expected_head, minimum_head, None, None, digest, frozen=True) != "QUARANTINE":
            return "DENY"
        return digest
    if frozen:
        return "DENY"
    count = cdb.execute("SELECT COUNT(*) FROM main.runtime_challenge_history").fetchone()[0]
    return "VERIFIED" if len(primary) == len(observed) == count and expected_head == observed_head else "DENY"


def review_v297_publication_split(recovery, journal, ledger, **anchors):
    """Return VERIFIED for complete matching views, or a committed conflict digest."""
    try:
        result = _v289_run(recovery, journal, ledger, operation="publication_split_review", **anchors)
        if type(result) is bytes and len(result) == 32:
            return result
        return "VERIFIED" if result == "VERIFIED" else "DENY"
    except Exception:
        return "DENY"


def audit_v297_publication_conflict(recovery, journal, ledger, **anchors):
    """Reconstruct durable conflict from its externally retained digest."""
    try:
        result = _v289_run(recovery, journal, ledger, operation="publication_split_audit", **anchors)
        return "QUARANTINE" if result == "QUARANTINE" else "DENY"
    except Exception:
        return "DENY"



# v298: publication continuity is mandatory before a new challenge is consumed.
def _v298_legacy_consumption_enabled():
    """No production configuration or caller input can enable the old route."""
    return False


def v298_publication_status_message(context, challenge_origin, publication_origin,
        publication_pins, challenge_head, publication_head, attestation_digest, pins):
    root = v296_publication_genesis(context, challenge_origin, publication_origin,
                                     publication_pins)
    if (not _v286_anchor(challenge_head) or not _v286_anchor(publication_head)
            or challenge_head[0] != publication_head[0] or not _v296_pins(pins)
            or type(attestation_digest) is not bytes or len(attestation_digest) != 32):
        raise ValueError("invalid publication status")
    return (b"PALACO-PP:PUBLICATION-NO-CONFLICT-OBSERVED:v298\x00" + root +
            challenge_head[0].to_bytes(8, "big") + challenge_head[1] +
            publication_head[1] + attestation_digest + b"".join(pins))


def v298_publication_status_digest(message, keys, signatures):
    # Reuse the strict receipt shape with an additional domain separator.
    return hashlib.sha256(b"PALACO-PP:PUBLICATION-STATUS-RECEIPT:v298\x00" +
        v296_publication_digest(message, keys, signatures)).digest()


def verify_v298_publication_status(context, challenge_origin, publication_origin,
        publication_pins, challenge_head, publication_head, attestation_digest, *,
        pins, keys, signatures, expected_digest, forbidden_pins):
    """Verify independent observations, not a release or general write permission.

    The caller must obtain current trust inputs from independent custody.
    A valid but stale observation and rolled-back local files are not enough
    to guarantee global freshness; no online witness service is implemented.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        message = v298_publication_status_message(context, challenge_origin,
            publication_origin, publication_pins, challenge_head, publication_head,
            attestation_digest, pins)
        if (type(expected_digest) is not bytes or len(expected_digest) != 32
                or type(forbidden_pins) is not tuple
                or any(type(p) is not bytes or len(p) != 32 for p in forbidden_pins)
                or set(pins).intersection(forbidden_pins)
                or v298_publication_status_digest(message, keys, signatures) != expected_digest
                or tuple(hashlib.sha256(k).digest() for k in keys) != pins):
            return False
        for key, signature in zip(keys, signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        return True
    except Exception:
        return False


def consume_v298_fenced_runtime_challenge(recovery, journal, ledger, **anchors):
    """Consume only after exact publication reconciliation under five reservations."""
    try:
        if _v298_legacy_consumption_enabled() is not False:
            return None
        result = _v289_run(recovery, journal, ledger, operation="fenced_challenge_consume",
                           **anchors)
        return result if _v286_anchor(result) else None
    except Exception:
        return None



# v299: read-only, rotation-aware portable publication evidence. The
# independently pinned v296 prefix remains unchanged. Successor receipts
# are reconciled with the actual challenge suffix under five reservations.
def v299_succession_root(context, challenge_origin, origin, initial_pins, base_head):
    if not _v286_anchor(base_head):
        raise ValueError("invalid succession base")
    root = v296_publication_genesis(context, challenge_origin, origin, initial_pins)
    return hashlib.sha256(b"PALACO-PP:PUBLICATION-SUCCESSION-ROOT:v299\x00" +
        root + base_head[0].to_bytes(8, "big") + base_head[1]).digest()


def v299_roster_digest(root, epoch, pins, previous_roster, activation, predecessor):
    if (not _v296_pins(pins) or type(epoch) is not int or not 1 <= epoch <= 1025
            or type(activation) is not int or not 1 <= activation <= 4096
            or any(type(d) is not bytes or len(d) != 32 for d in
                   (root, previous_roster, predecessor))):
        raise ValueError("invalid publication roster")
    return hashlib.sha256(b"PALACO-PP:PUBLICATION-ROSTER:v299\x00" + root +
        epoch.to_bytes(4, "big") + b"".join(pins) + previous_roster +
        activation.to_bytes(8, "big") + predecessor).digest()


def v299_succession_message(root, epoch, old_roster, new_roster):
    if (type(epoch) is not int or not 2 <= epoch <= 1025
            or any(type(d) is not bytes or len(d) != 32 for d in
                   (root, old_roster, new_roster))):
        raise ValueError("invalid publication succession")
    return (b"PALACO-PP:PUBLICATION-ROSTER-SUCCESSION:v299\x00" + root +
            epoch.to_bytes(4, "big") + old_roster + new_roster)


def v299_publication_message(root, epoch, roster, sequence, consumption, predecessor):
    if (type(epoch) is not int or not 2 <= epoch <= 1025
            or type(sequence) is not int or not 1 <= sequence <= 4096
            or any(type(d) is not bytes or len(d) != 32 for d in
                   (root, roster, consumption, predecessor))):
        raise ValueError("invalid successor publication")
    return (b"PALACO-PP:SUCCESSOR-PUBLICATION:v299\x00" + root +
            epoch.to_bytes(4, "big") + roster + sequence.to_bytes(8, "big") +
            consumption + predecessor)


def v299_publication_digest(message, keys, signatures):
    return hashlib.sha256(b"PALACO-PP:SUCCESSOR-PUBLICATION-RECEIPT:v299\x00" +
                          v296_publication_digest(message, keys, signatures)).digest()


def _v299_verify_pair(message, pins, keys, signatures):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if (not _v296_pins(pins) or type(keys) is not tuple or len(keys) != 2
                or type(signatures) is not tuple or len(signatures) != 2
                or any(type(k) is not bytes or len(k) != 32 for k in keys)
                or any(type(s) is not bytes or len(s) != 64 for s in signatures)
                or tuple(hashlib.sha256(k).digest() for k in keys) != pins):
            return False
        for key, signature in zip(keys, signatures):
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        return True
    except Exception:
        return False


def _v299_verify_succession(context, challenge_origin, origin, initial_pins, base_head,
        consumptions, *, initial_roster_digest, transitions, suffix,
        minimum_epoch, minimum_roster_digest, final_epoch, final_roster_digest,
        expected_final_head, forbidden_pins):
    """Verify full replacement rotations; retired keys cannot return in this chain.

    External minimum and final anchors are mandatory. This does not install a
    roster, persist a successor receipt or authorize any writer.
    """
    try:
        if (not _v286_anchor(base_head) or not _v286_anchor(expected_final_head)
                or not _v296_pins(initial_pins)
                or type(transitions) is not tuple or not 1 <= len(transitions) <= 1024
                or type(suffix) is not tuple or not 1 <= len(suffix) <= 4096
                or type(consumptions) is not tuple or len(consumptions) != len(suffix)
                or base_head[0] + len(suffix) != expected_final_head[0]
                or type(minimum_epoch) is not int or type(final_epoch) is not int
                or not 1 <= minimum_epoch <= final_epoch == len(transitions)+1
                or any(type(d) is not bytes or len(d) != 32 for d in
                       (initial_roster_digest, minimum_roster_digest, final_roster_digest))
                or type(forbidden_pins) is not tuple or len(forbidden_pins) > 16384
                or any(type(p) is not bytes or len(p) != 32 for p in forbidden_pins)):
            return None
        forbidden = set(forbidden_pins)
        if set(initial_pins).intersection(forbidden):
            return None
        root = v299_succession_root(context, challenge_origin, origin, initial_pins, base_head)
        roster = v299_roster_digest(root, 1, initial_pins, bytes(32),
                                   base_head[0]+1, base_head[1])
        if roster != initial_roster_digest:
            return None
        used = set(initial_pins)
        pins = initial_pins
        history = [roster]
        head = base_head
        index = 0
        for row, consumed in zip(suffix, consumptions):
            if type(row) is not tuple or len(row) != 8:
                return None
            seq, consumption, predecessor, digest, k1, k2, s1, s2 = row
            if (not _v286_anchor((seq, digest)) or seq != head[0]+1
                    or consumed != (seq, consumption) or predecessor != head[1]):
                return None
            if index < len(transitions):
                t = transitions[index]
                if type(t) is not tuple or len(t) != 7:
                    return None
                successor, activation, prior, old_keys, old_sigs, new_keys, new_sigs = t
                if type(activation) is not int or activation < seq:
                    return None
                if activation == seq:
                    if (not _v296_pins(successor) or prior != head[1]
                            or set(successor).intersection(used | forbidden)):
                        return None
                    epoch = index+2
                    new_roster = v299_roster_digest(root, epoch, successor, roster,
                                                     activation, prior)
                    message = v299_succession_message(root, epoch, roster, new_roster)
                    if (not _v299_verify_pair(message, pins, old_keys, old_sigs)
                            or not _v299_verify_pair(message, successor, new_keys, new_sigs)):
                        return None
                    used.update(successor)
                    pins, roster = successor, new_roster
                    history.append(roster)
                    index += 1
            if index == 0:
                return None
            message = v299_publication_message(root, index+1, roster, seq,
                                                consumption, predecessor)
            keys, signatures = (k1, k2), (s1, s2)
            if (not _v299_verify_pair(message, pins, keys, signatures)
                    or v299_publication_digest(message, keys, signatures) != digest):
                return None
            head = (seq, digest)
        if (index != len(transitions) or head != expected_final_head
                or history[minimum_epoch-1] != minimum_roster_digest
                or roster != final_roster_digest):
            return None
        return head
    except Exception:
        return None


def audit_v299_publication_succession(recovery, journal, ledger, **anchors):
    """Read-only reconciliation of signed successor receipts, not an authorization."""
    try:
        result = _v289_run(recovery, journal, ledger,
                           operation="publication_succession_audit", **anchors)
        return result if _v286_anchor(result) else None
    except Exception:
        return None



# v300: immutable installation of a complete verified successor snapshot.
# This seals the legacy prefix; it does not install a new publication writer.
_V300_SQL = (
    "CREATE TABLE publication_succession_registry (singleton INTEGER PRIMARY KEY CHECK(singleton=1), digest BLOB NOT NULL, evidence BLOB NOT NULL)",
    "CREATE TRIGGER publication_succession_registry_no_replace BEFORE INSERT ON publication_succession_registry WHEN EXISTS (SELECT 1 FROM publication_succession_registry) BEGIN SELECT RAISE(ABORT, 'immutable succession registry'); END",
    "CREATE TRIGGER v300_freeze_legacy_publication BEFORE INSERT ON challenge_publication_history BEGIN SELECT RAISE(ABORT, 'successor registry sealed'); END",
) + tuple(
    "CREATE TRIGGER publication_succession_registry_" + op.lower() +
    " BEFORE " + op + " ON publication_succession_registry BEGIN SELECT RAISE(ABORT, 'immutable succession registry'); END"
    for op in ("UPDATE", "DELETE")
)
_V300_TRANSITION_SIZE = 488
_V300_RECEIPT_SIZE = 296
_V300_MAX_EVIDENCE = 8 + 1024 * _V300_TRANSITION_SIZE + 4096 * _V300_RECEIPT_SIZE
_V300_ANCHOR_FIELDS = ("initial_roster_digest", "minimum_epoch", "minimum_roster_digest",
                       "final_epoch", "final_roster_digest", "expected_final_head")


def _v300_encode_evidence(transitions, suffix):
    if (type(transitions) is not tuple or not 1 <= len(transitions) <= 1024
            or type(suffix) is not tuple or not 1 <= len(suffix) <= 4096):
        raise ValueError("invalid succession evidence count")
    parts = [len(transitions).to_bytes(4, "big"), len(suffix).to_bytes(4, "big")]
    for pins, seq, predecessor, old_keys, old_sigs, new_keys, new_sigs in transitions:
        record = (b"".join(pins) + seq.to_bytes(8, "big") + predecessor +
                  b"".join(old_keys + old_sigs + new_keys + new_sigs))
        if len(record) != _V300_TRANSITION_SIZE:
            raise ValueError("invalid succession transition size")
        parts.append(record)
    for seq, *fields in suffix:
        record = seq.to_bytes(8, "big") + b"".join(fields)
        if len(record) != _V300_RECEIPT_SIZE:
            raise ValueError("invalid succession receipt size")
        parts.append(record)
    return b"".join(parts)


def _v300_decode_evidence(payload):
    if type(payload) is not bytes or not 8 <= len(payload) <= _V300_MAX_EVIDENCE:
        raise ValueError("invalid succession evidence")
    nt, nr = int.from_bytes(payload[:4], "big"), int.from_bytes(payload[4:8], "big")
    if (not 1 <= nt <= 1024 or not 1 <= nr <= 4096
            or len(payload) != 8 + nt * _V300_TRANSITION_SIZE + nr * _V300_RECEIPT_SIZE):
        raise ValueError("invalid succession evidence length")
    offset = 8
    transitions, suffix = [], []
    for _ in range(nt):
        r = payload[offset:offset+_V300_TRANSITION_SIZE]
        offset += _V300_TRANSITION_SIZE
        transitions.append(((r[:32], r[32:64]), int.from_bytes(r[64:72], "big"),
            r[72:104], (r[104:136], r[136:168]), (r[168:232], r[232:296]),
            (r[296:328], r[328:360]), (r[360:424], r[424:488])))
    for _ in range(nr):
        r = payload[offset:offset+_V300_RECEIPT_SIZE]
        offset += _V300_RECEIPT_SIZE
        suffix.append((int.from_bytes(r[:8], "big"), r[8:40], r[40:72], r[72:104],
                       r[104:136], r[136:168], r[168:232], r[232:296]))
    return tuple(transitions), tuple(suffix)


def v300_succession_digest(root, evidence):
    if (type(root) is not bytes or len(root) != 32 or type(evidence) is not bytes
            or not 8 <= len(evidence) <= _V300_MAX_EVIDENCE):
        raise ValueError("invalid succession registry digest")
    return hashlib.sha256(b"PALACO-PP:DURABLE-PUBLICATION-SUCCESSION:v300\x00" +
        root + len(evidence).to_bytes(4, "big") + evidence).digest()


def _v300_registry_locked(cdb, pdb, context, challenge_origin, origin, pins,
        base_head, proof, expected_digest, *, seal, forbidden_pins):
    if (not _v286_anchor(base_head) or type(proof) is not dict
            or type(expected_digest) is not bytes or len(expected_digest) != 32
            or _v296_publication_locked(cdb, pdb, context, challenge_origin, origin, pins,
                base_head, None, append=False, succession=not seal) != base_head):
        return None
    proof = dict(proof)
    fields = set(_V300_ANCHOR_FIELDS)
    if set(proof) != (fields | {"transitions", "suffix"} if seal else fields):
        return None
    root = v299_succession_root(context, challenge_origin, origin, pins, base_head)
    if not seal:
        rows = pdb.execute("SELECT singleton,digest,evidence FROM main.publication_succession_registry "
                           "LIMIT 2").fetchall()
        if len(rows) != 1 or rows[0][:2] != (1, expected_digest):
            return None
        evidence = rows[0][2]
        if v300_succession_digest(root, evidence) != expected_digest:
            return None
        proof["transitions"], proof["suffix"] = _v300_decode_evidence(evidence)
    consumptions = tuple(cdb.execute("SELECT sequence,digest FROM main.runtime_challenge_history "
        "WHERE sequence>? ORDER BY sequence LIMIT 4097", (base_head[0],)))
    head = _v299_verify_succession(context, challenge_origin, origin, pins, base_head,
        consumptions, forbidden_pins=forbidden_pins, **proof)
    if head is None:
        return None
    if not seal:
        return head
    evidence = _v300_encode_evidence(proof["transitions"], proof["suffix"])
    if v300_succession_digest(root, evidence) != expected_digest:
        return None
    for sql in _V300_SQL:
        pdb.execute(sql)
    pdb.execute("INSERT INTO main.publication_succession_registry VALUES (1,?,?)",
                (expected_digest, evidence))
    anchors = {name: proof[name] for name in _V300_ANCHOR_FIELDS}
    if _v300_registry_locked(cdb, pdb, context, challenge_origin, origin, pins, base_head,
            anchors, expected_digest, seal=False, forbidden_pins=forbidden_pins) != head:
        return None
    return head


def seal_v300_succession_registry(recovery, journal, ledger, **anchors):
    """Atomically retain a verified successor snapshot, not writer authorization."""
    try:
        result = _v289_run(recovery, journal, ledger, operation="succession_registry_seal", **anchors)
        return result if _v286_anchor(result) else None
    except Exception:
        return None


def audit_v300_succession_registry(recovery, journal, ledger, **anchors):
    """Replay stored evidence using independent digest and roster/head anchors."""
    try:
        result = _v289_run(recovery, journal, ledger, operation="succession_registry_audit", **anchors)
        return result if _v286_anchor(result) else None
    except Exception:
        return None



# v301: independent, read-only attestation of an installed v300 snapshot.
# External pins and expected receipt digest must be supplied by trusted
# custody; this does not contact witnesses or prove online freshness.
def v301_retirement_digest(retired, active):
    if (type(retired) is not tuple or not 2 <= len(retired) <= 2048
            or len(retired) % 2 or not _v296_pins(active)
            or any(type(p) is not bytes or len(p) != 32 for p in retired)
            or tuple(sorted(set(retired))) != retired
            or set(retired).intersection(active)):
        raise ValueError("invalid retirement history")
    return hashlib.sha256(b"PALACO-PP:PUBLICATION-RETIRED-KEYS:v301\x00" +
        len(retired).to_bytes(4, "big") + b"".join(retired) + b"".join(active)).digest()


def v301_succession_checkpoint_message(root, registry_digest, challenge_head,
        successor_head, epoch, roster_digest, retired, active, pins):
    retirement = v301_retirement_digest(retired, active)
    if (not _v286_anchor(challenge_head) or not _v286_anchor(successor_head)
            or challenge_head[0] != successor_head[0] or successor_head[0] < 1
            or type(epoch) is not int or not 2 <= epoch <= 1025
            or len(retired) != 2 * (epoch-1) or not _v296_pins(pins)
            or any(type(d) is not bytes or len(d) != 32
                   for d in (root, registry_digest, roster_digest))):
        raise ValueError("invalid succession checkpoint")
    return (b"PALACO-PP:INDEPENDENT-SUCCESSION-CHECKPOINT:v301\x00" +
        root + registry_digest + challenge_head[0].to_bytes(8, "big") +
        challenge_head[1] + successor_head[1] + epoch.to_bytes(4, "big") +
        roster_digest + retirement + b"".join(pins))


def v301_succession_checkpoint_digest(message, keys, signatures):
    return hashlib.sha256(b"PALACO-PP:SUCCESSION-CHECKPOINT-RECEIPT:v301\x00" +
        v296_publication_digest(message, keys, signatures)).digest()


def verify_v301_succession_checkpoint(root, registry_digest, challenge_head,
        successor_head, epoch, roster_digest, retired, active, *,
        pins, keys, signatures, expected_digest, forbidden_pins):
    try:
        if (not _v296_pins(pins) or type(expected_digest) is not bytes
                or len(expected_digest) != 32 or type(forbidden_pins) is not tuple
                or any(type(p) is not bytes or len(p) != 32 for p in forbidden_pins)
                or set(pins).intersection(set(forbidden_pins) | set(retired) | set(active))):
            return False
        message = v301_succession_checkpoint_message(root, registry_digest,
            challenge_head, successor_head, epoch, roster_digest, retired, active, pins)
        return (_v299_verify_pair(message, pins, keys, signatures)
                and v301_succession_checkpoint_digest(message, keys, signatures) == expected_digest)
    except Exception:
        return False


def audit_v301_succession_checkpoint(recovery, journal, ledger, **anchors):
    """Audit the stored registry and independent checkpoint under five reservations.

    Missing or stale independently supplied anchors fail closed against the
    supplied snapshot. No receipt is release authority.
    """
    try:
        result = _v289_run(recovery, journal, ledger,
                           operation="succession_checkpoint_audit", **anchors)
        return result if _v286_anchor(result) else None
    except Exception:
        return None



# v302: independently signed custody chain for a fixed, verified v300/v301
# snapshot. This is a local receipt journal, not an external publication service.
_V302_SQL = (
    "CREATE TABLE succession_checkpoint_root (singleton INTEGER PRIMARY KEY CHECK(singleton=1), root BLOB NOT NULL, registry BLOB NOT NULL, checkpoint BLOB NOT NULL, origin BLOB NOT NULL, pins BLOB NOT NULL)",
    "CREATE TABLE succession_checkpoint_history (sequence INTEGER PRIMARY KEY, predecessor BLOB NOT NULL, observation BLOB NOT NULL UNIQUE, digest BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, sig1 BLOB NOT NULL, sig2 BLOB NOT NULL)",
    "CREATE TRIGGER succession_checkpoint_root_no_replace BEFORE INSERT ON succession_checkpoint_root WHEN EXISTS (SELECT 1 FROM succession_checkpoint_root) BEGIN SELECT RAISE(ABORT, 'immutable checkpoint root'); END",
    "CREATE TRIGGER succession_checkpoint_history_no_replace BEFORE INSERT ON succession_checkpoint_history WHEN EXISTS (SELECT 1 FROM succession_checkpoint_history WHERE sequence=NEW.sequence OR observation=NEW.observation) BEGIN SELECT RAISE(ABORT, 'immutable checkpoint receipt'); END",
) + tuple(
    "CREATE TRIGGER " + table + "_" + op.lower() + " BEFORE " + op +
    " ON " + table + " BEGIN SELECT RAISE(ABORT, 'immutable checkpoint history'); END"
    for table in ("succession_checkpoint_root", "succession_checkpoint_history")
    for op in ("UPDATE", "DELETE")
)


def _v302_catalog(db):
    expected = [("table" if sql.startswith("CREATE TABLE") else "trigger",
                 sql.split()[2], sql) for sql in _V302_SQL]
    expected.append(("index", "sqlite_autoindex_succession_checkpoint_history_1", None))
    return sorted(expected) == sorted(db.execute(
        "SELECT type,name,sql FROM main.sqlite_schema ORDER BY name LIMIT 32").fetchall())


def v302_checkpoint_genesis(root, registry, checkpoint, origin, pins):
    if (not _v296_pins(pins) or any(type(d) is not bytes or len(d) != 32
                                    for d in (root, registry, checkpoint, origin))):
        raise ValueError("invalid checkpoint genesis")
    return hashlib.sha256(b"PALACO-PP:SUCCESSION-CHECKPOINT-LEDGER:v302\x00" +
        root + registry + checkpoint + origin + b"".join(pins)).digest()


def v302_checkpoint_message(genesis, sequence, predecessor, observation):
    if (type(sequence) is not int or not 1 <= sequence <= 4096
            or any(type(d) is not bytes or len(d) != 32
                   for d in (genesis, predecessor, observation))
            or observation == bytes(32)):
        raise ValueError("invalid checkpoint custody message")
    return (b"PALACO-PP:SUCCESSION-CHECKPOINT-CUSTODY:v302\x00" +
            genesis + sequence.to_bytes(8, "big") + predecessor + observation)


def v302_checkpoint_digest(message, keys, signatures):
    return hashlib.sha256(b"PALACO-PP:SUCCESSION-CHECKPOINT-CUSTODY-RECEIPT:v302\x00" +
        v296_publication_digest(message, keys, signatures)).digest()


def initialize_v302_checkpoint_ledger(checkpoint_ledger, *, root, registry, checkpoint, origin, pins):
    try:
        if type(checkpoint_ledger) is not str or not checkpoint_ledger or checkpoint_ledger == ":memory:":
            return False
        v302_checkpoint_genesis(root, registry, checkpoint, origin, pins)
        with contextlib.closing(sqlite3.connect(
                Path(checkpoint_ledger).resolve().as_uri() + "?mode=rwc", uri=True,
                timeout=5, isolation_level=None)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT name FROM main.sqlite_schema LIMIT 1").fetchone() is not None:
                return False
            for sql in _V302_SQL:
                db.execute(sql)
            db.execute("INSERT INTO main.succession_checkpoint_root VALUES (1,?,?,?,?,?)",
                       (root, registry, checkpoint, origin, b"".join(pins)))
            if not _v302_catalog(db):
                return False
            db.commit()
            return True
    except Exception:
        return False


def _v302_checkpoint_locked(db, root, registry, checkpoint, origin, pins,
                           minimum, expected, receipt, *, append):
    if (not db.in_transaction or not _v286_anchor(minimum) or not _v286_anchor(expected)
            or not 0 <= minimum[0] <= expected[0] <= 4096
            or not _v302_catalog(db)
            or db.execute("SELECT * FROM main.succession_checkpoint_root LIMIT 2").fetchall()
               != [(1, root, registry, checkpoint, origin, b"".join(pins))]):
        return None
    genesis = v302_checkpoint_genesis(root, registry, checkpoint, origin, pins)
    head = (0, genesis)
    history = [genesis]
    seen = set()
    for seq, previous, observation, digest, k1, k2, s1, s2 in db.execute(
            "SELECT * FROM main.succession_checkpoint_history ORDER BY sequence LIMIT 4097"):
        if (seq != head[0]+1 or previous != head[1] or observation in seen):
            return None
        message = v302_checkpoint_message(genesis, seq, previous, observation)
        keys, signatures = (k1, k2), (s1, s2)
        if (not _v299_verify_pair(message, pins, keys, signatures)
                or v302_checkpoint_digest(message, keys, signatures) != digest):
            return None
        seen.add(observation)
        head = (seq, digest)
        history.append(digest)
    if head != expected or history[minimum[0]] != minimum[1]:
        return None
    if not append:
        return head if receipt is None else None
    if head[0] >= 4096 or type(receipt) is not tuple or len(receipt) != 4:
        return None
    observation, keys, signatures, digest = receipt
    if observation in seen:
        return None
    seq = head[0]+1
    message = v302_checkpoint_message(genesis, seq, head[1], observation)
    if (not _v299_verify_pair(message, pins, keys, signatures)
            or v302_checkpoint_digest(message, keys, signatures) != digest):
        return None
    db.execute("INSERT INTO main.succession_checkpoint_history VALUES (?,?,?,?,?,?,?,?)",
               (seq, head[1], observation, digest, *keys, *signatures))
    next_head = (seq, digest)
    if _v302_checkpoint_locked(db, root, registry, checkpoint, origin, pins,
                               minimum, next_head, None, append=False) != next_head:
        return None
    return next_head


def append_v302_checkpoint_ledger(recovery, journal, ledger, **anchors):
    """Retain a signed observation of an already verified fixed snapshot."""
    try:
        result = _v289_run(recovery, journal, ledger, operation="checkpoint_ledger_append", **anchors)
        return result if _v286_anchor(result) else None
    except Exception:
        return None


def audit_v302_checkpoint_ledger(recovery, journal, ledger, **anchors):
    """Audit the custody chain against independently retained exact anchors."""
    try:
        result = _v289_run(recovery, journal, ledger, operation="checkpoint_ledger_audit", **anchors)
        return result if _v286_anchor(result) else None
    except Exception:
        return None


def _v308_recover_locked(db, genesis, pins, predecessor, receipt, actual, *, historical=False):
    """Classify only an independently anchored, fully audited exact snapshot."""
    try:
        if (not db.in_transaction or not _v286_anchor(predecessor)
                or predecessor[0] >= 4096 or not _v286_anchor(actual)
                or type(receipt) is not tuple or len(receipt) != 4):
            return None
        observation, keys, signatures, digest = receipt
        seq = predecessor[0]+1
        message = v302_checkpoint_message(genesis, seq, predecessor[1], observation)
        if (not _v299_verify_pair(message, pins, keys, signatures)
                or v302_checkpoint_digest(message, keys, signatures) != digest):
            return None
        target = (seq,digest)
        if actual == target or (historical is True and actual[0] > target[0]):
            row = db.execute("SELECT * FROM main.succession_checkpoint_history "
                             "WHERE sequence=?", (seq,)).fetchone()
            if row != (seq,predecessor[1],observation,digest,*keys,*signatures):
                return None
            return ("HISTORICAL_COMMITTED_OBSERVATION" if actual != target
                    else "COMMITTED_OBSERVATION",target)
        if actual == predecessor:
            if db.execute("SELECT 1 FROM main.succession_checkpoint_history "
                          "WHERE observation=? LIMIT 1",(observation,)).fetchone():
                return None
            return ("PENDING_OBSERVATION",predecessor)
        return None
    except Exception:
        return None


def recover_v308_checkpoint_receipt(recovery, journal, ledger, **anchors):
    """Read-only recovery under all eight reservations; never retry a write.

    External exact current head, historical minimum and latest publication
    head are mandatory. Only the exact predecessor or successor is supported.
    """
    try:
        if (anchors.get("checkpoint_recovery_v308") is None
                or anchors.get("checkpoint_historical_v309", False) is not False):
            return None
        result = _v289_run(recovery, journal, ledger,
                           operation="checkpoint_ledger_audit", **anchors)
        if (type(result) is tuple and len(result) == 2
                and result[0] in ("COMMITTED_OBSERVATION","PENDING_OBSERVATION")
                and _v286_anchor(result[1])):
            return result
        return None
    except Exception:
        return None


def recover_v309_historical_receipt(recovery, journal, ledger, **anchors):
    """Read-only reconstruction against independently retained current heads.

    Historical intent and receipt must occur in the fully verified chains.
    A frozen current publication or conflict still denies the recovery.
    """
    try:
        if (anchors.get("checkpoint_recovery_v308") is None
                or "checkpoint_historical_v309" in anchors):
            return None
        result = _v289_run(recovery, journal, ledger,
            operation="checkpoint_ledger_audit", checkpoint_historical_v309=True, **anchors)
        if (type(result) is tuple and len(result) == 2
                and result[0] in ("COMMITTED_OBSERVATION","HISTORICAL_COMMITTED_OBSERVATION")
                and _v286_anchor(result[1])):
            return result
        return None
    except Exception:
        return None


def _v311_policy_value(module_name, name, node):
    """Reconstruct only literals and the exact supported v305 SQL expression.

    Never evaluate or execute an arbitrary expression from source. Unknown
    computed assignments fail closed until an explicit policy is added.
    """
    if module_name == "pp_v305_conflict_publication" and name == "_SQL":
        expression = ('tuple("CREATE TRIGGER " + table + "_" + op.lower() + " BEFORE " + op + '
                      '" ON " + table + " BEGIN SELECT RAISE(ABORT, \'immutable publication\'); END" '
                      'for table in ("publication_root", "publication_history") for op in ("UPDATE", "DELETE"))')
        if (type(node) is not ast.BinOp or type(node.op) is not ast.Add
                or ast.dump(node.right, include_attributes=False)
                != ast.dump(ast.parse(expression, mode="eval").body, include_attributes=False)):
            raise ValueError("unsupported publication SQL expression")
        prefix = ast.literal_eval(node.left)
        if (type(prefix) is not tuple or len(prefix) != 4
                or any(type(item) is not str for item in prefix)):
            raise ValueError("invalid publication SQL prefix")
        return prefix + tuple(
            "CREATE TRIGGER " + table + "_" + op.lower() + " BEFORE " + op +
            " ON " + table + " BEGIN SELECT RAISE(ABORT, 'immutable publication'); END"
            for table in ("publication_root", "publication_history")
            for op in ("UPDATE", "DELETE"))
    return ast.literal_eval(node)


def _v311_policy_equal(live, expected):
    """Compare exact immutable types recursively, rejecting custom equality."""
    if type(live) is not type(expected):
        return False
    if type(expected) is tuple:
        return (len(live) == len(expected)
                and all(_v311_policy_equal(a,b) for a,b in zip(live,expected)))
    if type(expected) not in (str, bytes, int, bool, type(None)):
        return False
    return live == expected


def _v312_capture_dependencies():
    """Capture selected active dependency objects without invoking them.

    The optional Ed25519 backend is required for checkpoint operations only.
    A process-local reference is not independently authenticated provenance.
    SQLite connect is deliberately last: continuity is checked per operation
    so existing synthetic connection instrumentation remains possible.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        key = ed25519.Ed25519PublicKey
        return (hashlib, hashlib.sha256, hmac, hmac.compare_digest,
                ast, ast.parse, ast.literal_eval, ast.dump,
                contextlib, contextlib.closing, contextlib.ExitStack,
                Path, Path.resolve, Path.open, Path.samefile, Path.is_symlink,
                Path.is_file, types, types.FunctionType,
                ed25519, key, vars(key)["from_public_bytes"], vars(key)["verify"],
                sqlite3, sqlite3.connect)
    except Exception:
        return None


# Local startup observation only. A compromised process can replace this
# baseline too; independently authenticated runtime provenance is still open.
_V312_STARTUP_CAPTURE = _v312_capture_dependencies()
_V312_STARTUP_REFERENCES = (_V312_STARTUP_CAPTURE[:-1]
                            if type(_V312_STARTUP_CAPTURE) is tuple else None)
_V313_STARTUP_REFERENCE_SEAL = _V312_STARTUP_REFERENCES


def _v312_begin_dependencies():
    try:
        current = _v312_capture_dependencies()
        baseline = _V312_STARTUP_REFERENCES
        if baseline is not _V313_STARTUP_REFERENCE_SEAL:
            return None
        if (type(current) is not tuple or type(baseline) is not tuple
                or len(current) != 25 or len(baseline) != 24
                or any(a is not b for a,b in zip(current[:-1],baseline))):
            return None
        return current
    except Exception:
        return None


def _v312_dependencies_match(snapshot):
    try:
        current = _v312_begin_dependencies()
        return (type(snapshot) is tuple and type(current) is tuple
                and len(snapshot) == len(current) == 25
                and all(a is b for a,b in zip(snapshot,current)))
    except Exception:
        return False


def v313_runtime_profile():
    """Bounded file observation, not an attestation of native execution.

    The external witness must independently establish the expected profile.
    This includes selected Python module files, not all transitive libraries
    or native cryptography backend objects.
    """
    try:
        import pathlib
        from cryptography.hazmat.primitives.asymmetric import ed25519
        modules = (hashlib,hmac,ast,contextlib,pathlib,types,sqlite3,ed25519)
        identity = (sys.implementation.name + "\x00" + sys.version + "\x00" +
                    sys.platform).encode("utf-8")
        if not 1 <= len(identity) <= 4096:
            return None
        digest = hashlib.sha256(b"PALACO-PP:RUNTIME-PROFILE:v313\x00" +
                                len(identity).to_bytes(4,"big") + identity)
        seen = set()
        for module in modules:
            if (type(module) is not types.ModuleType
                    or sys.modules.get(module.__name__) is not module):
                return None
            path = Path(module.__file__).resolve(strict=True)
            if path in seen or not path.is_file():
                return None
            seen.add(path)
            name = module.__name__.encode("ascii")
            if not 1 <= len(name) <= 128:
                return None
            with path.open("rb") as stream:
                source = stream.read(2097153)
            if not 1 <= len(source) <= 2097152:
                return None
            digest.update(len(name).to_bytes(2,"big") + name +
                          len(source).to_bytes(4,"big") + hashlib.sha256(source).digest())
        return digest.digest()
    except Exception:
        return None


def v313_baseline_message(genesis, manifest, runtime_receipt, profile, pins):
    """Bind the baseline witness to the exact earlier attestation and scope."""
    if (not _v296_pins(pins) or any(type(d) is not bytes or len(d)!=32
            for d in (genesis,manifest,runtime_receipt,profile))):
        raise ValueError("invalid runtime baseline")
    return (b"PALACO-PP:RUNTIME-BASELINE:v313\x00" + genesis + manifest +
            runtime_receipt + profile + b"".join(pins))


def verify_v313_baseline(genesis, manifest, runtime_receipt, *, profile, pins,
                          keys, signatures, expected_digest, forbidden_pins):
    """Verify a separately provisioned two-witness profile; never authorize.

    Pins and expected receipt digest must be independently retained.
    No freshness service, backend attestation or external custody is installed.
    """
    try:
        statement = v313_baseline_message(genesis,manifest,runtime_receipt,profile,pins)
        if (type(forbidden_pins) is not tuple
                or any(type(p) is not bytes or len(p)!=32 for p in forbidden_pins)
                or set(pins).intersection(forbidden_pins)
                or type(expected_digest) is not bytes or len(expected_digest)!=32
                or not _v299_verify_pair(statement,pins,keys,signatures)):
            return False
        digest = hashlib.sha256(b"PALACO-PP:RUNTIME-BASELINE-RECEIPT:v313\x00" +
                               statement + b"".join(keys+signatures)).digest()
        return (hmac.compare_digest(digest,expected_digest)
                and v313_runtime_profile() == profile
                and _V312_STARTUP_REFERENCES is _V313_STARTUP_REFERENCE_SEAL)
    except Exception:
        return False


def verify_v310_checkpoint_modules(expected_manifest):
    """Check a separately provisioned manifest, live code and import identities.

    This is a bounded in-process observation, not a sandbox or proof against
    arbitrary concurrent process mutation. Standard library internals remain
    outside this candidate's assurance boundary; v311 reconstructs supported policy globals.
    """
    try:
        import importlib
        if type(expected_manifest) is not bytes or len(expected_manifest) != 32:
            return False
        names = (
            "pp_v303_checkpoint_conflict",
            "pp_v304_checkpoint_fence",
            "pp_v305_conflict_publication",
            "pp_v306_publication_reconciliation",
            "pp_v307_checkpoint_intent",
        )
        directory = Path(__file__).resolve(strict=True).parent
        digest = hashlib.sha256(b"PALACO-PP:CHECKPOINT-MODULES:v310\x00")
        sources = []
        for name in names:
            path = directory / (name + ".py")
            if path.is_symlink() or path.resolve(strict=True) != path:
                return False
            with path.open("rb") as stream:
                source = stream.read(262145)
            if not 1 <= len(source) <= 262144:
                return False
            digest.update(name.encode("ascii") + b"\x00" + hashlib.sha256(source).digest())
            sources.append((name,path,source))
        if not hmac.compare_digest(digest.digest(),expected_manifest):
            return False
        # Import only after checking all source bytes against the trusted digest.
        modules = {name: importlib.import_module(name) for name in names}
        for name,path,source in sources:
            module = modules[name]
            if (type(module) is not types.ModuleType or sys.modules.get(name) is not module
                    or module.__name__ != name
                    or Path(module.__file__).resolve(strict=True) != path):
                return False
            namespace = vars(module)
            compiled = compile(source,str(path),"exec",dont_inherit=True,optimize=sys.flags.optimize)
            syntax = ast.parse(source,filename=str(path))
            for node in syntax.body:
                if type(node) is ast.FunctionDef:
                    fn = namespace.get(node.name)
                    codes = [c for c in compiled.co_consts
                             if type(c) is types.CodeType and c.co_name == node.name]
                    if (len(codes) != 1 or type(fn) is not types.FunctionType
                            or fn.__globals__ is not namespace or fn.__closure__ is not None
                            or Path(fn.__code__.co_filename).resolve() != path
                            or fn.__code__ != codes[0]):
                        return False
                    args = node.args
                    defaults = tuple(ast.literal_eval(d) for d in args.defaults) or None
                    kwdefaults = {a.arg:ast.literal_eval(d) for a,d in
                        zip(args.kwonlyargs,args.kw_defaults) if d is not None} or None
                    if fn.__defaults__ != defaults or fn.__kwdefaults__ != kwdefaults:
                        return False
                elif type(node) is ast.Import:
                    for alias in node.names:
                        if "." in alias.name:
                            return False
                        target = sys.modules.get(alias.name)
                        if (type(target) is not types.ModuleType
                                or namespace.get(alias.asname or alias.name) is not target):
                            return False
                elif type(node) is ast.ImportFrom:
                    target = sys.modules.get(node.module)
                    if node.level or type(target) is not types.ModuleType:
                        return False
                    for alias in node.names:
                        if (alias.name == "*" or alias.name not in vars(target)
                                or namespace.get(alias.asname or alias.name)
                                   is not vars(target)[alias.name]):
                            return False
                elif type(node) is ast.Assign and len(node.targets) == 1 and type(node.targets[0]) is ast.Name:
                    target_name = node.targets[0].id
                    value = _v311_policy_value(name,target_name,node.value)
                    if target_name not in namespace or not _v311_policy_equal(
                            namespace[target_name],value):
                        return False
                elif isinstance(node,(ast.Assign,ast.AnnAssign,ast.AugAssign)):
                    return False
            # Recheck source after inspecting the active objects.
            with path.open("rb") as stream:
                if stream.read(262145) != source:
                    return False
        return True
    except Exception:
        return False


# v261: install signed replacement guards and preserve the original signed catalog.
def _v261_storage_schema_manifest(connection):
    rows = connection.execute(
        "SELECT type,name,tbl_name,sql FROM main.sqlite_schema "
        "ORDER BY type,name,tbl_name LIMIT 53").fetchall()
    if not 1 <= len(rows) <= 52:
        raise ValueError("schema object count outside policy")
    for kind, name, table, sql in rows:
        if (kind not in ("table", "index", "trigger")
                or type(name) is not str or type(table) is not str
                or not 1 <= len(name) <= 128 or not 1 <= len(table) <= 128
                or (sql is not None and (type(sql) is not str or len(sql) > 8192))):
            raise ValueError("schema object outside policy")
    manifest = json.dumps(
        {"schema": "palaco-pp-storage-catalog-v1", "objects": rows},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False).encode("ascii")
    if len(manifest) > 65536:
        raise ValueError("schema manifest exceeds limit")
    return manifest

_V261_PROTECTION_SQL = (
    "CREATE TABLE pp_protection_receipt_v261 (singleton INTEGER PRIMARY KEY CHECK(singleton=1), statement BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, signature1 BLOB NOT NULL, signature2 BLOB NOT NULL)",
    "CREATE TRIGGER pp_protection_v261_no_update BEFORE UPDATE ON pp_protection_receipt_v261 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END",
    "CREATE TRIGGER pp_protection_v261_no_delete BEFORE DELETE ON pp_protection_receipt_v261 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END",
    "CREATE TRIGGER pp_protection_v261_no_replace BEFORE INSERT ON pp_protection_receipt_v261 WHEN EXISTS (SELECT 1 FROM pp_protection_receipt_v261) BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END",
)

def _v261_receipt_rows_locked(connection):
    from pp_v260_receipt_protection import RECEIPT_TABLES
    result = []
    for table in RECEIPT_TABLES:
        rows = connection.execute("SELECT * FROM main." + table + " LIMIT 2").fetchall()
        if len(rows) != 1:
            raise ValueError("receipt cardinality")
        result.append(rows[0])
    return tuple(result)

def _v261_receipt_row_digest(protocol, row):
    # Typed canonical representation includes every field, including integer and text columns.
    fields = []
    for field in row:
        if type(field) is bytes:
            fields.append(["bytes", field.hex()])
        elif type(field) is int:
            fields.append(["int", field])
        elif type(field) is str:
            fields.append(["str", field])
        elif field is None:
            fields.append(["null", None])
        else:
            raise ValueError("receipt field type")
    payload = json.dumps([protocol, fields], ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    return hashlib.sha256(b"PALACO-PP:PROTECTION-ROW:v1\x00" + payload).digest()

def install_v261_receipt_protection(
    database: str, initial_registry: bytes, initial_digest: bytes, *,
    initial_generation: int, final_generation: int, final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    expected_schema_digest: bytes, succession_schema_digest: bytes,
    fence_schema_digest: bytes, epoch_schema_digest: bytes,
    receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes,
    sixth_schema_digest: bytes, sixth_receipt_digest: bytes,
    seventh_generation: int, seventh_digest: bytes,
    protected_schema_digest: bytes, protection_keys: tuple, protection_signatures: tuple
) -> bool:
    """Install signed guards atomically; no authorization."""
    try:
        from pp_v260_receipt_protection import (
            REPLACEMENT_GUARD_SQL, succession_message, verify_signed_receipt_protection)
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA recursive_triggers=ON")
            connection.execute("BEGIN IMMEDIATE")

            def verified_history():
                if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                      initial_digest, initial_generation, final_generation,
                                      final_digest, governance_pins) is not True:
                    return False
                if _v228_receipt_locked(
                        connection, previous_schema_digest, receipt_schema_digest,
                        initial_digest=initial_digest, initial_generation=initial_generation,
                        expected_generation=final_generation, expected_registry_id=expected_registry_id,
                        governance_pins=governance_pins,
                        migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                    return False
                if _v232_epoch_receipt_locked(
                        connection, receipt_schema_digest, epoch_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins,
                        migration_generation=migration_generation, migration_digest=migration_digest,
                        epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                    return False
                if _v236_fence_receipt_locked(
                        connection, epoch_schema_digest, fence_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest) is not True:
                    return False
                if _v240_succession_receipt_locked(
                        connection, fence_schema_digest, succession_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest, succession_generation=succession_generation,
                        succession_digest=succession_digest) is not True:
                    return False
                if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= final_generation:
                    return False
                if type(sixth_generation) is not int or not fifth_generation <= sixth_generation <= final_generation:
                    return False
                fifth_args = dict(registry_id=expected_registry_id, fifth_generation=fifth_generation,
                    fifth_digest=fifth_digest, succession_schema_digest=succession_schema_digest,
                    fifth_schema_digest=fifth_schema_digest,
                    lineage=((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                             (fence_generation, fence_digest), (succession_generation, succession_digest)),
                    governance_pins=governance_pins)
                fifth_before = _v245_fifth_receipt_locked(connection, **fifth_args)
                if fifth_before is None:
                    return False
                if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                     initial_digest, fifth_generation, fifth_digest) is not True:
                    return False
                sixth_args = (expected_registry_id, sixth_generation, sixth_digest,
                              fifth_schema_digest, sixth_schema_digest,
                              fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),),
                              governance_pins)
                sixth_before = _v251_sixth_receipt_locked(connection, sixth_args, fifth_before,
                                                        fifth_receipt_digest)
                if sixth_before is None:
                    return False
                if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                     initial_digest, sixth_generation, sixth_digest) is not True:
                    return False
                if type(seventh_generation) is not int or not sixth_generation <= seventh_generation <= final_generation:
                    return False
                if _v256_sixth_row_digest(sixth_before) != sixth_receipt_digest:
                    return False
                if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                     initial_digest, seventh_generation, seventh_digest) is not True:
                    return False
                seventh_args = (expected_registry_id, seventh_generation, seventh_digest,
                                sixth_schema_digest, expected_schema_digest,
                                fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),
                                                       (sixth_generation, sixth_receipt_digest)),
                                governance_pins)
                if _v258_seventh_receipt_locked(connection, seventh_args) is None:
                    return False
                return _v261_receipt_rows_locked(connection)

            if _v258_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            before = verified_history()
            if before is False:
                return False
            protocols = (227, 232, 236, 240, 244, 250, 256)
            generations = (migration_generation, epoch_generation, fence_generation,
                           succession_generation, fifth_generation, sixth_generation, seventh_generation)
            lineage = tuple((g, _v261_receipt_row_digest(p, row))
                            for p, g, row in zip(protocols, generations, before))
            args = (expected_registry_id, final_generation, final_digest,
                    expected_schema_digest, protected_schema_digest, lineage, governance_pins)
            if verify_signed_receipt_protection(*args, protection_keys, protection_signatures) is not True:
                return False
            message = succession_message(*args)
            for sql in REPLACEMENT_GUARD_SQL + _V261_PROTECTION_SQL:
                connection.execute(sql)
            expected = (1, message, *protection_keys, *protection_signatures)
            connection.execute("INSERT INTO pp_protection_receipt_v261 VALUES (?,?,?,?,?,?)", expected)
            if verify_external_integrity_evidence(
                    _v261_storage_schema_manifest(connection), protected_schema_digest,
                    max_bytes=65536) is not True:
                return False
            if connection.execute("SELECT * FROM main.pp_protection_receipt_v261 LIMIT 2").fetchall() != [expected]:
                return False
            if verified_history() != before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False






def _v252_historical_anchor_locked(connection, registry_id, initial_generation,
                                   initial_digest, generation, digest):
    """Locate a historical anchor only after complete authenticated replay."""
    if type(generation) is not int or generation < initial_generation:
        return False
    if type(digest) is not bytes or len(digest) != 32:
        return False
    if generation == initial_generation:
        return digest == initial_digest
    return connection.execute(
        "SELECT successor_digest FROM pp_governance_journal_v219 "
        "WHERE registry_id=? AND generation=? LIMIT 2", (registry_id, generation)
    ).fetchall() == [(digest,)]


def verify_v252_sextuple_lineage_snapshot(
    database: str, initial_registry: bytes, initial_digest: bytes, *,
    initial_generation: int, final_generation: int, final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    expected_schema_digest: bytes, succession_schema_digest: bytes,
    fence_schema_digest: bytes, epoch_schema_digest: bytes,
    receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes
) -> bool:
    """Read-only authenticated snapshot; never grants authorization."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("BEGIN")
            if _v251_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, final_generation,
                                  final_digest, governance_pins) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=final_generation, expected_registry_id=expected_registry_id,
                    governance_pins=governance_pins,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=final_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=final_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=final_generation, registry_id=expected_registry_id,
                    governance_pins=governance_pins, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= final_generation:
                return False
            if type(sixth_generation) is not int or not fifth_generation <= sixth_generation <= final_generation:
                return False
            fifth_args = dict(registry_id=expected_registry_id, fifth_generation=fifth_generation,
                fifth_digest=fifth_digest, succession_schema_digest=succession_schema_digest,
                fifth_schema_digest=fifth_schema_digest,
                lineage=((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                         (fence_generation, fence_digest), (succession_generation, succession_digest)),
                governance_pins=governance_pins)
            fifth_before = _v245_fifth_receipt_locked(connection, **fifth_args)
            if fifth_before is None:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, fifth_generation, fifth_digest) is not True:
                return False
            sixth_args = (expected_registry_id, sixth_generation, sixth_digest,
                          fifth_schema_digest, expected_schema_digest,
                          fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),),
                          governance_pins)
            sixth_before = _v251_sixth_receipt_locked(connection, sixth_args, fifth_before,
                                                    fifth_receipt_digest)
            if sixth_before is None:
                return False
            if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                 initial_digest, sixth_generation, sixth_digest) is not True:
                return False
            return True
        finally:
            connection.close()
    except Exception:
        return False

# v256: distinct catalog for seven durable receipt layers.
def _v256_storage_schema_manifest(connection):
    rows = connection.execute(
        "SELECT type,name,tbl_name,sql FROM main.sqlite_schema "
        "ORDER BY type,name,tbl_name LIMIT 42").fetchall()
    if not 1 <= len(rows) <= 41:
        raise ValueError("schema object count outside policy")
    for kind, name, table, sql in rows:
        if (kind not in ("table", "index", "trigger")
                or type(name) is not str or type(table) is not str
                or not 1 <= len(name) <= 128 or not 1 <= len(table) <= 128
                or (sql is not None and (type(sql) is not str or len(sql) > 8192))):
            raise ValueError("schema object outside policy")
    manifest = json.dumps(
        {"schema": "palaco-pp-storage-catalog-v1", "objects": rows},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False).encode("ascii")
    if len(manifest) > 65536:
        raise ValueError("schema manifest exceeds limit")
    return manifest

_V256_RECEIPT_SQL = (
    "CREATE TABLE pp_seventh_receipt_v256 (singleton INTEGER PRIMARY KEY CHECK(singleton=1), statement BLOB NOT NULL, key1 BLOB NOT NULL, key2 BLOB NOT NULL, signature1 BLOB NOT NULL, signature2 BLOB NOT NULL)",
    "CREATE TRIGGER pp_seventh_v256_no_update BEFORE UPDATE ON pp_seventh_receipt_v256 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END",
    "CREATE TRIGGER pp_seventh_v256_no_delete BEFORE DELETE ON pp_seventh_receipt_v256 BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END",
)


# Candidate only: installation requires an authenticated schema transition.
_V257_SEVENTH_INSERT_GUARD_SQL = (
    "CREATE TRIGGER pp_seventh_v257_no_replace BEFORE INSERT ON pp_seventh_receipt_v256 "
    "WHEN EXISTS (SELECT 1 FROM pp_seventh_receipt_v256) "
    "BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END"
)


def _v256_sixth_row_digest(row):
    if type(row) is not tuple or len(row) != 6 or row[0] != 1:
        raise ValueError("sixth receipt row")
    encoded = b"PALACO-PP:SIXTH-RECEIPT-ROW:v1\x00"
    for field in row[1:]:
        if type(field) is not bytes:
            raise ValueError("sixth receipt field")
        encoded += len(field).to_bytes(4, "big") + field
    return hashlib.sha256(encoded).digest()


def migrate_v256_with_signed_seventh_lineage_receipt(
    database: str, initial_registry: bytes, initial_digest: bytes, *,
    initial_generation: int, final_generation: int, final_digest: bytes,
    expected_registry_id: str, governance_pins: tuple,
    sixth_schema_digest: bytes, succession_schema_digest: bytes,
    fence_schema_digest: bytes, epoch_schema_digest: bytes,
    receipt_schema_digest: bytes, previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes,
    sixth_receipt_digest: bytes, successor_schema_digest: bytes,
    seventh_keys: tuple, seventh_signatures: tuple
) -> bool:
    """Atomically rotate an existing six-receipt store; no authorization."""
    try:
        from pp_v255_signed_fence import succession_message, verify_signed_sextuple_lineage_fence
        lineage = ((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                   (fence_generation, fence_digest), (succession_generation, succession_digest),
                   (fifth_generation, fifth_receipt_digest), (sixth_generation, sixth_receipt_digest))
        args = (expected_registry_id, final_generation, final_digest,
                sixth_schema_digest, successor_schema_digest, lineage, governance_pins)
        if verify_signed_sextuple_lineage_fence(*args, seventh_keys, seventh_signatures) is not True:
            return False
        message = succession_message(*args)
        if type(database) is not str or not database or database == ":memory:":
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA recursive_triggers=ON")
            connection.execute("BEGIN IMMEDIATE")

            def verified_history():
                if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                      initial_digest, initial_generation, final_generation,
                                      final_digest, governance_pins) is not True:
                    return False
                if _v228_receipt_locked(
                        connection, previous_schema_digest, receipt_schema_digest,
                        initial_digest=initial_digest, initial_generation=initial_generation,
                        expected_generation=final_generation, expected_registry_id=expected_registry_id,
                        governance_pins=governance_pins,
                        migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                    return False
                if _v232_epoch_receipt_locked(
                        connection, receipt_schema_digest, epoch_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins,
                        migration_generation=migration_generation, migration_digest=migration_digest,
                        epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                    return False
                if _v236_fence_receipt_locked(
                        connection, epoch_schema_digest, fence_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest) is not True:
                    return False
                if _v240_succession_receipt_locked(
                        connection, fence_schema_digest, succession_schema_digest,
                        initial_generation=initial_generation, initial_digest=initial_digest,
                        final_generation=final_generation, registry_id=expected_registry_id,
                        governance_pins=governance_pins, migration_generation=migration_generation,
                        migration_digest=migration_digest, epoch_generation=epoch_generation,
                        epoch_digest=epoch_digest, fence_generation=fence_generation,
                        fence_digest=fence_digest, succession_generation=succession_generation,
                        succession_digest=succession_digest) is not True:
                    return False
                if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= final_generation:
                    return False
                if type(sixth_generation) is not int or not fifth_generation <= sixth_generation <= final_generation:
                    return False
                fifth_args = dict(registry_id=expected_registry_id, fifth_generation=fifth_generation,
                    fifth_digest=fifth_digest, succession_schema_digest=succession_schema_digest,
                    fifth_schema_digest=fifth_schema_digest,
                    lineage=((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                             (fence_generation, fence_digest), (succession_generation, succession_digest)),
                    governance_pins=governance_pins)
                fifth_before = _v245_fifth_receipt_locked(connection, **fifth_args)
                if fifth_before is None:
                    return False
                if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                     initial_digest, fifth_generation, fifth_digest) is not True:
                    return False
                sixth_args = (expected_registry_id, sixth_generation, sixth_digest,
                              fifth_schema_digest, sixth_schema_digest,
                              fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),),
                              governance_pins)
                sixth_before = _v251_sixth_receipt_locked(connection, sixth_args, fifth_before,
                                                        fifth_receipt_digest)
                if sixth_before is None:
                    return False
                if _v252_historical_anchor_locked(connection, expected_registry_id, initial_generation,
                                                     initial_digest, sixth_generation, sixth_digest) is not True:
                    return False
                if _v256_sixth_row_digest(sixth_before) != sixth_receipt_digest:
                    return False
                return (connection.execute("SELECT * FROM pp_protocol_migration_v227 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_epoch_receipt_v232 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_fence_receipt_v236 LIMIT 2").fetchall(),
                        connection.execute("SELECT * FROM pp_succession_receipt_v240 LIMIT 2").fetchall(),
                        fifth_before, sixth_before)

            if _v251_schema_locked(connection, sixth_schema_digest, expected_registry_id) is not True:
                return False
            before = verified_history()
            if before is False:
                return False
            for sql in _V248_FENCE_SQL:
                connection.execute("DROP TRIGGER " + sql.split()[2])
            for sql in _V254_FENCE_SQL + _V256_RECEIPT_SQL:
                connection.execute(sql)
            expected = (1, message, *seventh_keys, *seventh_signatures)
            connection.execute("INSERT INTO pp_seventh_receipt_v256 VALUES (?,?,?,?,?,?)", expected)
            if verify_external_integrity_evidence(
                    _v256_storage_schema_manifest(connection), successor_schema_digest,
                    max_bytes=65536) is not True:
                return False
            if connection.execute("SELECT * FROM pp_seventh_receipt_v256 LIMIT 2").fetchall() != [expected]:
                return False
            if verified_history() != before:
                return False
            connection.commit()
            return True
        finally:
            connection.close()
    except Exception:
        return False




# v252: read-only audit of all six receipts in one SQLite snapshot.
def audit_v252_sextuple_lineage(
    database: str, initial_registry: bytes, initial_digest: bytes, *,
    initial_generation: int, expected_final_generation: int,
    expected_final_digest: bytes, expected_registry_id: str,
    expected_governance_digests: tuple, expected_schema_digest: bytes,
    succession_schema_digest: bytes, fence_schema_digest: bytes,
    epoch_schema_digest: bytes, receipt_schema_digest: bytes,
    previous_schema_digest: bytes,
    migration_generation: int, migration_digest: bytes,
    epoch_generation: int, epoch_digest: bytes,
    fence_generation: int, fence_digest: bytes,
    succession_generation: int, succession_digest: bytes,
    fifth_generation: int, fifth_digest: bytes, fifth_schema_digest: bytes,
    sixth_generation: int, sixth_digest: bytes, fifth_receipt_digest: bytes
) -> bool:
    """Verify externally pinned historical evidence; never authorize or mutate."""
    try:
        if type(database) is not str or not database or database == ":memory:":
            return False
        if any(type(g) is not int for g in (initial_generation, expected_final_generation,
                migration_generation, epoch_generation, fence_generation,
                succession_generation, fifth_generation, sixth_generation)):
            return False
        if not (1 <= initial_generation <= migration_generation <= epoch_generation
                <= fence_generation <= succession_generation <= fifth_generation
                <= sixth_generation <= expected_final_generation <= 2**63 - 1):
            return False
        if expected_final_generation - initial_generation > 4096:
            return False
        uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("BEGIN")
            if _v251_schema_locked(connection, expected_schema_digest, expected_registry_id) is not True:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, expected_final_generation,
                                  expected_final_digest, expected_governance_digests) is not True:
                return False
            if _v228_receipt_locked(
                    connection, previous_schema_digest, receipt_schema_digest,
                    initial_digest=initial_digest, initial_generation=initial_generation,
                    expected_generation=expected_final_generation, expected_registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest) is not True:
                return False
            if _v232_epoch_receipt_locked(
                    connection, receipt_schema_digest, epoch_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_final_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests,
                    migration_generation=migration_generation, migration_digest=migration_digest,
                    epoch_generation=epoch_generation, epoch_digest=epoch_digest) is not True:
                return False
            if _v236_fence_receipt_locked(
                    connection, epoch_schema_digest, fence_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_final_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest) is not True:
                return False
            if _v240_succession_receipt_locked(
                    connection, fence_schema_digest, succession_schema_digest,
                    initial_generation=initial_generation, initial_digest=initial_digest,
                    final_generation=expected_final_generation, registry_id=expected_registry_id,
                    governance_pins=expected_governance_digests, migration_generation=migration_generation,
                    migration_digest=migration_digest, epoch_generation=epoch_generation,
                    epoch_digest=epoch_digest, fence_generation=fence_generation,
                    fence_digest=fence_digest, succession_generation=succession_generation,
                    succession_digest=succession_digest) is not True:
                return False
            if type(fifth_generation) is not int or not succession_generation <= fifth_generation <= expected_final_generation:
                return False
            if type(sixth_generation) is not int or not fifth_generation <= sixth_generation <= expected_final_generation:
                return False
            fifth_args = dict(registry_id=expected_registry_id, fifth_generation=fifth_generation,
                fifth_digest=fifth_digest, succession_schema_digest=succession_schema_digest,
                fifth_schema_digest=fifth_schema_digest,
                lineage=((migration_generation, migration_digest), (epoch_generation, epoch_digest),
                         (fence_generation, fence_digest), (succession_generation, succession_digest)),
                governance_pins=expected_governance_digests)
            fifth_before = _v245_fifth_receipt_locked(connection, **fifth_args)
            if fifth_before is None:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, fifth_generation,
                                  fifth_digest, expected_governance_digests) is not True:
                return False
            sixth_args = (expected_registry_id, sixth_generation, sixth_digest,
                          fifth_schema_digest, expected_schema_digest,
                          fifth_args["lineage"] + ((fifth_generation, fifth_receipt_digest),),
                          expected_governance_digests)
            sixth_before = _v251_sixth_receipt_locked(connection, sixth_args, fifth_before,
                                                    fifth_receipt_digest)
            if sixth_before is None:
                return False
            if _v222_audit_locked(connection, expected_registry_id, initial_registry,
                                  initial_digest, initial_generation, sixth_generation,
                                  sixth_digest, expected_governance_digests) is not True:
                return False
            return True
        finally:
            connection.close()
    except Exception:
        return False






class TrackingTextTestResult(unittest.TextTestResult):
    """Record each test actually started by unittest, including repeats."""

    def __init__(self, stream, descriptions, verbosity):
        super().__init__(stream, descriptions, verbosity)
        self.started_test_ids: list[str] = []
        self.started_test_object_ids: list[int] = []
        self.stopped_test_object_ids: list[int] = []
        self.stopped_test_ids: list[str] = []
        self.test_lifecycle_events: list[tuple[str, str]] = []
        self.test_outcome_events: list[tuple[str, str]] = []
        self.test_event_trace: list[tuple[str, str]] = []

    def addSuccess(self, test):
        self.test_outcome_events.append(("success", test.id()))
        self.test_event_trace.append(("success", test.id()))
        super().addSuccess(test)

    def addFailure(self, test, err):
        self.test_outcome_events.append(("failure", test.id()))
        self.test_event_trace.append(("failure", test.id()))
        super().addFailure(test, err)

    def addError(self, test, err):
        self.test_outcome_events.append(("error", test.id()))
        self.test_event_trace.append(("error", test.id()))
        super().addError(test, err)

    def addSkip(self, test, reason):
        self.test_outcome_events.append(("skip", test.id()))
        self.test_event_trace.append(("skip", test.id()))
        super().addSkip(test, reason)

    def addExpectedFailure(self, test, err):
        self.test_outcome_events.append(("expected_failure", test.id()))
        self.test_event_trace.append(("expected_failure", test.id()))
        super().addExpectedFailure(test, err)

    def addUnexpectedSuccess(self, test):
        self.test_outcome_events.append(("unexpected_success", test.id()))
        self.test_event_trace.append(("unexpected_success", test.id()))
        super().addUnexpectedSuccess(test)

    def startTest(self, test):
        test_id = test.id()
        self.started_test_ids.append(test_id)
        self.started_test_object_ids.append(id(test))
        self.test_lifecycle_events.append(("start", test_id))
        self.test_event_trace.append(("start", test_id))
        super().startTest(test)

    def stopTest(self, test):
        test_id = test.id()
        self.stopped_test_ids.append(test_id)
        self.stopped_test_object_ids.append(id(test))
        self.test_lifecycle_events.append(("stop", test_id))
        self.test_event_trace.append(("stop", test_id))
        super().stopTest(test)


RESULT_CALLBACK_METHODS = (
    "__init__", "addSuccess", "addFailure", "addError", "addSkip",
    "addExpectedFailure", "addUnexpectedSuccess", "startTest", "stopTest",
)


def snapshot_tracking_result_callbacks() -> dict | None:
    """Pin the methods producing the runner's lifecycle/outcome evidence."""
    snapshot = {}
    for name in RESULT_CALLBACK_METHODS:
        fn = vars(TrackingTextTestResult).get(name)
        if type(fn) is not type(snapshot_tracking_result_callbacks):
            return None
        snapshot[name] = (fn, fn.__code__)
    return snapshot


def verify_tracking_result_callback_snapshot(snapshot: object) -> bool:
    """Reject modified callback functions or replaced executable code."""
    if type(snapshot) is not dict or set(snapshot) != set(RESULT_CALLBACK_METHODS):
        return False
    for name, entry in snapshot.items():
        if (type(entry) is not tuple or len(entry) != 2
                or type(entry[0]) is not type(snapshot_tracking_result_callbacks)
                or type(entry[1]) is not type(snapshot_tracking_result_callbacks.__code__)
                or vars(TrackingTextTestResult).get(name) is not entry[0]
                or entry[0].__code__ is not entry[1]):
            return False
    return True


def verify_tracking_result_instance_bindings(result: object, snapshot: object) -> bool:
    """Reject per-object overrides of audited result callbacks.

    Require the concrete evidence collector and original bound methods.
    Class-method code integrity remains covered by the v71 snapshot.
    """
    if (type(result) is not TrackingTextTestResult
            or not verify_tracking_result_callback_snapshot(snapshot)):
        return False
    try:
        attributes = vars(result)
        for name, entry in snapshot.items():
            if name in attributes:
                return False
            resolved = getattr(result, name)
            if (getattr(resolved, "__self__", None) is not result
                    or getattr(resolved, "__func__", None) is not entry[0]):
                return False
    except (AttributeError, TypeError):
        return False
    return True


def snapshot_result_verdict_method() -> tuple | None:
    """Pin the base unittest result verdict method and its code object."""
    fn = vars(unittest.TestResult).get("wasSuccessful")
    if type(fn) is not type(snapshot_result_verdict_method):
        return None
    return (fn, fn.__code__)


def verify_result_verdict_method(result: object, snapshot: object) -> bool:
    """Reject swapped code, subclass overrides and instance verdict shadowing."""
    if (type(snapshot) is not tuple or len(snapshot) != 2
            or type(snapshot[0]) is not type(snapshot_result_verdict_method)
            or type(snapshot[1]) is not type(snapshot_result_verdict_method.__code__)
            or type(result) is not TrackingTextTestResult):
        return False
    try:
        if ("wasSuccessful" in vars(result)
                or vars(unittest.TestResult).get("wasSuccessful") is not snapshot[0]
                or snapshot[0].__code__ is not snapshot[1]
                or inspect.getattr_static(type(result), "wasSuccessful") is not snapshot[0]):
            return False
        bound = getattr(result, "wasSuccessful")
        return (getattr(bound, "__self__", None) is result
                and getattr(bound, "__func__", None) is snapshot[0])
    except (AttributeError, TypeError):
        return False


def verify_result_verdict_execution_parameters(snapshot: object) -> bool:
    """Deny unreviewed changes to unittest's success-verdict call contract.

    This complements the function/code snapshots and instance binding checks
    without invoking wasSuccessful on an unverified method.
    """
    if (type(snapshot) is not tuple or len(snapshot) != 2
            or type(snapshot[0]) is not type(verify_result_verdict_execution_parameters)
            or type(snapshot[1]) is not type(verify_result_verdict_execution_parameters.__code__)):
        return False
    try:
        function = snapshot[0]
        return (
            vars(unittest.TestResult).get("wasSuccessful") is function
            and function.__code__ is snapshot[1]
            and function.__defaults__ is None
            and function.__kwdefaults__ is None
            and function.__closure__ is None
            and type(vars(function)) is dict
            and not vars(function)
        )
    except (AttributeError, TypeError):
        return False


def verify_executed_result_verdict_consistency(result: object, snapshot: object) -> bool:
    """Require the executed result's verdict to match its standard journals.

    This is a separate consistency check, not an authority grant: a boolean
    success must be exactly consistent with errors, failures and unexpected
    successes, under the pinned and verified unittest verdict method.
    """
    if (not verify_result_verdict_method(result, snapshot)
            or not verify_result_verdict_execution_parameters(snapshot)):
        return False
    try:
        state = vars(result)
        names = ("errors", "failures", "unexpectedSuccesses")
        if any(type(state.get(name)) is not list for name in names):
            return False
        expected_success = not any(state[name] for name in names)
        verdict = result.wasSuccessful()
        return type(verdict) is bool and verdict is expected_success
    except (AttributeError, TypeError, ValueError):
        return False


def verify_text_test_runner_configuration(runner: object) -> bool:
    """Reject unreviewed result collectors and changed runner execution flags.

    Accept only the standard TextTestRunner with the pinned evidence-result
    class and exact fail-closed execution settings used by this CI runner.
    """
    if type(runner) is not unittest.TextTestRunner:
        return False
    try:
        state = vars(runner)
        return (
            state.get("resultclass") is TrackingTextTestResult
            and type(state.get("verbosity")) is int
            and state["verbosity"] == 2
            and state.get("failfast") is False
            and state.get("buffer") is False
            and state.get("tb_locals") is False
        )
    except (TypeError, AttributeError):
        return False


RUNNER_INSTANCE_METHODS = ("run", "_makeResult")


def verify_runner_instance_method_bindings(runner: object) -> bool:
    """Deny per-instance method shadows on the concrete TextTestRunner.

    Unittest's runner uses both methods during execution. This check is
    intentionally instance-scoped so existing synthetic unit mocks of the
    class method can exercise unrelated negative paths in isolation.
    """
    if type(runner) is not unittest.TextTestRunner:
        return False
    try:
        state = vars(runner)
        for name in RUNNER_INSTANCE_METHODS:
            if name in state:
                return False
        return True
    except (TypeError, AttributeError):
        return False


def snapshot_runner_result_factory() -> tuple | None:
    """Pin the TextTestRunner class-level result factory and Python code."""
    fn = vars(unittest.TextTestRunner).get("_makeResult")
    if type(fn) is not type(snapshot_runner_result_factory):
        return None
    return (fn, fn.__code__)


def verify_runner_result_factory_snapshot(snapshot: object) -> bool:
    """Fail closed on class factory replacement or in-place code mutation."""
    return (
        type(snapshot) is tuple and len(snapshot) == 2
        and type(snapshot[0]) is type(snapshot_runner_result_factory)
        and type(snapshot[1]) is type(snapshot_runner_result_factory.__code__)
        and vars(unittest.TextTestRunner).get("_makeResult") is snapshot[0]
        and snapshot[0].__code__ is snapshot[1]
    )


def verify_runner_result_factory_execution_parameters(snapshot: object) -> bool:
    """Require the result factory to retain its parameter-free Python contract.

    Function identity and code-object identity alone do not rule out changes
    to function defaults, keyword defaults, closure or attached metadata.
    The standard _makeResult factory takes only self and has none of these.
    """
    if not verify_runner_result_factory_snapshot(snapshot):
        return False
    fn = snapshot[0]
    try:
        return (
            fn.__defaults__ is None
            and fn.__kwdefaults__ is None
            and fn.__closure__ is None
            and type(fn.__dict__) is dict
            and not fn.__dict__
        )
    except (AttributeError, TypeError):
        return False


RESULT_INITIAL_LIST_FIELDS = (
    "started_test_ids", "started_test_object_ids", "stopped_test_object_ids",
    "stopped_test_ids", "test_lifecycle_events", "test_outcome_events",
    "test_event_trace",
)


RESULT_STANDARD_LIST_FIELDS = (
    "errors", "failures", "skipped", "expectedFailures",
    "unexpectedSuccesses",
)
RESULT_STANDARD_FLAG_FIELDS = ("shouldStop", "failfast", "buffer", "tb_locals")


def verify_result_initial_standard_state(result: object) -> bool:
    """Require the base unittest result journals and flags to start clean.

    This complements the custom tracker journals: a factory must not create
    a pre-stopped result or seed hidden failure/skip/success state.
    """
    if type(result) is not TrackingTextTestResult:
        return False
    try:
        state = vars(result)
        return (
            all(type(state.get(name)) is list and not state[name]
                for name in RESULT_STANDARD_LIST_FIELDS)
            and all(state.get(name) is False for name in RESULT_STANDARD_FLAG_FIELDS)
        )
    except (AttributeError, TypeError):
        return False


def verify_executed_result_journal_separation(result: object) -> bool:
    """Require independent concrete evidence lists on the executed collector.

    Unlike the preflight probe, these journals can legitimately contain test
    events. Rejecting aliased journals prevents one event append from silently
    modifying multiple audit channels after a real run.
    """
    if type(result) is not TrackingTextTestResult:
        return False
    try:
        state = vars(result)
        fields = RESULT_INITIAL_LIST_FIELDS + RESULT_STANDARD_LIST_FIELDS
        journals = [state.get(name) for name in fields]
        return (all(type(journal) is list for journal in journals)
                and len({id(journal) for journal in journals}) == len(fields))
    except (AttributeError, TypeError):
        return False


def verify_result_probe_journal_independence(first: object, second: object) -> bool:
    """Prevent two clean-looking results from sharing mutable evidence lists.

    Also reject aliases between distinct journal names within a single result.
    Reusing a journal allows a subsequent result to mutate the earlier
    probe's evidence despite distinct result-object identities.
    """
    if (type(first) is not TrackingTextTestResult
            or type(second) is not TrackingTextTestResult or first is second):
        return False
    try:
        fields = RESULT_INITIAL_LIST_FIELDS + RESULT_STANDARD_LIST_FIELDS
        journals = []
        for result in (first, second):
            state = vars(result)
            for name in fields:
                value = state.get(name)
                if type(value) is not list or value:
                    return False
                journals.append(value)
        return len({id(journal) for journal in journals}) == len(journals)
    except (AttributeError, TypeError):
        return False


def snapshot_factory_runner_stream_delegate(runner: object) -> tuple | None:
    """Retain the wrapper and its underlying stream before inert probes."""
    if not verify_text_test_runner_configuration(runner):
        return None
    try:
        wrapper = vars(runner).get("stream")
        state = vars(wrapper)
        if (type(state) is not dict or "stream" not in state
                or state["stream"] is None
                or any(name in state for name in ("write", "writeln", "flush"))):
            return None
        return (wrapper, state["stream"])
    except (AttributeError, TypeError):
        return None


def verify_factory_runner_stream_delegate(runner: object, snapshot: object) -> bool:
    """Fail closed if the stream wrapper redirects its mutable delegate."""
    if (type(snapshot) is not tuple or len(snapshot) != 2
            or not verify_text_test_runner_configuration(runner)):
        return False
    try:
        wrapper = vars(runner).get("stream")
        if wrapper is not snapshot[0]:
            return False
        state = vars(wrapper)
        return (type(state) is dict and "stream" in state
                and state["stream"] is snapshot[1]
                and not any(name in state
                            for name in ("write", "writeln", "flush")))
    except (AttributeError, TypeError):
        return False


def snapshot_factory_stream_dispatch(runner: object) -> tuple | None:
    """Pin genuine wrapper delegation and delegate writer dispatch.

    unittest's _WritelnDecorator exposes no class-level write method: its
    __getattr__ forwards write/flush to its underlying stream.
    """
    delegate_snapshot = snapshot_factory_runner_stream_delegate(runner)
    if delegate_snapshot is None:
        return None
    wrapper, delegate = delegate_snapshot
    try:
        if type(wrapper) is not unittest.runner._WritelnDecorator:
            return None
        wrapper_state = vars(wrapper)
        if any(name in wrapper_state for name in
               ("write", "writeln", "flush", "__getattr__")):
            return None
        try:
            delegate_state = vars(delegate)
        except TypeError:
            delegate_state = {}
        if any(name in delegate_state for name in ("write", "flush")):
            return None
        wrapper_getattr = inspect.getattr_static(type(wrapper), "__getattr__", None)
        wrapper_writeln = inspect.getattr_static(type(wrapper), "writeln", None)
        delegate_write = inspect.getattr_static(type(delegate), "write", None)
        delegate_flush = inspect.getattr_static(type(delegate), "flush", None)
        descriptors = (wrapper_getattr, wrapper_writeln,
                       delegate_write, delegate_flush)
        if any(item is None for item in descriptors):
            return None
        return (type(wrapper), wrapper_getattr, wrapper_writeln,
                type(delegate), delegate_write, delegate_flush)
    except (AttributeError, TypeError):
        return None


def verify_factory_stream_dispatch(runner: object, delegate_snapshot: object,
                                   dispatch_snapshot: object) -> bool:
    """Deny writer monkeypatching with unchanged wrapper/delegate identities."""
    if (type(dispatch_snapshot) is not tuple or len(dispatch_snapshot) != 6
            or not verify_factory_runner_stream_delegate(runner, delegate_snapshot)):
        return False
    current = snapshot_factory_stream_dispatch(runner)
    return (current is not None
            and all(a is b for a, b in zip(current, dispatch_snapshot)))


def snapshot_factory_stream_method_code(dispatch_snapshot: object) -> tuple | None:
    """Retain Python wrapper method code/parameters, not just descriptors."""
    if type(dispatch_snapshot) is not tuple or len(dispatch_snapshot) != 6:
        return None
    getattribute, writeln = dispatch_snapshot[1:3]
    fn_type = type(snapshot_factory_stream_method_code)
    if type(getattribute) is not fn_type or type(writeln) is not fn_type:
        return None
    try:
        return tuple((fn, fn.__code__, fn.__defaults__, fn.__kwdefaults__,
                      fn.__closure__) for fn in (getattribute, writeln))
    except (AttributeError, TypeError):
        return None


def verify_factory_stream_method_code(runner: object, delegate_snapshot: object,
                                      dispatch_snapshot: object,
                                      code_snapshot: object) -> bool:
    """Reject in-place Python wrapper writer code and parameter changes."""
    if (type(code_snapshot) is not tuple or len(code_snapshot) != 2
            or not verify_factory_stream_dispatch(
                runner, delegate_snapshot, dispatch_snapshot)):
        return False
    try:
        for index, entry in enumerate(code_snapshot):
            if type(entry) is not tuple or len(entry) != 5:
                return False
            fn, code, defaults, kwdefaults, closure = entry
            if (fn is not dispatch_snapshot[index + 1]
                    or type(fn) is not type(snapshot_factory_stream_method_code)
                    or fn.__code__ is not code
                    or fn.__defaults__ is not defaults
                    or fn.__kwdefaults__ is not kwdefaults
                    or fn.__closure__ is not closure):
                return False
        return True
    except (AttributeError, TypeError):
        return False


def snapshot_factory_stream_method_metadata(code_snapshot: object) -> tuple | None:
    """Freeze wrapper function metadata values without invoking descriptors."""
    if type(code_snapshot) is not tuple or len(code_snapshot) != 2:
        return None
    snapshots = []
    try:
        for entry in code_snapshot:
            if type(entry) is not tuple or len(entry) != 5:
                return None
            fn = entry[0]
            if type(fn) is not type(snapshot_factory_stream_method_metadata):
                return None
            attributes = vars(fn)
            annotations = fn.__annotations__
            if type(attributes) is not dict or type(annotations) is not dict:
                return None
            # Retain exact object references for any non-scalar metadata.
            # Scalars are immutable and may be compared without equality hooks.
            attributes_copy = {key: value for key, value in attributes.items()}
            annotations_copy = {key: value for key, value in annotations.items()}
            scalar_fields = (fn.__name__, fn.__qualname__, fn.__module__, fn.__doc__)
            if any(type(value) not in (str, type(None)) for value in scalar_fields):
                return None
            snapshots.append((fn, attributes_copy, annotations_copy, scalar_fields))
        return tuple(snapshots)
    except (AttributeError, TypeError):
        return None


def verify_factory_stream_method_metadata(code_snapshot: object,
                                          metadata_snapshot: object) -> bool:
    """Reject attribute injection and mutated annotations on pinned methods."""
    if type(metadata_snapshot) is not tuple or len(metadata_snapshot) != 2:
        return False
    try:
        for original_code, entry in zip(code_snapshot, metadata_snapshot):
            if type(entry) is not tuple or len(entry) != 4:
                return False
            fn, original_dict, original_annotations, original_scalars = entry
            if (fn is not original_code[0]
                    or type(original_dict) is not dict
                    or type(original_annotations) is not dict
                    or type(original_scalars) is not tuple):
                return False
            current_dict = vars(fn)
            current_annotations = fn.__annotations__
            if (type(current_dict) is not dict
                    or type(current_annotations) is not dict
                    or set(current_dict) != set(original_dict)
                    or set(current_annotations) != set(original_annotations)):
                return False
            if any(current_dict[key] is not value
                   for key, value in original_dict.items()):
                return False
            if any(current_annotations[key] is not value
                   for key, value in original_annotations.items()):
                return False
            if (fn.__name__, fn.__qualname__, fn.__module__, fn.__doc__) != original_scalars:
                return False
        return True
    except (AttributeError, TypeError, KeyError):
        return False


# Exact built-in iterator classes: capture *types* only, not iterator
# instances, so verification never consumes an untrusted iterator.
_STATEFUL_METADATA_ITERATOR_TYPES = (
    type(iter([])), type(iter(())), type(iter({})),
    type(iter({}.keys())), type(iter({}.values())),
    type(iter(set())), type(iter(frozenset())),
    type(iter("")), type(iter(b"")), type(iter(bytearray())),
    type(iter(range(0))), type(enumerate(())),
    type(zip()), type(map(str, ())), type(filter(None, ())),
    type(reversed(())), type(iter(collections.deque())),
    type(iter(memoryview(b""))),
    type(iter(lambda: None, None)),
    # itertools iterator factories are themselves stable built-in classes.
    # This names their types without constructing or advancing any iterator
    # supplied through security metadata.
    itertools.count, itertools.cycle, itertools.repeat,
    itertools.chain, itertools.islice, itertools.accumulate,
    itertools.compress, itertools.dropwhile, itertools.takewhile,
    itertools.groupby, itertools.starmap, itertools.product,
    itertools.permutations, itertools.combinations,
    itertools.combinations_with_replacement,
    itertools.zip_longest, itertools.filterfalse, itertools.pairwise,
    type(itertools.tee(())[0]),
)


# Exact hash implementation types vary by algorithm (SHA-2, SHA-3,
# SHAKE, BLAKE2). Obtain them exclusively from local empty constructors;
# no untrusted supplied instance is invoked during type classification.
_STATEFUL_DIGEST_METADATA_TYPES = frozenset((
    type(hashlib.sha256()), type(hashlib.sha512()),
    type(hashlib.sha3_256()), type(hashlib.shake_128()),
    type(hashlib.blake2b()), type(hashlib.blake2s()),
    type(hashlib.md5()), type(hashlib.sha1()),
))


# Streaming compressors and decompressors retain mutable native state.
# Resolve implementation types only from empty local constructors, never
# by interrogating a metadata-supplied instance.
_STATEFUL_COMPRESSION_METADATA_TYPES = (
    type(zlib.compressobj()), type(zlib.decompressobj()),
    bz2.BZ2Compressor, bz2.BZ2Decompressor,
    lzma.LZMACompressor, lzma.LZMADecompressor,
)


# CSV stream implementations have native cursor/writer state. Derive
# their native class objects from empty, local and side-effect-free streams.
_CSV_STREAM_METADATA_TYPES = (
    type(csv.reader(())), type(csv.writer(io.StringIO())),
    csv.DictReader, csv.DictWriter,
)


def freeze_factory_metadata_tree(value: object, *, max_depth: int = 8,
                                 max_nodes: int = 256) -> tuple | None:
    """Snapshot exact built-in containers without calling custom value hooks.

    Unknown objects remain opaque and are later checked by identity.
    Cyclic, excessively nested or oversized structures fail closed.
    """
    budget = [max_nodes]
    active = set()

    def freeze(item, depth):
        budget[0] -= 1
        if budget[0] < 0 or depth > max_depth:
            raise ValueError("metadata budget exceeded")
        kind = type(item)
        if kind is float:
            # CPython float.hex preserves signed zero and exact binary value.
            # NaN and infinities are invalid proof metadata.
            encoded = item.hex()
            if encoded in ("nan", "inf", "-inf"):
                raise ValueError("nonfinite float metadata")
            return ("float_hex", float, encoded)
        if kind in (str, bytes, int, bool, type(None)):
            return ("scalar", kind, item)
        if kind is bytearray:
            # Mutable built-in buffers must not remain opaque identity-only
            # values: a write can change bytes without changing the object.
            if len(item) > 65536:
                raise ValueError("metadata byte buffer too large")
            return ("bytearray", bytearray, bytes(item))
        if kind is memoryview:
            # A view may expose writable foreign/native memory; fail closed.
            raise ValueError("metadata memoryview not supported")
        if kind in (set, frozenset):
            # Unordered collections were previously treated as opaque values:
            # in-place set writes preserved identity while changing metadata.
            # Do not iterate or hash foreign elements during verification.
            raise ValueError("unordered metadata collection not supported")
        if kind in (collections.deque, collections.defaultdict,
                    collections.OrderedDict, collections.Counter,
                    collections.UserDict, collections.UserList,
                    collections.ChainMap, collections.UserString,
                    types.MappingProxyType, types.SimpleNamespace,
                    types.ModuleType, types.CellType,
                    types.FrameType, types.TracebackType,
                    types.GeneratorType, types.CoroutineType,
                    types.AsyncGeneratorType,
                    weakref.ReferenceType, weakref.ProxyType,
                    weakref.CallableProxyType,
                    io.BytesIO, io.StringIO, array.array):
            # Mutable stdlib containers, proxies onto mutable mappings and
            # binary buffers cannot safely use opaque identity-only checks.
            # Refuse by exact type without invoking their iteration hooks.
            raise ValueError("mutable standard-library metadata not supported")
        # Iteration cursor state advances in place while the iterator keeps
        # its identity. Never call next(), iter(), repr() or comparison on
        # metadata-supplied iterators. Exact built-in iterator types only.
        if kind in _STATEFUL_METADATA_ITERATOR_TYPES:
            raise ValueError("stateful metadata iterator not supported")
        # Exception instances can change args, traceback and user fields
        # while their identity remains unchanged. Bound methods retain a
        # mutable receiver, so their identity is not proof of receiver state.
        # Inspect only the concrete type; never call the exception or method.
        if issubclass(kind, BaseException):
            raise ValueError("exception instance metadata not supported")
        if kind in (types.MethodType, types.BuiltinMethodType):
            raise ValueError("bound method metadata not supported")
        # A partial callable retains mutable keyword bindings and can
        # change its target while preserving its own identity. Context
        # objects expose task-local state that an identity-only snapshot
        # cannot authenticate. Never execute these objects while checking.
        if issubclass(kind, (functools.partial, functools.partialmethod,
                             contextvars.Context, contextvars.ContextVar,
                             contextvars.Token)):
            raise ValueError("callable/context metadata not supported")
        # Descriptors can retain functions, registration maps and mutable
        # cached state despite an unchanged descriptor object identity.
        # Classify using its concrete type only: never invoke __get__,
        # __set__, __set_name__ or a wrapped function in proof metadata.
        if issubclass(kind, (property, staticmethod, classmethod,
                             functools.cached_property,
                             functools.singledispatchmethod)):
            raise ValueError("stateful metadata descriptor not supported")
        if kind in (types.GetSetDescriptorType, types.MemberDescriptorType,
                    types.MethodDescriptorType, types.WrapperDescriptorType):
            raise ValueError("builtin metadata descriptor not supported")
        # Weak containers can lose entries when referents disappear. Weak
        # methods and finalizers also retain lifecycle-dependent state.
        # Object identity is not evidence that these values are unchanged.
        # Classify by type only, without looking up referents, invoking
        # callbacks or traversing metadata-supplied weak collections.
        if issubclass(kind, (weakref.WeakKeyDictionary,
                             weakref.WeakValueDictionary,
                             weakref.WeakSet, weakref.WeakMethod,
                             weakref.finalize)):
            raise ValueError("weak lifecycle metadata not supported")
        # An I/O object can advance, close, flush, seek or mutate its
        # backing resource without changing its identity. Do not query
        # metadata-supplied streams or invoke their user-overridden methods.
        # Only class inheritance is inspected, so this also rejects
        # custom IOBase implementations and their subclasses.
        if issubclass(kind, io.IOBase):
            raise ValueError("stateful I/O resource metadata not supported")
        # Synchronization primitives change their acquisition, signalled
        # and waiter state without changing the enclosing Python identity.
        # Do not call acquire(), release(), wait(), is_set() or locked() on
        # any metadata-supplied synchronization primitive.
        if kind in (_thread.LockType, type(threading.RLock())):
            raise ValueError("synchronization lock metadata not supported")
        if issubclass(kind, (threading.Event, threading.Condition,
                             threading.Semaphore, threading.Barrier)):
            raise ValueError("synchronization state metadata not supported")
        # Async synchronization objects and queues can change locked,
        # signalled, waiter, item and task-accounting state without changing
        # identity. Reject class families without awaiting, acquiring,
        # fetching or invoking methods on metadata-supplied instances.
        if issubclass(kind, (asyncio.Lock, asyncio.Event,
                             asyncio.Condition, asyncio.Semaphore,
                             asyncio.Barrier, asyncio.Queue)):
            raise ValueError("async synchronization metadata not supported")
        # Futures and tasks can resolve, fail, cancel or complete while
        # retaining object identity; their callbacks and waiter state also
        # change. Reject the families without polling, awaiting, scheduling
        # or invoking any metadata-supplied future/task.
        if issubclass(kind, (asyncio.Future, concurrent.futures.Future)):
            raise ValueError("future/task metadata not supported")
        # Threads, executors and thread-local stores keep mutable lifecycle,
        # work-queue or per-thread state while their Python identity stays
        # unchanged. Reject their type families without starting, joining,
        # submitting work or reading thread-local attributes.
        if issubclass(kind, (threading.Thread, threading.local,
                             concurrent.futures.Executor)):
            raise ValueError("thread/executor runtime metadata not supported")
        # Queue instances retain mutable contents, blocking waiters and
        # unfinished-task counters without changing identity. Reject queue
        # types without calling qsize(), put(), get(), join() or locks on
        # metadata-supplied instances.
        if issubclass(kind, (queue.Queue, queue.SimpleQueue)):
            raise ValueError("thread-safe queue metadata not supported")
        # Logger, handler, filter and log-record objects carry mutable
        # levels, callbacks, formatters, handlers, messages and metadata.
        # Their identity cannot attest that runtime state is unchanged.
        # Never emit logs, format a record or access instance attributes
        # while classifying metadata-supplied logging objects.
        if issubclass(kind, (logging.Logger, logging.Handler,
                             logging.Filter, logging.LogRecord,
                             logging.Formatter)):
            raise ValueError("logging runtime metadata not supported")
        # Socket descriptors, selector registrations and TLS context policy
        # can mutate independently of their Python object identity.
        # Reject them on type alone: never connect, select, perform a TLS
        # handshake or inspect a metadata-supplied resource's attributes.
        if issubclass(kind, (socket.socket, selectors.BaseSelector,
                             ssl.SSLContext)):
            raise ValueError("network runtime metadata not supported")
        # Process handles retain mutable lifecycle, exit-code, PID and
        # communication state while keeping object identity. Classify
        # without calling start(), poll(), communicate(), join() or wait()
        # on any supplied process object.
        if issubclass(kind, (subprocess.Popen,
                             multiprocessing.process.BaseProcess)):
            raise ValueError("process lifecycle metadata not supported")
        # Mocks retain mutable call history, child mocks, side effects and
        # return values while object identity stays constant. Reject the
        # entire unittest.mock object family without touching instance
        # attributes or triggering any configured mock behavior.
        if issubclass(kind, unittest.mock.NonCallableMock):
            raise ValueError("stateful mock metadata not supported")
        # Pseudorandom generators advance their internal state while keeping
        # identity. A subclass can additionally attach arbitrary mutable
        # fields. Refuse the Random family without getstate(), random(),
        # seed() or any subclass-defined methods.
        if issubclass(kind, random.Random):
            raise ValueError("random generator metadata not supported")
        # SQLite connections, cursors and incremental BLOB handles retain
        # transaction, cursor position or writable resource state despite
        # stable object identity. Refuse by class alone; never execute SQL,
        # fetch rows, read BLOBs or query metadata-supplied DB attributes.
        if issubclass(kind, (sqlite3.Connection, sqlite3.Cursor,
                             sqlite3.Blob)):
            raise ValueError("database resource metadata not supported")
        # ZIP and TAR handles retain mutable entry offsets, member indexes,
        # open streams and write/close state without changing identity.
        # Reject the archive families and subclasses without reading,
        # listing or extracting metadata-supplied archive members.
        if issubclass(kind, (zipfile.ZipFile, tarfile.TarFile)):
            raise ValueError("archive handle metadata not supported")
        # MIME message objects retain mutable headers, payloads, boundary
        # and policy metadata while their identity remains unchanged.
        # Reject message families and subclasses without parsing,
        # serializing, accessing headers or invoking custom message hooks.
        if issubclass(kind, email.message.Message):
            raise ValueError("stateful email message metadata not supported")
        # Configuration parsers, section proxies and argument namespaces
        # can mutate option maps, defaults, actions and fields while
        # retaining their object identity. Refuse by class alone, without
        # resolving interpolation, reading options or parsing arguments.
        if issubclass(kind, (configparser.RawConfigParser,
                             configparser.SectionProxy,
                             argparse.Namespace,
                             argparse.ArgumentParser)):
            raise ValueError("configuration runtime metadata not supported")
        # HTTP client connections, request objects and cookie jars retain
        # mutable transport, headers and session state across calls.
        # Classify without opening sockets, reading cookies, dispatching
        # requests or invoking instance-defined hooks.
        if issubclass(kind, (http.client.HTTPConnection,
                             http.cookiejar.CookieJar,
                             urllib.request.Request)):
            raise ValueError("HTTP client/session metadata not supported")
        # Exit stacks keep mutable callback stacks and lifecycle state.
        # Redirectors replace process-wide stream bindings while active.
        # Never enter, exit, close or invoke metadata-supplied managers.
        if issubclass(kind, (contextlib.ExitStack, contextlib.AsyncExitStack,
                             contextlib.redirect_stdout,
                             contextlib.redirect_stderr)):
            raise ValueError("stateful context manager metadata not supported")
        # XML elements and trees retain mutable tags, text, attributes,
        # child order and root bindings without changing identity.
        # Classify by type only, without serialization, iteration,
        # attribute access or calling custom element/tree hooks.
        if issubclass(kind, (xml.etree.ElementTree.Element,
                             xml.etree.ElementTree.ElementTree)):
            raise ValueError("stateful XML tree metadata not supported")
        # Decimal arithmetic contexts retain mutable precision, rounding,
        # traps and signal flags while object identity stays unchanged.
        # Reject the Context family without performing calculations,
        # reading signal maps or accessing metadata-supplied attributes.
        if issubclass(kind, decimal.Context):
            raise ValueError("decimal context metadata not supported")
        # Pickle readers/writers keep mutable memo and stream state;
        # JSON codec instances retain configurable behavior and can
        # accumulate subclass-defined state without changing identity.
        # Classify only the concrete type, never dump/load, encode/decode,
        # consult memos or access any metadata-supplied instance hooks.
        if issubclass(kind, (pickle.Pickler, pickle.Unpickler,
                             json.JSONEncoder, json.JSONDecoder)):
            raise ValueError("serialization runtime metadata not supported")
        # Streaming digests and HMACs change internal compression state on
        # update() while retaining identity. Reject known native hash
        # implementation types and HMAC subclasses without calling
        # update(), digest(), copy() or any supplied instance hooks.
        if (kind in _STATEFUL_DIGEST_METADATA_TYPES
                or issubclass(kind, hmac.HMAC)):
            raise ValueError("stateful digest metadata not supported")
        # Streaming compression and decompression advance native buffers
        # and checksums without replacing the object. Reject the class
        # families before identity fallback. Never call compress(),
        # decompress(), flush(), copy() or supplied subclass hooks.
        if issubclass(kind, _STATEFUL_COMPRESSION_METADATA_TYPES):
            raise ValueError("stateful compression metadata not supported")
        # CSV readers and writers retain mutable cursor, fieldnames and
        # output state while object identity stays unchanged. Never call
        # next(), writerow(), fieldnames or any user-supplied stream hook.
        if issubclass(kind, _CSV_STREAM_METADATA_TYPES):
            raise ValueError("stateful CSV stream metadata not supported")
        # Minidom nodes and documents preserve identity when their child
        # lists, attribute mappings, data and owner-document relationships
        # change. Reject the DOM class family without traversing nodes,
        # serializing XML or accessing metadata-supplied instance hooks.
        if issubclass(kind, xml.dom.minidom.Node):
            raise ValueError("stateful DOM node metadata not supported")
        # Incremental HTML/XML parsers retain mutable input buffers, tag
        # stacks and pending events without changing object identity.
        # Reject the parser families before opaque identity fallback,
        # without calling feed(), close(), read_events() or supplied hooks.
        if issubclass(kind, (html.parser.HTMLParser,
                             xml.etree.ElementTree.XMLPullParser)):
            raise ValueError("incremental parser metadata not supported")
        # Incremental mail-feed parsers accumulate partial headers, MIME
        # boundaries and message structure in mutable internal buffers.
        # Reject the entire family before identity fallback without
        # calling feed(), close(), iterating or accessing instance hooks.
        if issubclass(kind, email.feedparser.FeedParser):
            raise ValueError("stateful email feed parser metadata not supported")
        # Mapping views are live references, not immutable snapshots: their
        # visible entries change when the backing mapping changes while the
        # view retains identity. Fail closed without iterating, indexing,
        # hashing, comparing or invoking methods on supplied mapping views.
        if issubclass(kind, collections.abc.MappingView):
            raise ValueError("live mapping view metadata not supported")
        # A scalar subclass may carry a mutable instance dictionary despite
        # its immutable-looking numeric or textual base value. Refuse it
        # before the opaque identity-only fallback, without invoking any
        # subclass-defined comparison, formatting or conversion methods.
        if kind not in (str, bytes, int, float, bool) and issubclass(
                kind, (str, bytes, int, float)):
            raise ValueError("metadata scalar subclass not supported")
        # Exact stdlib mutable classes were already rejected, but their
        # subclasses could fall through to an opaque identity-only proof.
        # Reject the entire known mutable class families without accessing
        # instance attributes, custom iterators or equality methods.
        if issubclass(kind, (collections.defaultdict,
                             collections.OrderedDict, collections.Counter,
                             collections.UserDict, collections.UserList,
                             collections.ChainMap, collections.UserString,
                             types.ModuleType, types.SimpleNamespace,
                             weakref.ReferenceType)):
            raise ValueError("mutable stdlib metadata subclass not supported")
        # Subclasses of recognized containers must not escape to the opaque
        # identity-only branch. Check the type, never inspect user data or
        # dispatch subclass iteration/equality hooks.
        if kind not in (dict, list, tuple, bytearray, set, frozenset,
                        collections.deque, array.array,
                        io.StringIO, io.BytesIO) and issubclass(
                kind, (dict, list, tuple, bytearray, set, frozenset,
                       collections.deque, array.array,
                       io.StringIO, io.BytesIO)):
            raise ValueError("metadata container subclass not supported")
        # v165: arbitrary class instances may retain mutable __dict__ or
        # slot state while their identity remains unchanged. Inspect only
        # concrete class dictionaries; never access instance attributes,
        # invoke descriptors, serializers, equality or user-defined hooks.
        # Nonstandard metaclasses are not trusted as opaque metadata.
        if type(kind) is not type:
            raise ValueError("nonstandard metadata metaclass not supported")
        # Executable metadata is separately pinned by its existing code and
        # parameter snapshot checks; do not reinterpret function dictionaries
        # as ordinary untrusted instances here.
        # v168: preserve callable identity, executable code and concrete
        # positional/keyword default argument snapshots. Defaults may be
        # reassigned or mutated without changing the function or code object.
        # Structural freezing is bounded and does not invoke the function.
        # v169: annotations are mutable independently of code and defaults.
        # Structural snapshots deny reassignment and in-place mutation.
        # Never evaluate forward references or call the annotated function.
        # v170: function attribute dictionaries can be mutated independently
        # of executable code, defaults and annotations. vars(function) returns
        # the concrete built-in dict without invoking arbitrary instance hooks.
        # The existing depth/node budget applies recursively and fails closed.
        # v171: closure cells can change without altering function or code
        # identity. Keep exact cell identity AND a bounded structural snapshot
        # of its present contents. Empty or unsupported cells fail closed.
        if kind is types.FunctionType:
            cells = item.__closure__
            freevars = item.__code__.co_freevars
            if (type(freevars) is not tuple
                    or any(type(name) is not str for name in freevars)
                    or len(set(freevars)) != len(freevars)
                    or (cells is None and freevars)
                    or (cells is not None and
                        (type(cells) is not tuple
                         or len(cells) != len(freevars)
                         or len({id(cell) for cell in cells}) != len(cells)))):
                raise ValueError("invalid closure binding cardinality or alias")
            # v175: a captured object can be rebound to a distinct object
            # with equal contents, which a structural proof alone cannot see.
            # Retain exact content identity alongside the frozen structure.
            cell_proofs = None if cells is None else tuple(
                (
                    name, cell,
                    freeze(captured, depth + 1),
                    captured,
                    snapshot_container_identity_tree(captured),
                )
                for name, cell in zip(freevars, cells)
                for captured in (cell.cell_contents,)
            )
            # v173: public function identity labels are independently mutable.
            # Freeze their exact, bounded values without executing the function.
            return ("function_identity_metadata", kind, (
                item, item.__code__,
                freeze(item.__defaults__, depth + 1),
                freeze(item.__kwdefaults__, depth + 1),
                freeze(item.__annotations__, depth + 1),
                freeze(vars(item), depth + 1),
                freeze(item.__name__, depth + 1),
                freeze(item.__qualname__, depth + 1),
                freeze(item.__module__, depth + 1),
                freeze(item.__doc__, depth + 1),
                # v174: reject replacement by equal-content metadata objects.
                # Preserve the final closure proof slot for v171-v173 tests.
                item.__defaults__,
                item.__kwdefaults__,
                item.__annotations__,
                vars(item),
                # v177: pin every nested exact built-in container in the
                # function's metadata graph, not only top-level identities.
                snapshot_container_identity_tree(item.__defaults__),
                snapshot_container_identity_tree(item.__kwdefaults__),
                snapshot_container_identity_tree(item.__annotations__),
                snapshot_container_identity_tree(vars(item)),
                # v178: pin currently resolved global names by exact binding
                # identity. Missing names must remain absent. Never inspect
                # arbitrary attributes or invoke referenced global objects.
                snapshot_function_global_bindings(item),
                cell_proofs,
            ))
        if kind in (types.CodeType, type,
                    types.BuiltinFunctionType, types.MethodType,
                    types.MethodDescriptorType, types.WrapperDescriptorType,
                    types.GetSetDescriptorType, types.MemberDescriptorType):
            return ("opaque", kind, item)
        for base in type.__getattribute__(kind, "__mro__"):
            namespace = type.__getattribute__(base, "__dict__")
            if "__dict__" in namespace or "__slots__" in namespace:
                raise ValueError("stateful instance metadata not supported")
        # v166: a class with no Python-visible instance dictionary or slots
        # can still hide mutable native/C-extension state. Identity alone is
        # not proof of immutability. Only the exact featureless object type
        # may use the remaining generic identity fallback; audited executable
        # metadata types were handled explicitly above.
        if kind is object:
            return ("opaque", kind, item)
        if kind not in (dict, list, tuple):
            raise ValueError("unapproved opaque metadata type")
        marker = id(item)
        if marker in active:
            raise ValueError("cyclic metadata")
        active.add(marker)
        try:
            if kind is dict:
                if any(type(key) is not str for key in item):
                    raise ValueError("unexpected metadata dictionary key")
                payload = tuple((key, freeze(child, depth + 1))
                                for key, child in item.items())
            else:
                payload = tuple(freeze(child, depth + 1) for child in item)
            return ("container", kind, payload)
        finally:
            active.remove(marker)

    try:
        return freeze(value, 0)
    except (ValueError, RecursionError, RuntimeError, TypeError):
        return None


def snapshot_container_identity_tree(
        value: object, *, max_depth: int = 8, max_nodes: int = 256) -> object:
    """Bind exact built-in container identities within closure contents.

    The structural metadata freezer separately validates contents and cycles.
    Only exact dict/list/tuple objects are traversed; no custom hooks run.
    """
    budget = [max_nodes]
    active = set()

    def visit(item: object, depth: int) -> object:
        kind = type(item)
        if kind not in (dict, list, tuple):
            return None
        budget[0] -= 1
        if budget[0] < 0 or depth > max_depth or id(item) in active:
            raise ValueError("invalid or over-budget container identity graph")
        active.add(id(item))
        try:
            if kind is dict:
                children = tuple(
                    (key, visit(child, depth + 1))
                    for key, child in item.items()
                )
            else:
                children = tuple(visit(child, depth + 1) for child in item)
            return (kind, item, children)
        finally:
            active.remove(id(item))

    return visit(value, 0)


def verify_container_identity_tree(
        value: object, proof: object, *, max_depth: int = 8,
        max_nodes: int = 256) -> bool:
    """Require the same container objects at every nested path."""
    budget = [max_nodes]

    def visit(item: object, entry: object, depth: int) -> bool:
        kind = type(item)
        if kind not in (dict, list, tuple):
            return entry is None
        budget[0] -= 1
        if (budget[0] < 0 or depth > max_depth
                or type(entry) is not tuple or len(entry) != 3
                or entry[0] is not kind or entry[1] is not item
                or type(entry[2]) is not tuple
                or len(item) != len(entry[2])):
            return False
        if kind is dict:
            return (tuple(item) == tuple(key for key, _ in entry[2])
                    and all(visit(item[key], child, depth + 1)
                            for key, child in entry[2]))
        return all(visit(child, expected, depth + 1)
                   for child, expected in zip(item, entry[2]))

    try:
        return visit(value, proof, 0)
    except (ValueError, TypeError, RecursionError, RuntimeError, KeyError):
        return False


def snapshot_leaf_nested_containers(value, budget, active, depth=0):
    """Bounded identity-only tree; never call custom equality or hash."""
    kind = type(value)
    if kind is not list and kind is not dict and kind is not tuple:
        return None
    count = len(value)
    if depth > 8 or id(value) in active or count > budget[0]:
        raise ValueError("invalid or over-budget nested leaf container")
    active.add(id(value))
    try:
        # Charge before copying, and cap iteration even if the object grows.
        budget[0] -= count
        source = value.items() if kind is dict else value
        children = []
        for item in source:
            if len(children) >= count:
                raise ValueError("leaf container changed during snapshot")
            if kind is dict:
                key, child = item
                children.append((key, child,
                    snapshot_leaf_nested_containers(child, budget, active, depth + 1)))
            else:
                children.append((item,
                    snapshot_leaf_nested_containers(item, budget, active, depth + 1)))
        if len(children) != count or len(value) != count:
            raise ValueError("leaf container changed during snapshot")
        return (value, tuple(children))
    except RuntimeError as exc:
        raise ValueError("leaf container changed during snapshot") from exc
    finally:
        active.remove(id(value))


def verify_leaf_nested_containers(value, proof, budget, active, depth=0):
    kind = type(value)
    if kind is not list and kind is not dict and kind is not tuple:
        return proof is None
    if (depth > 8 or id(value) in active or type(proof) is not tuple
            or len(proof) != 2 or proof[0] is not value
            or type(proof[1]) is not tuple or len(proof[1]) != len(value)
            or len(proof[1]) > budget[0]):
        return False
    budget[0] -= len(proof[1])
    active.add(id(value))
    try:
        source = value.items() if kind is dict else value
        seen = 0
        for item, saved in zip(source, proof[1]):
            seen += 1
            if type(saved) is not tuple:
                return False
            if kind is dict:
                key, child = item
                if (len(saved) != 3 or key is not saved[0]
                        or child is not saved[1]
                        or not verify_leaf_nested_containers(
                            child, saved[2], budget, active, depth + 1)):
                    return False
            elif (len(saved) != 2 or item is not saved[0]
                    or not verify_leaf_nested_containers(
                        item, saved[1], budget, active, depth + 1)):
                return False
        return seen == len(proof[1]) == len(value)
    except RuntimeError:
        return False
    finally:
        active.remove(id(value))


def independently_verify_leaf_evidence(dependency: object, proof: object) -> bool:
    """Second, iterative verifier for the bounded in-process leaf evidence."""
    if type(dependency) is not types.FunctionType:
        return False
    if type(proof) is not tuple or len(proof) != 5:
        return False
    namespace, entries, builtin_namespace, code, owner = proof
    if (owner is not dependency or code is not dependency.__code__
            or namespace is not dependency.__globals__
            or builtin_namespace is not dependency.__builtins__
            or type(namespace) is not dict or type(builtin_namespace) is not dict
            or type(entries) is not tuple):
        return False
    names = code.co_names
    if (len(names) != len(entries) or len(names) > 256
            or any(type(name) is not str for name in names)
            or len(set(names)) != len(names)):
        return False
    remaining = 256
    try:
        for index, name in enumerate(names):
            entry = entries[index]
            if (type(entry) is not tuple or len(entry) != 8
                    or type(entry[0]) is not str or entry[0] != name):
                return False
            present = name in namespace
            fallback = not present and name in builtin_namespace
            if (entry[1] is not present or entry[3] is not fallback
                    or entry[2] is not (namespace[name] if present else None)
                    or entry[4] is not (builtin_namespace[name] if fallback else None)):
                return False
            root = entry[2] if present else entry[4]
            root_kind = type(root)
            if root_kind is not list and entry[5] is not None:
                return False
            if root_kind is not dict and entry[6] is not None:
                return False
            stack = [(root, entry[7], 0, ())]
            while stack:
                value, node, depth, ancestors = stack.pop()
                kind = type(value)
                if kind is not list and kind is not dict and kind is not tuple:
                    if node is not None:
                        return False
                    continue
                if (depth > 8 or id(value) in ancestors
                        or type(node) is not tuple or len(node) != 2
                        or node[0] is not value or type(node[1]) is not tuple):
                    return False
                count = len(node[1])
                if count > remaining or count != len(value):
                    return False
                remaining -= count
                shallow = entry[5] if depth == 0 and kind is list else (
                    entry[6] if depth == 0 and kind is dict else None)
                if depth == 0 and (kind is list or kind is dict):
                    if type(shallow) is not tuple or len(shallow) != count:
                        return False
                source = iter(value.items() if kind is dict else value)
                path = ancestors + (id(value),)
                for pos, saved in enumerate(node[1]):
                    current = next(source)
                    if type(saved) is not tuple:
                        return False
                    if kind is dict:
                        key, child = current
                        if len(saved) != 3 or saved[0] is not key or saved[1] is not child:
                            return False
                        if depth == 0:
                            pair = shallow[pos]
                            if (type(pair) is not tuple or len(pair) != 2
                                    or pair[0] is not key or pair[1] is not child):
                                return False
                        stack.append((child, saved[2], depth + 1, path))
                    else:
                        if len(saved) != 2 or saved[0] is not current:
                            return False
                        if depth == 0 and kind is list and shallow[pos] is not current:
                            return False
                        stack.append((current, saved[1], depth + 1, path))
                sentinel = object()
                if next(source, sentinel) is not sentinel or len(value) != count:
                    return False
        return (dependency.__code__ is code and dependency.__globals__ is namespace
                and dependency.__builtins__ is builtin_namespace)
    except (RuntimeError, StopIteration, KeyError, IndexError):
        return False


def verify_leaf_evidence_gateway(dependency: object, proof: object) -> bool:
    """Require explicit success from both bounded evidence verifiers."""
    try:
        if (_leaf_anchor_continuity_intact() is not True
                or _leaf_baseline_intact() is not True):
            return False
        primary = verify_leaf_global_bindings
        secondary = independently_verify_leaf_evidence
        # Pin code for exact Python functions; other callable references
        # receive identity-only checks without reading their attributes.
        if primary is secondary or verify_leaf_verifier_baseline(primary, secondary) is not True:
            return False
        primary_is_function = type(primary) is types.FunctionType
        secondary_is_function = type(secondary) is types.FunctionType
        primary_code = primary.__code__ if primary_is_function else None
        secondary_code = secondary.__code__ if secondary_is_function else None

        def unchanged():
            return (_leaf_anchor_continuity_intact() is True
                    and _leaf_baseline_intact() is True
                    and verify_leaf_verifier_baseline(primary, secondary) is True
                    and verify_leaf_global_bindings is primary
                    and independently_verify_leaf_evidence is secondary
                    and (not primary_is_function or primary.__code__ is primary_code)
                    and (not secondary_is_function or secondary.__code__ is secondary_code))

        if not unchanged() or primary(dependency, proof) is not True:
            return False
        if not unchanged() or secondary(dependency, proof) is not True:
            return False
        return unchanged()
    except Exception:
        # Verification errors never confer acceptance. Process-control
        # exceptions (BaseException) deliberately remain outside this gate.
        return False


def snapshot_leaf_global_bindings(dependency: object) -> tuple:
    """Bind bounded leaf globals and effective builtins without traversal."""
    if type(dependency) is not types.FunctionType:
        raise ValueError("invalid leaf function")
    namespace = dependency.__globals__
    builtin_namespace = dependency.__builtins__
    code = dependency.__code__
    names = code.co_names
    if (type(namespace) is not dict or type(builtin_namespace) is not dict
            or type(names) is not tuple
            or len(names) > 256 or any(type(name) is not str for name in names)
            or len(set(names)) != len(names)):
        raise ValueError("invalid leaf global names or namespace")
    entries = []
    nested_budget = [256]
    for name in names:
        present = name in namespace
        fallback = not present and name in builtin_namespace
        global_value = namespace.get(name) if present else None
        builtin_value = builtin_namespace.get(name) if fallback else None
        value = global_value if present else builtin_value
        # Derive shallow evidence from the bounded nested snapshot; do not
        # independently copy the same mutable container a second time.
        nested = snapshot_leaf_nested_containers(value, nested_budget, set())
        list_proof = None
        dict_proof = None
        if type(value) is list:
            list_proof = tuple(child[0] for child in nested[1])
        elif type(value) is dict:
            dict_proof = tuple((child[0], child[1]) for child in nested[1])
        entries.append((name, present, global_value, fallback,
                        builtin_value,
                        list_proof, dict_proof, nested))
    proof = (namespace, tuple(entries), builtin_namespace, code, dependency)
    if not verify_leaf_evidence_gateway(dependency, proof):
        raise ValueError("leaf bindings changed during snapshot")
    return proof


def verify_leaf_global_bindings(dependency: object, proof: object) -> bool:
    if (type(dependency) is not types.FunctionType
            or type(proof) is not tuple or len(proof) != 5
            or proof[4] is not dependency
            or type(proof[0]) is not dict
            or dependency.__globals__ is not proof[0]
            or type(proof[2]) is not dict
            or dependency.__builtins__ is not proof[2]
            or type(proof[3]) is not types.CodeType
            or dependency.__code__ is not proof[3]
            or type(proof[1]) is not tuple or len(proof[1]) > 256):
        return False
    names = dependency.__code__.co_names
    namespace = dependency.__globals__
    builtin_namespace = dependency.__builtins__
    if (type(names) is not tuple or len(names) != len(proof[1])
            or any(type(name) is not str for name in names)
            or len(set(names)) != len(names)):
        return False
    remaining_container_items = 256
    nested_budget = [256]
    for name, entry in zip(names, proof[1]):
        present = name in namespace
        fallback = not present and name in builtin_namespace
        if (type(entry) is not tuple or len(entry) != 8
                or type(entry[0]) is not str or entry[0] != name
                or type(entry[1]) is not bool or present is not entry[1]
                or namespace.get(name) is not entry[2]
                or type(entry[3]) is not bool or fallback is not entry[3]
                or (builtin_namespace.get(name) if fallback else None)
                is not entry[4]):
            return False
        value = entry[2] if present else entry[4]
        saved_list = entry[5]
        if type(value) is list:
            if (type(saved_list) is not tuple
                    or len(saved_list) > remaining_container_items
                    or len(value) != len(saved_list)
                    or any(current is not saved
                           for current, saved in zip(value, saved_list))
                    or len(value) != len(saved_list)):
                return False
            remaining_container_items -= len(saved_list)
        elif saved_list is not None:
            return False
        saved_dict = entry[6]
        if type(value) is dict:
            if (type(saved_dict) is not tuple
                    or len(saved_dict) > remaining_container_items
                    or len(value) != len(saved_dict)):
                return False
            try:
                for (key, item), pair in zip(value.items(), saved_dict):
                    if (type(pair) is not tuple or len(pair) != 2
                            or key is not pair[0] or item is not pair[1]):
                        return False
            except RuntimeError:
                return False
            if len(value) != len(saved_dict):
                return False
            remaining_container_items -= len(saved_dict)
        elif saved_dict is not None:
            return False
        if not verify_leaf_nested_containers(value, entry[7], nested_budget, set()):
            return False
    return True


# v208: capture the module-initialization identities before any gateway use.
_LEAF_VERIFIER_BASELINE = (
    verify_leaf_global_bindings, verify_leaf_global_bindings.__code__,
    independently_verify_leaf_evidence, independently_verify_leaf_evidence.__code__,
)


def verify_leaf_verifier_baseline(primary: object, secondary: object) -> bool:
    """Reject substitutions predating gateway entry against the local baseline."""
    baseline = _LEAF_VERIFIER_BASELINE
    return (type(baseline) is tuple and len(baseline) == 4
            and type(primary) is types.FunctionType
            and type(secondary) is types.FunctionType
            and primary is not secondary
            and primary is baseline[0] and primary.__code__ is baseline[1]
            and secondary is baseline[2] and secondary.__code__ is baseline[3])


# v209: separate reference anchor for the module-initialization baseline.
def _make_leaf_baseline_integrity_check(baseline, checker):
    checker_code = checker.__code__

    def intact():
        return (_LEAF_VERIFIER_BASELINE is baseline
                and verify_leaf_verifier_baseline is checker
                and checker.__code__ is checker_code)

    return intact


_leaf_baseline_intact = _make_leaf_baseline_integrity_check(
    _LEAF_VERIFIER_BASELINE, verify_leaf_verifier_baseline)

# v210: capture the exact integrity anchor and its closure before gateway use.
def _make_leaf_anchor_continuity_check(anchor):
    code = anchor.__code__
    cells = anchor.__closure__
    contents = tuple(cell.cell_contents for cell in cells)

    def intact():
        current = _leaf_baseline_intact
        return (current is anchor
                and current.__code__ is code
                and current.__closure__ is cells
                and all(cell.cell_contents is saved
                        for cell, saved in zip(cells, contents)))

    return intact


_leaf_anchor_continuity_intact = _make_leaf_anchor_continuity_check(
    _leaf_baseline_intact)


def snapshot_one_hop_dependency_metadata(dependency: object) -> tuple:
    """Bounded structural and nested identity evidence for one-hop defaults."""
    if type(dependency) is not types.FunctionType:
        raise ValueError("one-hop dependency must be an exact function")
    channels = (
        dependency.__defaults__,
        dependency.__kwdefaults__,
        dependency.__annotations__,
    )
    frozen = tuple(freeze_factory_metadata_tree(channel) for channel in channels)
    if any(entry is None for entry in frozen):
        raise ValueError("unsupported one-hop dependency metadata")
    identities = tuple(snapshot_container_identity_tree(channel)
                       for channel in channels)
    # v190: pin one-hop dependency custom attributes as well as defaults.
    attributes = vars(dependency)
    attributes_frozen = freeze_factory_metadata_tree(attributes)
    if attributes_frozen is None:
        raise ValueError("unsupported one-hop dependency attributes")
    attributes_graph = snapshot_container_identity_tree(attributes)
    # v191: one-hop function identity labels are independently mutable.
    labels = (
        dependency.__name__, dependency.__qualname__,
        dependency.__module__, dependency.__doc__,
    )
    label_proofs = tuple(freeze_factory_metadata_tree(label) for label in labels)
    if any(proof is None for proof in label_proofs):
        raise ValueError("unsupported one-hop dependency identity label")
    # v192: bind exact closure cells, captured contents and nested identities.
    # This is a one-hop snapshot; it never recursively follows global names.
    closure_proof = snapshot_global_callback_closure(dependency)
    return (frozen, identities, attributes, attributes_frozen,
            attributes_graph, label_proofs, closure_proof,
            snapshot_leaf_global_bindings(dependency))


def verify_one_hop_dependency_metadata(
        dependency: object, proof: object) -> bool:
    """Require both current contents and nested object identities."""
    if (type(dependency) is not types.FunctionType
            or type(proof) is not tuple or len(proof) != 8
            or type(proof[0]) is not tuple or len(proof[0]) != 3
            or type(proof[1]) is not tuple or len(proof[1]) != 3
            or type(proof[5]) is not tuple or len(proof[5]) != 4):
        return False
    channels = (
        dependency.__defaults__, dependency.__kwdefaults__,
        dependency.__annotations__,
    )
    attributes = vars(dependency)
    return (
        all(
            verify_factory_metadata_tree(channel, frozen)
            and verify_container_identity_tree(channel, graph)
            for channel, frozen, graph in zip(channels, proof[0], proof[1])
        )
        and attributes is proof[2]
        and verify_factory_metadata_tree(attributes, proof[3])
        and verify_container_identity_tree(attributes, proof[4])
        and all(
            verify_factory_metadata_tree(value, saved)
            for value, saved in zip(
                (dependency.__name__, dependency.__qualname__,
                 dependency.__module__, dependency.__doc__), proof[5])
        )
        and verify_function_closure_cells(
            dependency.__closure__, dependency.__code__.co_freevars, proof[6])
        and verify_leaf_evidence_gateway(dependency, proof[7])
    )


def snapshot_callback_own_global_bindings(
        callback: object, *, max_names: int = 256) -> tuple:
    """Bind callback's own global names without recursive callback inspection."""
    if type(callback) is not types.FunctionType:
        raise ValueError("callback must be an exact Python function")
    namespace = callback.__globals__
    names = callback.__code__.co_names
    if (type(namespace) is not dict or type(names) is not tuple
            or len(names) > max_names
            or any(type(name) is not str for name in names)
            or len(set(names)) != len(names)):
        raise ValueError("invalid callback global names")
    # v187: a global function object may retain identity while its code
    # changes. Pin one-hop code identity without recursive traversal.
    return (namespace, tuple(
        (
            name, name in namespace,
            namespace[name] if name in namespace else None,
            (namespace[name].__code__
             if name in namespace and type(namespace[name]) is types.FunctionType
             else None),
            # v188: one-hop execution metadata identity, no recursive walk.
            (namespace[name].__defaults__
             if name in namespace and type(namespace[name]) is types.FunctionType
             else None),
            (namespace[name].__kwdefaults__
             if name in namespace and type(namespace[name]) is types.FunctionType
             else None),
            (namespace[name].__annotations__
             if name in namespace and type(namespace[name]) is types.FunctionType
             else None),
            # v189: one-hop value+container continuity; no dependency recursion.
            (snapshot_one_hop_dependency_metadata(namespace[name])
             if name in namespace and type(namespace[name]) is types.FunctionType
             else None),
        )
        for name in names
    ))


def verify_callback_own_global_bindings(
        callback: object, proof: object) -> bool:
    """Reject presence or reference changes without following transitive functions."""
    if (type(callback) is not types.FunctionType
            or type(proof) is not tuple or len(proof) != 2
            or type(proof[0]) is not dict
            or callback.__globals__ is not proof[0]
            or type(proof[1]) is not tuple
            or len(proof[1]) > 256):
        return False
    names = callback.__code__.co_names
    if (type(names) is not tuple or len(names) != len(proof[1])
            or any(type(name) is not str for name in names)
            or len(set(names)) != len(names)):
        return False
    namespace = callback.__globals__
    for name, saved in zip(names, proof[1]):
        if (type(saved) is not tuple or len(saved) != 8
                or type(saved[0]) is not str or saved[0] != name
                or type(saved[1]) is not bool
                or (name in namespace) is not saved[1]):
            return False
        if saved[1]:
            current = namespace[name]
            if current is not saved[2]:
                return False
            if type(current) is types.FunctionType:
                if (type(saved[3]) is not types.CodeType
                        or current.__code__ is not saved[3]
                        or current.__defaults__ is not saved[4]
                        or current.__kwdefaults__ is not saved[5]
                        or current.__annotations__ is not saved[6]
                        or not verify_one_hop_dependency_metadata(
                            current, saved[7])):
                    return False
            elif any(part is not None for part in saved[3:]):
                return False
        elif saved[2] is not None or any(
                part is not None for part in saved[3:]):
            return False
    return True


def snapshot_global_callback_closure(callback: object) -> tuple | None:
    """Bind the exact closure cells, captured objects and bounded content."""
    if type(callback) is not types.FunctionType:
        raise ValueError("callback must be an exact Python function")
    names = callback.__code__.co_freevars
    cells = callback.__closure__
    if (type(names) is not tuple
            or any(type(name) is not str for name in names)
            or len(set(names)) != len(names)
            or (cells is None and bool(names))):
        raise ValueError("invalid callback closure names")
    if cells is None:
        return None
    if (type(cells) is not tuple or len(cells) != len(names)
            or len({id(cell) for cell in cells}) != len(cells)):
        raise ValueError("invalid callback closure cells")
    result = []
    for name, cell in zip(names, cells):
        if type(cell) is not types.CellType:
            raise ValueError("invalid closure cell type")
        captured = cell.cell_contents
        structure = freeze_factory_metadata_tree(captured)
        if structure is None:
            raise ValueError("unsupported captured callback metadata")
        result.append((
            name, cell, structure, captured,
            snapshot_container_identity_tree(captured),
        ))
    return tuple(result)


def snapshot_global_callback_metadata_tree(callback: object) -> tuple:
    """Freeze three execution-metadata channels of an exact Python function."""
    if type(callback) is not types.FunctionType:
        raise ValueError("global callback must be an exact Python function")
    channels = (
        callback.__defaults__,
        callback.__kwdefaults__,
        callback.__annotations__,
    )
    snapshots = tuple(freeze_factory_metadata_tree(item) for item in channels)
    if any(snapshot is None for snapshot in snapshots):
        raise ValueError("unsafe global callback metadata state")
    # v182: structural equality alone misses replacement of a nested
    # container by an equal-content object. Require original identities.
    graphs = tuple(snapshot_container_identity_tree(item) for item in channels)
    # v183: global callbacks can retain their code and defaults while custom
    # function attributes change. Pin identity, content and nested containers.
    attributes = vars(callback)
    attributes_snapshot = freeze_factory_metadata_tree(attributes)
    if attributes_snapshot is None:
        raise ValueError("unsafe global callback attributes")
    attributes_graph = snapshot_container_identity_tree(attributes)
    # v184: mutable public identity labels can be edited without changing
    # a referenced callback's code, defaults or attribute dictionary.
    labels = (
        callback.__name__, callback.__qualname__,
        callback.__module__, callback.__doc__,
    )
    label_proofs = tuple(freeze_factory_metadata_tree(label) for label in labels)
    if any(proof is None for proof in label_proofs):
        raise ValueError("unsafe global callback identity labels")
    return (snapshots, graphs, attributes, attributes_snapshot,
            attributes_graph, label_proofs,
            snapshot_global_callback_closure(callback),
            snapshot_callback_own_global_bindings(callback))


def verify_global_callback_metadata_tree(callback: object, proof: object) -> bool:
    """Validate metadata contents without executing the referenced callback."""
    if (type(callback) is not types.FunctionType or type(proof) is not tuple
            or len(proof) != 8 or type(proof[0]) is not tuple
            or type(proof[1]) is not tuple
            or len(proof[0]) != 3 or len(proof[1]) != 3
            or type(proof[5]) is not tuple or len(proof[5]) != 4):
        return False
    channels = (
        callback.__defaults__, callback.__kwdefaults__,
        callback.__annotations__,
    )
    attributes = vars(callback)
    return (
        all(
            verify_factory_metadata_tree(value, snapshot)
            and verify_container_identity_tree(value, graph)
            for value, snapshot, graph in zip(channels, proof[0], proof[1])
        )
        and attributes is proof[2]
        and verify_factory_metadata_tree(attributes, proof[3])
        and verify_container_identity_tree(attributes, proof[4])
        and all(
            verify_factory_metadata_tree(value, saved)
            for value, saved in zip(
                (callback.__name__, callback.__qualname__,
                 callback.__module__, callback.__doc__), proof[5])
        )
        and verify_function_closure_cells(
            callback.__closure__, callback.__code__.co_freevars, proof[6])
        and verify_callback_own_global_bindings(callback, proof[7])
    )


def snapshot_function_global_bindings(fn: object, *, max_names: int = 256) -> tuple:
    """Pin global-dict identity and present/absent co_names bindings."""
    if type(fn) is not types.FunctionType:
        raise ValueError("function required")
    namespace = fn.__globals__
    names = fn.__code__.co_names
    if (type(namespace) is not dict or type(names) is not tuple
            or len(names) > max_names
            or any(type(name) is not str for name in names)
            or len(set(names)) != len(names)):
        raise ValueError("invalid function global names")
    # v179: a global function object can retain identity while its code
    # changes in place. Bind its exact code object without invoking it.
    entries = tuple(
        (
            name, name in namespace, namespace.get(name),
            (namespace[name].__code__
             if name in namespace and type(namespace[name]) is types.FunctionType
             else None),
            # v180: identity-pin referenced global function execution metadata.
            # Do not recurse into global callbacks or invoke their hooks.
            (namespace[name].__defaults__
             if name in namespace and type(namespace[name]) is types.FunctionType
             else None),
            (namespace[name].__kwdefaults__
             if name in namespace and type(namespace[name]) is types.FunctionType
             else None),
            (namespace[name].__annotations__
             if name in namespace and type(namespace[name]) is types.FunctionType
             else None),
            # v181: bounded snapshots capture in-place metadata modifications.
            (snapshot_global_callback_metadata_tree(namespace[name])
             if name in namespace and type(namespace[name]) is types.FunctionType
             else None),
        )
        for name in names
    )
    return (namespace, entries)


def verify_function_global_bindings(fn: object, proof: object) -> bool:
    """Reject changed identity or presence of function code-name bindings."""
    if (type(fn) is not types.FunctionType
            or type(proof) is not tuple or len(proof) != 2
            or type(proof[0]) is not dict
            or fn.__globals__ is not proof[0]
            or type(proof[1]) is not tuple
            or len(proof[1]) > 256):
        return False
    names = fn.__code__.co_names
    if (type(names) is not tuple or len(names) != len(proof[1])
            or any(type(name) is not str for name in names)
            or len(set(names)) != len(names)):
        return False
    namespace = fn.__globals__
    for name, entry in zip(names, proof[1]):
        if (type(entry) is not tuple or len(entry) != 8
                or type(entry[0]) is not str or entry[0] != name
                or type(entry[1]) is not bool):
            return False
        present = name in namespace
        if present is not entry[1]:
            return False
        if present and namespace[name] is not entry[2]:
            return False
        if present and type(namespace[name]) is types.FunctionType:
            target = namespace[name]
            if (type(entry[3]) is not types.CodeType
                    or target.__code__ is not entry[3]
                    or target.__defaults__ is not entry[4]
                    or target.__kwdefaults__ is not entry[5]
                    or target.__annotations__ is not entry[6]
                    or not verify_global_callback_metadata_tree(target, entry[7])):
                return False
        elif any(item is not None for item in entry[3:]):
            return False
    return True


def verify_function_closure_cells(
        cells: object, freevars: object, proof: object) -> bool:
    """Require one distinct cell per ordered free variable and bound contents."""
    if (type(freevars) is not tuple
            or any(type(name) is not str for name in freevars)
            or len(set(freevars)) != len(freevars)):
        return False
    if cells is None:
        return proof is None and not freevars
    if (type(cells) is not tuple or type(proof) is not tuple
            or len(cells) != len(proof)
            or len(cells) != len(freevars)
            or len({id(cell) for cell in cells}) != len(cells)):
        return False
    try:
        for name, cell, entry in zip(freevars, cells, proof):
            if (type(cell) is not types.CellType
                    or type(entry) is not tuple or len(entry) != 5
                    or entry[0] != name or entry[1] is not cell
                    or cell.cell_contents is not entry[3]
                    or not verify_factory_metadata_tree(cell.cell_contents, entry[2])
                    or not verify_container_identity_tree(
                        cell.cell_contents, entry[4])):
                return False
    except (ValueError, TypeError, RecursionError, RuntimeError):
        return False
    return True


def verify_factory_metadata_tree(value: object, snapshot: object) -> bool:
    """Compare frozen structural metadata without executing custom equality."""
    if type(snapshot) is not tuple or len(snapshot) != 3:
        return False
    tag, expected_type, saved = snapshot
    if type(value) is not expected_type:
        return False
    if tag == "function_identity_metadata":
        return (type(value) is types.FunctionType
                and type(saved) is tuple and len(saved) == 20
                and saved[0] is value and type(saved[1]) is types.CodeType
                and value.__code__ is saved[1]
                and verify_factory_metadata_tree(value.__defaults__, saved[2])
                and verify_factory_metadata_tree(value.__kwdefaults__, saved[3])
                and verify_factory_metadata_tree(value.__annotations__, saved[4])
                and verify_factory_metadata_tree(vars(value), saved[5])
                and verify_factory_metadata_tree(value.__name__, saved[6])
                and verify_factory_metadata_tree(value.__qualname__, saved[7])
                and verify_factory_metadata_tree(value.__module__, saved[8])
                and verify_factory_metadata_tree(value.__doc__, saved[9])
                and value.__defaults__ is saved[10]
                and value.__kwdefaults__ is saved[11]
                and value.__annotations__ is saved[12]
                and vars(value) is saved[13]
                and verify_container_identity_tree(value.__defaults__, saved[14])
                and verify_container_identity_tree(value.__kwdefaults__, saved[15])
                and verify_container_identity_tree(value.__annotations__, saved[16])
                and verify_container_identity_tree(vars(value), saved[17])
                and verify_function_global_bindings(value, saved[18])
                and verify_function_closure_cells(
                    value.__closure__, value.__code__.co_freevars, saved[19]))
    if tag == "opaque":
        return value is saved
    if tag == "bytearray":
        return (type(value) is bytearray and type(saved) is bytes
                and len(value) <= 65536 and bytes(value) == saved)
    if tag == "float_hex":
        return (type(value) is float and type(saved) is str
                and value.hex() not in ("nan", "inf", "-inf")
                and value.hex() == saved)
    if tag == "scalar":
        return type(value) in (str, bytes, int, bool, type(None)) and value == saved
    if tag != "container" or expected_type not in (dict, list, tuple):
        return False
    if type(saved) is not tuple:
        return False
    if expected_type is dict:
        # Python dict iteration order is observable execution state. Existing
        # key/value checks alone permit pop-and-reinsert reordering of the
        # same dictionary object. Compare the exact insertion-order sequence.
        if (len(value) != len(saved)
                or any(type(key) is not str for key in value)
                or tuple(value) != tuple(key for key, _child in saved)):
            return False
        for key, child in saved:
            if not verify_factory_metadata_tree(value[key], child):
                return False
        return True
    return (len(value) == len(saved)
            and all(verify_factory_metadata_tree(item, child)
                    for item, child in zip(value, saved)))


def snapshot_factory_nested_method_metadata(metadata_snapshot: object) -> tuple | None:
    """Freeze nested metadata for both pinned wrapper methods."""
    if type(metadata_snapshot) is not tuple or len(metadata_snapshot) != 2:
        return None
    snapshots = []
    for entry in metadata_snapshot:
        if type(entry) is not tuple or len(entry) != 4:
            return None
        fn = entry[0]
        attributes = freeze_factory_metadata_tree(vars(fn))
        annotations = freeze_factory_metadata_tree(fn.__annotations__)
        if attributes is None or annotations is None:
            return None
        snapshots.append((fn, attributes, annotations))
    return tuple(snapshots)


def verify_factory_nested_method_metadata(metadata_snapshot: object,
                                          nested_snapshot: object) -> bool:
    """Refuse in-place nested list/dict edits in function attributes/annotations."""
    if type(nested_snapshot) is not tuple or len(nested_snapshot) != 2:
        return False
    try:
        for original, frozen in zip(metadata_snapshot, nested_snapshot):
            if type(original) is not tuple or len(original) != 4:
                return False
            if type(frozen) is not tuple or len(frozen) != 3:
                return False
            fn, attributes, annotations = frozen
            if (fn is not original[0]
                    or not verify_factory_metadata_tree(vars(fn), attributes)
                    or not verify_factory_metadata_tree(fn.__annotations__, annotations)):
                return False
        return True
    except (AttributeError, TypeError, RecursionError, RuntimeError):
        return False


def snapshot_factory_stream_parameter_state(code_snapshot: object) -> tuple | None:
    """Freeze mutable default/keyword-default values in pinned wrapper methods."""
    if type(code_snapshot) is not tuple or len(code_snapshot) != 2:
        return None
    snapshots = []
    try:
        for entry in code_snapshot:
            if type(entry) is not tuple or len(entry) != 5:
                return None
            fn = entry[0]
            if type(fn) is not type(snapshot_factory_stream_parameter_state):
                return None
            defaults = freeze_factory_metadata_tree(fn.__defaults__)
            kwdefaults = freeze_factory_metadata_tree(fn.__kwdefaults__)
            if defaults is None or kwdefaults is None:
                return None
            # The audited unittest methods must not capture closure variables.
            if fn.__closure__ is not None:
                return None
            snapshots.append((fn, defaults, kwdefaults))
        return tuple(snapshots)
    except (AttributeError, TypeError):
        return None


def verify_factory_stream_parameter_state(code_snapshot: object,
                                          parameter_snapshot: object) -> bool:
    """Deny in-place parameter-value mutations at each factory checkpoint."""
    if (type(code_snapshot) is not tuple or len(code_snapshot) != 2
            or type(parameter_snapshot) is not tuple or len(parameter_snapshot) != 2):
        return False
    try:
        for code_entry, state in zip(code_snapshot, parameter_snapshot):
            if (type(code_entry) is not tuple or len(code_entry) != 5
                    or type(state) is not tuple or len(state) != 3):
                return False
            fn, defaults, kwdefaults = state
            if (fn is not code_entry[0] or fn.__closure__ is not None
                    or not verify_factory_metadata_tree(fn.__defaults__, defaults)
                    or not verify_factory_metadata_tree(fn.__kwdefaults__, kwdefaults)):
                return False
        return True
    except (AttributeError, TypeError, RecursionError, RuntimeError):
        return False


def snapshot_factory_container_identity(root: object) -> tuple | None:
    """Retain every reachable built-in container at its structural path.

    Strong references prevent id reuse. Repeated aliases are intentionally
    recorded at each path. The v118 bounded structural snapshot first rejects
    cycles, oversized structures, exotic dictionary keys and excess depth.
    """
    if freeze_factory_metadata_tree(root) is None:
        return None
    nodes = []

    def walk(value, path):
        if type(value) not in (dict, list, tuple, bytearray):
            return
        nodes.append((path, value))
        if type(value) is bytearray:
            return
        if type(value) is dict:
            for key, child in value.items():
                walk(child, path + (key,))
        else:
            for index, child in enumerate(value):
                walk(child, path + (index,))

    try:
        walk(root, ())
        return tuple(nodes)
    except (TypeError, RuntimeError, RecursionError):
        return None


def verify_factory_container_identity(root: object, snapshot: object) -> bool:
    """Refuse swapped equal-content containers or changed alias topology."""
    if type(snapshot) is not tuple:
        return False
    current = snapshot_factory_container_identity(root)
    if current is None or len(current) != len(snapshot):
        return False
    try:
        for (path, node), saved in zip(current, snapshot):
            if (type(saved) is not tuple or len(saved) != 2
                    or type(saved[0]) is not tuple
                    or path != saved[0] or node is not saved[1]):
                return False
        return True
    except (TypeError, ValueError):
        return False


def snapshot_factory_stream_container_identities(
        code_snapshot: object) -> tuple | None:
    """Pin nested metadata and default-container identities for both methods."""
    if type(code_snapshot) is not tuple or len(code_snapshot) != 2:
        return None
    records = []
    try:
        for entry in code_snapshot:
            if type(entry) is not tuple or len(entry) != 5:
                return None
            fn = entry[0]
            roots = (vars(fn), fn.__annotations__, fn.__defaults__,
                     fn.__kwdefaults__)
            frozen = tuple(snapshot_factory_container_identity(root)
                           for root in roots)
            if any(record is None for record in frozen):
                return None
            records.append((fn, frozen))
        return tuple(records)
    except (TypeError, AttributeError):
        return None


def verify_factory_stream_container_identities(code_snapshot: object,
                                               identity_snapshot: object) -> bool:
    """Check all four metadata/default roots at each factory checkpoint."""
    if (type(code_snapshot) is not tuple or len(code_snapshot) != 2
            or type(identity_snapshot) is not tuple or len(identity_snapshot) != 2):
        return False
    try:
        for code_entry, record in zip(code_snapshot, identity_snapshot):
            if (type(record) is not tuple or len(record) != 2
                    or record[0] is not code_entry[0]
                    or type(record[1]) is not tuple or len(record[1]) != 4):
                return False
            fn = record[0]
            roots = (vars(fn), fn.__annotations__, fn.__defaults__,
                     fn.__kwdefaults__)
            if any(not verify_factory_container_identity(root, saved)
                   for root, saved in zip(roots, record[1])):
                return False
        return True
    except (AttributeError, TypeError, RuntimeError, RecursionError):
        return False


def verify_factory_probe_runner_configuration_binding(runner: object,
                                                      first: object,
                                                      second: object) -> bool:
    """Require both factory collectors to inherit the exact runner settings.

    This checks the result constructor contract without running tests: both
    inert collectors must retain the runner-owned output stream and the
    original descriptions/verbosity values, with no silent redirection.
    """
    if (first is second
            or not verify_text_test_runner_configuration(runner)):
        return False
    try:
        runner_state = vars(runner)
        for result in (first, second):
            if type(result) is not TrackingTextTestResult:
                return False
            state = vars(result)
            if (state.get("stream") is not runner_state.get("stream")
                    or type(state.get("descriptions")) is not bool
                    or state["descriptions"] is not runner_state.get("descriptions")
                    or type(runner_state.get("verbosity")) is not int
                    or state.get("showAll") is not (runner_state["verbosity"] > 1)
                    or state.get("dots") is not (runner_state["verbosity"] == 1)):
                return False
        return True
    except (AttributeError, TypeError, ValueError, KeyError):
        return False


def verify_runner_result_factory_output(runner: object, callback_snapshot: object,
                                        subtest_snapshot: object = None,
                                        lifecycle_snapshot: object = None,
                                        verdict_snapshot: object = None,
                                        base_snapshot: object = None,
                                        text_snapshot: object = None) -> bool:
    """Create one inert probe result and verify its evidence contract.

    This is a pre-execution factory probe: no tests are run or identities
    issued. A poisoned factory returning an untracked collector fails closed.
    """
    if (not verify_text_test_runner_configuration(runner)
            or not verify_runner_instance_method_bindings(runner)):
        return False
    try:
        stream_snapshot = snapshot_factory_runner_stream_delegate(runner)
        dispatch_snapshot = snapshot_factory_stream_dispatch(runner)
        method_snapshot = snapshot_factory_stream_method_code(dispatch_snapshot)
        metadata_snapshot = snapshot_factory_stream_method_metadata(method_snapshot)
        nested_snapshot = snapshot_factory_nested_method_metadata(metadata_snapshot)
        parameter_snapshot = snapshot_factory_stream_parameter_state(method_snapshot)
        identity_snapshot = snapshot_factory_stream_container_identities(method_snapshot)
        if (stream_snapshot is None or dispatch_snapshot is None
                or method_snapshot is None or metadata_snapshot is None
                or nested_snapshot is None or parameter_snapshot is None
                or identity_snapshot is None):
            return False
        # Two separate retained probe objects expose reused collectors and
        # factories that alternate between clean and contaminated outputs.
        first = runner._makeResult()
        if not (verify_factory_stream_method_code(runner, stream_snapshot, dispatch_snapshot,
                                                  method_snapshot)
                and verify_factory_stream_method_metadata(method_snapshot, metadata_snapshot)
                and verify_factory_nested_method_metadata(metadata_snapshot, nested_snapshot)
                and verify_factory_stream_parameter_state(method_snapshot, parameter_snapshot)
                and verify_factory_stream_container_identities(method_snapshot, identity_snapshot)):
            return False
        second = runner._makeResult()
        if (not (verify_factory_stream_method_code(runner, stream_snapshot, dispatch_snapshot,
                                                  method_snapshot)
                and verify_factory_stream_method_metadata(method_snapshot, metadata_snapshot)
                and verify_factory_nested_method_metadata(metadata_snapshot, nested_snapshot)
                and verify_factory_stream_parameter_state(method_snapshot, parameter_snapshot)
                and verify_factory_stream_container_identities(method_snapshot, identity_snapshot))
                or first is second):
            return False
        if not verify_factory_probe_runner_configuration_binding(runner, first, second):
            return False
        for result in (first, second):
            if (not verify_tracking_result_instance_bindings(result, callback_snapshot)
                    or type(result.testsRun) is not int or result.testsRun != 0):
                return False
            state = vars(result)
            if (not all(type(state.get(name)) is list and not state[name]
                        for name in RESULT_INITIAL_LIST_FIELDS)
                    or not verify_result_initial_standard_state(result)):
                return False
        if subtest_snapshot is None:
            subtest_snapshot = snapshot_subtest_result_callback()
        if lifecycle_snapshot is None:
            lifecycle_snapshot = snapshot_result_run_lifecycle()
        if verdict_snapshot is None:
            verdict_snapshot = snapshot_result_verdict_method()
        if base_snapshot is None:
            base_snapshot = snapshot_base_result_callbacks()
        if text_snapshot is None:
            text_snapshot = snapshot_text_result_callbacks()
        return ((verify_factory_stream_method_code(runner, stream_snapshot, dispatch_snapshot,
                                                  method_snapshot)
                and verify_factory_stream_method_metadata(method_snapshot, metadata_snapshot)
                and verify_factory_nested_method_metadata(metadata_snapshot, nested_snapshot)
                and verify_factory_stream_parameter_state(method_snapshot, parameter_snapshot)
                and verify_factory_stream_container_identities(method_snapshot, identity_snapshot))
                and verify_factory_probe_runner_configuration_binding(runner, first, second)
                and verify_result_probe_journal_independence(first, second)
                and verify_factory_probe_subtest_bindings(first, second, subtest_snapshot)
                and verify_factory_probe_run_lifecycle_bindings(first, second,
                                                                lifecycle_snapshot)
                and verify_factory_probe_verdict_execution(first, second,
                                                           verdict_snapshot,
                                                           subtest_snapshot,
                                                           lifecycle_snapshot,
                                                           callback_snapshot,
                                                           base_snapshot,
                                                           text_snapshot))
    except (AttributeError, TypeError, ValueError):
        return False


BASE_RESULT_CALLBACK_METHODS = (
    "startTest", "stopTest", "addSuccess", "addFailure", "addError",
    "addSkip", "addExpectedFailure", "addUnexpectedSuccess",
)


def snapshot_base_result_callbacks() -> dict | None:
    """Pin upstream unittest.TestResult evidence callbacks and their code."""
    snapshot = {}
    for name in BASE_RESULT_CALLBACK_METHODS:
        function = vars(unittest.TestResult).get(name)
        if type(function) is not type(snapshot_base_result_callbacks):
            return None
        metadata = vars(function)
        if set(metadata) - {"__wrapped__"}:
            return None
        wrapped = metadata.get("__wrapped__")
        if wrapped is not None and type(wrapped) is not type(snapshot_base_result_callbacks):
            return None
        wrapped_snapshot = (wrapped, wrapped.__code__) if wrapped is not None else None
        snapshot[name] = (function, function.__code__, wrapped_snapshot)
    return snapshot


def verify_base_result_callback_snapshot(snapshot: object) -> bool:
    """Fail closed if an upstream result callback or its code changed."""
    if type(snapshot) is not dict or set(snapshot) != set(BASE_RESULT_CALLBACK_METHODS):
        return False
    for name, pair in snapshot.items():
        if (type(pair) is not tuple or len(pair) != 3
                or type(pair[0]) is not type(snapshot_base_result_callbacks)
                or type(pair[1]) is not type(snapshot_base_result_callbacks.__code__)
                or vars(unittest.TestResult).get(name) is not pair[0]
                or pair[0].__code__ is not pair[1]):
            return False
    return True


def snapshot_text_result_callbacks() -> dict | None:
    """Pin resolved TextTestResult methods used by our result subclass.

    This covers intermediate TextTestResult overrides as well as inherited
    TestResult callbacks. Method objects and code are checked after execution.
    """
    snapshot = {}
    for name in BASE_RESULT_CALLBACK_METHODS:
        method = inspect.getattr_static(unittest.TextTestResult, name, None)
        if type(method) is not type(snapshot_text_result_callbacks):
            return None
        snapshot[name] = (method, method.__code__)
    return snapshot


def verify_text_result_callback_snapshot(snapshot: object) -> bool:
    """Fail closed on changed TextTestResult dispatch or executable code."""
    if type(snapshot) is not dict or set(snapshot) != set(BASE_RESULT_CALLBACK_METHODS):
        return False
    try:
        for name, pair in snapshot.items():
            if (type(pair) is not tuple or len(pair) != 2
                    or type(pair[0]) is not type(snapshot_text_result_callbacks)
                    or type(pair[1]) is not type(snapshot_text_result_callbacks.__code__)
                    or inspect.getattr_static(unittest.TextTestResult, name, None) is not pair[0]
                    or pair[0].__code__ is not pair[1]):
                return False
        return True
    except (AttributeError, TypeError):
        return False


def verify_text_result_callback_parameters(snapshot: object) -> bool:
    """Deny runtime changes to intermediate result callback defaults/metadata.

    The eight standard TextTestResult callback implementations do not use
    positional defaults, keyword defaults, or dynamic function attributes.
    Method identity and executable code remain checked separately by v85.
    """
    if not verify_text_result_callback_snapshot(snapshot):
        return False
    try:
        for function, _code in snapshot.values():
            if (function.__defaults__ is not None
                    or function.__kwdefaults__ is not None
                    or type(function.__dict__) is not dict
                    or function.__dict__):
                return False
        return True
    except (AttributeError, TypeError):
        return False


def verify_base_result_callback_parameters(snapshot: object) -> bool:
    """Require base unittest callback functions to retain clean parameters.

    This complements the identity/code pinning of v83-v84 and prevents
    persistent defaults or metadata modifications that preserve __code__.
    """
    if not verify_base_result_callback_snapshot(snapshot):
        return False
    try:
        for function, _code, wrapped_snapshot in snapshot.values():
            metadata = vars(function)
            if (function.__defaults__ is not None
                    or function.__kwdefaults__ is not None
                    or type(metadata) is not dict
                    or set(metadata) - {"__wrapped__"}):
                return False
            wrapped = metadata.get("__wrapped__")
            if wrapped_snapshot is None:
                if wrapped is not None:
                    return False
            elif (type(wrapped_snapshot) is not tuple
                  or len(wrapped_snapshot) != 2
                  or wrapped is not wrapped_snapshot[0]
                  or type(wrapped) is not type(verify_base_result_callback_parameters)
                  or wrapped.__code__ is not wrapped_snapshot[1]
                  or wrapped.__defaults__ is not None
                  or wrapped.__kwdefaults__ is not None
                  or type(vars(wrapped)) is not dict
                  or vars(wrapped)):
                return False
        return True
    except (AttributeError, TypeError):
        return False


RESULT_RUN_LIFECYCLE_METHODS = ("startTestRun", "stopTestRun", "stop")


def snapshot_result_run_lifecycle() -> dict | None:
    """Pin upstream unittest.TestResult run-control methods and their code."""
    snapshot = {}
    for name in RESULT_RUN_LIFECYCLE_METHODS:
        method = vars(unittest.TestResult).get(name)
        if type(method) is not type(snapshot_result_run_lifecycle):
            return None
        snapshot[name] = (method, method.__code__)
    return snapshot


def verify_result_run_lifecycle(snapshot: object) -> bool:
    """Reject changed run-control methods, executable code and defaults."""
    if type(snapshot) is not dict or set(snapshot) != set(RESULT_RUN_LIFECYCLE_METHODS):
        return False
    try:
        for name, pair in snapshot.items():
            if (type(pair) is not tuple or len(pair) != 2
                    or type(pair[0]) is not type(verify_result_run_lifecycle)
                    or type(pair[1]) is not type(verify_result_run_lifecycle.__code__)
                    or vars(unittest.TestResult).get(name) is not pair[0]
                    or pair[0].__code__ is not pair[1]
                    or pair[0].__defaults__ is not None
                    or pair[0].__kwdefaults__ is not None
                    or type(vars(pair[0])) is not dict
                    or vars(pair[0])):
                return False
        return True
    except (AttributeError, TypeError):
        return False


def verify_result_instance_run_lifecycle(result: object, snapshot: object) -> bool:
    """Reject per-result run-control shadows and unexpected class dispatch.

    This checks the actual executed collector, supplementing the v90
    unittest.TestResult class-level lifecycle snapshot.
    """
    if (type(result) is not TrackingTextTestResult
            or not verify_result_run_lifecycle(snapshot)):
        return False
    try:
        state = vars(result)
        for name in RESULT_RUN_LIFECYCLE_METHODS:
            if name in state:
                return False
            expected = inspect.getattr_static(unittest.TextTestResult, name, None)
            if (expected is not snapshot[name][0]
                    or inspect.getattr_static(TrackingTextTestResult, name, None) is not expected):
                return False
            bound = getattr(result, name)
            if (getattr(bound, "__self__", None) is not result
                    or getattr(bound, "__func__", None) is not expected):
                return False
        return True
    except (AttributeError, TypeError):
        return False


def snapshot_subtest_result_callback() -> tuple | None:
    """Pin distinct TestResult and TextTestResult subtest implementations."""
    base = vars(unittest.TestResult).get("addSubTest")
    text_method = vars(unittest.TextTestResult).get("addSubTest")
    if (type(base) is not type(snapshot_subtest_result_callback)
            or type(text_method) is not type(snapshot_subtest_result_callback)):
        return None
    return (base, base.__code__, text_method, text_method.__code__)


def verify_subtest_result_callback(snapshot: object) -> bool:
    """Fail closed on mutation of either legitimate subtest callback layer."""
    if (type(snapshot) is not tuple or len(snapshot) != 4
            or type(snapshot[0]) is not type(verify_subtest_result_callback)
            or type(snapshot[1]) is not type(verify_subtest_result_callback.__code__)
            or type(snapshot[2]) is not type(verify_subtest_result_callback)
            or type(snapshot[3]) is not type(verify_subtest_result_callback.__code__)):
        return False
    try:
        base, base_code, text_method, text_code = snapshot
        closure = text_method.__closure__
        return (vars(unittest.TestResult).get("addSubTest") is base
                and base.__code__ is base_code
                and vars(unittest.TextTestResult).get("addSubTest") is text_method
                and text_method.__code__ is text_code
                and inspect.getattr_static(TrackingTextTestResult, "addSubTest", None) is text_method
                and base.__defaults__ is None
                and base.__kwdefaults__ is None
                and base.__closure__ is None
                and type(vars(base)) is dict and not vars(base)
                and text_method.__defaults__ is None
                and text_method.__kwdefaults__ is None
                and type(closure) is tuple and len(closure) == 1
                and closure[0].cell_contents is unittest.TextTestResult
                and type(vars(text_method)) is dict and not vars(text_method))
    except (AttributeError, TypeError, ValueError):
        return False


def verify_executed_subtest_callback_binding(result: object, snapshot: object) -> bool:
    """Require the executed collector's addSubTest to bind to its pinned class method.

    This complements the two class callback snapshots from v95 and rejects
    instance-level subtest dispatch shadowing on the actual result object.
    """
    if (type(result) is not TrackingTextTestResult
            or not verify_subtest_result_callback(snapshot)):
        return False
    try:
        if "addSubTest" in vars(result):
            return False
        expected = snapshot[2]
        if inspect.getattr_static(type(result), "addSubTest", None) is not expected:
            return False
        bound = getattr(result, "addSubTest")
        return (getattr(bound, "__self__", None) is result
                and getattr(bound, "__func__", None) is expected)
    except (AttributeError, TypeError):
        return False


def verify_factory_probe_subtest_bindings(first: object, second: object,
                                          snapshot: object) -> bool:
    """Require two distinct inert result-factory outputs to bind addSubTest safely.

    This complements v96's post-execution guard and catches poisoned factory
    output before synthetic suite execution, without invoking the callbacks.
    """
    return (first is not second
            and verify_executed_subtest_callback_binding(first, snapshot)
            and verify_executed_subtest_callback_binding(second, snapshot))


def verify_factory_probe_run_lifecycle_bindings(first: object, second: object,
                                                snapshot: object) -> bool:
    """Require independent inert factory results with original run-control bindings.

    This complements v91's executed-result lifecycle check without invoking
    startTestRun, stopTestRun or stop during factory preflight.
    """
    return (first is not second
            and verify_result_instance_run_lifecycle(first, snapshot)
            and verify_result_instance_run_lifecycle(second, snapshot))


def verify_factory_probe_verdict_bindings(first: object, second: object,
                                          snapshot: object) -> bool:
    """Require two distinct inert collectors with original wasSuccessful bindings.

    This reuses the captured v73/v92 function and parameter evidence without
    invoking either collector's verdict method during factory preflight.
    """
    return (first is not second
            and verify_result_verdict_execution_parameters(snapshot)
            and verify_result_verdict_method(first, snapshot)
            and verify_result_verdict_method(second, snapshot))


def verify_factory_probe_verdict_execution(first: object, second: object,
                                           snapshot: object,
                                           subtest_snapshot: object = None,
                                           lifecycle_snapshot: object = None,
                                           callback_snapshot: object = None,
                                           base_snapshot: object = None,
                                           text_snapshot: object = None) -> bool:
    """Keep both factory probes' original evidence fixed across both verdicts.

    The first result is rechecked after verifying the second, preventing a
    second-probe call from silently replacing the first probe's clean lists.
    """
    if subtest_snapshot is None:
        subtest_snapshot = snapshot_subtest_result_callback()
    if lifecycle_snapshot is None:
        lifecycle_snapshot = snapshot_result_run_lifecycle()
    if callback_snapshot is None:
        callback_snapshot = snapshot_tracking_result_callbacks()
    # The strict runner forwards the original validated upstream snapshots.
    # Direct legacy helper callers may supply no snapshots for compatibility.
    if base_snapshot is None:
        base_snapshot = snapshot_base_result_callbacks()
    if text_snapshot is None:
        text_snapshot = snapshot_text_result_callbacks()
    if (first is second
            or not verify_factory_probe_verdict_bindings(first, second, snapshot)
            or not verify_factory_probe_subtest_bindings(first, second, subtest_snapshot)
            or not verify_factory_probe_run_lifecycle_bindings(first, second,
                                                                lifecycle_snapshot)
            or not verify_tracking_result_instance_bindings(first, callback_snapshot)
            or not verify_tracking_result_instance_bindings(second, callback_snapshot)
            or not verify_base_result_callback_parameters(base_snapshot)
            or not verify_text_result_callback_parameters(text_snapshot)
            or not verify_result_probe_journal_independence(first, second)):
        return False
    try:
        fields = RESULT_INITIAL_LIST_FIELDS + RESULT_STANDARD_LIST_FIELDS
        expected = []
        original_keys = []
        original_other_state = []
        immutable_types = (bool, int, float, str, bytes, type(None))
        for result in (first, second):
            state = vars(result)
            if (not verify_result_initial_standard_state(result)
                    or type(state.get("testsRun")) is not int
                    or state["testsRun"] != 0):
                return False
            expected.append(tuple(state[name] for name in fields))
            original_keys.append(frozenset(state))
            # Keep original references alive, avoiding id-reuse false positives.
            # Only exact built-in scalar types are compared by value; every
            # other non-journal attribute must retain object identity.
            original_other_state.append({
                name: (value, type(value) in immutable_types)
                for name, value in state.items() if name not in fields
            })
        for result in (first, second):
            if not verify_executed_result_verdict_consistency(result, snapshot):
                return False
            if (not verify_factory_probe_verdict_bindings(first, second, snapshot)
                    or not verify_factory_probe_subtest_bindings(first, second,
                                                                 subtest_snapshot)
                    or not verify_factory_probe_run_lifecycle_bindings(first, second,
                                                                       lifecycle_snapshot)
                    or not verify_tracking_result_instance_bindings(first, callback_snapshot)
                    or not verify_tracking_result_instance_bindings(second, callback_snapshot)
                    or not verify_base_result_callback_parameters(base_snapshot)
                    or not verify_text_result_callback_parameters(text_snapshot)):
                return False
            for probe, originals, keys, other in zip(
                    (first, second), expected, original_keys, original_other_state):
                state = vars(probe)
                if (frozenset(state) != keys
                        or any(name not in state
                               or type(state[name]) is not type(previous)
                               or (state[name] != previous if scalar
                                   else state[name] is not previous)
                               for name, (previous, scalar) in other.items())
                        or not verify_result_initial_standard_state(probe)
                        or type(state.get("testsRun")) is not int
                        or state["testsRun"] != 0
                        or any(type(state.get(name)) is not list
                               or state[name] is not original
                               or state[name]
                               for name, original in zip(fields, originals))):
                    return False
        return (verify_result_probe_journal_independence(first, second)
                and verify_factory_probe_verdict_bindings(first, second, snapshot)
                and verify_factory_probe_subtest_bindings(first, second,
                                                          subtest_snapshot)
                and verify_factory_probe_run_lifecycle_bindings(first, second,
                                                                lifecycle_snapshot)
                and verify_tracking_result_instance_bindings(first, callback_snapshot)
                and verify_tracking_result_instance_bindings(second, callback_snapshot)
                and verify_base_result_callback_parameters(base_snapshot)
                and verify_text_result_callback_parameters(text_snapshot))
    except (AttributeError, TypeError, ValueError, KeyError):
        return False


def loaded_test_objects(suite: unittest.TestSuite) -> list[unittest.TestCase]:
    """Retain actual loaded objects while unittest runs; refuse other items."""
    objects = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            objects.extend(loaded_test_objects(item))
        elif isinstance(item, unittest.TestCase):
            objects.append(item)
        else:
            raise ValueError("PP_CI_UNEXPECTED_LOADED_ITEM")
    return objects


def verify_loaded_test_class_bindings(cases: object) -> bool:
    """Each loaded TestCase class must be the named class in its suite module."""
    if type(cases) is not list or not cases:
        return False
    for case in cases:
        if not isinstance(case, unittest.TestCase):
            return False
        cls = type(case)
        suite_name = cls.__module__
        if suite_name not in SUITES:
            return False
        module = sys.modules.get(suite_name)
        if (module is None or getattr(module, cls.__name__, None) is not cls
                or cls.__qualname__ != cls.__name__):
            return False
        method = getattr(case, "_testMethodName", None)
        if (type(method) is not str or not method.startswith("test_")
                or not callable(getattr(cls, method, None))):
            return False
    return True


TEST_CASE_DISPATCH_METHODS = ("run", "__call__", "id")


def snapshot_unittest_case_dispatch() -> dict | None:
    """Pin core TestCase dispatch and identity functions with code objects."""
    snapshot = {}
    for name in TEST_CASE_DISPATCH_METHODS:
        function = vars(unittest.TestCase).get(name)
        if type(function) is not type(snapshot_unittest_case_dispatch):
            return None
        snapshot[name] = (function, function.__code__)
    return snapshot


def verify_unittest_case_dispatch_snapshot(snapshot: object) -> bool:
    """Reject dispatch rebinding or in-place code replacement."""
    return (
        type(snapshot) is dict
        and set(snapshot) == set(TEST_CASE_DISPATCH_METHODS)
        and all(
            type(pair) is tuple and len(pair) == 2
            and type(pair[0]) is type(snapshot_unittest_case_dispatch)
            and type(pair[1]) is type(snapshot_unittest_case_dispatch.__code__)
            and vars(unittest.TestCase).get(name) is pair[0]
            and pair[0].__code__ is pair[1]
            for name, pair in snapshot.items()
        )
    )


def verify_loaded_test_case_dispatch(cases: object, snapshot: object) -> bool:
    """Reject TestCase subclass and instance overrides of dispatch methods."""
    if (type(cases) is not list or not cases
            or not verify_unittest_case_dispatch_snapshot(snapshot)):
        return False
    for case in cases:
        if not isinstance(case, unittest.TestCase):
            return False
        cls = type(case)
        try:
            attributes = vars(case)
            for name, (function, _) in snapshot.items():
                if name in attributes:
                    return False
                if inspect.getattr_static(cls, name) is not function:
                    return False
                bound = getattr(case, name)
                if (getattr(bound, "__self__", None) is not case
                        or getattr(bound, "__func__", None) is not function):
                    return False
        except (AttributeError, TypeError):
            return False
    return True


def snapshot_loaded_test_methods(cases: object) -> dict | None:
    """Pin the exact class-level test functions selected by unittest.

    Reject instance-level overrides, descriptors and inherited methods.
    Only the registered class's own ordinary function may be executed.
    """
    if type(cases) is not list or not cases:
        return None
    selected = {}
    for case in cases:
        if not isinstance(case, unittest.TestCase):
            return None
        cls = type(case)
        method = getattr(case, "_testMethodName", None)
        if (type(method) is not str or not method.startswith("test_")
                or method in vars(case)):
            return None
        source_function = vars(cls).get(method)
        if (type(source_function) is not type(snapshot_loaded_test_methods)
                or source_function.__module__ != cls.__module__):
            return None
        key = (cls, method)
        previous = selected.get(key)
        if previous is not None and previous is not source_function:
            return None
        selected[key] = source_function
    return selected if selected else None


def verify_loaded_test_method_snapshot(snapshot: object) -> bool:
    """No audited class-level test method can be rebound or removed."""
    return (type(snapshot) is dict and bool(snapshot)
            and all(
                type(cls) is type and type(method) is str
                and vars(cls).get(method) is source_function
                for (cls, method), source_function in snapshot.items()
            ))


def snapshot_test_method_code(methods: object) -> dict | None:
    """Retain exact code objects for the selected, registered test methods."""
    if type(methods) is not dict or not methods:
        return None
    snapshot = {}
    for key, function in methods.items():
        if (type(key) is not tuple or len(key) != 2
                or type(function) is not type(snapshot_test_method_code)):
            return None
        code = getattr(function, "__code__", None)
        if type(code) is not type(snapshot_test_method_code.__code__):
            return None
        snapshot[key] = (function, code)
    return snapshot


def verify_test_method_code_snapshot(snapshot: object) -> bool:
    """A class method's function and its executable code must remain pinned."""
    return (type(snapshot) is dict and bool(snapshot)
            and all(
                type(key) is tuple and len(key) == 2
                and type(pair) is tuple and len(pair) == 2
                and type(pair[0]) is type(snapshot_test_method_code)
                and pair[0].__code__ is pair[1]
                for key, pair in snapshot.items()
            ))


def verify_test_method_execution_parameters(methods: object) -> bool:
    """Scoped TestCase methods must have no mutable call-time defaults/closures.

    unittest runs the selected methods without supplying extra arguments.
    Disallow hidden default and closure state instead of attempting to
    certify that mutable objects have not changed.
    """
    return (type(methods) is dict and bool(methods)
            and all(
                type(fn) is type(verify_test_method_execution_parameters)
                and fn.__defaults__ is None
                and fn.__kwdefaults__ is None
                and fn.__closure__ is None
                for fn in methods.values()
            ))


def verify_test_method_global_namespace(methods: object) -> bool:
    """Each selected test function must execute in its audited suite module.

    The __module__ string alone is spoofable. The actual __globals__ mapping
    must be the dictionary of the same registered module that owns the class.
    This does not attest changes to individual globals within that mapping.
    """
    if type(methods) is not dict or not methods:
        return False
    for key, fn in methods.items():
        if type(key) is not tuple or len(key) != 2:
            return False
        cls, method = key
        if (type(cls) is not type or type(method) is not str
                or cls.__module__ not in SUITES
                or type(fn) is not type(verify_test_method_global_namespace)
                or fn.__module__ != cls.__module__):
            return False
        module = sys.modules.get(cls.__module__)
        if module is None or fn.__globals__ is not vars(module):
            return False
    return True


TEST_FIXTURE_HOOKS = ("setUp", "tearDown", "setUpClass", "tearDownClass")


def snapshot_test_fixture_hooks(cases: object) -> dict | None:
    """Pin static unittest fixture descriptors and their exact code objects.

    inspect.getattr_static avoids invoking descriptors while taking the
    snapshot. Instance-level hook shadowing is never accepted.
    """
    if type(cases) is not list or not cases:
        return None
    result = {}
    for case in cases:
        if not isinstance(case, unittest.TestCase):
            return None
        cls = type(case)
        for hook in TEST_FIXTURE_HOOKS:
            if hook in vars(case):
                return None
            try:
                descriptor = inspect.getattr_static(cls, hook)
            except AttributeError:
                return None
            fn = descriptor.__func__ if isinstance(
                descriptor, (classmethod, staticmethod)
            ) else descriptor
            if type(fn) is not type(snapshot_test_fixture_hooks):
                return None
            key = (cls, hook)
            if key not in result:
                result[key] = (descriptor, fn, fn.__code__)
    return result if result else None


def verify_test_fixture_hook_snapshot(snapshot: object, cases: object) -> bool:
    """Reject fixture rebinding, code replacement or instance shadowing."""
    if (type(snapshot) is not dict or not snapshot
            or type(cases) is not list or not cases):
        return False
    if any(
        not isinstance(case, unittest.TestCase)
        or any(hook in vars(case) for hook in TEST_FIXTURE_HOOKS)
        for case in cases
    ):
        return False
    expected_keys = {
        (type(case), hook)
        for case in cases for hook in TEST_FIXTURE_HOOKS
    }
    if set(snapshot) != expected_keys:
        return False
    for (cls, hook), record in snapshot.items():
        if type(record) is not tuple or len(record) != 3:
            return False
        descriptor, fn, code = record
        try:
            current = inspect.getattr_static(cls, hook)
        except AttributeError:
            return False
        if current is not descriptor or fn.__code__ is not code:
            return False
    return True


def verify_fixture_hook_execution_context(snapshot: object) -> bool:
    """Fail closed on hidden fixture parameters or foreign function globals.

    The module-name attribute is insufficient: each callable must execute
    with the actual dictionary of the module declaring its function.
    """
    if type(snapshot) is not dict or not snapshot:
        return False
    for record in snapshot.values():
        if type(record) is not tuple or len(record) != 3:
            return False
        _, fn, _ = record
        if (type(fn) is not type(verify_fixture_hook_execution_context)
                or fn.__defaults__ is not None
                or fn.__kwdefaults__ is not None
                or fn.__closure__ is not None
                or type(fn.__module__) is not str):
            return False
        module = sys.modules.get(fn.__module__)
        if module is None or fn.__globals__ is not vars(module):
            return False
    return True


MODULE_FIXTURE_HOOKS = ("setUpModule", "tearDownModule")


def verify_module_fixture_hooks_absent() -> bool:
    """Refuse module-level unittest hooks in every registered security suite.

    None of the audited suites declares module-wide fixtures. Rejecting any
    such hook, including a new one introduced during execution, prevents
    unreviewed module-level setup/teardown from influencing test outcomes.
    """
    for name in SUITES:
        module = sys.modules.get(name)
        if module is None or type(vars(module)) is not dict:
            return False
        if any(hook in vars(module) for hook in MODULE_FIXTURE_HOOKS):
            return False
    return True


def verify_suite_loader_hook_absent() -> bool:
    """Refuse registered module load_tests hooks in current import state."""
    for name in SUITES:
        module = sys.modules.get(name)
        if module is None or "load_tests" in vars(module):
            return False
    return True


def verify_loader_hook_not_declared(root: Path = ROOT) -> bool:
    """Source preflight before unittest's loader could invoke load_tests.

    Forbid any binding of the reserved module-loader hook name in the
    registered source. AST inspection does not execute the suite.
    """
    try:
        for name in SUITES:
            source = root / f"{name}.py"
            if source.is_symlink() or not source.is_file():
                return False
            tree = ast.parse(source.read_text(encoding="utf-8"))
            if any(
                (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                   ast.ClassDef)) and node.name == "load_tests")
                or (isinstance(node, ast.Name) and node.id == "load_tests"
                    and isinstance(node.ctx, (ast.Store, ast.Del)))
                for node in ast.walk(tree)
            ):
                return False
    except (OSError, UnicodeError, SyntaxError, ValueError):
        return False
    return True


def verify_unittest_loader_configuration(loader: object) -> bool:
    """Require a standard, unfiltered unittest loader for scoped discovery.

    Do not merely compare with mutable TestLoader class attributes: enforce
    concrete expected values and reject replacement of the default loader.
    """
    return (
        type(loader) is unittest.TestLoader
        and unittest.defaultTestLoader is loader
        and type(loader.testMethodPrefix) is str
        and loader.testMethodPrefix == "test"
        and loader.testNamePatterns is None
        and loader.suiteClass is unittest.TestSuite
        and loader.sortTestMethodsUsing is unittest.util.three_way_cmp
    )


LOADER_METHODS = (
    "loadTestsFromName", "loadTestsFromModule",
    "loadTestsFromTestCase", "getTestCaseNames",
)


def snapshot_unittest_loader_methods() -> dict | None:
    """Pin actual unittest.TestLoader methods and executable code objects."""
    snapshot = {}
    for method in LOADER_METHODS:
        fn = vars(unittest.TestLoader).get(method)
        if type(fn) is not type(snapshot_unittest_loader_methods):
            return None
        snapshot[method] = (fn, fn.__code__)
    return snapshot


def verify_unittest_loader_method_snapshot(snapshot: object) -> bool:
    """Reject changed loader class methods even when settings remain normal."""
    return (
        type(snapshot) is dict
        and set(snapshot) == set(LOADER_METHODS)
        and all(
            type(record) is tuple
            and len(record) == 2
            and type(record[0]) is type(snapshot_unittest_loader_methods)
            and vars(unittest.TestLoader).get(method) is record[0]
            and record[0].__code__ is record[1]
            for method, record in snapshot.items()
        )
    )


def verify_loader_instance_method_bindings(loader: object) -> bool:
    """Refuse loader-instance shadowing of audited TestLoader class methods.

    An instance attribute can bypass an unchanged TestLoader class method.
    Require every selected method to resolve to that class's exact function.
    """
    if type(loader) is not unittest.TestLoader:
        return False
    for name in LOADER_METHODS:
        if name in vars(loader):
            return False
        function = vars(unittest.TestLoader).get(name)
        resolved = getattr(loader, name, None)
        if (type(function) is not type(verify_loader_instance_method_bindings)
                or getattr(resolved, "__self__", None) is not loader
                or getattr(resolved, "__func__", None) is not function):
            return False
    return True


SUITE_METHODS = ("addTest", "addTests", "countTestCases", "__iter__", "run")


def snapshot_unittest_suite_methods() -> dict | None:
    """Pin resolved TestSuite implementation and executable code objects.

    Include inherited BaseTestSuite implementations and reject descriptors
    that are not ordinary functions. This is an in-process mutation check.
    """
    snapshot = {}
    for name in SUITE_METHODS:
        try:
            fn = inspect.getattr_static(unittest.TestSuite, name)
        except AttributeError:
            return None
        if type(fn) is not type(snapshot_unittest_suite_methods):
            return None
        snapshot[name] = (fn, fn.__code__)
    return snapshot


def verify_unittest_suite_method_snapshot(snapshot: object) -> bool:
    """Reject suite-method rebinding and in-place __code__ substitution."""
    if type(snapshot) is not dict or set(snapshot) != set(SUITE_METHODS):
        return False
    for name, record in snapshot.items():
        if (type(record) is not tuple or len(record) != 2
                or type(record[0]) is not type(snapshot_unittest_suite_methods)
                or type(record[1]) is not type(snapshot_unittest_suite_methods.__code__)):
            return False
        try:
            current = inspect.getattr_static(unittest.TestSuite, name)
        except AttributeError:
            return False
        if current is not record[0] or current.__code__ is not record[1]:
            return False
    return True


def verify_suite_instance_method_bindings(suite: object) -> bool:
    """Reject shadowed execution methods on an exact TestSuite instance.

    Covers the outer combined suite and each nested suite before execution.
    Instance dictionaries must not override any audited method, and bound
    methods must resolve to the exact inherited or local class function.
    """
    if type(suite) is not unittest.TestSuite:
        return False
    try:
        attributes = vars(suite)
        for name in SUITE_METHODS:
            if name in attributes:
                return False
            expected = inspect.getattr_static(unittest.TestSuite, name)
            actual = getattr(suite, name)
            if (type(expected) is not type(verify_suite_instance_method_bindings)
                    or getattr(actual, "__self__", None) is not suite
                    or getattr(actual, "__func__", None) is not expected):
                return False
    except (AttributeError, TypeError):
        return False
    return True


def verify_nested_suite_instance_bindings(suite: object) -> bool:
    """Fail closed on invalid nested suite structure without recursion.

    Reuse the iterative object walk, so cyclic structures cannot exhaust the
    recursion stack before the later retained-suite preflight runs.
    """
    return snapshot_nested_suite_instances(suite) is not None


def snapshot_nested_suite_instances(suite: object) -> tuple | None:
    """Retain each exact nested suite object for a post-execution audit.

    Guard repeated references/cycles without trusting countTestCases. Python
    unittest may clear suite._tests during execution, so retain references
    rather than attempting to reconstruct the hierarchy afterwards.
    """
    if not verify_suite_instance_method_bindings(suite):
        return None
    seen = set()
    result = []
    pending = [suite]
    try:
        while pending:
            current = pending.pop()
            if not verify_suite_instance_method_bindings(current):
                return None
            # Default unittest.TestSuite uses a concrete list. Forbid
            # substituted or lazy containers and partially consumed suites.
            if type(vars(current).get("_tests")) is not list:
                return None
            identity = id(current)
            if identity in seen:
                return None
            seen.add(identity)
            result.append(current)
            for item in current:
                if type(item) is unittest.TestSuite:
                    pending.append(item)
                elif not isinstance(item, unittest.TestCase):
                    return None
    except (AttributeError, TypeError, ValueError, RecursionError):
        return None
    return tuple(result) if result else None


def verify_nested_suite_instance_snapshot(snapshot: object) -> bool:
    """Check each retained suite object even if unittest consumed its tests."""
    if type(snapshot) is not tuple or not snapshot:
        return False
    seen = set()
    for suite in snapshot:
        if id(suite) in seen or not verify_suite_instance_method_bindings(suite):
            return False
        seen.add(id(suite))
    return True


def loaded_test_ids(suite: unittest.TestSuite) -> list[str]:
    """Flatten unittest's actual test cases without running any tests."""
    ids = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            ids.extend(loaded_test_ids(item))
        elif isinstance(item, unittest.TestCase):
            ids.append(item.id())
        else:
            raise ValueError("PP_CI_UNEXPECTED_LOADED_ITEM")
    return ids



def verify_suite_origin(name: str, expected_sha256: str | None = None) -> bool:
    """Reject an imported security suite outside the checked source tree."""
    if type(name) is not str or not name.startswith("test_review_044_"):
        return False
    module = sys.modules.get(name)
    origin = getattr(module, "__file__", None)
    if type(origin) is not str:
        return False
    try:
        root = ROOT.resolve(strict=True)
        expected = root / f"{name}.py"
        supplied = Path(origin)
        if not (
            expected.is_file()
            and not expected.is_symlink()
            and supplied.is_file()
            and not supplied.is_symlink()
            and supplied.resolve(strict=True) == expected.resolve(strict=True)
        ):
            return False
        if expected_sha256 is None:
            return True  # Standalone origin check; CI always passes a digest.
        if (type(expected_sha256) is not str
                or re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None):
            return False
        return hashlib.sha256(supplied.read_bytes()).hexdigest() == expected_sha256
    except (OSError, ValueError, RuntimeError):
        return False




def verify_imported_critical_module_origins(hashes: object) -> bool:
    """Reject imported critical modules shadowed by another file.

    Absence from sys.modules is allowed: not all review modules need importing.
    This is an in-process origin check, not code execution provenance.
    """
    if (type(hashes) is not dict or set(hashes) != set(CRITICAL_MODULES)
            or any(type(hashes.get(name)) is not str
                   or re.fullmatch(r"[0-9a-f]{64}", hashes[name]) is None
                   for name in CRITICAL_MODULES)):
        return False
    try:
        root = ROOT.resolve(strict=True)
        for name in CRITICAL_MODULES:
            if name not in sys.modules:
                continue
            module = sys.modules[name]
            origin = getattr(module, "__file__", None)
            if type(origin) is not str:
                return False
            expected = root / f"{name}.py"
            imported = Path(origin)
            if (not expected.is_file() or expected.is_symlink()
                    or not imported.is_file() or imported.is_symlink()
                    or imported.resolve(strict=True)
                    != expected.resolve(strict=True)
                    or hashlib.sha256(imported.read_bytes()).hexdigest()
                    != hashes[name]):
                return False
    except (OSError, ValueError, RuntimeError):
        return False
    return True


def verify_critical_source_integrity(hashes: object, root: Path = ROOT) -> bool:
    """Compare current security source bytes to inventory; never import them."""
    if (type(hashes) is not dict or set(hashes) != set(CRITICAL_MODULES)
            or any(type(hashes.get(name)) is not str
                   or re.fullmatch(r"[0-9a-f]{64}", hashes[name]) is None
                   for name in CRITICAL_MODULES)):
        return False
    try:
        for name in CRITICAL_MODULES:
            path = root / f"{name}.py"
            if (path.is_symlink() or not path.is_file()
                    or hashlib.sha256(path.read_bytes()).hexdigest()
                    != hashes[name]):
                return False
    except (OSError, ValueError, RuntimeError):
        return False
    return True



def verify_test_source_integrity(hashes: object, root: Path = ROOT) -> bool:
    """Refuse test-source changes since the scoped inventory snapshot."""
    if (type(hashes) is not dict or set(hashes) != set(SUITES)
            or any(type(hashes.get(name)) is not str
                   or re.fullmatch(r"[0-9a-f]{64}", hashes[name]) is None
                   for name in SUITES)):
        return False
    try:
        for name in SUITES:
            path = root / f"{name}.py"
            if (path.is_symlink() or not path.is_file()
                    or hashlib.sha256(path.read_bytes()).hexdigest()
                    != hashes[name]):
                return False
    except (OSError, ValueError, RuntimeError):
        return False
    return True



SUITES = (
    "test_review_044_contract_parity",
    "test_review_044_recovery_chain_e2e",
    "test_review_044_release_boundary_snapshot",
    "test_review_044_release_boundary_snapshot_cli",
    "test_review_044_boundary_reconciliation",
    "test_review_044_evidence_manifest",
    "test_review_044_detached_signature_inspection",
    "test_review_044_trust_anchor_preflight",
    "test_review_044_proposed_key_binding",
    "test_review_044_unsigned_revocation_notice",
    "test_review_044_revocation_signature_inspection",
)


def run(argv: list[str] | None = None) -> int:
    arguments = [] if argv is None else argv
    if arguments:
        print("PP_CI_INVALID_ARGUMENTS / HOLD / DENY")
        return 2
    try:
        inventory = audit_security_inventory(SUITES)
    except (ValueError, OSError, SyntaxError) as exc:
        print(f"PP_CI_INVENTORY_FAILED: {type(exc).__name__} / HOLD / DENY")
        return 1
    if (type(inventory) is not dict
            or inventory.get("authorization") != "HOLD"
            or inventory.get("accessDecision") != "DENY"
            or inventory.get("issuance") != "NOT_AUTHORIZED"
            or inventory.get("deployment") != "BLOCKED"):
        print("PP_CI_INVENTORY_AUTHORIZATION_INVALID / HOLD / DENY")
        return 1
    if (inventory.get("schema")
            != "palaco.pp.recovery-002-ci-inventory-observation.v1"
            or inventory.get("reference") != "PP-RECOVERY-002"
            or inventory.get("coverageState")
            != "ALL_SCOPED_FILES_PRESENT_NOT_EXECUTION_PROOF"
            or type(inventory.get("registeredSuites")) is not int
            or inventory["registeredSuites"] != len(SUITES)
            or type(inventory.get("criticalModules")) is not int
            or inventory["criticalModules"] != len(CRITICAL_MODULES)):
        print("PP_CI_INVENTORY_BOUNDARY_INVALID / HOLD / DENY")
        return 1
    declared = inventory.get("declaredTestMethodsBySuite")
    if (type(declared) is not dict or set(declared) != set(SUITES)
            or any(type(declared.get(name)) is not int
                   or declared[name] < 1 for name in SUITES)):
        print("PP_CI_DECLARED_COUNTS_INVALID / HOLD / DENY")
        return 1
    expected_ids = inventory.get("declaredTestIdsBySuite")
    if (type(expected_ids) is not dict or set(expected_ids) != set(SUITES)
            or any(type(expected_ids.get(name)) is not list
                   or len(expected_ids[name]) != declared[name]
                   or any(type(item) is not str for item in expected_ids[name])
                   or len(set(expected_ids[name])) != len(expected_ids[name])
                   for name in SUITES)):
        print("PP_CI_DECLARED_IDS_INVALID / HOLD / DENY")
        return 1
    hashes = inventory.get("testSourceSha256BySuite")
    if (type(hashes) is not dict or set(hashes) != set(SUITES)
            or any(type(hashes.get(name)) is not str
                   or re.fullmatch(r"[0-9a-f]{64}", hashes[name]) is None
                   for name in SUITES)):
        print("PP_CI_SOURCE_HASHES_INVALID / HOLD / DENY")
        return 1
    if not verify_test_source_integrity(hashes):
        print("PP_CI_TEST_SOURCE_INTEGRITY_FAILED / HOLD / DENY")
        return 1
    critical_hashes = inventory.get("criticalSourceSha256ByModule")
    if not verify_critical_source_integrity(critical_hashes):
        print("PP_CI_CRITICAL_SOURCE_INTEGRITY_FAILED / HOLD / DENY")
        return 1
    if not verify_loader_hook_not_declared():
        print("PP_CI_LOAD_TESTS_HOOK_DECLARED / HOLD / DENY")
        return 1
    loader = unittest.defaultTestLoader
    if not verify_unittest_loader_configuration(loader):
        print("PP_CI_TEST_LOADER_CONFIGURATION_INVALID / HOLD / DENY")
        return 1
    if not verify_loader_instance_method_bindings(loader):
        print("PP_CI_TEST_LOADER_INSTANCE_METHOD_INVALID / HOLD / DENY")
        return 1
    loader_method_snapshot = snapshot_unittest_loader_methods()
    if loader_method_snapshot is None:
        print("PP_CI_TEST_LOADER_METHODS_INVALID / HOLD / DENY")
        return 1
    suite_method_snapshot = snapshot_unittest_suite_methods()
    if suite_method_snapshot is None:
        print("PP_CI_TEST_SUITE_METHODS_INVALID / HOLD / DENY")
        return 1
    combined = unittest.TestSuite()
    expected_started_ids = []
    expected_test_objects = []
    for name in SUITES:
        tests = loader.loadTestsFromName(name)
        # loadTestsFromName can invoke a module's load_tests hook; the
        # static preflight above must refuse such definitions beforehand.
        module = sys.modules.get(name)
        if module is not None and "load_tests" in vars(module):
            print("PP_CI_LOAD_TESTS_HOOK_PRESENT / HOLD / DENY")
            return 1
        if not verify_nested_suite_instance_bindings(tests):
            print("PP_CI_TEST_SUITE_INSTANCE_INVALID_DURING_LOAD / HOLD / DENY")
            return 1
        actual_count = tests.countTestCases()
        if actual_count == 0:
            print("PP_CI_EMPTY_SUITE / HOLD / DENY")
            return 1
        if actual_count != declared[name]:
            print("PP_CI_LOADED_TEST_COUNT_MISMATCH / HOLD / DENY")
            return 1
        try:
            loaded_ids = loaded_test_ids(tests)
        except (ValueError, TypeError):
            print("PP_CI_LOADED_TEST_ID_INVALID / HOLD / DENY")
            return 1
        if sorted(loaded_ids) != sorted(expected_ids[name]):
            print("PP_CI_LOADED_TEST_ID_MISMATCH / HOLD / DENY")
            return 1
        if not verify_suite_origin(name, hashes[name]):
            print("PP_CI_SUITE_ORIGIN_MISMATCH / HOLD / DENY")
            return 1
        try:
            cases = loaded_test_objects(tests)
        except (TypeError, ValueError):
            print("PP_CI_LOADED_OBJECT_INVALID / HOLD / DENY")
            return 1
        if len(cases) != actual_count:
            print("PP_CI_LOADED_OBJECT_COUNT_MISMATCH / HOLD / DENY")
            return 1
        expected_test_objects.extend(cases)
        expected_started_ids.extend(expected_ids[name])
        combined.addTests(tests)
    if not verify_unittest_loader_configuration(loader):
        print("PP_CI_TEST_LOADER_CHANGED_DURING_LOAD / HOLD / DENY")
        return 1
    if not verify_unittest_loader_method_snapshot(loader_method_snapshot):
        print("PP_CI_TEST_LOADER_METHODS_CHANGED_DURING_LOAD / HOLD / DENY")
        return 1
    if not verify_loader_instance_method_bindings(loader):
        print("PP_CI_TEST_LOADER_INSTANCE_METHOD_CHANGED_DURING_LOAD / HOLD / DENY")
        return 1
    if not verify_unittest_suite_method_snapshot(suite_method_snapshot):
        print("PP_CI_TEST_SUITE_METHODS_CHANGED_DURING_LOAD / HOLD / DENY")
        return 1
    case_dispatch_snapshot = snapshot_unittest_case_dispatch()
    if not verify_loaded_test_case_dispatch(expected_test_objects, case_dispatch_snapshot):
        print("PP_CI_TEST_CASE_DISPATCH_INVALID / HOLD / DENY")
        return 1
    if not verify_loaded_test_class_bindings(expected_test_objects):
        print("PP_CI_LOADED_TEST_CLASS_BINDING_INVALID / HOLD / DENY")
        return 1
    loaded_method_snapshot = snapshot_loaded_test_methods(expected_test_objects)
    if loaded_method_snapshot is None:
        print("PP_CI_LOADED_TEST_METHOD_INVALID / HOLD / DENY")
        return 1
    if not verify_test_method_execution_parameters(loaded_method_snapshot):
        print("PP_CI_TEST_METHOD_PARAMETERS_INVALID / HOLD / DENY")
        return 1
    if not verify_test_method_global_namespace(loaded_method_snapshot):
        print("PP_CI_TEST_GLOBAL_NAMESPACE_INVALID / HOLD / DENY")
        return 1
    loaded_code_snapshot = snapshot_test_method_code(loaded_method_snapshot)
    if loaded_code_snapshot is None:
        print("PP_CI_LOADED_TEST_CODE_INVALID / HOLD / DENY")
        return 1
    loaded_fixture_snapshot = snapshot_test_fixture_hooks(expected_test_objects)
    if loaded_fixture_snapshot is None:
        print("PP_CI_TEST_FIXTURE_HOOKS_INVALID / HOLD / DENY")
        return 1
    if not verify_fixture_hook_execution_context(loaded_fixture_snapshot):
        print("PP_CI_TEST_FIXTURE_CONTEXT_INVALID / HOLD / DENY")
        return 1
    if not verify_suite_loader_hook_absent():
        print("PP_CI_LOAD_TESTS_HOOK_PRESENT / HOLD / DENY")
        return 1
    if not verify_module_fixture_hooks_absent():
        print("PP_CI_MODULE_FIXTURE_HOOKS_FORBIDDEN / HOLD / DENY")
        return 1
    # Pin every loaded security-suite module, not just each TestCase.
    # The module must remain the audited import for the whole test run.
    if any(not verify_suite_origin(name, hashes[name]) for name in SUITES):
        print("PP_CI_TEST_IMPORT_ORIGIN_MISMATCH / HOLD / DENY")
        return 1
    loaded_suite_modules = {name: sys.modules[name] for name in SUITES}
    if not verify_imported_critical_module_origins(critical_hashes):
        print("PP_CI_CRITICAL_IMPORT_ORIGIN_MISMATCH / HOLD / DENY")
        return 1
    # Retain the imported module objects: a same-path substitute would
    # otherwise pass the byte and location checks after execution.
    loaded_critical_modules = {
        name: sys.modules[name]
        for name in CRITICAL_MODULES if name in sys.modules
    }
    # Check every suite, including those loaded earlier in the loop.
    if not verify_test_source_integrity(hashes):
        print("PP_CI_TEST_SOURCE_CHANGED_DURING_LOAD / HOLD / DENY")
        return 1
    # Detect changes occurring while the loader imported the test modules.
    if not verify_critical_source_integrity(critical_hashes):
        print("PP_CI_CRITICAL_SOURCE_CHANGED_DURING_LOAD / HOLD / DENY")
        return 1
    if not verify_nested_suite_instance_bindings(combined):
        print("PP_CI_TEST_SUITE_INSTANCE_INVALID_BEFORE_RUN / HOLD / DENY")
        return 1
    suite_instance_snapshot = snapshot_nested_suite_instances(combined)
    if suite_instance_snapshot is None:
        print("PP_CI_TEST_SUITE_INSTANCE_SNAPSHOT_INVALID / HOLD / DENY")
        return 1
    result_verdict_snapshot = snapshot_result_verdict_method()
    if result_verdict_snapshot is None:
        print("PP_CI_RESULT_VERDICT_METHOD_INVALID / HOLD / DENY")
        return 1
    if not verify_result_verdict_execution_parameters(result_verdict_snapshot):
        print("PP_CI_RESULT_VERDICT_PARAMETERS_INVALID / HOLD / DENY")
        return 1
    text_result_callback_snapshot = snapshot_text_result_callbacks()
    if text_result_callback_snapshot is None:
        print("PP_CI_TEXT_RESULT_CALLBACKS_INVALID / HOLD / DENY")
        return 1
    if not verify_text_result_callback_parameters(text_result_callback_snapshot):
        print("PP_CI_TEXT_RESULT_CALLBACK_PARAMETERS_INVALID / HOLD / DENY")
        return 1
    subtest_callback_snapshot = snapshot_subtest_result_callback()
    if not verify_subtest_result_callback(subtest_callback_snapshot):
        print("PP_CI_SUBTEST_CALLBACK_INVALID / HOLD / DENY")
        return 1
    run_lifecycle_snapshot = snapshot_result_run_lifecycle()
    if not verify_result_run_lifecycle(run_lifecycle_snapshot):
        print("PP_CI_RESULT_RUN_LIFECYCLE_INVALID / HOLD / DENY")
        return 1
    base_callback_snapshot = snapshot_base_result_callbacks()
    if base_callback_snapshot is None:
        print("PP_CI_BASE_RESULT_CALLBACKS_INVALID / HOLD / DENY")
        return 1
    if not verify_base_result_callback_parameters(base_callback_snapshot):
        print("PP_CI_BASE_RESULT_CALLBACK_PARAMETERS_INVALID / HOLD / DENY")
        return 1
    result_callback_snapshot = snapshot_tracking_result_callbacks()
    if result_callback_snapshot is None:
        print("PP_CI_RESULT_CALLBACKS_INVALID / HOLD / DENY")
        return 1
    runner_factory_snapshot = snapshot_runner_result_factory()
    if runner_factory_snapshot is None:
        print("PP_CI_RUNNER_RESULT_FACTORY_INVALID / HOLD / DENY")
        return 1
    if not verify_runner_result_factory_execution_parameters(runner_factory_snapshot):
        print("PP_CI_RUNNER_RESULT_FACTORY_PARAMETERS_INVALID / HOLD / DENY")
        return 1
    runner = unittest.TextTestRunner(verbosity=2, resultclass=TrackingTextTestResult)
    if not verify_text_test_runner_configuration(runner):
        print("PP_CI_TEST_RUNNER_CONFIGURATION_INVALID / HOLD / DENY")
        return 1
    if not verify_runner_instance_method_bindings(runner):
        print("PP_CI_TEST_RUNNER_INSTANCE_METHOD_INVALID / HOLD / DENY")
        return 1
    if not verify_runner_result_factory_output(runner, result_callback_snapshot,
                                               subtest_callback_snapshot,
                                               run_lifecycle_snapshot,
                                               result_verdict_snapshot,
                                               base_callback_snapshot,
                                               text_result_callback_snapshot):
        print("PP_CI_RUNNER_RESULT_FACTORY_OUTPUT_INVALID / HOLD / DENY")
        return 1
    result = runner.run(combined)
    if not verify_runner_result_factory_snapshot(runner_factory_snapshot):
        print("PP_CI_RUNNER_RESULT_FACTORY_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_runner_result_factory_execution_parameters(runner_factory_snapshot):
        print("PP_CI_RUNNER_RESULT_FACTORY_PARAMETERS_CHANGED / HOLD / DENY")
        return 1
    if not verify_runner_instance_method_bindings(runner):
        print("PP_CI_TEST_RUNNER_INSTANCE_METHOD_CHANGED / HOLD / DENY")
        return 1
    if not verify_text_test_runner_configuration(runner):
        print("PP_CI_TEST_RUNNER_CONFIGURATION_CHANGED / HOLD / DENY")
        return 1
    if not verify_text_result_callback_snapshot(text_result_callback_snapshot):
        print("PP_CI_TEXT_RESULT_CALLBACKS_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_text_result_callback_parameters(text_result_callback_snapshot):
        print("PP_CI_TEXT_RESULT_CALLBACK_PARAMETERS_CHANGED / HOLD / DENY")
        return 1
    if not verify_subtest_result_callback(subtest_callback_snapshot):
        print("PP_CI_SUBTEST_CALLBACK_CHANGED / HOLD / DENY")
        return 1
    if not verify_result_run_lifecycle(run_lifecycle_snapshot):
        print("PP_CI_RESULT_RUN_LIFECYCLE_CHANGED / HOLD / DENY")
        return 1
    if not verify_base_result_callback_snapshot(base_callback_snapshot):
        print("PP_CI_BASE_RESULT_CALLBACKS_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_base_result_callback_parameters(base_callback_snapshot):
        print("PP_CI_BASE_RESULT_CALLBACK_PARAMETERS_CHANGED / HOLD / DENY")
        return 1
    if not verify_tracking_result_callback_snapshot(result_callback_snapshot):
        print("PP_CI_RESULT_CALLBACKS_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_unittest_loader_configuration(loader):
        print("PP_CI_TEST_LOADER_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_unittest_loader_method_snapshot(loader_method_snapshot):
        print("PP_CI_TEST_LOADER_METHODS_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_loader_instance_method_bindings(loader):
        print("PP_CI_TEST_LOADER_INSTANCE_METHOD_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_unittest_suite_method_snapshot(suite_method_snapshot):
        print("PP_CI_TEST_SUITE_METHODS_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_suite_instance_method_bindings(combined):
        print("PP_CI_TEST_SUITE_INSTANCE_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_nested_suite_instance_snapshot(suite_instance_snapshot):
        print("PP_CI_NESTED_SUITE_INSTANCE_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_test_source_integrity(hashes):
        print("PP_CI_TEST_SOURCE_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    # A successful test run is invalid when the audited code changed mid-run.
    if not verify_critical_source_integrity(critical_hashes):
        print("PP_CI_CRITICAL_SOURCE_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if any(sys.modules.get(name) is not module
           for name, module in loaded_suite_modules.items()):
        print("PP_CI_TEST_IMPORT_OBJECT_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if any(not verify_suite_origin(name, hashes[name]) for name in SUITES):
        print("PP_CI_TEST_IMPORT_ORIGIN_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_loaded_test_case_dispatch(expected_test_objects, case_dispatch_snapshot):
        print("PP_CI_TEST_CASE_DISPATCH_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_loaded_test_method_snapshot(loaded_method_snapshot):
        print("PP_CI_TEST_METHOD_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_test_method_code_snapshot(loaded_code_snapshot):
        print("PP_CI_TEST_CODE_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_test_method_execution_parameters(loaded_method_snapshot):
        print("PP_CI_TEST_METHOD_PARAMETERS_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_test_method_global_namespace(loaded_method_snapshot):
        print("PP_CI_TEST_GLOBAL_NAMESPACE_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_loaded_test_class_bindings(expected_test_objects):
        print("PP_CI_TEST_CLASS_BINDING_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_suite_loader_hook_absent():
        print("PP_CI_LOAD_TESTS_HOOK_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_module_fixture_hooks_absent():
        print("PP_CI_MODULE_FIXTURE_HOOKS_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_test_fixture_hook_snapshot(
            loaded_fixture_snapshot, expected_test_objects):
        print("PP_CI_TEST_FIXTURE_HOOKS_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if not verify_fixture_hook_execution_context(loaded_fixture_snapshot):
        print("PP_CI_TEST_FIXTURE_CONTEXT_CHANGED_DURING_RUN / HOLD / DENY")
        return 1

    if not verify_imported_critical_module_origins(critical_hashes):
        print("PP_CI_CRITICAL_IMPORT_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    if any(sys.modules.get(name) is not module
           for name, module in loaded_critical_modules.items()):
        print("PP_CI_CRITICAL_IMPORT_OBJECT_CHANGED_DURING_RUN / HOLD / DENY")
        return 1
    # A count alone cannot detect duplicated or substituted executions.
    started = getattr(result, "started_test_ids", None)
    if (type(started) is not list
            or any(type(item) is not str for item in started)
            or sorted(started) != sorted(expected_started_ids)):
        print("PP_CI_EXECUTED_TEST_ID_MISMATCH / HOLD / DENY")
        return 1
    # Each test must also finish exactly once. Equal start/stop multisets
    # are insufficient if lifecycle events are misordered or interleaved.
    stopped = getattr(result, "stopped_test_ids", None)
    events = getattr(result, "test_lifecycle_events", None)
    expected_events = [
        event
        for test_id in started
        for event in (("start", test_id), ("stop", test_id))
    ]
    if (type(stopped) is not list
            or any(type(item) is not str for item in stopped)
            or stopped != started
            or type(events) is not list
            or events != expected_events):
        print("PP_CI_TEST_LIFECYCLE_MISMATCH / HOLD / DENY")
        return 1
    # Every started test must produce exactly one successful unittest
    # outcome, in the same order. A start/stop pair by itself is not a PASS.
    outcomes = getattr(result, "test_outcome_events", None)
    expected_outcomes = [("success", test_id) for test_id in started]
    if type(outcomes) is not list or outcomes != expected_outcomes:
        print("PP_CI_TEST_OUTCOME_MISMATCH / HOLD / DENY")
        return 1
    # Reconcile the actual chronological callbacks, not just independent
    # start/stop and success lists. Each successful test is a triplet.
    trace = getattr(result, "test_event_trace", None)
    expected_trace = [
        event
        for test_id in started
        for event in (("start", test_id), ("success", test_id), ("stop", test_id))
    ]
    if type(trace) is not list or trace != expected_trace:
        print("PP_CI_TEST_EVENT_ORDER_MISMATCH / HOLD / DENY")
        return 1
    if (not result.wasSuccessful()
            or result.testsRun != sum(declared.values())
            or result.testsRun == 0
            or result.skipped
            or result.expectedFailures
            or result.unexpectedSuccesses):
        print("PP_CI_INCOMPLETE_OR_FAILED / HOLD / DENY")
        return 1
    # Same name is not the same loaded TestCase instance. Retain strong
    # references above so Python cannot reuse an object identity mid-run.
    expected_object_ids = [id(case) for case in expected_test_objects]
    started_objects = getattr(result, "started_test_object_ids", None)
    stopped_objects = getattr(result, "stopped_test_object_ids", None)
    if (type(started_objects) is not list
            or type(stopped_objects) is not list
            or started_objects != expected_object_ids
            or stopped_objects != expected_object_ids):
        print("PP_CI_EXECUTED_TEST_OBJECT_MISMATCH / HOLD / DENY")
        return 1
    if not verify_tracking_result_instance_bindings(result, result_callback_snapshot):
        print("PP_CI_RESULT_INSTANCE_CALLBACK_INVALID / HOLD / DENY")
        return 1
    if not verify_result_verdict_method(result, result_verdict_snapshot):
        print("PP_CI_RESULT_VERDICT_METHOD_CHANGED / HOLD / DENY")
        return 1
    if not verify_result_verdict_execution_parameters(result_verdict_snapshot):
        print("PP_CI_RESULT_VERDICT_PARAMETERS_CHANGED / HOLD / DENY")
        return 1
    if not verify_executed_result_journal_separation(result):
        print("PP_CI_EXECUTED_RESULT_JOURNAL_ALIAS / HOLD / DENY")
        return 1
    if not verify_result_instance_run_lifecycle(result, run_lifecycle_snapshot):
        print("PP_CI_RESULT_INSTANCE_RUN_LIFECYCLE_INVALID / HOLD / DENY")
        return 1
    if not verify_executed_result_verdict_consistency(result, result_verdict_snapshot):
        print("PP_CI_EXECUTED_RESULT_VERDICT_INCONSISTENT / HOLD / DENY")
        return 1
    if not verify_executed_subtest_callback_binding(result, subtest_callback_snapshot):
        print("PP_CI_EXECUTED_SUBTEST_CALLBACK_BINDING_INVALID / HOLD / DENY")
        return 1
    print(f"PP_CI_SYNTHETIC_PASS / {result.testsRun} tests / AUTHORIZATION_HOLD")
    return 0


if __name__ == "__main__":
    raise SystemExit(run(sys.argv[1:]))
