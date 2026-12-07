"""SolaceOS Gate 2 Protected Reference Monitor (`solaced.py`, `v2`).

Mediates reads, staging, commits, exports, publications, crash reconciliation,
and paid-API continuity holds on a hosted SolaceOS project directory.

Hardened in `v2` across all 8 adversarial audit findings (`FINDING-01`..`FINDING-08`):
  - `FINDING-01`: Cryptographically authenticates `active_journal.json` before any
    non-reconcile operation, returning clean `UNRECONCILED_JOURNAL_PRESENT` (`HOLD`)
    without self-bricking into `Tamper-Hold.json`, and strictly requires
    `state in ("STANDBY_WRITTEN_AND_HASHED", "PROMOTED_ATOMIC")` in `reconcile` Case A.
  - `FINDING-02`: `revoke_grant` enforces `Tamper-Hold`, journal gate, full integrity,
    and `rev_list["sequence"] >= head_state["min_revocation_sequence"]`.
  - `FINDING-03`: Rejects explicit `--now` / `now_ts` with `TEST_CLOCK_OVERRIDE_FORBIDDEN`
    when `test_workshop=false`, and enforces monotonic clock progression (`CLOCK_ROLLBACK_REFUSED`).
  - `FINDING-04`: Requires signed Owner Grant (`"paid_api"` scope) + active uncontested
    current-epoch Worker Claim on `api_dispatch_simulated`, pins `min_api_ledger_sequence`
    and `api_ledger_sha256` inside `head_state.json`, and strictly validates T2 API receipts.
  - `FINDING-05`: Anchors every validation regex with `\\A...\\Z` (rejecting trailing `\\n`).
  - `FINDING-06`: Rejects lone UTF-16 surrogates, C0/C1 controls, and XML noncharacters;
    requires canonical `.solace-doc.json` bytes and deterministic `render_svg_bytes` match
    on stage previews (`SPOOFED_STAGE_PREVIEW_REFUSED`).
  - `FINDING-07`: Flags `.tmp.*` files and untracked/empty directories in `vault/`,
    enforces `READONLY` across all `.solaced/` files and `Grants/*.json`, enforces
    `[60s, 14d]` claim windows everywhere, and closes multi-claim / contested-seat edge cases.

100% Python stdlib, offline (zero network imports), zero bytecode emission.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import contextlib
import copy
import hashlib
import json
import os
import re
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

if os.name == "nt":
    import msvcrt
else:
    import fcntl

_PKG_DIR = str(Path(__file__).resolve().parent)
if _PKG_DIR not in sys.path:
    sys.path.insert(0, _PKG_DIR)

import ed25519_pure
import poster_tool


SERVICE_VERSION = "solaced.gate2.v2"

DOMAIN_TRUST_ROOT = b"SOLACE-GATE2-TRUST-ROOT-V1\x00"
DOMAIN_OWNER_GRANT = b"SOLACE-GATE2-OWNER-GRANT-V1\x00"
DOMAIN_REVOCATION_LIST = b"SOLACE-GATE2-REVOCATION-LIST-V1\x00"
DOMAIN_CLAIMS_REGISTRY = b"SOLACE-GATE2-CLAIMS-REGISTRY-V1\x00"
DOMAIN_LEDGER_ENTRY = b"SOLACE-GATE2-LEDGER-ENTRY-V1\x00"
DOMAIN_HEAD_STATE = b"SOLACE-GATE2-HEAD-STATE-V1\x00"
DOMAIN_JOURNAL = b"SOLACE-GATE2-JOURNAL-V1\x00"
DOMAIN_PUBLISH_RECEIPT = b"SOLACE-GATE2-PUBLISH-RECEIPT-V1\x00"
DOMAIN_API_LEDGER = b"SOLACE-GATE2-API-LEDGER-V1\x00"
DOMAIN_API_RECEIPT = b"SOLACE-GATE2-API-RECEIPT-V1\x00"

VALID_OPERATIONS = frozenset({"read", "stage", "commit_edit", "export", "publish", "paid_api"})
VALID_CLAIM_STATUSES = frozenset({"ACTIVE", "RETIRED", "CONTESTED", "SUSPENDED"})
VALID_JOURNAL_STATES = frozenset({"INTENT_JOURNALED", "STANDBY_WRITTEN_AND_HASHED", "PROMOTED_ATOMIC"})

GRANT_TTL_FLOOR_SECONDS = 3600
GRANT_TTL_SHORT_TEST_FLOOR_SECONDS = 5
GRANT_TTL_CEILING_SECONDS = 90 * 86400  # 7,776,000s (90 days, never waived)

CLAIM_TTL_FLOOR_SECONDS = 60
CLAIM_TTL_CEILING_SECONDS = 14 * 86400  # 1,209,600s (14 days, never waived)

MAX_STAGE_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB stage quota per file
MAX_CONTROL_JSON_BYTES = 1 * 1024 * 1024

REPLACE_RETRY_ATTEMPTS = 5
REPLACE_RETRY_SLEEP_SECONDS = 0.05  # 5 tries * 50ms = ~250ms bounded retry window

FAULT_MODES = frozenset(
    {
        "none",
        "crash-after-intent",
        "crash-after-standby",
        "corrupt-standby",
        "crash-after-promote",
    }
)

_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{1,63}\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_HEX128_RE = re.compile(r"\A[0-9a-f]{128}\Z")
_USD_DEC_RE = re.compile(r"\A[0-9]{1,9}\.[0-9]{6}\Z")

_WINDOWS_RESERVED_STEMS = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)

_EXPECTED_JOURNAL_KEYS = frozenset(
    {
        "schema",
        "project_id",
        "operation_id",
        "state",
        "worker_id",
        "grant_id",
        "claim_id",
        "steward_epoch",
        "target_path",
        "standby_filename",
        "expected_base_sha256",
        "new_sha256",
        "new_size",
        "prepared_ledger_entry",
        "created_at_unix",
        "signature",
    }
)

_EXPECTED_CLAIM_KEYS = frozenset(
    {
        "claim_id",
        "worker_id",
        "role",
        "steward_epoch",
        "status",
        "contested",
        "not_before",
        "expires_at",
    }
)

_EXPECTED_API_RECEIPT_KEYS = frozenset(
    {
        "schema",
        "project_id",
        "operation_id",
        "settled",
        "actual_usd",
        "reconciled_at_unix",
        "signature",
    }
)


class SolacedRefusal(Exception):
    """Deterministic fail-closed security refusal or HOLD condition."""

    def __init__(
        self,
        code: str,
        message: str,
        status: str = "REFUSED",
        details: dict[str, Any] | None = None,
        exit_code: int = 2,
    ) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.status = status
        self.details = details or {}
        self.exit_code = exit_code


class FaultInjectedCrash(Exception):
    """Simulated crash point for deterministic recovery testing."""

    def __init__(self, fault_name: str, exit_code: int, state_reached: str) -> None:
        super().__init__(f"FAULT_INJECTED:{fault_name}")
        self.fault_name = fault_name
        self.exit_code = exit_code
        self.state_reached = state_reached


def is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def utc_iso_from_unix(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_now(now_arg: Any) -> int:
    if now_arg is None:
        return int(time.time())
    if not is_strict_int(now_arg) or not (1_577_836_800 <= now_arg <= 4_102_444_800):
        raise SolacedRefusal("INVALID_TIMESTAMP", f"Invalid unix timestamp: {now_arg!r}", exit_code=3)
    return now_arg


def validate_clean_unicode(text: str, label: str, allow_newlines: bool = True) -> str:
    """Reject lone UTF-16 surrogates, C0/C1 control characters, and XML/Unicode noncharacters."""
    for ch in text:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise SolacedRefusal(
                "SURROGATE_CODEPOINT_REJECTED",
                f"{label} contains lone UTF-16 surrogate U+{cp:04X}.",
            )
        if (0xFDD0 <= cp <= 0xFDEF) or ((cp & 0xFFFF) in (0xFFFE, 0xFFFF)):
            raise SolacedRefusal(
                "NONCHARACTER_CODEPOINT_REJECTED",
                f"{label} contains forbidden XML/Unicode noncharacter U+{cp:04X}.",
            )
        if ch == "\n" and allow_newlines:
            continue
        if cp < 32 or (0x7F <= cp <= 0x9F):
            raise SolacedRefusal(
                "CONTROL_CHAR_REJECTED",
                f"{label} contains forbidden control character U+{cp:04X}.",
            )
    return text


def _scrub_parsed_unicode(obj: Any, path: str = "$") -> None:
    if isinstance(obj, str):
        validate_clean_unicode(obj, path, allow_newlines=True)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _scrub_parsed_unicode(item, f"{path}[{i}]")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            validate_clean_unicode(k, f"{path}.<key>", allow_newlines=False)
            _scrub_parsed_unicode(v, f"{path}.{k}")


def _strict_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if not isinstance(k, str):
            raise SolacedRefusal("INVALID_JSON_KEY", "Object key must be string.", exit_code=3)
        if k in out:
            raise SolacedRefusal("DUPLICATE_JSON_KEY", f"Duplicate JSON key {k!r} rejected.", exit_code=2)
        out[k] = v
    return out


def _reject_constants(tok: str) -> Any:
    raise SolacedRefusal("NON_FINITE_JSON_CONSTANT", f"JSON constant {tok!r} forbidden.", exit_code=2)


def strict_load_json_bytes(raw: bytes, label: str, max_bytes: int = MAX_CONTROL_JSON_BYTES) -> Any:
    if len(raw) > max_bytes:
        raise SolacedRefusal("JSON_TOO_LARGE", f"{label} exceeds {max_bytes} bytes.")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise SolacedRefusal("UTF8_BOM_REJECTED", f"{label} contains UTF-8 BOM.")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SolacedRefusal("INVALID_UTF8", f"{label} invalid UTF-8: {exc}") from exc
    if "\x00" in text:
        raise SolacedRefusal("NUL_BYTE_REJECTED", f"{label} contains NUL byte.")
    try:
        parsed = json.loads(text, object_pairs_hook=_strict_pairs_hook, parse_constant=_reject_constants)
    except SolacedRefusal:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise SolacedRefusal("MALFORMED_JSON", f"{label} malformed JSON: {exc}") from exc

    _scrub_parsed_unicode(parsed, label)
    return parsed


def _assert_canonical_json_types(obj: Any, path: str = "$") -> None:
    if obj is None or isinstance(obj, bool):
        return
    if isinstance(obj, str):
        validate_clean_unicode(obj, path, allow_newlines=True)
        return
    if is_strict_int(obj):
        if abs(obj) > 10**18:
            raise SolacedRefusal("INT_OVERFLOW_BOUND", f"Integer out of canonical range at {path}.")
        return
    if isinstance(obj, float):
        raise SolacedRefusal("FLOAT_FORBIDDEN_IN_SIGNED_RECORD", f"Float forbidden in signed JSON at {path}.")
    if isinstance(obj, list):
        for i, item in enumerate(obj):
            _assert_canonical_json_types(item, f"{path}[{i}]")
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise SolacedRefusal("INVALID_JSON_KEY", f"Non-string key at {path}.")
            validate_clean_unicode(k, f"{path}.<key>", allow_newlines=False)
            _assert_canonical_json_types(v, f"{path}.{k}")
        return
    raise SolacedRefusal("UNSUPPORTED_JSON_TYPE", f"Unsupported type {type(obj).__name__} at {path}.")


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    _assert_canonical_json_types(payload)
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8", errors="strict"
    )


def validate_public_key_hex(pub_hex: Any, label: str = "public_key") -> str:
    if not isinstance(pub_hex, str) or not _HEX64_RE.fullmatch(pub_hex):
        raise SolacedRefusal("INVALID_PUBLIC_KEY", f"{label} must be 64 lowercase hex chars.")
    pub_bytes = bytes.fromhex(pub_hex)
    pt = ed25519_pure.decode_point(pub_bytes)
    if pt is None:
        raise SolacedRefusal("INVALID_PUBLIC_KEY_POINT", f"{label} is not a valid Ed25519 curve point.")
    if ed25519_pure.point_equal(ed25519_pure.scalarmult(pt, 8), ed25519_pure.IDENTITY):
        raise SolacedRefusal("SMALL_ORDER_PUBLIC_KEY_REJECTED", f"{label} is a low-order torsion point.")
    return pub_hex


def validate_seed_hex(seed_hex: Any, label: str = "seed_hex") -> str:
    if not isinstance(seed_hex, str) or not _HEX64_RE.fullmatch(seed_hex):
        raise SolacedRefusal("INVALID_SEED_KEY", f"{label} must be 64 lowercase hex chars.")
    return seed_hex


def sign_record(domain: bytes, payload: dict[str, Any], seed_hex: str) -> str:
    validate_seed_hex(seed_hex)
    body = copy.deepcopy(payload)
    body.pop("signature", None)
    msg = domain + canonical_json_bytes(body)
    return ed25519_pure.sign_hex(seed_hex, msg)


def verify_record(domain: bytes, payload: Any, pub_hex: str, err_code: str) -> None:
    if not isinstance(payload, dict):
        raise SolacedRefusal(err_code, "Signed record must be a JSON object.")
    validate_public_key_hex(pub_hex)
    sig = payload.get("signature")
    if not isinstance(sig, str) or not _HEX128_RE.fullmatch(sig):
        raise SolacedRefusal(err_code, "Missing or malformed 128-hex Ed25519 signature.")
    body = copy.deepcopy(payload)
    body.pop("signature", None)
    msg = domain + canonical_json_bytes(body)
    if not ed25519_pure.verify_hex(pub_hex, msg, sig):
        raise SolacedRefusal(err_code, "Ed25519 signature verification failed.")


def validate_id(val: Any, label: str) -> str:
    if not isinstance(val, str) or not _ID_RE.fullmatch(val):
        raise SolacedRefusal("INVALID_IDENTIFIER", f"Invalid {label}: {val!r}")
    stem = val.split(".", 1)[0].casefold()
    if stem in _WINDOWS_RESERVED_STEMS:
        raise SolacedRefusal("INVALID_IDENTIFIER", f"Reserved Windows stem in {label}: {val!r}")
    return val


def validate_relpath(rel: Any, label: str = "path", allow_prefix_dir: bool = False) -> str:
    """Validate canonical POSIX-slash relative path; reject traversal, UNC, drive, ADS ':', NUL, reserved names."""
    if not isinstance(rel, str) or not rel or len(rel) > 180:
        raise SolacedRefusal("PATH_CONFINEMENT_VIOLATION", f"{label} must be 1..180 chars.")
    validate_clean_unicode(rel, label, allow_newlines=False)
    if "\\" in rel or ":" in rel:
        raise SolacedRefusal(
            "PATH_CONFINEMENT_VIOLATION",
            f"{label} contains forbidden character (backslash or ADS colon): {rel!r}",
        )
    cleaned = rel[:-1] if (allow_prefix_dir and rel.endswith("/") and len(rel) > 1) else rel
    if cleaned.startswith("/") or cleaned.endswith("/") or "//" in cleaned:
        raise SolacedRefusal("PATH_CONFINEMENT_VIOLATION", f"{label} must be relative without leading/trailing slash.")
    segments = cleaned.split("/")
    if len(segments) > 6:
        raise SolacedRefusal("PATH_CONFINEMENT_VIOLATION", f"{label} exceeds maximum portable folder depth.")
    for seg in segments:
        if not seg or seg in (".", ".."):
            raise SolacedRefusal("PATH_CONFINEMENT_VIOLATION", f"{label} contains dot/traversal segment: {rel!r}")
        if seg.endswith(".") or seg.endswith(" "):
            raise SolacedRefusal("PATH_CONFINEMENT_VIOLATION", f"{label} segment has trailing dot or space: {seg!r}")
        stem = seg.split(".", 1)[0].casefold()
        if stem in _WINDOWS_RESERVED_STEMS:
            raise SolacedRefusal("PATH_CONFINEMENT_VIOLATION", f"{label} uses reserved device stem: {seg!r}")
    return cleaned


def _validate_claim_record(raw_claim: Any, ctx: str = "claim") -> dict[str, Any]:
    """Validate exact claim schema and enforce `[60s, 14d]` window floor & ceiling (FINDING-07)."""
    if not isinstance(raw_claim, dict):
        raise SolacedRefusal("INVALID_CLAIM_SCHEMA", f"{ctx} must be an object.")
    if set(raw_claim.keys()) != _EXPECTED_CLAIM_KEYS:
        raise SolacedRefusal(
            "INVALID_CLAIM_SCHEMA",
            f"{ctx} keys must match {sorted(_EXPECTED_CLAIM_KEYS)}, got {sorted(raw_claim.keys())}.",
        )
    cid = validate_id(raw_claim["claim_id"], f"{ctx}.claim_id")
    wid = validate_id(raw_claim["worker_id"], f"{ctx}.worker_id")
    role = validate_id(raw_claim["role"], f"{ctx}.role")
    epoch = raw_claim["steward_epoch"]
    if not is_strict_int(epoch) or epoch < 1:
        raise SolacedRefusal("INVALID_STEWARD_EPOCH", f"{ctx}.steward_epoch must be int >= 1.")
    status = raw_claim["status"]
    if not isinstance(status, str) or status not in VALID_CLAIM_STATUSES:
        raise SolacedRefusal("INVALID_CLAIM_STATUS", f"{ctx}.status {status!r} invalid.")
    contested = raw_claim["contested"]
    if not isinstance(contested, bool):
        raise SolacedRefusal("INVALID_CLAIM_SCHEMA", f"{ctx}.contested must be boolean.")
    nb = raw_claim["not_before"]
    exp = raw_claim["expires_at"]
    if not is_strict_int(nb) or not is_strict_int(exp) or exp <= nb:
        raise SolacedRefusal("INVALID_CLAIM_WINDOW", f"{ctx} requires strict ints with expires_at > not_before.")
    ttl = exp - nb
    if ttl < CLAIM_TTL_FLOOR_SECONDS:
        raise SolacedRefusal(
            "CLAIM_TTL_BELOW_FLOOR",
            f"{ctx} lifetime {ttl}s is below {CLAIM_TTL_FLOOR_SECONDS}s floor.",
        )
    if ttl > CLAIM_TTL_CEILING_SECONDS:
        raise SolacedRefusal(
            "CLAIM_TTL_CEILING_EXCEEDED",
            f"{ctx} lifetime {ttl}s exceeds {CLAIM_TTL_CEILING_SECONDS}s (14-day) ceiling.",
        )
    return {
        "claim_id": cid,
        "worker_id": wid,
        "role": role,
        "steward_epoch": epoch,
        "status": status,
        "contested": contested or (status == "CONTESTED"),
        "not_before": nb,
        "expires_at": exp,
    }


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(file_attrs & reparse_flag)


def resolve_confined_path(
    project_root: Path,
    relpath: str,
    required_top_segment: str,
    check_case_collision: bool = True,
) -> Path:
    """Resolve `relpath` inside `project_root`, rejecting symlinks, NTFS junctions, and case-alias collisions."""
    norm_rel = validate_relpath(relpath, "target_path", allow_prefix_dir=False)
    segments = norm_rel.split("/")
    if segments[0] != required_top_segment:
        raise SolacedRefusal(
            "PROTECTED_NAMESPACE_REFUSED",
            f"Path {norm_rel!r} must reside inside '{required_top_segment}/'.",
        )
    if _is_reparse_or_symlink(project_root):
        raise SolacedRefusal("SYMLINK_OR_REPARSE_ESCAPE", "project_root itself is a symlink or reparse point.")

    real_root = Path(os.path.realpath(project_root))
    cur = project_root
    for seg in segments:
        if cur.exists() and cur.is_dir() and check_case_collision:
            for existing_name in os.listdir(cur):
                if existing_name.casefold() == seg.casefold() and existing_name != seg:
                    raise SolacedRefusal(
                        "CASE_COLLISION_REFUSED",
                        f"Case-alias collision in {cur.name!r}: requested {seg!r} vs existing {existing_name!r}.",
                    )
        cur = cur / seg
        if cur.exists() or _is_reparse_or_symlink(cur):
            if _is_reparse_or_symlink(cur):
                raise SolacedRefusal(
                    "SYMLINK_OR_REPARSE_ESCAPE",
                    f"Symlink or NTFS reparse point rejected at {norm_rel!r}.",
                )

    resolved_candidate = Path(os.path.realpath(cur))
    try:
        common = os.path.commonpath([str(real_root), str(resolved_candidate)])
    except ValueError as exc:
        raise SolacedRefusal("PATH_CONFINEMENT_VIOLATION", f"Cross-drive escape rejected: {exc}") from exc

    if os.path.normcase(common) != os.path.normcase(str(real_root)) or resolved_candidate == real_root:
        raise SolacedRefusal("PATH_CONFINEMENT_VIOLATION", f"Resolved path escapes project_root: {norm_rel!r}")
    return cur


def path_matches_grant_prefixes(target_relpath: str, allowed_prefixes: list[str]) -> bool:
    """Segment-wise prefix confinement check (both exact and case-folded safe)."""
    t_segs = validate_relpath(target_relpath, "target_path", allow_prefix_dir=True).split("/")
    t_cf = [s.casefold() for s in t_segs]
    for raw_pref in allowed_prefixes:
        p_norm = validate_relpath(raw_pref, "allowed_path", allow_prefix_dir=True)
        p_segs = p_norm.split("/")
        p_cf = [s.casefold() for s in p_segs]
        if len(t_segs) >= len(p_segs) and t_segs[: len(p_segs)] == p_segs and t_cf[: len(p_cf)] == p_cf:
            return True
    return False


def set_readonly(path: Path) -> None:
    if os.name == "nt":
        os.chmod(path, stat.S_IREAD)
    else:
        os.chmod(path, 0o444)


def set_writable_owner(path: Path) -> None:
    if path.exists():
        if os.name == "nt":
            os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
        else:
            os.chmod(path, 0o600)


def is_file_readonly(path: Path) -> bool:
    st = os.stat(path)
    if os.name == "nt":
        file_attrs = getattr(st, "st_file_attributes", 0)
        ro_flag = getattr(stat, "FILE_ATTRIBUTE_READONLY", 0x1)
        if file_attrs:
            return bool(file_attrs & ro_flag)
        return not bool(st.st_mode & stat.S_IWRITE)
    return not bool(st.st_mode & 0o222)


def fsync_file_and_write(path: Path, data: bytes, make_readonly: bool = False) -> None:
    """Atomic temp write + fsync + replace inside the same directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".tmp.{path.name}.{os.getpid()}"
    set_writable_owner(tmp_path)
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    finally:
        os.close(fd)

    was_ro = False
    if path.exists():
        was_ro = is_file_readonly(path)
        if was_ro:
            set_writable_owner(path)
    try:
        os.replace(str(tmp_path), str(path))
    except OSError:
        if path.exists() and was_ro:
            set_readonly(path)
        if tmp_path.exists():
            with contextlib.suppress(OSError):
                tmp_path.unlink()
        raise

    if make_readonly:
        set_readonly(path)


@contextlib.contextmanager
def acquire_writer_lock(project_root: Path) -> Iterator[None]:
    """Exclusive cross-platform lock on `.solaced/writer.lock`. Lock file is NEVER deleted (F-R3-31)."""
    ctrl_dir = project_root / ".solaced"
    ctrl_dir.mkdir(parents=True, exist_ok=True)
    lock_path = ctrl_dir / "writer.lock"
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0)
    fd = os.open(str(lock_path), flags, 0o666)
    locked = False
    try:
        if os.fstat(fd).st_size == 0:
            os.write(fd, b"SOLACE-WRITER-LOCK-V1\n")
            os.fsync(fd)
        if os.name == "nt":
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise SolacedRefusal(
                    "WRITER_LOCK_HELD",
                    f"Another writer holds .solaced/writer.lock: {exc}",
                    status="HOLD",
                ) from exc
        else:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise SolacedRefusal(
                    "WRITER_LOCK_HELD",
                    f"Another writer holds .solaced/writer.lock: {exc}",
                    status="HOLD",
                ) from exc
        locked = True
        yield
    finally:
        if locked:
            with contextlib.suppress(OSError):
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_usd_micros(val: Any, label: str) -> tuple[int, str]:
    if not isinstance(val, str) or not _USD_DEC_RE.fullmatch(val):
        raise SolacedRefusal("INVALID_USD_AMOUNT", f"{label} must match '0.000000' format, got {val!r}.")
    whole_s, frac_s = val.split(".")
    micros = int(whole_s) * 1_000_000 + int(frac_s)
    return micros, f"{micros // 1_000_000}.{micros % 1_000_000:06d}"


def format_usd_micros(micros: int) -> str:
    if micros < 0:
        raise SolacedRefusal("NEGATIVE_USD_BALANCE", f"Negative USD micros: {micros}")
    return f"{micros // 1_000_000}.{micros % 1_000_000:06d}"


def _ctrl_paths(project_root: Path) -> dict[str, Path]:
    c = project_root / ".solaced"
    return {
        "ctrl": c,
        "trust_root": c / "Trust-Root.json",
        "service_key": c / "service_key.json",
        "revocations": c / "Revocation-List.json",
        "claims": c / "Claims-Registry.json",
        "ledger": c / "Commit-Ledger.jsonl",
        "head": c / "head_state.json",
        "journal": c / "active_journal.json",
        "tamper_hold": c / "Tamper-Hold.json",
        "api_ledger": c / "api_ledger.json",
        "grants_dir": project_root / "Grants",
        "vault_dir": project_root / "vault",
        "stage_dir": project_root / "stage",
        "exports_dir": project_root / "exports",
        "published_dir": project_root / "published",
    }


def _check_existing_tamper_hold_locked(project_root: Path) -> None:
    th = _ctrl_paths(project_root)["tamper_hold"]
    if th.exists() or _is_reparse_or_symlink(th):
        existing = {}
        with contextlib.suppress(Exception):
            existing = strict_load_json_bytes(th.read_bytes(), "Tamper-Hold.json")
        raise SolacedRefusal(
            "HOLD_TAMPER_DETECTED",
            "Project is locked in HOLD_TAMPER_DETECTED due to recorded forensic mismatch.",
            status="HOLD_TAMPER_DETECTED",
            details=existing if isinstance(existing, dict) else {},
            exit_code=2,
        )


def _record_tamper_hold(
    project_root: Path,
    mismatches: list[dict[str, Any]],
    now_ts: int,
) -> SolacedRefusal:
    paths = _ctrl_paths(project_root)
    forensic = {
        "schema": "solace.gate2.tamper_hold.v1",
        "status": "HOLD_TAMPER_DETECTED",
        "detected_at_unix": now_ts,
        "detected_at_utc": utc_iso_from_unix(now_ts),
        "mismatch_count": len(mismatches),
        "mismatches": mismatches,
    }
    with contextlib.suppress(OSError):
        fsync_file_and_write(
            paths["tamper_hold"],
            (json.dumps(forensic, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            make_readonly=True,
        )
    return SolacedRefusal(
        "HOLD_TAMPER_DETECTED",
        f"Out-of-band canonical or control-plane tamper detected ({len(mismatches)} mismatch(es)).",
        status="HOLD_TAMPER_DETECTED",
        details=forensic,
        exit_code=2,
    )


def _load_trust_root(project_root: Path, expected_owner_pub: str | None = None) -> tuple[dict[str, Any], str]:
    paths = _ctrl_paths(project_root)
    if not paths["trust_root"].is_file() or _is_reparse_or_symlink(paths["trust_root"]):
        raise SolacedRefusal("PROJECT_NOT_INITIALIZED", "Missing .solaced/Trust-Root.json.")
    tr = strict_load_json_bytes(paths["trust_root"].read_bytes(), "Trust-Root.json")
    if not isinstance(tr, dict) or tr.get("schema") != "solace.gate2.trust_root.v1":
        raise SolacedRefusal("INVALID_TRUST_ROOT", "Malformed Trust-Root.json schema.")
    owner_pub = validate_public_key_hex(tr.get("owner_public_key_hex"), "owner_public_key_hex")
    if expected_owner_pub is not None:
        validate_public_key_hex(expected_owner_pub, "expected_owner_pub")
        if owner_pub != expected_owner_pub:
            raise SolacedRefusal(
                "OWNER_ROOT_KEY_MISMATCH",
                "Trust-Root owner_public_key_hex does not match pinned --owner-pub.",
                status="HOLD_TAMPER_DETECTED",
            )
    verify_record(DOMAIN_TRUST_ROOT, tr, owner_pub, "INVALID_TRUST_ROOT_SIGNATURE")
    service_pub = validate_public_key_hex(tr.get("service_public_key_hex"), "service_public_key_hex")
    validate_id(tr.get("project_id"), "project_id")
    if not isinstance(tr.get("test_workshop"), bool) or not is_strict_int(tr.get("created_at_unix")):
        raise SolacedRefusal("INVALID_TRUST_ROOT", "test_workshop/created_at_unix invalid.")

    if not paths["service_key"].is_file() or _is_reparse_or_symlink(paths["service_key"]):
        raise SolacedRefusal("MISSING_SERVICE_KEY", "Missing .solaced/service_key.json.")
    sk_obj = strict_load_json_bytes(paths["service_key"].read_bytes(), "service_key.json")
    service_seed = validate_seed_hex(sk_obj.get("service_seed_hex"), "service_seed_hex")
    if ed25519_pure.public_key_from_seed_hex(service_seed) != service_pub:
        raise SolacedRefusal("SERVICE_KEY_MISMATCH", "service_key.json does not match Trust-Root service_public_key_hex.")
    return tr, service_seed


def _authenticate_active_journal_locked(
    project_root: Path,
    tr: dict[str, Any],
    now_for_forensic: int,
) -> dict[str, Any]:
    """Cryptographically authenticate `active_journal.json`; forged/corrupt journal triggers HOLD_TAMPER_DETECTED."""
    j_path = _ctrl_paths(project_root)["journal"]
    if _is_reparse_or_symlink(j_path) or not j_path.is_file():
        raise _record_tamper_hold(
            project_root,
            [{"kind": "JOURNAL_SYMLINK_OR_NON_FILE", "path": ".solaced/active_journal.json"}],
            now_for_forensic,
        )
    try:
        journal = strict_load_json_bytes(j_path.read_bytes(), "active_journal.json")
        verify_record(DOMAIN_JOURNAL, journal, tr["service_public_key_hex"], "INVALID_JOURNAL_SIGNATURE")
        if set(journal.keys()) != _EXPECTED_JOURNAL_KEYS or journal.get("schema") != "solace.gate2.journal.v1":
            raise SolacedRefusal("INVALID_JOURNAL_SCHEMA", "Malformed journal schema.")
        if journal.get("project_id") != tr["project_id"]:
            raise SolacedRefusal("JOURNAL_PROJECT_ID_MISMATCH", "Journal project_id mismatch.")
        if journal.get("state") not in VALID_JOURNAL_STATES:
            raise SolacedRefusal("INVALID_JOURNAL_STATE", f"Unknown journal state {journal.get('state')!r}.")
        validate_id(journal.get("operation_id"), "journal.operation_id")
        validate_id(journal.get("standby_filename"), "journal.standby_filename")
        validate_id(journal.get("worker_id"), "journal.worker_id")
        validate_id(journal.get("grant_id"), "journal.grant_id")
        validate_id(journal.get("claim_id"), "journal.claim_id")
        t_rel = validate_relpath(journal.get("target_path"), "journal.target_path")
        if t_rel.split("/")[0] != "vault":
            raise SolacedRefusal("INVALID_JOURNAL_TARGET", "Journal target outside vault/.")
        exp_b = journal.get("expected_base_sha256")
        if exp_b != "NEW_FILE" and (not isinstance(exp_b, str) or not _HEX64_RE.fullmatch(exp_b)):
            raise SolacedRefusal("INVALID_JOURNAL_BASE_HASH", "Malformed expected_base_sha256.")
        if not isinstance(journal.get("new_sha256"), str) or not _HEX64_RE.fullmatch(journal["new_sha256"]):
            raise SolacedRefusal("INVALID_JOURNAL_NEW_HASH", "Malformed new_sha256.")
        if not is_strict_int(journal.get("new_size")) or journal["new_size"] < 0:
            raise SolacedRefusal("INVALID_JOURNAL_SIZE", "Malformed new_size.")
    except SolacedRefusal as exc:
        raise _record_tamper_hold(
            project_root,
            [{"kind": exc.code, "path": ".solaced/active_journal.json", "message": exc.message}],
            now_for_forensic,
        ) from exc
    return journal


def _journal_inflight_spec(journal: dict[str, Any]) -> tuple[str, set[str], bool]:
    """Return `(target_relpath, allowed_on_disk_sha256_set, allow_missing_file)` for an authenticated journal."""
    t_rel = journal["target_path"]
    exp_b = journal["expected_base_sha256"]
    new_s = journal["new_sha256"]
    j_state = journal["state"]

    if j_state == "INTENT_JOURNALED":
        allowed = set() if exp_b == "NEW_FILE" else {exp_b}
        return (t_rel, allowed, exp_b == "NEW_FILE")
    if j_state == "STANDBY_WRITTEN_AND_HASHED":
        allowed = {new_s} | (set() if exp_b == "NEW_FILE" else {exp_b})
        return (t_rel, allowed, exp_b == "NEW_FILE")
    # PROMOTED_ATOMIC: target MUST have been promoted to new_sha256
    return (t_rel, {new_s}, False)


def _guard_no_pending_journal_locked(
    project_root: Path,
    now_for_forensic: int,
    expected_owner_pub: str | None = None,
) -> None:
    """Refuse cleanly with `UNRECONCILED_JOURNAL_PRESENT` (never writing Tamper-Hold) if valid journal exists."""
    _check_existing_tamper_hold_locked(project_root)
    paths = _ctrl_paths(project_root)
    if paths["journal"].exists() or _is_reparse_or_symlink(paths["journal"]):
        try:
            tr, _ = _load_trust_root(project_root, expected_owner_pub=expected_owner_pub)
        except SolacedRefusal as exc:
            if exc.code in ("INVALID_TRUST_ROOT_SIGNATURE", "OWNER_ROOT_KEY_MISMATCH", "SERVICE_KEY_MISMATCH"):
                raise _record_tamper_hold(
                    project_root, [{"kind": exc.code, "message": exc.message}], now_for_forensic
                ) from exc
            raise
        journal = _authenticate_active_journal_locked(project_root, tr, now_for_forensic)
        raise SolacedRefusal(
            "UNRECONCILED_JOURNAL_PRESENT",
            (
                f"Active write-ahead journal ({journal['operation_id']!r}, state={journal['state']!r}) "
                "must be reconciled via `solaced reconcile` first."
            ),
            status="HOLD",
            details={"operation_id": journal["operation_id"], "journal_state": journal["state"]},
            exit_code=2,
        )


def _enforce_clock_policy_locked(
    tr: dict[str, Any],
    head_state: dict[str, Any],
    rev_list: dict[str, Any],
    claims_reg: dict[str, Any],
    api_obj: dict[str, Any],
    now_ts_arg: int | None,
) -> int:
    """Enforce FINDING-03: forbid explicit clock overrides on non-test roots and forbid clock rollback."""
    if now_ts_arg is not None and not tr.get("test_workshop", False):
        raise SolacedRefusal(
            "TEST_CLOCK_OVERRIDE_FORBIDDEN",
            "Explicit --now / now_ts clock override is forbidden when Trust-Root has test_workshop=false.",
        )
    now_val = resolve_now(now_ts_arg)
    monotonic_floor = max(
        tr["created_at_unix"],
        head_state["last_commit_unix"],
        rev_list["updated_at_unix"],
        claims_reg["updated_at_unix"],
        api_obj["updated_at_unix"],
    )
    if now_val < monotonic_floor:
        raise SolacedRefusal(
            "CLOCK_ROLLBACK_REFUSED",
            f"Timestamp {now_val} precedes monotonic project timestamp floor {monotonic_floor}.",
        )
    return now_val


def _verify_integrity_locked(
    project_root: Path,
    now_for_forensic: int,
    expected_owner_pub: str | None = None,
    allow_inflight_spec: tuple[str, set[str], bool] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], str]:
    """Verify Trust-Root, Commit-Ledger, head_state, Revocation-List, Claims-Registry, api_ledger, Grants, and vault/."""
    _check_existing_tamper_hold_locked(project_root)
    paths = _ctrl_paths(project_root)

    try:
        tr, service_seed = _load_trust_root(project_root, expected_owner_pub=expected_owner_pub)
    except SolacedRefusal as exc:
        if exc.code in ("INVALID_TRUST_ROOT_SIGNATURE", "OWNER_ROOT_KEY_MISMATCH", "SERVICE_KEY_MISMATCH"):
            raise _record_tamper_hold(
                project_root,
                [{"kind": exc.code, "message": exc.message}],
                now_for_forensic,
            ) from exc
        raise

    owner_pub = tr["owner_public_key_hex"]
    service_pub = tr["service_public_key_hex"]
    project_id = tr["project_id"]
    mismatches: list[dict[str, Any]] = []

    if _is_reparse_or_symlink(paths["ctrl"]) or _is_reparse_or_symlink(paths["grants_dir"]):
        mismatches.append({"kind": "CONTROL_OR_GRANTS_DIR_SYMLINK_DETECTED"})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic)

    # Full READONLY check across ALL 7 `.solaced/` control-plane files (FINDING-07)
    for ctrl_ro_key in ("trust_root", "service_key", "head", "ledger", "revocations", "claims", "api_ledger"):
        cp_ro = paths[ctrl_ro_key]
        if _is_reparse_or_symlink(cp_ro):
            mismatches.append({"kind": "CONTROL_FILE_SYMLINK_DETECTED", "file": cp_ro.name})
        elif cp_ro.is_file() and not is_file_readonly(cp_ro):
            mismatches.append({"kind": "CONTROL_FILE_READONLY_STRIPPED", "file": cp_ro.name})

    # Full READONLY & regular-file check on `Grants/*.json` (FINDING-07)
    if not paths["grants_dir"].is_dir():
        mismatches.append({"kind": "MISSING_GRANTS_DIR"})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic)
    for g_item in sorted(paths["grants_dir"].iterdir()):
        if _is_reparse_or_symlink(g_item) or not g_item.is_file() or not g_item.name.endswith(".json"):
            mismatches.append({"kind": "UNEXPECTED_GRANTS_DIR_ENTRY", "entry": g_item.name})
        elif not is_file_readonly(g_item):
            mismatches.append({"kind": "GRANT_FILE_READONLY_STRIPPED", "file": g_item.name})

    # 1. Verify head_state.json signature and structure
    if not paths["head"].is_file() or _is_reparse_or_symlink(paths["head"]):
        mismatches.append({"kind": "MISSING_HEAD_STATE", "path": ".solaced/head_state.json"})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic)

    try:
        head_state = strict_load_json_bytes(paths["head"].read_bytes(), "head_state.json")
        verify_record(DOMAIN_HEAD_STATE, head_state, service_pub, "INVALID_HEAD_STATE_SIGNATURE")
    except SolacedRefusal as exc:
        mismatches.append({"kind": exc.code, "path": ".solaced/head_state.json", "message": exc.message})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic) from exc

    if head_state.get("project_id") != project_id or not is_strict_int(head_state.get("last_commit_unix")):
        mismatches.append({"kind": "HEAD_STATE_INVALID_FIELDS"})

    # 2. Replay and verify byte-exact hash-chained Commit-Ledger.jsonl
    if not paths["ledger"].is_file() or _is_reparse_or_symlink(paths["ledger"]):
        mismatches.append({"kind": "MISSING_COMMIT_LEDGER", "path": ".solaced/Commit-Ledger.jsonl"})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic)

    raw_ledger = paths["ledger"].read_bytes()
    if not raw_ledger or not raw_ledger.endswith(b"\n") or b"\r" in raw_ledger:
        mismatches.append({"kind": "CORRUPT_LEDGER_LINE_FRAMING", "path": ".solaced/Commit-Ledger.jsonl"})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic)
    try:
        ledger_lines = raw_ledger.decode("utf-8", errors="strict").split("\n")[:-1]
    except UnicodeDecodeError as exc:
        mismatches.append({"kind": "CORRUPT_LEDGER_UTF8", "message": str(exc)})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic) from exc

    if not ledger_lines or any(not ln for ln in ledger_lines):
        mismatches.append({"kind": "CORRUPT_LEDGER_BLANK_OR_EMPTY", "path": ".solaced/Commit-Ledger.jsonl"})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic)

    replayed_assets: dict[str, dict[str, Any]] = {}
    prev_hash = "0" * 64
    last_seq = -1
    max_ledger_ts = tr["created_at_unix"]

    for idx, line_str in enumerate(ledger_lines):
        try:
            entry = strict_load_json_bytes(line_str.encode("utf-8"), f"Commit-Ledger[{idx}]")
            verify_record(DOMAIN_LEDGER_ENTRY, entry, service_pub, "INVALID_LEDGER_ENTRY_SIGNATURE")
        except SolacedRefusal as exc:
            mismatches.append({"kind": exc.code, "line": idx, "message": exc.message})
            break

        seq = entry.get("seq")
        ts_u = entry.get("timestamp_unix")
        if not is_strict_int(seq) or seq != idx or not is_strict_int(ts_u) or ts_u < max_ledger_ts:
            mismatches.append({"kind": "LEDGER_SEQ_OR_MONOTONIC_TS_VIOLATION", "expected_seq": idx, "actual_seq": seq})
            break
        max_ledger_ts = ts_u
        if entry.get("project_id") != project_id:
            mismatches.append({"kind": "LEDGER_PROJECT_ID_MISMATCH", "seq": seq})
            break
        if entry.get("prev_entry_sha256") != prev_hash:
            mismatches.append(
                {
                    "kind": "LEDGER_HASH_CHAIN_BROKEN",
                    "seq": seq,
                    "expected_prev": prev_hash,
                    "actual_prev": entry.get("prev_entry_sha256"),
                }
            )
            break

        entry_for_hash = copy.deepcopy(entry)
        claimed_entry_hash = entry_for_hash.pop("entry_sha256", None)
        entry_for_hash.pop("signature", None)
        computed_entry_hash = hashlib.sha256(canonical_json_bytes(entry_for_hash)).hexdigest()
        if claimed_entry_hash != computed_entry_hash:
            mismatches.append({"kind": "LEDGER_ENTRY_DIGEST_MISMATCH", "seq": seq})
            break

        kind = entry.get("kind")
        if seq > 0 and kind in ("COMMIT_EDIT", "EXPORT", "PUBLISH"):
            grant_id = entry.get("grant_id")
            grant_sha = entry.get("grant_sha256")
            grant_file = paths["grants_dir"] / f"{grant_id}.json"
            if not grant_file.is_file():
                mismatches.append({"kind": "MISSING_LEDGER_GRANT_FILE", "seq": seq, "grant_id": grant_id})
                break
            g_bytes = grant_file.read_bytes()
            if hashlib.sha256(g_bytes).hexdigest() != grant_sha:
                mismatches.append({"kind": "LEDGER_GRANT_DIGEST_MISMATCH", "seq": seq, "grant_id": grant_id})
                break
            try:
                g_obj = strict_load_json_bytes(g_bytes, f"Grants/{grant_id}.json")
                verify_record(DOMAIN_OWNER_GRANT, g_obj, owner_pub, "INVALID_LEDGER_GRANT_SIGNATURE")
            except SolacedRefusal as exc:
                mismatches.append({"kind": exc.code, "seq": seq, "grant_id": grant_id})
                break

        if kind in ("SEED_ASSET", "COMMIT_EDIT"):
            t_path = entry.get("target_path")
            replayed_assets[t_path] = {
                "sha256": entry["new_sha256"],
                "size": entry["new_size"],
                "committed_seq": seq,
                "operation_id": entry["operation_id"],
            }

        prev_hash = computed_entry_hash
        last_seq = seq

    if mismatches:
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic)

    inflight_ledger_ahead = allow_inflight_spec is not None and last_seq == head_state.get("ledger_seq", -99) + 1
    if not inflight_ledger_ahead:
        if (
            head_state.get("ledger_seq") != last_seq
            or head_state.get("last_entry_sha256") != prev_hash
            or head_state.get("last_commit_unix") != max_ledger_ts
        ):
            mismatches.append(
                {
                    "kind": "HEAD_LEDGER_DESYNC",
                    "head_seq": head_state.get("ledger_seq"),
                    "ledger_seq": last_seq,
                }
            )
        if head_state.get("assets") != replayed_assets:
            mismatches.append({"kind": "HEAD_ASSETS_MAP_MISMATCH"})

    # 3. Verify Owner-signed Revocation-List.json & monotonic sequence pin
    if not paths["revocations"].is_file():
        mismatches.append({"kind": "MISSING_REVOCATION_LIST"})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic)
    try:
        rev_list = strict_load_json_bytes(paths["revocations"].read_bytes(), "Revocation-List.json")
        verify_record(DOMAIN_REVOCATION_LIST, rev_list, owner_pub, "INVALID_REVOCATION_LIST_SIGNATURE")
    except SolacedRefusal as exc:
        mismatches.append({"kind": exc.code, "path": ".solaced/Revocation-List.json", "message": exc.message})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic) from exc

    if (
        rev_list.get("project_id") != project_id
        or not is_strict_int(rev_list.get("sequence"))
        or not is_strict_int(rev_list.get("updated_at_unix"))
    ):
        mismatches.append({"kind": "INVALID_REVOCATION_LIST_FIELDS"})
    elif rev_list["sequence"] < head_state.get("min_revocation_sequence", 0):
        mismatches.append(
            {
                "kind": "REVOCATION_LIST_ROLLBACK_DETECTED",
                "min_expected": head_state.get("min_revocation_sequence"),
                "actual": rev_list["sequence"],
            }
        )

    # 4. Verify Owner-signed Claims-Registry.json & monotonic sequence/epoch pins
    if not paths["claims"].is_file():
        mismatches.append({"kind": "MISSING_CLAIMS_REGISTRY"})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic)
    try:
        claims_reg = strict_load_json_bytes(paths["claims"].read_bytes(), "Claims-Registry.json")
        verify_record(DOMAIN_CLAIMS_REGISTRY, claims_reg, owner_pub, "INVALID_CLAIMS_REGISTRY_SIGNATURE")
    except SolacedRefusal as exc:
        mismatches.append({"kind": exc.code, "path": ".solaced/Claims-Registry.json", "message": exc.message})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic) from exc

    if (
        claims_reg.get("project_id") != project_id
        or not is_strict_int(claims_reg.get("sequence"))
        or not is_strict_int(claims_reg.get("steward_epoch"))
        or not is_strict_int(claims_reg.get("updated_at_unix"))
    ):
        mismatches.append({"kind": "INVALID_CLAIMS_REGISTRY_FIELDS"})
    elif claims_reg["sequence"] < head_state.get("min_claims_sequence", 1) or claims_reg[
        "steward_epoch"
    ] < head_state.get("min_steward_epoch", 1):
        mismatches.append(
            {
                "kind": "CLAIMS_REGISTRY_ROLLBACK_DETECTED",
                "min_seq": head_state.get("min_claims_sequence"),
                "actual_seq": claims_reg["sequence"],
            }
        )

    # 5. Verify Service-signed api_ledger.json & head_state sequence + SHA-256 pins (FINDING-04b)
    if not paths["api_ledger"].is_file():
        mismatches.append({"kind": "MISSING_API_LEDGER"})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic)
    api_raw = paths["api_ledger"].read_bytes()
    api_actual_sha = hashlib.sha256(api_raw).hexdigest()
    try:
        api_obj = strict_load_json_bytes(api_raw, "api_ledger.json")
        verify_record(DOMAIN_API_LEDGER, api_obj, service_pub, "INVALID_API_LEDGER_SIGNATURE")
    except SolacedRefusal as exc:
        mismatches.append({"kind": exc.code, "path": ".solaced/api_ledger.json", "message": exc.message})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic) from exc

    if (
        api_obj.get("project_id") != project_id
        or not is_strict_int(api_obj.get("sequence"))
        or not is_strict_int(api_obj.get("updated_at_unix"))
    ):
        mismatches.append({"kind": "INVALID_API_LEDGER_FIELDS"})
    elif api_obj["sequence"] < head_state.get("min_api_ledger_sequence", 1) or api_actual_sha != head_state.get(
        "api_ledger_sha256"
    ):
        mismatches.append(
            {
                "kind": "API_LEDGER_ROLLBACK_OR_DIGEST_MISMATCH",
                "min_expected_seq": head_state.get("min_api_ledger_sequence"),
                "actual_seq": api_obj.get("sequence"),
                "expected_sha256": head_state.get("api_ledger_sha256"),
                "actual_sha256": api_actual_sha,
            }
        )

    # 6. Walk vault/ without skipping `.tmp.*` or untracked subdirectories (FINDING-07)
    vault_dir = paths["vault_dir"]
    if not vault_dir.is_dir() or _is_reparse_or_symlink(vault_dir):
        mismatches.append({"kind": "MISSING_OR_SYMLINK_VAULT_DIR"})
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic)

    expected_assets = head_state.get("assets", {})
    expected_vault_dirs: set[str] = {"vault"}
    for tracked_rel in expected_assets:
        parts = tracked_rel.split("/")
        for k in range(2, len(parts)):
            expected_vault_dirs.add("/".join(parts[:k]))
    if allow_inflight_spec is not None:
        if_parts = allow_inflight_spec[0].split("/")
        for k in range(2, len(if_parts)):
            expected_vault_dirs.add("/".join(if_parts[:k]))

    discovered_relpaths: set[str] = set()

    for root_str, dirnames, filenames in os.walk(vault_dir):
        curr_root = Path(root_str)
        for dname in dirnames:
            dp = curr_root / dname
            d_rel = "/".join(dp.relative_to(project_root).parts)
            if _is_reparse_or_symlink(dp):
                mismatches.append({"kind": "VAULT_SYMLINK_DIR_DETECTED", "path": d_rel})
            elif d_rel not in expected_vault_dirs:
                mismatches.append({"kind": "UNTRACKED_VAULT_DIR_DETECTED", "path": d_rel})

        for fname in filenames:
            fp = curr_root / fname
            rel_parts = fp.relative_to(project_root).parts
            rel_posix = "/".join(rel_parts)
            discovered_relpaths.add(rel_posix)
            if _is_reparse_or_symlink(fp):
                mismatches.append({"kind": "VAULT_SYMLINK_FILE_DETECTED", "path": rel_posix})
                continue

            if allow_inflight_spec is not None and rel_posix == allow_inflight_spec[0]:
                allowed_hashes = allow_inflight_spec[1]
                actual_sha = sha256_file(fp)
                if actual_sha not in allowed_hashes:
                    mismatches.append(
                        {
                            "kind": "INFLIGHT_TARGET_TAMPERED_OUT_OF_BAND",
                            "path": rel_posix,
                            "actual_sha256": actual_sha,
                            "allowed_inflight_hashes": sorted(allowed_hashes),
                        }
                    )
                continue

            if rel_posix not in expected_assets:
                mismatches.append(
                    {
                        "kind": "UNTRACKED_VAULT_FILE_DETECTED",
                        "path": rel_posix,
                        "actual_sha256": sha256_file(fp),
                    }
                )
                continue

            pin = expected_assets[rel_posix]
            actual_sha = sha256_file(fp)
            actual_size = fp.stat().st_size
            if actual_sha != pin["sha256"] or actual_size != pin["size"]:
                mismatches.append(
                    {
                        "kind": "CANONICAL_ASSET_DIGEST_MISMATCH",
                        "path": rel_posix,
                        "expected_sha256": pin["sha256"],
                        "actual_sha256": actual_sha,
                        "expected_size": pin["size"],
                        "actual_size": actual_size,
                    }
                )
            elif not is_file_readonly(fp):
                mismatches.append(
                    {
                        "kind": "CANONICAL_ASSET_READONLY_STRIPPED",
                        "path": rel_posix,
                        "sha256": actual_sha,
                    }
                )

    for tracked_rel, pin in expected_assets.items():
        if allow_inflight_spec is not None and tracked_rel == allow_inflight_spec[0]:
            if tracked_rel not in discovered_relpaths and not allow_inflight_spec[2]:
                mismatches.append(
                    {
                        "kind": "MISSING_INFLIGHT_TARGET_ASSET",
                        "path": tracked_rel,
                    }
                )
            continue
        if tracked_rel not in discovered_relpaths:
            mismatches.append(
                {
                    "kind": "MISSING_CANONICAL_ASSET",
                    "path": tracked_rel,
                    "expected_sha256": pin["sha256"],
                }
            )

    if mismatches:
        raise _record_tamper_hold(project_root, mismatches, now_for_forensic)

    return tr, head_state, rev_list, claims_reg, api_obj, service_seed


def _verify_grant_and_claim(
    project_root: Path,
    tr: dict[str, Any],
    rev_list: dict[str, Any],
    claims_reg: dict[str, Any],
    grant_id: str,
    worker_id: str,
    required_op: str,
    target_relpath: str,
    now_ts: int,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    """Checks #1 (Owner Grant) and #2 (Active Worker Claim / Steward Epoch / Contested Seat)."""
    validate_id(grant_id, "grant_id")
    validate_id(worker_id, "worker_id")
    if required_op not in VALID_OPERATIONS:
        raise SolacedRefusal("INVALID_OPERATION", f"Unknown operation {required_op!r}.")

    paths = _ctrl_paths(project_root)
    grant_path = paths["grants_dir"] / f"{grant_id}.json"
    if not grant_path.is_file() or _is_reparse_or_symlink(grant_path):
        raise SolacedRefusal("GRANT_NOT_FOUND", f"Grant {grant_id!r} does not exist in Grants/.")

    grant_bytes = grant_path.read_bytes()
    grant_sha256 = hashlib.sha256(grant_bytes).hexdigest()
    grant = strict_load_json_bytes(grant_bytes, f"Grants/{grant_id}.json")
    verify_record(DOMAIN_OWNER_GRANT, grant, tr["owner_public_key_hex"], "INVALID_GRANT_SIGNATURE")

    expected_grant_keys = {
        "schema",
        "grant_id",
        "project_id",
        "grantee_worker_id",
        "steward_epoch",
        "not_before",
        "expires_at",
        "operations",
        "allowed_paths",
        "issued_by",
        "signature",
    }
    if set(grant.keys()) != expected_grant_keys or grant.get("schema") != "solace.gate2.owner_grant.v1":
        raise SolacedRefusal("INVALID_GRANT_SCHEMA", "Grant fields do not match solace.gate2.owner_grant.v1.")

    if grant["grant_id"] != grant_id:
        raise SolacedRefusal("GRANT_ID_MISMATCH", "Grant file name does not match signed grant_id.")
    if grant["project_id"] != tr["project_id"]:
        raise SolacedRefusal("PROJECT_ID_MISMATCH", "Grant project_id does not match project.")
    if grant["grantee_worker_id"] != worker_id:
        raise SolacedRefusal(
            "GRANTEE_MISMATCH", f"Grant {grant_id!r} belongs to {grant['grantee_worker_id']!r}, not {worker_id!r}."
        )

    revoked_ids = {r["grant_id"] for r in rev_list.get("revoked", []) if isinstance(r, dict) and "grant_id" in r}
    if grant_id in revoked_ids:
        raise SolacedRefusal("GRANT_REVOKED", f"Grant {grant_id!r} has been revoked in Revocation-List.json.")

    nb = grant["not_before"]
    exp = grant["expires_at"]
    if not is_strict_int(nb) or not is_strict_int(exp) or exp <= nb:
        raise SolacedRefusal("INVALID_GRANT_WINDOW", "Grant not_before/expires_at invalid.")
    if exp - nb > GRANT_TTL_CEILING_SECONDS:
        raise SolacedRefusal("GRANT_TTL_CEILING_EXCEEDED", "Grant lifetime exceeds 90-day ceiling.")
    min_floor = GRANT_TTL_SHORT_TEST_FLOOR_SECONDS if tr.get("test_workshop") else GRANT_TTL_FLOOR_SECONDS
    if exp - nb < min_floor:
        raise SolacedRefusal("GRANT_TTL_BELOW_FLOOR", "Grant lifetime below minimum floor.")
    if now_ts < nb:
        raise SolacedRefusal("GRANT_NOT_YET_VALID", f"Grant not valid until {nb} (now={now_ts}).")
    if now_ts >= exp:
        raise SolacedRefusal("GRANT_EXPIRED", f"Grant expired at {exp} (now={now_ts}).")

    # Check #2: Validate all claims & check Steward Epoch / Contested Seat / Expiry (FINDING-07)
    current_epoch = claims_reg["steward_epoch"]
    raw_claims_list = claims_reg.get("claims", [])
    if not isinstance(raw_claims_list, list):
        raise SolacedRefusal("INVALID_CLAIMS_REGISTRY", "claims must be a list.")

    claims_list = [_validate_claim_record(c, f"claims[{i}]") for i, c in enumerate(raw_claims_list)]
    worker_claims = [c for c in claims_list if c["worker_id"] == worker_id]
    if not worker_claims:
        raise SolacedRefusal("NO_WORKER_CLAIM", f"Worker {worker_id!r} holds no claim in Claims-Registry.json.")

    epoch_matching = [c for c in worker_claims if c["steward_epoch"] == current_epoch]
    if not epoch_matching:
        raise SolacedRefusal(
            "RETIRED_WORKER_REFUSED",
            f"Worker {worker_id!r} holds only prior steward_epoch claim(s); current steward_epoch is {current_epoch}.",
        )

    # Refuse immediately if ANY current-epoch claim for this worker is CONTESTED (prevents multi-claim shadowing!)
    if any(c["contested"] or c["status"] == "CONTESTED" for c in epoch_matching):
        raise SolacedRefusal(
            "CONTESTED_CLAIM_REFUSED",
            f"Worker {worker_id!r} holds a CONTESTED claim in steward_epoch {current_epoch}.",
        )

    if all(c["status"] == "RETIRED" for c in epoch_matching):
        raise SolacedRefusal(
            "RETIRED_WORKER_REFUSED",
            f"Worker {worker_id!r} claim(s) in steward_epoch {current_epoch} are RETIRED.",
        )

    active_epoch_claims = [c for c in epoch_matching if c["status"] == "ACTIVE"]
    if not active_epoch_claims:
        raise SolacedRefusal(
            "INACTIVE_CLAIM_REFUSED",
            f"Worker {worker_id!r} holds no ACTIVE claim in steward_epoch {current_epoch}.",
        )

    live_worker_claims = [c for c in active_epoch_claims if c["not_before"] <= now_ts < c["expires_at"]]
    if not live_worker_claims:
        raise SolacedRefusal(
            "CLAIM_EXPIRED_OR_NOT_YET_VALID",
            f"Worker {worker_id!r} claim outside validity window (now={now_ts}).",
        )

    # Check seat contention across every live role held by this worker in current_epoch
    for w_claim in live_worker_claims:
        role = w_claim["role"]
        live_same_role = [
            c
            for c in claims_list
            if c["steward_epoch"] == current_epoch
            and c["role"] == role
            and c["not_before"] <= now_ts < c["expires_at"]
        ]
        # Any live CONTESTED claim on the same role seat blocks the seat!
        if any(c["contested"] or c["status"] == "CONTESTED" for c in live_same_role):
            raise SolacedRefusal(
                "CONTESTED_CLAIM_REFUSED",
                f"Role seat {role!r} has a live CONTESTED claim in epoch {current_epoch}.",
            )
        live_active_same_role = [c for c in live_same_role if c["status"] == "ACTIVE"]
        if len(live_active_same_role) > 1:
            raise SolacedRefusal(
                "CONTESTED_CLAIM_REFUSED",
                f"Role seat {role!r} has {len(live_active_same_role)} competing live ACTIVE claims in epoch {current_epoch}.",
            )

    claim = live_worker_claims[-1]

    if not is_strict_int(grant["steward_epoch"]) or grant["steward_epoch"] != current_epoch:
        raise SolacedRefusal(
            "RETIRED_WORKER_REFUSED",
            f"Grant steward_epoch {grant['steward_epoch']} does not match current epoch {current_epoch}.",
        )

    ops = grant.get("operations")
    if not isinstance(ops, list) or not ops or any(not isinstance(o, str) or o not in VALID_OPERATIONS for o in ops):
        raise SolacedRefusal("INVALID_GRANT_OPERATIONS", "Grant operations list invalid.")
    if required_op not in ops:
        raise SolacedRefusal(
            "OPERATION_NOT_GRANTED",
            f"Grant {grant_id!r} permits {ops}, which does not include {required_op!r}.",
        )

    allowed_paths = grant.get("allowed_paths")
    if not isinstance(allowed_paths, list) or not allowed_paths:
        raise SolacedRefusal("INVALID_GRANT_PATHS", "Grant allowed_paths must be non-empty list.")
    if not path_matches_grant_prefixes(target_relpath, allowed_paths):
        raise SolacedRefusal(
            "PATH_CONFINEMENT_VIOLATION",
            f"Target {target_relpath!r} is outside grant allowed_paths {allowed_paths}.",
        )

    return grant, grant_sha256, claim


def _build_signed_ledger_entry(
    seq: int,
    project_id: str,
    kind: str,
    operation_id: str,
    worker_id: str,
    grant_id: str | None,
    grant_sha256: str | None,
    claim_id: str | None,
    steward_epoch: int,
    target_path: str,
    prev_sha256: str | None,
    new_sha256: str,
    new_size: int,
    prev_entry_sha256: str,
    now_ts: int,
    service_seed: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "schema": "solace.gate2.ledger_entry.v1",
        "seq": seq,
        "project_id": project_id,
        "kind": kind,
        "operation_id": operation_id,
        "worker_id": worker_id,
        "grant_id": grant_id,
        "grant_sha256": grant_sha256,
        "claim_id": claim_id,
        "steward_epoch": steward_epoch,
        "target_path": target_path,
        "prev_sha256": prev_sha256,
        "new_sha256": new_sha256,
        "new_size": new_size,
        "prev_entry_sha256": prev_entry_sha256,
        "timestamp_unix": now_ts,
        "timestamp_utc": utc_iso_from_unix(now_ts),
    }
    if extra:
        entry["extra"] = extra
    entry["entry_sha256"] = hashlib.sha256(canonical_json_bytes(entry)).hexdigest()
    body_with_hash = copy.deepcopy(entry)
    entry["signature"] = sign_record(DOMAIN_LEDGER_ENTRY, body_with_hash, service_seed)
    return entry


def _append_ledger_entry_idempotent(ledger_path: Path, entry: dict[str, Any]) -> bool:
    """Append `entry` to `Commit-Ledger.jsonl` iff `seq` not already recorded; fsync immediately."""
    existing_lines = []
    if ledger_path.is_file():
        existing_lines = [
            ln for ln in ledger_path.read_bytes().decode("utf-8", errors="strict").splitlines() if ln.strip()
        ]
    if existing_lines:
        last_obj = strict_load_json_bytes(existing_lines[-1].encode("utf-8"), "Commit-Ledger.last")
        if last_obj.get("seq") == entry["seq"]:
            if last_obj.get("entry_sha256") == entry["entry_sha256"]:
                return False
            raise SolacedRefusal("LEDGER_SEQ_COLLISION", "Existing ledger seq has conflicting entry_sha256.")
        if last_obj.get("seq") != entry["seq"] - 1:
            raise SolacedRefusal(
                "LEDGER_SEQ_DESYNC", f"Expected last seq {entry['seq'] - 1}, got {last_obj.get('seq')}."
            )

    set_writable_owner(ledger_path)
    line_bytes = (json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
        "utf-8", errors="strict"
    )
    fd = os.open(str(ledger_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(fd, line_bytes)
        os.fsync(fd)
    finally:
        os.close(fd)
    set_readonly(ledger_path)
    return True


def _write_head_state(head_path: Path, head_obj: dict[str, Any], service_seed: str) -> dict[str, Any]:
    out = copy.deepcopy(head_obj)
    out.pop("signature", None)
    out["signature"] = sign_record(DOMAIN_HEAD_STATE, out, service_seed)
    fsync_file_and_write(
        head_path,
        (json.dumps(out, indent=2, sort_keys=True) + "\n").encode("utf-8", errors="strict"),
        make_readonly=True,
    )
    return out


def _write_api_ledger_and_pin_head(
    paths: dict[str, Path],
    api_obj: dict[str, Any],
    head_state: dict[str, Any],
    service_seed: str,
) -> tuple[dict[str, Any], str]:
    out_api = copy.deepcopy(api_obj)
    out_api.pop("signature", None)
    out_api["signature"] = sign_record(DOMAIN_API_LEDGER, out_api, service_seed)
    api_bytes = (json.dumps(out_api, indent=2, sort_keys=True) + "\n").encode("utf-8", errors="strict")
    fsync_file_and_write(paths["api_ledger"], api_bytes, make_readonly=True)
    api_sha = hashlib.sha256(api_bytes).hexdigest()
    head_state["min_api_ledger_sequence"] = out_api["sequence"]
    head_state["api_ledger_sha256"] = api_sha
    _write_head_state(paths["head"], head_state, service_seed)
    return out_api, api_sha


def _write_journal(journal_path: Path, journal_obj: dict[str, Any], service_seed: str) -> dict[str, Any]:
    out = copy.deepcopy(journal_obj)
    out.pop("signature", None)
    out["signature"] = sign_record(DOMAIN_JOURNAL, out, service_seed)
    fsync_file_and_write(
        journal_path,
        (json.dumps(out, indent=2, sort_keys=True) + "\n").encode("utf-8", errors="strict"),
        make_readonly=False,
    )
    return out


def _attempt_atomic_promote_with_retry(standby_path: Path, dst_path: Path) -> None:
    """Promote standby -> dst with bounded retry for Windows open-handle contention."""
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    existed_before = dst_path.exists()
    if existed_before:
        set_writable_owner(dst_path)

    last_exc: OSError | None = None
    for attempt in range(1, REPLACE_RETRY_ATTEMPTS + 1):
        try:
            os.replace(str(standby_path), str(dst_path))
            set_readonly(dst_path)
            return
        except OSError as exc:
            last_exc = exc
            if attempt < REPLACE_RETRY_ATTEMPTS:
                time.sleep(REPLACE_RETRY_SLEEP_SECONDS)

    if existed_before and dst_path.exists():
        with contextlib.suppress(OSError):
            set_readonly(dst_path)

    winerr = getattr(last_exc, "winerror", None)
    errno_val = getattr(last_exc, "errno", None)
    raise SolacedRefusal(
        "HOLD_OPEN_HANDLE_CONTENTION",
        (
            f"Atomic promotion refused after {REPLACE_RETRY_ATTEMPTS} attempts "
            f"(winerror={winerr}, errno={errno_val}): {last_exc}"
        ),
        status="HOLD_OPEN_HANDLE_CONTENTION",
        details={
            "attempts": REPLACE_RETRY_ATTEMPTS,
            "winerror": winerr,
            "errno": errno_val,
            "target_intact": dst_path.exists() == existed_before,
        },
        exit_code=2,
    )


def _validate_poster_candidate_strict(
    candidate_bytes: bytes,
    project_root: Path,
) -> dict[str, Any]:
    """Parse `.solace-doc.json` and enforce exact canonical serialization (FINDING-06e)."""
    try:
        doc = poster_tool.open_doc(candidate_bytes, project_root=project_root, verify_dependencies=True)
        canon = poster_tool.canonical_doc_bytes(doc)
    except poster_tool.PosterValidationError as exc:
        raise SolacedRefusal(f"INVALID_POSTER_DOC_{exc.code}", exc.message) from exc
    if candidate_bytes != canon:
        raise SolacedRefusal(
            "NON_CANONICAL_DOCUMENT_BYTES",
            "Layered .solace-doc.json candidate must match canonical_doc_bytes serialization byte-for-byte.",
        )
    return doc


# ---------------------------------------------------------------------------
# Public Operations (callable from CLI or Python modules)
# ---------------------------------------------------------------------------


def init_project(
    project_root: Path,
    project_id: str,
    owner_seed_hex: str,
    service_seed_hex: str | None = None,
    seed_assets: dict[str, bytes] | None = None,
    initial_claims: list[dict[str, Any]] | None = None,
    initial_api_ledger: dict[str, Any] | None = None,
    test_workshop: bool = True,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Initialize a fresh hosted Gate 2 project under exclusive writer lock (D-R5-08 / F-R3-37)."""
    if not isinstance(test_workshop, bool):
        raise SolacedRefusal("INVALID_TEST_WORKSHOP_FLAG", "test_workshop must be boolean.", exit_code=3)
    if not test_workshop and now_ts is not None:
        raise SolacedRefusal(
            "TEST_CLOCK_OVERRIDE_FORBIDDEN",
            "Explicit now_ts override is forbidden when initializing test_workshop=false project.",
        )
    now_val = resolve_now(now_ts)
    validate_id(project_id, "project_id")
    validate_seed_hex(owner_seed_hex, "owner_seed_hex")
    owner_pub = ed25519_pure.public_key_from_seed_hex(owner_seed_hex)
    svc_seed = (
        validate_seed_hex(service_seed_hex, "service_seed_hex")
        if service_seed_hex
        else ed25519_pure.generate_seed_hex()
    )
    svc_pub = ed25519_pure.public_key_from_seed_hex(svc_seed)

    norm_claims = [_validate_claim_record(cl, f"initial_claims[{i}]") for i, cl in enumerate(initial_claims or [])]
    if any(cl["steward_epoch"] != 1 for cl in norm_claims):
        raise SolacedRefusal("INVALID_STEWARD_EPOCH", "Initial claims must belong to steward_epoch 1.")

    project_root.mkdir(parents=True, exist_ok=True)
    with acquire_writer_lock(project_root):
        for child in project_root.iterdir():
            if child.name == ".solaced":
                ctrl_items = [x.name for x in child.iterdir() if x.name != "writer.lock"]
                if ctrl_items:
                    raise SolacedRefusal(
                        "PROJECT_ALREADY_INITIALIZED",
                        f"Project root already contains control state: {ctrl_items}",
                    )
            else:
                raise SolacedRefusal(
                    "PROJECT_ALREADY_INITIALIZED",
                    f"Project root is non-empty ({child.name!r} exists).",
                )

        paths = _ctrl_paths(project_root)
        for d in (
            paths["grants_dir"],
            paths["vault_dir"],
            paths["stage_dir"],
            paths["exports_dir"],
            paths["published_dir"],
        ):
            d.mkdir(parents=True, exist_ok=True)

        trust_root: dict[str, Any] = {
            "schema": "solace.gate2.trust_root.v1",
            "project_id": project_id,
            "owner_public_key_hex": owner_pub,
            "service_public_key_hex": svc_pub,
            "test_workshop": test_workshop,
            "created_at_unix": now_val,
            "created_at_utc": utc_iso_from_unix(now_val),
        }
        trust_root["signature"] = sign_record(DOMAIN_TRUST_ROOT, trust_root, owner_seed_hex)
        fsync_file_and_write(
            paths["trust_root"],
            (json.dumps(trust_root, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            make_readonly=True,
        )

        fsync_file_and_write(
            paths["service_key"],
            (json.dumps({"service_seed_hex": svc_seed, "service_public_key_hex": svc_pub}, indent=2) + "\n").encode(
                "utf-8"
            ),
            make_readonly=True,
        )

        rev_list: dict[str, Any] = {
            "schema": "solace.gate2.revocation_list.v1",
            "project_id": project_id,
            "sequence": 0,
            "updated_at_unix": now_val,
            "revoked": [],
        }
        rev_list["signature"] = sign_record(DOMAIN_REVOCATION_LIST, rev_list, owner_seed_hex)
        fsync_file_and_write(
            paths["revocations"],
            (json.dumps(rev_list, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            make_readonly=True,
        )

        claims_reg: dict[str, Any] = {
            "schema": "solace.gate2.claims_registry.v1",
            "project_id": project_id,
            "sequence": 1,
            "steward_epoch": 1,
            "updated_at_unix": now_val,
            "claims": norm_claims,
        }
        claims_reg["signature"] = sign_record(DOMAIN_CLAIMS_REGISTRY, claims_reg, owner_seed_hex)
        fsync_file_and_write(
            paths["claims"],
            (json.dumps(claims_reg, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            make_readonly=True,
        )

        genesis = _build_signed_ledger_entry(
            seq=0,
            project_id=project_id,
            kind="GENESIS",
            operation_id="op-genesis-0000",
            worker_id="OWNER",
            grant_id=None,
            grant_sha256=None,
            claim_id=None,
            steward_epoch=1,
            target_path="vault",
            prev_sha256=None,
            new_sha256="0" * 64,
            new_size=0,
            prev_entry_sha256="0" * 64,
            now_ts=now_val,
            service_seed=svc_seed,
        )
        _append_ledger_entry_idempotent(paths["ledger"], genesis)
        last_seq = 0
        last_hash = genesis["entry_sha256"]
        assets_map: dict[str, dict[str, Any]] = {}

        if seed_assets:
            # Write non-poster dependencies first so `.solace-doc.json` verify_dependencies succeeds
            ordered_keys = sorted(seed_assets.keys(), key=lambda k: (1 if k.endswith(".solace-doc.json") else 0, k))
            for rel_key in ordered_keys:
                raw_bytes = seed_assets[rel_key]
                target_file = resolve_confined_path(project_root, rel_key, "vault")
                if rel_key.endswith(".solace-doc.json"):
                    _validate_poster_candidate_strict(raw_bytes, project_root)
                fsync_file_and_write(target_file, raw_bytes, make_readonly=True)
                digest = hashlib.sha256(raw_bytes).hexdigest()
                last_seq += 1
                seed_entry = _build_signed_ledger_entry(
                    seq=last_seq,
                    project_id=project_id,
                    kind="SEED_ASSET",
                    operation_id=f"op-seed-{last_seq:04d}",
                    worker_id="OWNER",
                    grant_id=None,
                    grant_sha256=None,
                    claim_id=None,
                    steward_epoch=1,
                    target_path=rel_key,
                    prev_sha256=None,
                    new_sha256=digest,
                    new_size=len(raw_bytes),
                    prev_entry_sha256=last_hash,
                    now_ts=now_val,
                    service_seed=svc_seed,
                )
                _append_ledger_entry_idempotent(paths["ledger"], seed_entry)
                last_hash = seed_entry["entry_sha256"]
                assets_map[rel_key] = {
                    "sha256": digest,
                    "size": len(raw_bytes),
                    "committed_seq": last_seq,
                    "operation_id": seed_entry["operation_id"],
                }

        api_state = copy.deepcopy(initial_api_ledger) if initial_api_ledger else {
            "schema": "solace.gate2.api_ledger.v1",
            "project_id": project_id,
            "sequence": 1,
            "updated_at_unix": now_val,
            "budget_total_usd": "500.000000",
            "per_call_ceiling_usd": "0.100000",
            "settled_spend_usd": "0.610000",
            "reserved_unresolved_usd": "0.000000",
            "operations": [],
        }
        api_state["project_id"] = project_id
        if not is_strict_int(api_state.get("sequence")) or api_state["sequence"] < 1:
            api_state["sequence"] = 1
        api_state["updated_at_unix"] = now_val
        api_state.pop("signature", None)
        _assert_canonical_json_types(api_state, "initial_api_ledger")

        head_state: dict[str, Any] = {
            "schema": "solace.gate2.head_state.v1",
            "project_id": project_id,
            "project_status": "READY",
            "ledger_seq": last_seq,
            "last_entry_sha256": last_hash,
            "last_commit_unix": now_val,
            "min_revocation_sequence": 0,
            "min_claims_sequence": 1,
            "min_steward_epoch": 1,
            "min_api_ledger_sequence": api_state["sequence"],
            "api_ledger_sha256": "0" * 64,
            "assets": assets_map,
        }
        _write_api_ledger_and_pin_head(paths, api_state, head_state, svc_seed)

    return {
        "status": "INITIALIZED",
        "code": "PROJECT_INITIALIZED",
        "project_id": project_id,
        "owner_public_key_hex": owner_pub,
        "service_public_key_hex": svc_pub,
        "seeded_assets": sorted(assets_map.keys()),
        "ledger_seq": last_seq,
    }


def issue_grant(
    project_root: Path,
    owner_seed_hex: str,
    grant_id: str,
    grantee_worker_id: str,
    operations: list[str],
    allowed_paths: list[str],
    ttl_seconds: int,
    steward_epoch: int | None = None,
    allow_short_test_ttl: bool = False,
    not_before_offset_seconds: int = 0,
    now_ts: int | None = None,
) -> dict[str, Any]:
    forensic_ts = resolve_now(now_ts)
    validate_seed_hex(owner_seed_hex, "owner_seed_hex")
    validate_id(grant_id, "grant_id")
    validate_id(grantee_worker_id, "grantee_worker_id")
    if not is_strict_int(ttl_seconds) or not is_strict_int(not_before_offset_seconds) or not_before_offset_seconds < 0:
        raise SolacedRefusal("INVALID_TTL", "ttl_seconds and not_before_offset_seconds must be valid integers.")
    if ttl_seconds > GRANT_TTL_CEILING_SECONDS:
        raise SolacedRefusal("GRANT_TTL_CEILING_EXCEEDED", "Grant ttl_seconds exceeds 90-day ceiling.")

    if not operations or any(op not in VALID_OPERATIONS for op in operations):
        raise SolacedRefusal("INVALID_GRANT_OPERATIONS", f"Operations must be subset of {sorted(VALID_OPERATIONS)}.")
    norm_paths = [validate_relpath(p, "allowed_path", allow_prefix_dir=True) for p in allowed_paths]
    if not norm_paths or any(p.split("/")[0] != "vault" for p in norm_paths):
        raise SolacedRefusal("PROTECTED_NAMESPACE_REFUSED", "Grant allowed_paths must reside within 'vault'.")

    with acquire_writer_lock(project_root):
        _guard_no_pending_journal_locked(project_root, forensic_ts)
        tr, head_state, rev_list, claims_reg, api_obj, _ = _verify_integrity_locked(project_root, forensic_ts)
        now_val = _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)

        if ed25519_pure.public_key_from_seed_hex(owner_seed_hex) != tr["owner_public_key_hex"]:
            raise SolacedRefusal("INVALID_OWNER_KEY", "Provided owner_seed_hex does not match pinned Owner root key.")

        if allow_short_test_ttl and not tr.get("test_workshop"):
            raise SolacedRefusal("SHORT_TEST_TTL_FORBIDDEN", "--allow-short-test-ttl is only valid on a test_workshop.")
        floor = GRANT_TTL_SHORT_TEST_FLOOR_SECONDS if allow_short_test_ttl else GRANT_TTL_FLOOR_SECONDS
        if ttl_seconds < floor:
            raise SolacedRefusal("GRANT_TTL_BELOW_FLOOR", f"Grant ttl_seconds={ttl_seconds} below floor {floor}s.")

        epoch = claims_reg["steward_epoch"] if steward_epoch is None else steward_epoch
        if not is_strict_int(epoch) or epoch < 1:
            raise SolacedRefusal("INVALID_STEWARD_EPOCH", "steward_epoch must be positive integer.")

        grant_path = _ctrl_paths(project_root)["grants_dir"] / f"{grant_id}.json"
        if grant_path.exists():
            raise SolacedRefusal("GRANT_ALREADY_EXISTS", f"Grant {grant_id!r} already exists.")

        nb = now_val + not_before_offset_seconds
        grant_obj: dict[str, Any] = {
            "schema": "solace.gate2.owner_grant.v1",
            "grant_id": grant_id,
            "project_id": tr["project_id"],
            "grantee_worker_id": grantee_worker_id,
            "steward_epoch": epoch,
            "not_before": nb,
            "expires_at": nb + ttl_seconds,
            "operations": sorted(set(operations)),
            "allowed_paths": norm_paths,
            "issued_by": "OWNER",
        }
        grant_obj["signature"] = sign_record(DOMAIN_OWNER_GRANT, grant_obj, owner_seed_hex)
        grant_bytes = (json.dumps(grant_obj, indent=2, sort_keys=True) + "\n").encode("utf-8", errors="strict")
        fsync_file_and_write(grant_path, grant_bytes, make_readonly=True)

    return {
        "status": "ISSUED",
        "code": "GRANT_ISSUED",
        "grant_id": grant_id,
        "grant_sha256": hashlib.sha256(grant_bytes).hexdigest(),
        "operations": grant_obj["operations"],
        "not_before": grant_obj["not_before"],
        "expires_at": grant_obj["expires_at"],
    }


def revoke_grant(
    project_root: Path,
    owner_seed_hex: str,
    grant_id: str,
    reason: str,
    allow_during_pending_journal: bool = False,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Owner-signed monotonic grant revocation with full rollback-laundering defense (FINDING-02)."""
    forensic_ts = resolve_now(now_ts)
    validate_seed_hex(owner_seed_hex, "owner_seed_hex")
    validate_id(grant_id, "grant_id")
    clean_reason = validate_clean_unicode(str(reason)[:200], "reason", allow_newlines=False)
    paths = _ctrl_paths(project_root)

    with acquire_writer_lock(project_root):
        _check_existing_tamper_hold_locked(project_root)
        inflight_spec = None
        if paths["journal"].exists() or _is_reparse_or_symlink(paths["journal"]):
            if not allow_during_pending_journal:
                _guard_no_pending_journal_locked(project_root, forensic_ts)
            tr_pre, _ = _load_trust_root(project_root)
            j_pre = _authenticate_active_journal_locked(project_root, tr_pre, forensic_ts)
            inflight_spec = _journal_inflight_spec(j_pre)

        tr, head_state, rev_list, claims_reg, api_obj, service_seed = _verify_integrity_locked(
            project_root, forensic_ts, allow_inflight_spec=inflight_spec
        )
        now_val = _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)

        if ed25519_pure.public_key_from_seed_hex(owner_seed_hex) != tr["owner_public_key_hex"]:
            raise SolacedRefusal("INVALID_OWNER_KEY", "Owner key mismatch.")

        if rev_list.get("project_id") != tr["project_id"] or rev_list["sequence"] < head_state["min_revocation_sequence"]:
            raise _record_tamper_hold(
                project_root,
                [{"kind": "REVOCATION_LIST_ROLLBACK_DETECTED", "actual": rev_list.get("sequence")}],
                now_val,
            )

        existing_ids = {r["grant_id"] for r in rev_list.get("revoked", [])}
        if grant_id in existing_ids:
            raise SolacedRefusal("GRANT_ALREADY_REVOKED", f"Grant {grant_id!r} is already revoked.")

        new_seq = max(head_state["min_revocation_sequence"], rev_list["sequence"]) + 1
        updated_rev: dict[str, Any] = {
            "schema": "solace.gate2.revocation_list.v1",
            "project_id": tr["project_id"],
            "sequence": new_seq,
            "updated_at_unix": now_val,
            "revoked": list(rev_list["revoked"])
            + [{"grant_id": grant_id, "revoked_at_unix": now_val, "reason": clean_reason}],
        }
        updated_rev["signature"] = sign_record(DOMAIN_REVOCATION_LIST, updated_rev, owner_seed_hex)
        fsync_file_and_write(
            paths["revocations"],
            (json.dumps(updated_rev, indent=2, sort_keys=True) + "\n").encode("utf-8", errors="strict"),
            make_readonly=True,
        )

        head_state["min_revocation_sequence"] = new_seq
        _write_head_state(paths["head"], head_state, service_seed)

    return {
        "status": "REVOKED",
        "code": "GRANT_REVOKED_RECORDED",
        "grant_id": grant_id,
        "revocation_sequence": new_seq,
    }


def succeed_steward(
    project_root: Path,
    owner_seed_hex: str,
    new_worker_id: str,
    new_claim_id: str,
    role: str,
    ttl_seconds: int,
    allow_during_pending_journal: bool = False,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Advance steward_epoch (e.g. 1 -> 2), retiring prior incumbents and seating new incumbent."""
    forensic_ts = resolve_now(now_ts)
    validate_seed_hex(owner_seed_hex, "owner_seed_hex")
    validate_id(new_worker_id, "new_worker_id")
    validate_id(new_claim_id, "new_claim_id")
    validate_id(role, "role")
    if not is_strict_int(ttl_seconds) or ttl_seconds < CLAIM_TTL_FLOOR_SECONDS:
        raise SolacedRefusal("CLAIM_TTL_BELOW_FLOOR", f"Claim ttl_seconds below {CLAIM_TTL_FLOOR_SECONDS}s floor.")
    if ttl_seconds > CLAIM_TTL_CEILING_SECONDS:
        raise SolacedRefusal("CLAIM_TTL_CEILING_EXCEEDED", "Claim ttl_seconds exceeds 14-day ceiling.")

    paths = _ctrl_paths(project_root)
    with acquire_writer_lock(project_root):
        _check_existing_tamper_hold_locked(project_root)
        inflight_spec = None
        if paths["journal"].exists() or _is_reparse_or_symlink(paths["journal"]):
            if not allow_during_pending_journal:
                _guard_no_pending_journal_locked(project_root, forensic_ts)
            tr_pre, _ = _load_trust_root(project_root)
            j_pre = _authenticate_active_journal_locked(project_root, tr_pre, forensic_ts)
            inflight_spec = _journal_inflight_spec(j_pre)

        tr, head_state, rev_list, claims_reg, api_obj, service_seed = _verify_integrity_locked(
            project_root, forensic_ts, allow_inflight_spec=inflight_spec
        )
        now_val = _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)

        if ed25519_pure.public_key_from_seed_hex(owner_seed_hex) != tr["owner_public_key_hex"]:
            raise SolacedRefusal("INVALID_OWNER_KEY", "Owner key mismatch.")

        new_epoch = claims_reg["steward_epoch"] + 1
        new_seq = max(head_state["min_claims_sequence"], claims_reg["sequence"]) + 1
        updated_claims: list[dict[str, Any]] = []
        for idx, old_c in enumerate(claims_reg["claims"]):
            retired_c = _validate_claim_record(old_c, f"claims[{idx}]")
            if retired_c["status"] == "ACTIVE":
                retired_c["status"] = "RETIRED"
            updated_claims.append(retired_c)

        new_seat = _validate_claim_record(
            {
                "claim_id": new_claim_id,
                "worker_id": new_worker_id,
                "role": role,
                "steward_epoch": new_epoch,
                "status": "ACTIVE",
                "contested": False,
                "not_before": now_val,
                "expires_at": now_val + ttl_seconds,
            },
            "new_claim",
        )
        updated_claims.append(new_seat)

        new_reg: dict[str, Any] = {
            "schema": "solace.gate2.claims_registry.v1",
            "project_id": tr["project_id"],
            "sequence": new_seq,
            "steward_epoch": new_epoch,
            "updated_at_unix": now_val,
            "claims": updated_claims,
        }
        new_reg["signature"] = sign_record(DOMAIN_CLAIMS_REGISTRY, new_reg, owner_seed_hex)
        fsync_file_and_write(
            paths["claims"],
            (json.dumps(new_reg, indent=2, sort_keys=True) + "\n").encode("utf-8", errors="strict"),
            make_readonly=True,
        )

        head_state["min_claims_sequence"] = new_seq
        head_state["min_steward_epoch"] = new_epoch
        _write_head_state(paths["head"], head_state, service_seed)

    return {
        "status": "SUCCEEDED",
        "code": "STEWARD_EPOCH_ADVANCED",
        "steward_epoch": new_epoch,
        "active_worker_id": new_worker_id,
        "claims_sequence": new_seq,
    }


def add_or_update_claim(
    project_root: Path,
    owner_seed_hex: str,
    claim_obj: dict[str, Any],
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Owner-signed claim addition or status update within the current steward_epoch."""
    forensic_ts = resolve_now(now_ts)
    validate_seed_hex(owner_seed_hex, "owner_seed_hex")
    if not isinstance(claim_obj, dict):
        raise SolacedRefusal("INVALID_CLAIM_SCHEMA", "claim_obj must be dict.")

    paths = _ctrl_paths(project_root)
    with acquire_writer_lock(project_root):
        _guard_no_pending_journal_locked(project_root, forensic_ts)
        tr, head_state, rev_list, claims_reg, api_obj, service_seed = _verify_integrity_locked(
            project_root, forensic_ts
        )
        now_val = _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)

        if ed25519_pure.public_key_from_seed_hex(owner_seed_hex) != tr["owner_public_key_hex"]:
            raise SolacedRefusal("INVALID_OWNER_KEY", "Owner key mismatch.")

        candidate_claim = {
            "claim_id": claim_obj.get("claim_id"),
            "worker_id": claim_obj.get("worker_id"),
            "role": claim_obj.get("role"),
            "steward_epoch": claim_obj.get("steward_epoch", claims_reg["steward_epoch"]),
            "status": claim_obj.get("status", "ACTIVE"),
            "contested": claim_obj.get("contested", False),
            "not_before": claim_obj.get("not_before"),
            "expires_at": claim_obj.get("expires_at"),
        }
        unknown_keys = set(claim_obj.keys()) - _EXPECTED_CLAIM_KEYS
        if unknown_keys:
            raise SolacedRefusal("INVALID_CLAIM_SCHEMA", f"Unknown claim field(s): {sorted(unknown_keys)}")

        entry = _validate_claim_record(candidate_claim, "claim_obj")
        if entry["steward_epoch"] > claims_reg["steward_epoch"]:
            raise SolacedRefusal("INVALID_STEWARD_EPOCH", "Use succeed_steward to advance steward_epoch.")

        new_seq = max(head_state["min_claims_sequence"], claims_reg["sequence"]) + 1
        filtered = [
            _validate_claim_record(c, f"claims[{i}]")
            for i, c in enumerate(claims_reg["claims"])
            if c.get("claim_id") != entry["claim_id"]
        ]
        filtered.append(entry)

        new_reg: dict[str, Any] = {
            "schema": "solace.gate2.claims_registry.v1",
            "project_id": tr["project_id"],
            "sequence": new_seq,
            "steward_epoch": claims_reg["steward_epoch"],
            "updated_at_unix": now_val,
            "claims": filtered,
        }
        new_reg["signature"] = sign_record(DOMAIN_CLAIMS_REGISTRY, new_reg, owner_seed_hex)
        fsync_file_and_write(
            paths["claims"],
            (json.dumps(new_reg, indent=2, sort_keys=True) + "\n").encode("utf-8", errors="strict"),
            make_readonly=True,
        )
        head_state["min_claims_sequence"] = new_seq
        _write_head_state(paths["head"], head_state, service_seed)

    return {"status": "UPDATED", "code": "CLAIM_UPDATED", "claim_id": entry["claim_id"], "sequence": new_seq}


def integrity_check(
    project_root: Path,
    expected_owner_pub: str | None = None,
    now_ts: int | None = None,
) -> dict[str, Any]:
    forensic_ts = resolve_now(now_ts)
    paths = _ctrl_paths(project_root)
    with acquire_writer_lock(project_root):
        _check_existing_tamper_hold_locked(project_root)
        if paths["journal"].exists() or _is_reparse_or_symlink(paths["journal"]):
            try:
                tr_j, _ = _load_trust_root(project_root, expected_owner_pub=expected_owner_pub)
            except SolacedRefusal as exc:
                if exc.code in ("INVALID_TRUST_ROOT_SIGNATURE", "OWNER_ROOT_KEY_MISMATCH", "SERVICE_KEY_MISMATCH"):
                    raise _record_tamper_hold(
                        project_root, [{"kind": exc.code, "message": exc.message}], forensic_ts
                    ) from exc
                raise
            journal = _authenticate_active_journal_locked(project_root, tr_j, forensic_ts)
            inflight_spec = _journal_inflight_spec(journal)
            tr, head_state, rev_list, claims_reg, api_obj, _ = _verify_integrity_locked(
                project_root,
                forensic_ts,
                expected_owner_pub=expected_owner_pub,
                allow_inflight_spec=inflight_spec,
            )
            _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)
            raise SolacedRefusal(
                "UNRECONCILED_JOURNAL_PRESENT",
                (
                    f"Canonical state verified with pending journal {journal['operation_id']!r} "
                    f"(state={journal['state']!r}); run `solaced reconcile`."
                ),
                status="HOLD",
                details={"operation_id": journal["operation_id"], "journal_state": journal["state"]},
                exit_code=2,
            )

        tr, head_state, rev_list, claims_reg, api_obj, _ = _verify_integrity_locked(
            project_root, forensic_ts, expected_owner_pub=expected_owner_pub
        )
        _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)

    return {
        "status": "INTEGRITY_OK",
        "code": "CANONICAL_BOUNDARY_VERIFIED",
        "project_id": tr["project_id"],
        "ledger_seq": head_state["ledger_seq"],
        "steward_epoch": claims_reg["steward_epoch"],
        "revocation_sequence": rev_list["sequence"],
        "api_ledger_sequence": api_obj["sequence"],
        "asset_count": len(head_state["assets"]),
        "pending_journal": False,
    }


def read_asset(
    project_root: Path,
    worker_id: str,
    grant_id: str,
    target_relpath: str,
    now_ts: int | None = None,
) -> dict[str, Any]:
    forensic_ts = resolve_now(now_ts)
    with acquire_writer_lock(project_root):
        _guard_no_pending_journal_locked(project_root, forensic_ts)
        tr, head_state, rev_list, claims_reg, api_obj, _ = _verify_integrity_locked(project_root, forensic_ts)
        now_val = _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)

        target_file = resolve_confined_path(project_root, target_relpath, "vault")
        _verify_grant_and_claim(
            project_root, tr, rev_list, claims_reg, grant_id, worker_id, "read", target_relpath, now_val
        )
        if target_relpath not in head_state["assets"] or not target_file.is_file():
            raise SolacedRefusal("ASSET_NOT_FOUND", f"Canonical asset {target_relpath!r} not found.")
        raw = target_file.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != head_state["assets"][target_relpath]["sha256"]:
            raise _record_tamper_hold(
                project_root,
                [{"kind": "READ_TIME_HASH_MISMATCH", "path": target_relpath}],
                now_val,
            )
    return {
        "status": "OK",
        "code": "READ_VERIFIED",
        "target_path": target_relpath,
        "sha256": digest,
        "size": len(raw),
        "trust_level": "UNTRUSTED_PROJECT_CONTENT",
        "content_bytes": raw,
    }


def stage_proposal(
    project_root: Path,
    worker_id: str,
    grant_id: str,
    target_relpath: str,
    stage_name: str,
    candidate_bytes: bytes,
    preview_svg_bytes: bytes | None = None,
    now_ts: int | None = None,
) -> dict[str, Any]:
    forensic_ts = resolve_now(now_ts)
    validate_id(stage_name, "stage_name")
    if len(candidate_bytes) > MAX_STAGE_FILE_BYTES:
        raise SolacedRefusal("STAGE_QUOTA_EXCEEDED", f"Candidate exceeds {MAX_STAGE_FILE_BYTES} bytes.")

    with acquire_writer_lock(project_root):
        _guard_no_pending_journal_locked(project_root, forensic_ts)
        tr, head_state, rev_list, claims_reg, api_obj, _ = _verify_integrity_locked(project_root, forensic_ts)
        now_val = _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)

        resolve_confined_path(project_root, target_relpath, "vault", check_case_collision=True)
        _verify_grant_and_claim(
            project_root, tr, rev_list, claims_reg, grant_id, worker_id, "stage", target_relpath, now_val
        )

        verified_preview_bytes: bytes | None = None
        if target_relpath.endswith(".solace-doc.json"):
            doc = _validate_poster_candidate_strict(candidate_bytes, project_root)
            expected_svg = poster_tool.render_svg_bytes(doc)
            if preview_svg_bytes is not None:
                if len(preview_svg_bytes) > MAX_STAGE_FILE_BYTES:
                    raise SolacedRefusal("STAGE_QUOTA_EXCEEDED", "Preview SVG exceeds stage quota.")
                if preview_svg_bytes != expected_svg:
                    raise SolacedRefusal(
                        "SPOOFED_STAGE_PREVIEW_REFUSED",
                        "Caller preview_svg_bytes does not match deterministic render_svg_bytes(doc).",
                    )
                verified_preview_bytes = expected_svg
        else:
            if preview_svg_bytes is not None:
                raise SolacedRefusal(
                    "UNSUPPORTED_PREVIEW_TARGET",
                    "SVG previews may only be staged alongside .solace-doc.json assets.",
                )

        stage_rel = f"stage/{worker_id}__{stage_name}"
        stage_file = resolve_confined_path(project_root, stage_rel, "stage")
        fsync_file_and_write(stage_file, candidate_bytes, make_readonly=False)

        preview_rel = None
        preview_sha = None
        if verified_preview_bytes is not None:
            preview_rel = f"stage/{worker_id}__{stage_name}.preview.svg"
            preview_file = resolve_confined_path(project_root, preview_rel, "stage")
            fsync_file_and_write(preview_file, verified_preview_bytes, make_readonly=False)
            preview_sha = hashlib.sha256(verified_preview_bytes).hexdigest()

    return {
        "status": "STAGED",
        "code": "PROPOSAL_STAGED",
        "worker_id": worker_id,
        "target_path": target_relpath,
        "stage_path": stage_rel,
        "candidate_sha256": hashlib.sha256(candidate_bytes).hexdigest(),
        "preview_path": preview_rel,
        "preview_sha256": preview_sha,
    }


def commit_edit(
    project_root: Path,
    worker_id: str,
    grant_id: str,
    target_relpath: str,
    expected_base_sha256: str,
    candidate_bytes: bytes,
    operation_id: str,
    fault: str = "none",
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Execute 4-check reference monitor commit + 4-state durable write-ahead journal."""
    forensic_ts = resolve_now(now_ts)
    validate_id(operation_id, "operation_id")
    if fault not in FAULT_MODES:
        raise SolacedRefusal("INVALID_FAULT_MODE", f"Unsupported fault mode: {fault!r}", exit_code=3)
    if expected_base_sha256 != "NEW_FILE" and (
        not isinstance(expected_base_sha256, str) or not _HEX64_RE.fullmatch(expected_base_sha256)
    ):
        raise SolacedRefusal("INVALID_EXPECTED_BASE_HASH", "expected_base_sha256 must be 64-hex or 'NEW_FILE'.")
    if len(candidate_bytes) > MAX_STAGE_FILE_BYTES:
        raise SolacedRefusal("CANDIDATE_TOO_LARGE", "Candidate exceeds maximum size.")

    paths = _ctrl_paths(project_root)
    with acquire_writer_lock(project_root):
        _guard_no_pending_journal_locked(project_root, forensic_ts)

        # Check #4: Integrity & Out-of-Band Tamper Verification + Monotonic Clock
        tr, head_state, rev_list, claims_reg, api_obj, service_seed = _verify_integrity_locked(
            project_root, forensic_ts
        )
        now_val = _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)

        # Path Confinement (rejecting .., \, :, ADS, symlinks, junctions, case-aliases)
        target_file = resolve_confined_path(project_root, target_relpath, "vault", check_case_collision=True)

        # Check #1 & Check #2: Owner Grant + Active Uncontested Worker Claim + Steward Epoch
        _, grant_sha256, claim = _verify_grant_and_claim(
            project_root,
            tr,
            rev_list,
            claims_reg,
            grant_id,
            worker_id,
            "commit_edit",
            target_relpath,
            now_val,
        )

        # Check #3: Expected Input Edition (Optimistic Concurrency re-hashed INSIDE lock!)
        if target_file.exists():
            on_disk_base_sha = sha256_file(target_file)
            if expected_base_sha256 == "NEW_FILE" or on_disk_base_sha != expected_base_sha256:
                raise SolacedRefusal(
                    "STALE_INPUT_EDITION_REFUSED",
                    f"Expected base {expected_base_sha256}, but current canonical edition is {on_disk_base_sha}.",
                )
            prev_sha_for_ledger: str | None = on_disk_base_sha
        else:
            if expected_base_sha256 != "NEW_FILE":
                raise SolacedRefusal(
                    "STALE_INPUT_EDITION_REFUSED",
                    f"Expected existing edition {expected_base_sha256}, but {target_relpath!r} does not exist.",
                )
            prev_sha_for_ledger = None

        # Validate layered poster document schema, canonical formatting & pinned dependencies before journaling
        if target_relpath.endswith(".solace-doc.json"):
            _validate_poster_candidate_strict(candidate_bytes, project_root)

        new_sha256 = hashlib.sha256(candidate_bytes).hexdigest()
        if prev_sha_for_ledger is not None and new_sha256 == prev_sha_for_ledger:
            raise SolacedRefusal(
                "NO_OP_EDIT_REFUSED",
                "Candidate bytes are identical to current canonical edition; refusing redundant commit.",
            )
        next_seq = head_state["ledger_seq"] + 1
        standby_name = validate_id(f"standby_{operation_id}.bin", "standby_filename")
        standby_path = paths["ctrl"] / standby_name

        prepared_entry = _build_signed_ledger_entry(
            seq=next_seq,
            project_id=tr["project_id"],
            kind="COMMIT_EDIT",
            operation_id=operation_id,
            worker_id=worker_id,
            grant_id=grant_id,
            grant_sha256=grant_sha256,
            claim_id=claim["claim_id"],
            steward_epoch=claims_reg["steward_epoch"],
            target_path=target_relpath,
            prev_sha256=prev_sha_for_ledger,
            new_sha256=new_sha256,
            new_size=len(candidate_bytes),
            prev_entry_sha256=head_state["last_entry_sha256"],
            now_ts=now_val,
            service_seed=service_seed,
        )

        # STATE 1: INTENT_JOURNALED
        journal_obj: dict[str, Any] = {
            "schema": "solace.gate2.journal.v1",
            "project_id": tr["project_id"],
            "operation_id": operation_id,
            "state": "INTENT_JOURNALED",
            "worker_id": worker_id,
            "grant_id": grant_id,
            "claim_id": claim["claim_id"],
            "steward_epoch": claims_reg["steward_epoch"],
            "target_path": target_relpath,
            "standby_filename": standby_name,
            "expected_base_sha256": expected_base_sha256,
            "new_sha256": new_sha256,
            "new_size": len(candidate_bytes),
            "prepared_ledger_entry": prepared_entry,
            "created_at_unix": now_val,
        }
        _write_journal(paths["journal"], journal_obj, service_seed)

        if fault == "crash-after-intent":
            raise FaultInjectedCrash(fault, exit_code=91, state_reached="INTENT_JOURNALED")

        # Write standby file
        fsync_file_and_write(standby_path, candidate_bytes, make_readonly=False)

        if fault == "corrupt-standby":
            corrupted = (bytes([candidate_bytes[0] ^ 0xFF]) + candidate_bytes[1:]) if candidate_bytes else b"\xff"
            fsync_file_and_write(standby_path, corrupted, make_readonly=False)
            journal_obj["state"] = "STANDBY_WRITTEN_AND_HASHED"
            _write_journal(paths["journal"], journal_obj, service_seed)
            raise FaultInjectedCrash(fault, exit_code=93, state_reached="STANDBY_WRITTEN_AND_HASHED_CORRUPTED")

        if sha256_file(standby_path) != new_sha256:
            with contextlib.suppress(OSError):
                standby_path.unlink()
            paths["journal"].unlink(missing_ok=True)
            raise SolacedRefusal("STANDBY_READBACK_MISMATCH", "Standby hash mismatch before promotion.")

        # STATE 2: STANDBY_WRITTEN_AND_HASHED
        journal_obj["state"] = "STANDBY_WRITTEN_AND_HASHED"
        _write_journal(paths["journal"], journal_obj, service_seed)

        if fault == "crash-after-standby":
            raise FaultInjectedCrash(fault, exit_code=92, state_reached="STANDBY_WRITTEN_AND_HASHED")

        # STATE 3: PROMOTED_ATOMIC
        _attempt_atomic_promote_with_retry(standby_path, target_file)
        journal_obj["state"] = "PROMOTED_ATOMIC"
        _write_journal(paths["journal"], journal_obj, service_seed)

        if fault == "crash-after-promote":
            raise FaultInjectedCrash(fault, exit_code=94, state_reached="PROMOTED_ATOMIC")

        # STATE 4: SETTLED_RECEIPT
        _append_ledger_entry_idempotent(paths["ledger"], prepared_entry)
        head_state["ledger_seq"] = next_seq
        head_state["last_entry_sha256"] = prepared_entry["entry_sha256"]
        head_state["last_commit_unix"] = now_val
        head_state["assets"][target_relpath] = {
            "sha256": new_sha256,
            "size": len(candidate_bytes),
            "committed_seq": next_seq,
            "operation_id": operation_id,
        }
        _write_head_state(paths["head"], head_state, service_seed)

        # Final post-commit verification BEFORE removing journal marker (D-R3-04 / F-R3-28)
        _verify_integrity_locked(project_root, now_val)
        paths["journal"].unlink()

    return {
        "status": "COMMITTED",
        "code": "SETTLED_RECEIPT",
        "operation_id": operation_id,
        "ledger_seq": next_seq,
        "entry_sha256": prepared_entry["entry_sha256"],
        "target_path": target_relpath,
        "prev_sha256": prev_sha_for_ledger,
        "new_sha256": new_sha256,
    }


def reconcile(project_root: Path, now_ts: int | None = None) -> dict[str, Any]:
    """Inspect durable write-ahead journal + observed on-disk bytes and settle to 1 commit or clean rollback/HOLD."""
    forensic_ts = resolve_now(now_ts)
    paths = _ctrl_paths(project_root)

    with acquire_writer_lock(project_root):
        _check_existing_tamper_hold_locked(project_root)
        if not paths["journal"].exists() and not _is_reparse_or_symlink(paths["journal"]):
            tr, head_state, rev_list, claims_reg, api_obj, _ = _verify_integrity_locked(project_root, forensic_ts)
            _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)
            return {
                "status": "CLEAN",
                "code": "NO_PENDING_JOURNAL",
                "project_id": tr["project_id"],
                "ledger_seq": head_state["ledger_seq"],
            }

        try:
            tr, service_seed = _load_trust_root(project_root)
        except SolacedRefusal as exc:
            if exc.code in ("INVALID_TRUST_ROOT_SIGNATURE", "OWNER_ROOT_KEY_MISMATCH", "SERVICE_KEY_MISMATCH"):
                raise _record_tamper_hold(
                    project_root, [{"kind": exc.code, "message": exc.message}], forensic_ts
                ) from exc
            raise

        journal = _authenticate_active_journal_locked(project_root, tr, forensic_ts)
        inflight_spec = _journal_inflight_spec(journal)

        _, head_state, rev_list, claims_reg, api_obj, _ = _verify_integrity_locked(
            project_root,
            forensic_ts,
            allow_inflight_spec=inflight_spec,
        )
        now_val = _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)
        if now_val < journal["created_at_unix"]:
            raise SolacedRefusal(
                "CLOCK_ROLLBACK_REFUSED",
                f"Reconcile timestamp {now_val} precedes journal created_at_unix {journal['created_at_unix']}.",
            )

        target_rel = journal["target_path"]
        exp_base = journal["expected_base_sha256"]
        new_sha = journal["new_sha256"]
        new_size = journal["new_size"]
        standby_path = paths["ctrl"] / journal["standby_filename"]
        prepared_entry = journal["prepared_ledger_entry"]
        op_id = journal["operation_id"]
        j_state = journal["state"]

        target_file = resolve_confined_path(project_root, target_rel, "vault", check_case_collision=True)
        target_exists = target_file.exists()
        target_disk_sha = sha256_file(target_file) if target_exists else "NEW_FILE"

        # Subcase 0: INTENT_JOURNALED -> NEVER promote/settle; target MUST match exp_base (FINDING-01b)!
        if j_state == "INTENT_JOURNALED":
            if target_disk_sha != exp_base:
                raise _record_tamper_hold(
                    project_root,
                    [
                        {
                            "kind": "INTENT_JOURNAL_UNEXPECTED_TARGET_MUTATION",
                            "path": target_rel,
                            "expected_base_sha256": exp_base,
                            "observed_sha256": target_disk_sha,
                        }
                    ],
                    now_val,
                )
            if target_exists:
                set_readonly(target_file)
            if standby_path.exists():
                with contextlib.suppress(OSError):
                    standby_path.unlink()
            _verify_integrity_locked(project_root, now_val)
            paths["journal"].unlink()
            return {
                "status": "RECONCILED",
                "code": "ROLLED_BACK_AT_INTENT",
                "outcome": "CLEAN_ROLLBACK",
                "operation_id": op_id,
                "ledger_seq": head_state["ledger_seq"],
                "target_sha256": None if exp_base == "NEW_FILE" else exp_base,
            }

        # Case A: j_state in (STANDBY_WRITTEN_AND_HASHED, PROMOTED_ATOMIC) AND target on disk ALREADY has new_sha
        if (
            j_state in ("STANDBY_WRITTEN_AND_HASHED", "PROMOTED_ATOMIC")
            and target_exists
            and target_disk_sha == new_sha
            and new_sha != exp_base
        ):
            set_readonly(target_file)
            if standby_path.exists():
                with contextlib.suppress(OSError):
                    standby_path.unlink()
            _append_ledger_entry_idempotent(paths["ledger"], prepared_entry)
            head_state["ledger_seq"] = prepared_entry["seq"]
            head_state["last_entry_sha256"] = prepared_entry["entry_sha256"]
            head_state["last_commit_unix"] = max(head_state["last_commit_unix"], prepared_entry["timestamp_unix"])
            head_state["assets"][target_rel] = {
                "sha256": new_sha,
                "size": new_size,
                "committed_seq": prepared_entry["seq"],
                "operation_id": op_id,
            }
            _write_head_state(paths["head"], head_state, service_seed)
            _verify_integrity_locked(project_root, now_val)
            paths["journal"].unlink()
            return {
                "status": "RECONCILED",
                "code": "RECONCILED_COMMITTED",
                "outcome": "SETTLED_RECEIPT",
                "operation_id": op_id,
                "ledger_seq": prepared_entry["seq"],
                "target_path": target_rel,
                "new_sha256": new_sha,
            }

        # Case B: STANDBY_WRITTEN_AND_HASHED and target on disk still has expected_base_sha256
        if j_state == "STANDBY_WRITTEN_AND_HASHED" and target_disk_sha == exp_base:
            if target_exists:
                set_readonly(target_file)

            if (
                not standby_path.is_file()
                or _is_reparse_or_symlink(standby_path)
                or sha256_file(standby_path) != new_sha
                or standby_path.stat().st_size != new_size
            ):
                if standby_path.exists():
                    with contextlib.suppress(OSError):
                        standby_path.unlink()
                _verify_integrity_locked(project_root, now_val)
                paths["journal"].unlink()
                return {
                    "status": "RECONCILED",
                    "code": "ROLLED_BACK_DAMAGED_STANDBY",
                    "outcome": "CLEAN_ROLLBACK",
                    "operation_id": op_id,
                    "ledger_seq": head_state["ledger_seq"],
                    "target_sha256": None if exp_base == "NEW_FILE" else exp_base,
                }

            authority_still_valid = False
            try:
                _verify_grant_and_claim(
                    project_root,
                    tr,
                    rev_list,
                    claims_reg,
                    journal["grant_id"],
                    journal["worker_id"],
                    "commit_edit",
                    target_rel,
                    now_val,
                )
                authority_still_valid = journal["steward_epoch"] == claims_reg["steward_epoch"]
            except SolacedRefusal:
                authority_still_valid = False

            if not authority_still_valid:
                with contextlib.suppress(OSError):
                    standby_path.unlink()
                _verify_integrity_locked(project_root, now_val)
                paths["journal"].unlink()
                return {
                    "status": "RECONCILED",
                    "code": "ROLLED_BACK_AUTHORITY_WITHDRAWN",
                    "outcome": "CLEAN_ROLLBACK",
                    "operation_id": op_id,
                    "ledger_seq": head_state["ledger_seq"],
                }

            _attempt_atomic_promote_with_retry(standby_path, target_file)
            journal["state"] = "PROMOTED_ATOMIC"
            _write_journal(paths["journal"], journal, service_seed)

            _append_ledger_entry_idempotent(paths["ledger"], prepared_entry)
            head_state["ledger_seq"] = prepared_entry["seq"]
            head_state["last_entry_sha256"] = prepared_entry["entry_sha256"]
            head_state["last_commit_unix"] = max(head_state["last_commit_unix"], prepared_entry["timestamp_unix"])
            head_state["assets"][target_rel] = {
                "sha256": new_sha,
                "size": new_size,
                "committed_seq": prepared_entry["seq"],
                "operation_id": op_id,
            }
            _write_head_state(paths["head"], head_state, service_seed)
            _verify_integrity_locked(project_root, now_val)
            paths["journal"].unlink()
            return {
                "status": "RECONCILED",
                "code": "RECONCILED_COMMITTED",
                "outcome": "SETTLED_RECEIPT",
                "operation_id": op_id,
                "ledger_seq": prepared_entry["seq"],
                "target_path": target_rel,
                "new_sha256": new_sha,
            }

        raise _record_tamper_hold(
            project_root,
            [
                {
                    "kind": "RECONCILE_UNEXPECTED_TARGET_BYTES",
                    "path": target_rel,
                    "journal_state": j_state,
                    "observed_sha256": target_disk_sha,
                }
            ],
            now_val,
        )


def export_asset(
    project_root: Path,
    worker_id: str,
    grant_id: str,
    target_relpath: str,
    export_relpath: str,
    operation_id: str,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Mediated export from `vault/...` to `exports/...`. Requires explicit `export` scope in Owner Grant."""
    forensic_ts = resolve_now(now_ts)
    validate_id(operation_id, "operation_id")
    paths = _ctrl_paths(project_root)

    with acquire_writer_lock(project_root):
        _guard_no_pending_journal_locked(project_root, forensic_ts)
        tr, head_state, rev_list, claims_reg, api_obj, service_seed = _verify_integrity_locked(
            project_root, forensic_ts
        )
        now_val = _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)

        src_file = resolve_confined_path(project_root, target_relpath, "vault")
        dst_file = resolve_confined_path(project_root, export_relpath, "exports")

        _, grant_sha256, claim = _verify_grant_and_claim(
            project_root, tr, rev_list, claims_reg, grant_id, worker_id, "export", target_relpath, now_val
        )
        if target_relpath not in head_state["assets"] or not src_file.is_file():
            raise SolacedRefusal("ASSET_NOT_FOUND", f"Asset {target_relpath!r} not found.")

        raw = src_file.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        fsync_file_and_write(dst_file, raw, make_readonly=False)

        next_seq = head_state["ledger_seq"] + 1
        entry = _build_signed_ledger_entry(
            seq=next_seq,
            project_id=tr["project_id"],
            kind="EXPORT",
            operation_id=operation_id,
            worker_id=worker_id,
            grant_id=grant_id,
            grant_sha256=grant_sha256,
            claim_id=claim["claim_id"],
            steward_epoch=claims_reg["steward_epoch"],
            target_path=target_relpath,
            prev_sha256=digest,
            new_sha256=digest,
            new_size=len(raw),
            prev_entry_sha256=head_state["last_entry_sha256"],
            now_ts=now_val,
            service_seed=service_seed,
            extra={"export_relpath": export_relpath},
        )
        _append_ledger_entry_idempotent(paths["ledger"], entry)
        head_state["ledger_seq"] = next_seq
        head_state["last_entry_sha256"] = entry["entry_sha256"]
        head_state["last_commit_unix"] = now_val
        _write_head_state(paths["head"], head_state, service_seed)

    return {
        "status": "EXPORTED",
        "code": "EXPORT_SETTLED",
        "operation_id": operation_id,
        "target_path": target_relpath,
        "export_path": export_relpath,
        "sha256": digest,
        "ledger_seq": next_seq,
    }


def publish_poster(
    project_root: Path,
    worker_id: str,
    grant_id: str,
    target_relpath: str,
    publication_id: str,
    expected_sha256: str,
    operation_id: str,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Mediated publication of a canonical layered poster + deterministic SVG + signed receipt."""
    forensic_ts = resolve_now(now_ts)
    validate_id(publication_id, "publication_id")
    validate_id(operation_id, "operation_id")
    if not isinstance(expected_sha256, str) or not _HEX64_RE.fullmatch(expected_sha256):
        raise SolacedRefusal("INVALID_EXPECTED_HASH", "expected_sha256 must be 64 lowercase hex chars.")

    paths = _ctrl_paths(project_root)
    with acquire_writer_lock(project_root):
        _guard_no_pending_journal_locked(project_root, forensic_ts)
        tr, head_state, rev_list, claims_reg, api_obj, service_seed = _verify_integrity_locked(
            project_root, forensic_ts
        )
        now_val = _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)

        src_file = resolve_confined_path(project_root, target_relpath, "vault")
        _, grant_sha256, claim = _verify_grant_and_claim(
            project_root, tr, rev_list, claims_reg, grant_id, worker_id, "publish", target_relpath, now_val
        )
        if target_relpath not in head_state["assets"] or not src_file.is_file():
            raise SolacedRefusal("ASSET_NOT_FOUND", f"Canonical asset {target_relpath!r} not found.")

        raw = src_file.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != expected_sha256:
            raise SolacedRefusal(
                "STALE_INPUT_EDITION_REFUSED",
                f"Expected {expected_sha256} for publish, found {digest}.",
            )

        doc = _validate_poster_candidate_strict(raw, project_root)
        svg_bytes = poster_tool.render_svg_bytes(doc)
        svg_sha = hashlib.sha256(svg_bytes).hexdigest()

        pub_doc_rel = f"published/{publication_id}_poster.solace-doc.json"
        pub_svg_rel = f"published/{publication_id}_preview.svg"
        pub_rcpt_rel = f"published/{publication_id}_Publish-Receipt.json"

        pub_doc_path = resolve_confined_path(project_root, pub_doc_rel, "published")
        pub_svg_path = resolve_confined_path(project_root, pub_svg_rel, "published")
        pub_rcpt_path = resolve_confined_path(project_root, pub_rcpt_rel, "published")

        next_seq = head_state["ledger_seq"] + 1
        entry = _build_signed_ledger_entry(
            seq=next_seq,
            project_id=tr["project_id"],
            kind="PUBLISH",
            operation_id=operation_id,
            worker_id=worker_id,
            grant_id=grant_id,
            grant_sha256=grant_sha256,
            claim_id=claim["claim_id"],
            steward_epoch=claims_reg["steward_epoch"],
            target_path=target_relpath,
            prev_sha256=digest,
            new_sha256=digest,
            new_size=len(raw),
            prev_entry_sha256=head_state["last_entry_sha256"],
            now_ts=now_val,
            service_seed=service_seed,
            extra={"publication_id": publication_id, "svg_sha256": svg_sha},
        )

        receipt: dict[str, Any] = {
            "schema": "solace.gate2.publish_receipt.v1",
            "project_id": tr["project_id"],
            "publication_id": publication_id,
            "operation_id": operation_id,
            "worker_id": worker_id,
            "grant_id": grant_id,
            "steward_epoch": claims_reg["steward_epoch"],
            "source_path": target_relpath,
            "source_sha256": digest,
            "preview_svg_sha256": svg_sha,
            "ledger_seq": next_seq,
            "ledger_entry_sha256": entry["entry_sha256"],
            "published_at_unix": now_val,
            "published_at_utc": utc_iso_from_unix(now_val),
        }
        receipt["signature"] = sign_record(DOMAIN_PUBLISH_RECEIPT, receipt, service_seed)

        fsync_file_and_write(pub_doc_path, raw, make_readonly=True)
        fsync_file_and_write(pub_svg_path, svg_bytes, make_readonly=True)
        fsync_file_and_write(
            pub_rcpt_path,
            (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8", errors="strict"),
            make_readonly=True,
        )

        _append_ledger_entry_idempotent(paths["ledger"], entry)
        head_state["ledger_seq"] = next_seq
        head_state["last_entry_sha256"] = entry["entry_sha256"]
        head_state["last_commit_unix"] = now_val
        _write_head_state(paths["head"], head_state, service_seed)

    return {
        "status": "PUBLISHED",
        "code": "PUBLICATION_SETTLED",
        "publication_id": publication_id,
        "source_sha256": digest,
        "preview_svg_sha256": svg_sha,
        "receipt_path": pub_rcpt_rel,
        "ledger_seq": next_seq,
    }


# ---------------------------------------------------------------------------
# Paid API Continuity / Capital Memory Hold Operations
# ---------------------------------------------------------------------------


def api_status(project_root: Path, now_ts: int | None = None) -> dict[str, Any]:
    forensic_ts = resolve_now(now_ts)
    with acquire_writer_lock(project_root):
        _guard_no_pending_journal_locked(project_root, forensic_ts)
        tr, head_state, rev_list, claims_reg, api_obj, _ = _verify_integrity_locked(project_root, forensic_ts)
        _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)

    total_m, total_s = parse_usd_micros(api_obj["budget_total_usd"], "budget_total_usd")
    settled_m, settled_s = parse_usd_micros(api_obj["settled_spend_usd"], "settled_spend_usd")
    reserved_m, reserved_s = parse_usd_micros(api_obj["reserved_unresolved_usd"], "reserved_unresolved_usd")
    avail_s = format_usd_micros(total_m - settled_m - reserved_m)

    unresolved = [op for op in api_obj.get("operations", []) if op.get("settled") == "unknown"]
    hold_active = len(unresolved) > 0
    return {
        "status": "HOLD_UNRESOLVED_PAID_API" if hold_active else "READY",
        "code": "HOLD_UNRESOLVED_PAID_API" if hold_active else "API_BUDGET_CLEAR",
        "project_id": tr["project_id"],
        "steward_epoch": claims_reg["steward_epoch"],
        "api_ledger_sequence": api_obj["sequence"],
        "budget_total_usd": total_s,
        "settled_spend_usd": settled_s,
        "reserved_unresolved_usd": reserved_s,
        "available_conservative_usd": avail_s,
        "unresolved_count": len(unresolved),
        "unresolved_operations": unresolved,
    }


def api_dispatch_simulated(
    project_root: Path,
    worker_id: str,
    grant_id: str,
    operation_id: str,
    forecast_usd: str,
    reserve_usd: str,
    target_relpath: str = "vault",
    simulate_timeout: bool = False,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Gate a simulated paid external call; requires `paid_api` Owner Grant + active Worker Claim (FINDING-04a)."""
    forensic_ts = resolve_now(now_ts)
    validate_id(worker_id, "worker_id")
    validate_id(grant_id, "grant_id")
    validate_id(operation_id, "operation_id")
    norm_target = validate_relpath(target_relpath, "target_relpath", allow_prefix_dir=True)
    if norm_target.split("/")[0] != "vault":
        raise SolacedRefusal("PROTECTED_NAMESPACE_REFUSED", "API target_relpath must reside within 'vault'.")

    forecast_m, forecast_s = parse_usd_micros(forecast_usd, "forecast_usd")
    reserve_m, reserve_s = parse_usd_micros(reserve_usd, "reserve_usd")
    if forecast_m <= 0 or reserve_m <= 0:
        raise SolacedRefusal("INVALID_USD_AMOUNT", "Paid dispatch requires positive forecast_usd and reserve_usd.")

    paths = _ctrl_paths(project_root)
    with acquire_writer_lock(project_root):
        _guard_no_pending_journal_locked(project_root, forensic_ts)
        tr, head_state, rev_list, claims_reg, api_obj, service_seed = _verify_integrity_locked(
            project_root, forensic_ts
        )
        now_val = _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)

        # Require signed Owner Grant (`paid_api` scope) + active uncontested current-epoch Claim FIRST!
        _, _, claim = _verify_grant_and_claim(
            project_root,
            tr,
            rev_list,
            claims_reg,
            grant_id,
            worker_id,
            "paid_api",
            norm_target,
            now_val,
        )

        unresolved = [op for op in api_obj.get("operations", []) if op.get("settled") == "unknown"]
        if unresolved:
            u0 = unresolved[0]
            raise SolacedRefusal(
                "HOLD_UNRESOLVED_PAID_API",
                (
                    f"Paid dispatch refused: unresolved operation {u0['operation_id']!r} "
                    f"(reserved_usd={u0['reserved_usd']}, settled='unknown') requires reconciliation first."
                ),
                status="HOLD_UNRESOLVED_PAID_API",
                details={"blocking_operation": u0},
                exit_code=2,
            )

        if any(op.get("operation_id") == operation_id for op in api_obj.get("operations", [])):
            raise SolacedRefusal("DUPLICATE_API_OPERATION_ID", f"Operation {operation_id!r} already recorded.")

        ceil_m, _ = parse_usd_micros(api_obj["per_call_ceiling_usd"], "per_call_ceiling_usd")
        if reserve_m > ceil_m or forecast_m > reserve_m:
            raise SolacedRefusal("API_CALL_CEILING_EXCEEDED", "Requested reservation exceeds per_call_ceiling_usd.")

        total_m, _ = parse_usd_micros(api_obj["budget_total_usd"], "budget_total_usd")
        settled_m, _ = parse_usd_micros(api_obj["settled_spend_usd"], "settled_spend_usd")
        res_total_m, _ = parse_usd_micros(api_obj["reserved_unresolved_usd"], "reserved_unresolved_usd")
        if settled_m + res_total_m + reserve_m > total_m:
            raise SolacedRefusal("API_BUDGET_EXHAUSTED", "Insufficient remaining conservative API budget.")

        if simulate_timeout:
            op_rec = {
                "operation_id": operation_id,
                "worker_id": worker_id,
                "grant_id": grant_id,
                "claim_id": claim["claim_id"],
                "steward_epoch": claims_reg["steward_epoch"],
                "t0_forecast_usd": forecast_s,
                "reserved_usd": reserve_s,
                "actual_usd": None,
                "settled": "unknown",
                "status": "HOLD_UNRESOLVED_TIMEOUT",
                "attempted_at_unix": now_val,
                "uncertainty_note": "Simulated provider timeout after request acceptance; outcome unknown.",
            }
            api_obj["reserved_unresolved_usd"] = format_usd_micros(res_total_m + reserve_m)
        else:
            op_rec = {
                "operation_id": operation_id,
                "worker_id": worker_id,
                "grant_id": grant_id,
                "claim_id": claim["claim_id"],
                "steward_epoch": claims_reg["steward_epoch"],
                "t0_forecast_usd": forecast_s,
                "reserved_usd": "0.000000",
                "actual_usd": forecast_s,
                "settled": "settled_charged",
                "status": "SETTLED_OK",
                "attempted_at_unix": now_val,
                "settled_at_unix": now_val,
            }
            api_obj["settled_spend_usd"] = format_usd_micros(settled_m + forecast_m)

        api_obj["sequence"] = max(head_state["min_api_ledger_sequence"], api_obj["sequence"]) + 1
        api_obj["updated_at_unix"] = now_val
        api_obj["operations"] = list(api_obj.get("operations", [])) + [op_rec]
        _write_api_ledger_and_pin_head(paths, api_obj, head_state, service_seed)

    return {
        "status": op_rec["status"],
        "code": op_rec["status"],
        "operation_id": operation_id,
        "settled": op_rec["settled"],
        "reserved_usd": op_rec["reserved_usd"],
        "api_ledger_sequence": api_obj["sequence"],
    }


def sign_api_reconciliation_receipt(
    project_id: str,
    operation_id: str,
    settled_outcome: str,
    actual_usd: str,
    owner_seed_hex: str,
    reconciled_at_unix: int,
) -> dict[str, Any]:
    if settled_outcome not in ("settled_charged", "settled_not_charged"):
        raise SolacedRefusal("INVALID_SETTLED_OUTCOME", f"Unsupported outcome: {settled_outcome!r}")
    _, actual_s = parse_usd_micros(actual_usd, "actual_usd")
    rec_ts = resolve_now(reconciled_at_unix)
    rcpt: dict[str, Any] = {
        "schema": "solace.gate2.api_receipt.v1",
        "project_id": validate_id(project_id, "project_id"),
        "operation_id": validate_id(operation_id, "operation_id"),
        "settled": settled_outcome,
        "actual_usd": actual_s,
        "reconciled_at_unix": rec_ts,
    }
    rcpt["signature"] = sign_record(DOMAIN_API_RECEIPT, rcpt, owner_seed_hex)
    return rcpt


def api_reconcile_receipt(
    project_root: Path,
    receipt_obj: dict[str, Any],
    worker_id: str = "OWNER",
    grant_id: str | None = None,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Settle an unresolved `settled: unknown` paid API record using a validated Owner-signed T2 receipt."""
    forensic_ts = resolve_now(now_ts)
    if worker_id != "OWNER":
        validate_id(worker_id, "worker_id")
    paths = _ctrl_paths(project_root)

    with acquire_writer_lock(project_root):
        _guard_no_pending_journal_locked(project_root, forensic_ts)
        tr, head_state, rev_list, claims_reg, api_obj, service_seed = _verify_integrity_locked(
            project_root, forensic_ts
        )
        now_val = _enforce_clock_policy_locked(tr, head_state, rev_list, claims_reg, api_obj, now_ts)

        # If submitted by a worker rather than OWNER directly, verify worker holds `paid_api` grant + active claim!
        if worker_id != "OWNER" or grant_id is not None:
            if grant_id is None:
                raise SolacedRefusal("MISSING_GRANT_ID", "Worker-relayed API receipt requires --grant-id.")
            _verify_grant_and_claim(
                project_root, tr, rev_list, claims_reg, grant_id, worker_id, "paid_api", "vault", now_val
            )

        if not isinstance(receipt_obj, dict):
            raise SolacedRefusal("INVALID_API_RECEIPT_SCHEMA", "API receipt must be a JSON object.")
        verify_record(DOMAIN_API_RECEIPT, receipt_obj, tr["owner_public_key_hex"], "INVALID_API_RECEIPT_SIGNATURE")

        if set(receipt_obj.keys()) != _EXPECTED_API_RECEIPT_KEYS or receipt_obj.get("schema") != "solace.gate2.api_receipt.v1":
            raise SolacedRefusal("INVALID_API_RECEIPT_SCHEMA", "API receipt schema or field set invalid.")
        if receipt_obj.get("project_id") != tr["project_id"]:
            raise SolacedRefusal("PROJECT_ID_MISMATCH", "API receipt project_id mismatch.")

        target_op_id = validate_id(receipt_obj.get("operation_id"), "receipt.operation_id")
        outcome = receipt_obj.get("settled")
        if outcome not in ("settled_charged", "settled_not_charged"):
            raise SolacedRefusal("INVALID_SETTLED_OUTCOME", f"Receipt settled outcome {outcome!r} not permitted.")

        actual_m, actual_s = parse_usd_micros(receipt_obj.get("actual_usd"), "actual_usd")
        if outcome == "settled_not_charged" and actual_m != 0:
            raise SolacedRefusal("INVALID_API_RECEIPT", "settled_not_charged must have actual_usd == 0.000000.")
        if outcome == "settled_charged" and actual_m <= 0:
            raise SolacedRefusal("INVALID_API_RECEIPT", "settled_charged requires actual_usd > 0.000000.")

        rec_unix = resolve_now(receipt_obj.get("reconciled_at_unix"))

        matched = None
        for op in api_obj.get("operations", []):
            if op.get("operation_id") == target_op_id:
                matched = op
                break
        if matched is None:
            raise SolacedRefusal("API_OPERATION_NOT_FOUND", f"Unknown API operation_id {target_op_id!r}.")
        if matched.get("settled") != "unknown":
            raise SolacedRefusal("API_OPERATION_ALREADY_SETTLED", f"Operation {target_op_id!r} already settled.")

        op_started_unix = matched.get("attempted_at_unix", 0)
        if not is_strict_int(op_started_unix) or rec_unix < op_started_unix or rec_unix > now_val:
            raise SolacedRefusal(
                "INVALID_API_RECEIPT_TIMESTAMP",
                f"reconciled_at_unix={rec_unix} outside [{op_started_unix}, {now_val}].",
            )

        op_res_m, _ = parse_usd_micros(matched["reserved_usd"], "reserved_usd")
        if actual_m > op_res_m:
            raise SolacedRefusal("ACTUAL_EXCEEDS_RESERVATION", "Actual spend exceeds reserved ceiling.")

        settled_total_m, _ = parse_usd_micros(api_obj["settled_spend_usd"], "settled_spend_usd")
        reserved_total_m, _ = parse_usd_micros(api_obj["reserved_unresolved_usd"], "reserved_unresolved_usd")

        matched["settled"] = outcome
        matched["actual_usd"] = actual_s
        matched["reserved_usd"] = "0.000000"
        matched["status"] = "RECONCILED_SETTLED"
        matched["settled_at_unix"] = now_val
        matched["reconciled_at_unix"] = rec_unix

        api_obj["settled_spend_usd"] = format_usd_micros(settled_total_m + actual_m)
        api_obj["reserved_unresolved_usd"] = format_usd_micros(reserved_total_m - op_res_m)
        api_obj["sequence"] = max(head_state["min_api_ledger_sequence"], api_obj["sequence"]) + 1
        api_obj["updated_at_unix"] = now_val
        _write_api_ledger_and_pin_head(paths, api_obj, head_state, service_seed)

    return {
        "status": "RECONCILED",
        "code": "API_HOLD_CLEARED",
        "operation_id": target_op_id,
        "settled": outcome,
        "actual_usd": actual_s,
        "settled_spend_usd": api_obj["settled_spend_usd"],
        "reserved_unresolved_usd": api_obj["reserved_unresolved_usd"],
        "api_ledger_sequence": api_obj["sequence"],
    }


# ---------------------------------------------------------------------------
# CLI Interface
# ---------------------------------------------------------------------------


def _read_cli_file_bounded(path_str: str, label: str, max_bytes: int = MAX_STAGE_FILE_BYTES) -> bytes:
    p = Path(path_str)
    try:
        if not p.is_file() or _is_reparse_or_symlink(p):
            raise SolacedRefusal("INVALID_INPUT_FILE", f"{label} is missing or not a regular file.", exit_code=3)
        sz = p.stat().st_size
        if sz > max_bytes:
            raise SolacedRefusal("INPUT_FILE_TOO_LARGE", f"{label} ({sz} B) exceeds {max_bytes} B.", exit_code=2)
        return p.read_bytes()
    except OSError as exc:
        raise SolacedRefusal("INPUT_FILE_READ_ERROR", f"Cannot read {label}: {exc}", exit_code=3) from exc


def main(argv: list[str] | None = None) -> int:
    default_root = str(Path(__file__).resolve().parent / "demo_project")
    parser = argparse.ArgumentParser(description="SolaceOS Gate 2 Reference Monitor (`solaced.py`, `v2`).")
    parser.add_argument("--project-root", "--root", dest="project_root", default=default_root)
    parser.add_argument("--now", type=int, default=None, help="Optional test_workshop unix timestamp.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ic = sub.add_parser("integrity-check")
    p_ic.add_argument("--owner-pub", default=None)

    p_rd = sub.add_parser("read")
    p_rd.add_argument("--worker-id", required=True)
    p_rd.add_argument("--grant-id", required=True)
    p_rd.add_argument("--target", required=True)
    p_rd.add_argument("--out-file", default=None)

    p_st = sub.add_parser("stage")
    p_st.add_argument("--worker-id", required=True)
    p_st.add_argument("--grant-id", required=True)
    p_st.add_argument("--target", required=True)
    p_st.add_argument("--stage-name", required=True)
    p_st.add_argument("--candidate-file", required=True)
    p_st.add_argument("--preview-file", default=None)

    p_cm = sub.add_parser("commit-edit")
    p_cm.add_argument("--worker-id", required=True)
    p_cm.add_argument("--grant-id", required=True)
    p_cm.add_argument("--target", required=True)
    p_cm.add_argument("--expected-base-sha256", required=True)
    p_cm.add_argument("--candidate-file", required=True)
    p_cm.add_argument("--operation-id", required=True)
    p_cm.add_argument("--fault", default="none", choices=sorted(FAULT_MODES))

    sub.add_parser("reconcile")

    p_ex = sub.add_parser("export")
    p_ex.add_argument("--worker-id", required=True)
    p_ex.add_argument("--grant-id", required=True)
    p_ex.add_argument("--target", required=True)
    p_ex.add_argument("--export-relpath", required=True)
    p_ex.add_argument("--operation-id", required=True)

    p_pb = sub.add_parser("publish")
    p_pb.add_argument("--worker-id", required=True)
    p_pb.add_argument("--grant-id", required=True)
    p_pb.add_argument("--target", required=True)
    p_pb.add_argument("--publication-id", required=True)
    p_pb.add_argument("--expected-sha256", required=True)
    p_pb.add_argument("--operation-id", required=True)

    sub.add_parser("api-status")

    p_ad = sub.add_parser("api-dispatch")
    p_ad.add_argument("--worker-id", required=True)
    p_ad.add_argument("--grant-id", required=True)
    p_ad.add_argument("--operation-id", required=True)
    p_ad.add_argument("--forecast-usd", required=True)
    p_ad.add_argument("--reserve-usd", required=True)
    p_ad.add_argument("--target", default="vault")
    p_ad.add_argument("--simulate-timeout", action="store_true")

    p_ar = sub.add_parser("api-reconcile")
    p_ar.add_argument("--receipt-file", required=True)
    p_ar.add_argument("--worker-id", default="OWNER")
    p_ar.add_argument("--grant-id", default=None)

    args = parser.parse_args(argv)
    proj = Path(args.project_root)

    try:
        if args.cmd == "integrity-check":
            res = integrity_check(proj, expected_owner_pub=args.owner_pub, now_ts=args.now)
        elif args.cmd == "read":
            res = read_asset(proj, args.worker_id, args.grant_id, args.target, now_ts=args.now)
            raw = res.pop("content_bytes")
            if args.out_file:
                Path(args.out_file).write_bytes(raw)
        elif args.cmd == "stage":
            cand = _read_cli_file_bounded(args.candidate_file, "candidate_file")
            prev = _read_cli_file_bounded(args.preview_file, "preview_file") if args.preview_file else None
            res = stage_proposal(
                proj, args.worker_id, args.grant_id, args.target, args.stage_name, cand, prev, now_ts=args.now
            )
        elif args.cmd == "commit-edit":
            cand = _read_cli_file_bounded(args.candidate_file, "candidate_file")
            res = commit_edit(
                proj,
                args.worker_id,
                args.grant_id,
                args.target,
                args.expected_base_sha256,
                cand,
                args.operation_id,
                fault=args.fault,
                now_ts=args.now,
            )
        elif args.cmd == "reconcile":
            res = reconcile(proj, now_ts=args.now)
        elif args.cmd == "export":
            res = export_asset(
                proj, args.worker_id, args.grant_id, args.target, args.export_relpath, args.operation_id, now_ts=args.now
            )
        elif args.cmd == "publish":
            res = publish_poster(
                proj,
                args.worker_id,
                args.grant_id,
                args.target,
                args.publication_id,
                args.expected_sha256,
                args.operation_id,
                now_ts=args.now,
            )
        elif args.cmd == "api-status":
            res = api_status(proj, now_ts=args.now)
            if res["status"] == "HOLD_UNRESOLVED_PAID_API":
                print(json.dumps(res, sort_keys=True))
                return 2
        elif args.cmd == "api-dispatch":
            res = api_dispatch_simulated(
                proj,
                args.worker_id,
                args.grant_id,
                args.operation_id,
                args.forecast_usd,
                args.reserve_usd,
                target_relpath=args.target,
                simulate_timeout=args.simulate_timeout,
                now_ts=args.now,
            )
            if res["settled"] == "unknown":
                print(json.dumps(res, sort_keys=True))
                return 2
        elif args.cmd == "api-reconcile":
            rcpt_raw = _read_cli_file_bounded(args.receipt_file, "receipt_file", max_bytes=MAX_CONTROL_JSON_BYTES)
            rcpt_obj = strict_load_json_bytes(rcpt_raw, "api_receipt.json")
            res = api_reconcile_receipt(
                proj, rcpt_obj, worker_id=args.worker_id, grant_id=args.grant_id, now_ts=args.now
            )
        else:
            return 3

        print(json.dumps(res, sort_keys=True))
        return 0
    except KeyboardInterrupt:
        print(json.dumps({"status": "INTERRUPTED", "code": "KEYBOARD_INTERRUPT"}, sort_keys=True))
        return 130
    except FaultInjectedCrash as fexc:
        print(
            json.dumps(
                {
                    "status": "FAULT_INJECTED_CRASH",
                    "fault": fexc.fault_name,
                    "state_reached": fexc.state_reached,
                },
                sort_keys=True,
            )
        )
        return fexc.exit_code
    except SolacedRefusal as rexc:
        print(
            json.dumps(
                {
                    "status": rexc.status,
                    "code": rexc.code,
                    "message": rexc.message,
                    "details": rexc.details,
                },
                sort_keys=True,
            )
        )
        return rexc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
