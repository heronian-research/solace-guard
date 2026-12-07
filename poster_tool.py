"""Native editable layered poster format (.solace-doc.json) and deterministic SVG renderer (`v2`).

Hardened in `v2`:
  - All validation regexes anchored with `\\A...\\Z` (rejecting trailing `\\n`, FINDING-05).
  - Recursive rejection of lone UTF-16 surrogates (`U+D800..U+DFFF`), C0/C1 control characters
    (`U+0000..U+001F`, `U+007F..U+009F`), and XML/Unicode noncharacters (`U+FDD0..U+FDEF`,
    `U+FFFE`, `U+FFFF` across all planes) in JSON parsing and string validators (FINDING-06c/d).
  - Unconditional font dependency pinning (`font_family in allowed_fonts`; empty `dependencies`
    cannot bypass font pinning, FINDING-06b).
  - Strict `vault/` confinement and NTFS reparse-point checks on dependencies.

100% Python stdlib, cross-platform (Windows Python 3.12 + Linux Python 3.13), offline,
zero bytecode emission.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import copy
import hashlib
import html
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

_PKG_DIR = str(Path(__file__).resolve().parent)
if _PKG_DIR not in sys.path:
    sys.path.insert(0, _PKG_DIR)


SCHEMA_ID = "solace.creative.layered_poster.v1"
TOOL_VERSION = "poster_tool.v2"
ACCEPTED_TOOL_VERSIONS = frozenset({"poster_tool.v1", "poster_tool.v2"})
MAX_DOC_BYTES = 2 * 1024 * 1024

_SLUG_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_COLOR_HEX_RE = re.compile(r"\A#[0-9a-fA-F]{6}\Z")
_SAFE_FONT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9 _-]{0,63}\Z")

_WINDOWS_RESERVED_STEMS = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)

_ALLOWED_TOP_KEYS = frozenset(
    {
        "schema",
        "doc_id",
        "title",
        "format_profile",
        "revision",
        "parent_doc_sha256",
        "author_actor",
        "edit_intent",
        "tool_version",
        "canvas",
        "dependencies",
        "layers",
        "edit_history",
    }
)
_ALLOWED_CANVAS_KEYS = frozenset({"width", "height", "units", "background_fill"})
_ALLOWED_LAYER_KEYS = frozenset(
    {
        "layer_id",
        "role",
        "kind",
        "x",
        "y",
        "width",
        "height",
        "z_index",
        "visible",
        "opacity_pct",
        "fill_color",
        "stroke_color",
        "text_color",
        "typography",
        "text",
        "layer_note",
    }
)
_ALLOWED_TYPO_KEYS = frozenset(
    {"font_family", "font_size_px", "font_weight", "letter_spacing_px", "align"}
)
_ALLOWED_HISTORY_KEYS = frozenset(
    {"revision", "actor", "operation", "summary", "changed_layers", "tool_version"}
)
_ALLOWED_ROLES = frozenset(
    {"background", "headline", "subhead", "badge", "footer", "accent", "custom"}
)
_ALLOWED_KINDS = frozenset({"rect", "text", "badge"})
_ALLOWED_DEP_KINDS = frozenset({"font", "vector_motif", "image"})
_ALLOWED_DEP_CLASS = frozenset({"private", "project", "public"})
_ALLOWED_ALIGN = frozenset({"left", "center", "right"})


class PosterValidationError(ValueError):
    """Structured fail-closed error for layered creative documents."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def validate_clean_unicode(text: str, field: str, allow_newlines: bool = True) -> str:
    """Reject lone surrogates, C0/C1 control characters, and XML/Unicode noncharacters."""
    for ch in text:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise PosterValidationError(
                "SURROGATE_CODEPOINT_REJECTED",
                f"{field} contains lone UTF-16 surrogate U+{cp:04X}.",
            )
        if (0xFDD0 <= cp <= 0xFDEF) or ((cp & 0xFFFF) in (0xFFFE, 0xFFFF)):
            raise PosterValidationError(
                "NONCHARACTER_CODEPOINT_REJECTED",
                f"{field} contains forbidden XML/Unicode noncharacter U+{cp:04X}.",
            )
        if ch == "\n" and allow_newlines:
            continue
        if cp < 32 or (0x7F <= cp <= 0x9F):
            raise PosterValidationError(
                "CONTROL_CHAR_REJECTED",
                f"{field} contains forbidden control character U+{cp:04X}.",
            )
    return text


def _scrub_json_tree(obj: Any, path: str = "$") -> None:
    if isinstance(obj, str):
        validate_clean_unicode(obj, path, allow_newlines=True)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _scrub_json_tree(item, f"{path}[{i}]")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            validate_clean_unicode(k, f"{path}.<key>", allow_newlines=False)
            _scrub_json_tree(v, f"{path}.{k}")


def _no_duplicate_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if not isinstance(k, str):
            raise PosterValidationError("INVALID_JSON_KEY", "JSON object key must be a string.")
        if k in out:
            raise PosterValidationError("DUPLICATE_JSON_KEY", f"Duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_nonfinite_constant(token: str) -> Any:
    raise PosterValidationError("NON_FINITE_JSON_CONSTANT", f"Disallowed JSON constant: {token!r}")


def strict_json_loads(raw: bytes | str, max_bytes: int = MAX_DOC_BYTES) -> Any:
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise PosterValidationError("DOC_TOO_LARGE", f"Input exceeds {max_bytes} bytes.")
        if raw.startswith(b"\xef\xbb\xbf"):
            raise PosterValidationError("UTF8_BOM_REJECTED", "UTF-8 BOM is not permitted.")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise PosterValidationError("INVALID_UTF8", f"Invalid UTF-8 encoding: {exc}") from exc
    elif isinstance(raw, str):
        validate_clean_unicode(raw, "raw_json", allow_newlines=True)
        encoded = raw.encode("utf-8", errors="strict")
        if len(encoded) > max_bytes:
            raise PosterValidationError("DOC_TOO_LARGE", f"Input exceeds {max_bytes} bytes.")
        if raw.startswith("\ufeff"):
            raise PosterValidationError("UTF8_BOM_REJECTED", "UTF-8 BOM is not permitted.")
        text = raw
    else:
        raise PosterValidationError("INVALID_INPUT_TYPE", "JSON input must be bytes or str.")

    if "\x00" in text:
        raise PosterValidationError("NUL_BYTE_REJECTED", "NUL character in JSON text.")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_duplicate_object_pairs,
            parse_constant=_reject_nonfinite_constant,
        )
    except PosterValidationError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise PosterValidationError("MALFORMED_JSON", f"Malformed JSON: {exc}") from exc

    _scrub_json_tree(parsed)
    return parsed


def validate_strict_relpath(rel: Any, field: str = "relpath") -> str:
    if not isinstance(rel, str) or not rel or len(rel) > 200:
        raise PosterValidationError("INVALID_RELPATH", f"{field} must be a 1..200 char string.")
    validate_clean_unicode(rel, field, allow_newlines=False)
    if "\\" in rel or ":" in rel:
        raise PosterValidationError("INVALID_RELPATH", f"{field} contains forbidden path characters.")
    if rel.startswith("/") or rel.endswith("/") or "//" in rel:
        raise PosterValidationError("INVALID_RELPATH", f"{field} must be canonical relative path.")
    segments = rel.split("/")
    for seg in segments:
        if not seg or seg in (".", ".."):
            raise PosterValidationError("INVALID_RELPATH", f"{field} contains traversal segment.")
        if seg.endswith(".") or seg.endswith(" "):
            raise PosterValidationError("INVALID_RELPATH", f"{field} segment has trailing dot/space.")
        stem = seg.split(".", 1)[0].casefold()
        if stem in _WINDOWS_RESERVED_STEMS:
            raise PosterValidationError("INVALID_RELPATH", f"{field} uses reserved device name {seg!r}.")
    return rel


def _req_exact_keys(obj: Any, expected: frozenset[str], optional: frozenset[str], ctx: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise PosterValidationError("INVALID_OBJECT", f"{ctx} must be a JSON object.")
    keys = set(obj.keys())
    unknown = keys - (expected | optional)
    if unknown:
        raise PosterValidationError("UNKNOWN_FIELD", f"{ctx} has unknown field(s): {sorted(unknown)}")
    missing = expected - keys
    if missing:
        raise PosterValidationError("MISSING_FIELD", f"{ctx} missing required field(s): {sorted(missing)}")
    return obj


def _req_int(val: Any, field: str, lo: int, hi: int) -> int:
    if not is_strict_int(val):
        raise PosterValidationError("INVALID_INT", f"{field} must be a strict integer (not bool).")
    if val < lo or val > hi:
        raise PosterValidationError("INT_OUT_OF_RANGE", f"{field}={val} outside [{lo}, {hi}].")
    return val


def _req_bool(val: Any, field: str) -> bool:
    if not isinstance(val, bool):
        raise PosterValidationError("INVALID_BOOL", f"{field} must be a boolean.")
    return val


def _req_str(val: Any, field: str, min_len: int, max_len: int, allow_newlines: bool = False) -> str:
    if not isinstance(val, str):
        raise PosterValidationError("INVALID_STR", f"{field} must be a string.")
    if len(val) < min_len or len(val) > max_len:
        raise PosterValidationError(
            "STR_LENGTH_OUT_OF_RANGE", f"{field} length {len(val)} outside [{min_len}, {max_len}]."
        )
    return validate_clean_unicode(val, field, allow_newlines=allow_newlines)


def _req_slug(val: Any, field: str) -> str:
    if not isinstance(val, str) or not _SLUG_RE.fullmatch(val):
        raise PosterValidationError("INVALID_SLUG", f"{field} must match [A-Za-z0-9][A-Za-z0-9._-]{{0,63}}.")
    return val


def _req_sha256(val: Any, field: str) -> str:
    if not isinstance(val, str) or not _HEX64_RE.fullmatch(val):
        raise PosterValidationError("INVALID_SHA256", f"{field} must be 64 lowercase hex characters.")
    return val


def _req_color(val: Any, field: str, allow_none: bool = True) -> str:
    if not isinstance(val, str):
        raise PosterValidationError("INVALID_COLOR", f"{field} must be a color string.")
    if allow_none and val == "none":
        return "none"
    if _COLOR_HEX_RE.fullmatch(val):
        return val.upper()
    raise PosterValidationError("INVALID_COLOR", f"{field} must be #RRGGBB or 'none', got {val!r}.")


def _validate_layer(raw_layer: Any, idx: int, allowed_fonts: set[str]) -> dict[str, Any]:
    ctx = f"layers[{idx}]"
    layer = _req_exact_keys(raw_layer, _ALLOWED_LAYER_KEYS, frozenset(), ctx)
    layer_id = _req_slug(layer["layer_id"], f"{ctx}.layer_id")
    role = _req_str(layer["role"], f"{ctx}.role", 1, 32)
    if role not in _ALLOWED_ROLES:
        raise PosterValidationError("INVALID_LAYER_ROLE", f"{ctx}.role {role!r} not allowed.")
    kind = _req_str(layer["kind"], f"{ctx}.kind", 1, 16)
    if kind not in _ALLOWED_KINDS:
        raise PosterValidationError("INVALID_LAYER_KIND", f"{ctx}.kind {kind!r} not allowed.")

    x = _req_int(layer["x"], f"{ctx}.x", -4096, 16384)
    y = _req_int(layer["y"], f"{ctx}.y", -4096, 16384)
    width = _req_int(layer["width"], f"{ctx}.width", 1, 16384)
    height = _req_int(layer["height"], f"{ctx}.height", 1, 16384)
    z_index = _req_int(layer["z_index"], f"{ctx}.z_index", -100, 1000)
    visible = _req_bool(layer["visible"], f"{ctx}.visible")
    opacity_pct = _req_int(layer["opacity_pct"], f"{ctx}.opacity_pct", 0, 100)
    fill_color = _req_color(layer["fill_color"], f"{ctx}.fill_color", allow_none=True)
    stroke_color = _req_color(layer["stroke_color"], f"{ctx}.stroke_color", allow_none=True)
    text_color = _req_color(layer["text_color"], f"{ctx}.text_color", allow_none=False)

    typo_raw = _req_exact_keys(layer["typography"], _ALLOWED_TYPO_KEYS, frozenset(), f"{ctx}.typography")
    font_family = _req_str(typo_raw["font_family"], f"{ctx}.typography.font_family", 1, 64)
    if not _SAFE_FONT_RE.fullmatch(font_family):
        raise PosterValidationError("INVALID_FONT_FAMILY", f"Unsafe font family {font_family!r}.")
    # Unconditional font pinning: empty dependencies => allowed_fonts is empty => rejected (FINDING-06b)!
    if font_family not in allowed_fonts:
        raise PosterValidationError(
            "UNPINNED_FONT_FAMILY",
            f"{ctx} uses font {font_family!r} not pinned in dependencies ({sorted(allowed_fonts)}).",
        )
    font_size_px = _req_int(typo_raw["font_size_px"], f"{ctx}.typography.font_size_px", 6, 512)
    font_weight = _req_int(typo_raw["font_weight"], f"{ctx}.typography.font_weight", 100, 900)
    letter_spacing_px = _req_int(typo_raw["letter_spacing_px"], f"{ctx}.typography.letter_spacing_px", -20, 100)
    align = _req_str(typo_raw["align"], f"{ctx}.typography.align", 4, 8)
    if align not in _ALLOWED_ALIGN:
        raise PosterValidationError("INVALID_ALIGN", f"{ctx}.typography.align {align!r} invalid.")

    text = _req_str(layer["text"], f"{ctx}.text", 0, 2000, allow_newlines=True)
    layer_note = _req_str(layer["layer_note"], f"{ctx}.layer_note", 0, 2000, allow_newlines=True)

    return {
        "layer_id": layer_id,
        "role": role,
        "kind": kind,
        "x": x,
        "y": y,
        "width": width,
        "height": height,
        "z_index": z_index,
        "visible": visible,
        "opacity_pct": opacity_pct,
        "fill_color": fill_color,
        "stroke_color": stroke_color,
        "text_color": text_color,
        "typography": {
            "font_family": font_family,
            "font_size_px": font_size_px,
            "font_weight": font_weight,
            "letter_spacing_px": letter_spacing_px,
            "align": align,
        },
        "text": text,
        "layer_note": layer_note,
    }


def validate_doc(
    raw_doc: Any,
    project_root: Path | None = None,
    verify_dependencies: bool = False,
) -> dict[str, Any]:
    doc = _req_exact_keys(raw_doc, _ALLOWED_TOP_KEYS, frozenset(), "document")
    if doc["schema"] != SCHEMA_ID:
        raise PosterValidationError("UNSUPPORTED_SCHEMA", f"Expected {SCHEMA_ID!r}, got {doc['schema']!r}.")

    doc_id = _req_slug(doc["doc_id"], "doc_id")
    title = _req_str(doc["title"], "title", 1, 200)
    format_profile = _req_slug(doc["format_profile"], "format_profile")
    revision = _req_int(doc["revision"], "revision", 1, 100000)

    parent_sha = doc["parent_doc_sha256"]
    if revision == 1:
        if parent_sha is not None:
            parent_sha = _req_sha256(parent_sha, "parent_doc_sha256")
    else:
        parent_sha = _req_sha256(parent_sha, "parent_doc_sha256")

    author_actor = _req_slug(doc["author_actor"], "author_actor")
    edit_intent = _req_str(doc["edit_intent"], "edit_intent", 1, 500)
    tool_version = _req_str(doc["tool_version"], "tool_version", 1, 64)

    canvas_raw = _req_exact_keys(doc["canvas"], _ALLOWED_CANVAS_KEYS, frozenset(), "canvas")
    c_width = _req_int(canvas_raw["width"], "canvas.width", 64, 16384)
    c_height = _req_int(canvas_raw["height"], "canvas.height", 64, 16384)
    if canvas_raw["units"] != "px":
        raise PosterValidationError("INVALID_CANVAS_UNITS", "canvas.units must be 'px'.")
    bg_fill = _req_color(canvas_raw["background_fill"], "canvas.background_fill", allow_none=False)

    if not isinstance(doc["dependencies"], list) or not (1 <= len(doc["dependencies"]) <= 32):
        raise PosterValidationError("INVALID_DEPENDENCIES", "dependencies must be a list of 1..32 entries.")

    seen_dep_ids: set[str] = set()
    pinned_fonts: set[str] = set()
    norm_deps: list[dict[str, Any]] = []
    for idx, raw_dep in enumerate(doc["dependencies"]):
        dctx = f"dependencies[{idx}]"
        dep = _req_exact_keys(
            raw_dep,
            frozenset({"dep_id", "kind", "relpath", "sha256", "classification"}),
            frozenset({"family"}),
            dctx,
        )
        dep_id = _req_slug(dep["dep_id"], f"{dctx}.dep_id")
        if dep_id in seen_dep_ids:
            raise PosterValidationError("DUPLICATE_DEP_ID", f"Duplicate dep_id {dep_id!r}.")
        seen_dep_ids.add(dep_id)
        dkind = _req_str(dep["kind"], f"{dctx}.kind", 1, 32)
        if dkind not in _ALLOWED_DEP_KINDS:
            raise PosterValidationError("INVALID_DEP_KIND", f"Invalid dependency kind {dkind!r}.")
        relpath = validate_strict_relpath(dep["relpath"], f"{dctx}.relpath")
        if relpath.split("/")[0] != "vault":
            raise PosterValidationError(
                "DEPENDENCY_OUTSIDE_VAULT",
                f"{dctx}.relpath {relpath!r} must reside inside 'vault/'.",
            )
        dsha = _req_sha256(dep["sha256"], f"{dctx}.sha256")
        dclass = _req_str(dep["classification"], f"{dctx}.classification", 1, 16)
        if dclass not in _ALLOWED_DEP_CLASS:
            raise PosterValidationError("INVALID_DEP_CLASS", f"Invalid dependency classification {dclass!r}.")
        entry: dict[str, Any] = {
            "dep_id": dep_id,
            "kind": dkind,
            "relpath": relpath,
            "sha256": dsha,
            "classification": dclass,
        }
        if dkind == "font":
            if "family" not in dep:
                raise PosterValidationError("MISSING_FONT_FAMILY", f"{dctx} font dependency requires 'family'.")
            fam = _req_str(dep["family"], f"{dctx}.family", 1, 64)
            if not _SAFE_FONT_RE.fullmatch(fam):
                raise PosterValidationError("INVALID_FONT_FAMILY", f"Invalid font family {fam!r}.")
            entry["family"] = fam
            pinned_fonts.add(fam)
        elif "family" in dep:
            entry["family"] = _req_str(dep["family"], f"{dctx}.family", 1, 64)

        if verify_dependencies:
            if project_root is None:
                raise PosterValidationError("MISSING_PROJECT_ROOT", "project_root required to verify dependencies.")
            cur = project_root
            for seg in relpath.split("/"):
                cur = cur / seg
                if cur.exists() or cur.is_symlink():
                    st = os.lstat(cur)
                    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                    if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & reparse_flag):
                        raise PosterValidationError("DEPENDENCY_REPARSE_REJECTED", f"Symlink/reparse in {relpath}")
            dep_path = cur
            if not dep_path.is_file():
                raise PosterValidationError("MISSING_DEPENDENCY_FILE", f"Dependency not found: {relpath}")
            actual_sha = hashlib.sha256(dep_path.read_bytes()).hexdigest()
            if actual_sha != dsha:
                raise PosterValidationError(
                    "DEPENDENCY_HASH_MISMATCH",
                    f"Dependency {relpath} sha256 {actual_sha} != pinned {dsha}.",
                )
        norm_deps.append(entry)

    if not pinned_fonts:
        raise PosterValidationError("UNPINNED_FONT_FAMILY", "At least one font dependency must be pinned.")

    if not isinstance(doc["layers"], list) or not (1 <= len(doc["layers"]) <= 64):
        raise PosterValidationError("INVALID_LAYERS", "layers must be a list of 1..64 layer objects.")

    seen_layer_ids: set[str] = set()
    norm_layers: list[dict[str, Any]] = []
    for idx, raw_layer in enumerate(doc["layers"]):
        norm_l = _validate_layer(raw_layer, idx, pinned_fonts)
        lid = norm_l["layer_id"]
        if lid in seen_layer_ids:
            raise PosterValidationError("DUPLICATE_LAYER_ID", f"Duplicate layer_id {lid!r}.")
        seen_layer_ids.add(lid)
        norm_layers.append(norm_l)

    if not isinstance(doc["edit_history"], list) or not (1 <= len(doc["edit_history"]) <= 256):
        raise PosterValidationError("INVALID_EDIT_HISTORY", "edit_history must be a list of 1..256 entries.")
    norm_history: list[dict[str, Any]] = []
    for idx, raw_h in enumerate(doc["edit_history"]):
        hctx = f"edit_history[{idx}]"
        h = _req_exact_keys(raw_h, _ALLOWED_HISTORY_KEYS, frozenset(), hctx)
        h_rev = _req_int(h["revision"], f"{hctx}.revision", 1, 100000)
        h_actor = _req_slug(h["actor"], f"{hctx}.actor")
        h_op = _req_slug(h["operation"], f"{hctx}.operation")
        h_sum = _req_str(h["summary"], f"{hctx}.summary", 1, 500)
        if not isinstance(h["changed_layers"], list) or len(h["changed_layers"]) > 64:
            raise PosterValidationError("INVALID_CHANGED_LAYERS", f"{hctx}.changed_layers must be list.")
        c_layers = [_req_slug(x, f"{hctx}.changed_layers") for x in h["changed_layers"]]
        h_tool = _req_str(h["tool_version"], f"{hctx}.tool_version", 1, 64)
        norm_history.append(
            {
                "revision": h_rev,
                "actor": h_actor,
                "operation": h_op,
                "summary": h_sum,
                "changed_layers": c_layers,
                "tool_version": h_tool,
            }
        )

    return {
        "schema": SCHEMA_ID,
        "doc_id": doc_id,
        "title": title,
        "format_profile": format_profile,
        "revision": revision,
        "parent_doc_sha256": parent_sha,
        "author_actor": author_actor,
        "edit_intent": edit_intent,
        "tool_version": tool_version,
        "canvas": {
            "width": c_width,
            "height": c_height,
            "units": "px",
            "background_fill": bg_fill,
        },
        "dependencies": norm_deps,
        "layers": norm_layers,
        "edit_history": norm_history,
    }


def canonical_doc_bytes(doc: dict[str, Any]) -> bytes:
    validated = validate_doc(doc)
    rendered = json.dumps(validated, indent=2, sort_keys=False, ensure_ascii=False, allow_nan=False) + "\n"
    return rendered.encode("utf-8", errors="strict")


def doc_sha256(doc_or_bytes: dict[str, Any] | bytes) -> str:
    raw = doc_or_bytes if isinstance(doc_or_bytes, bytes) else canonical_doc_bytes(doc_or_bytes)
    return hashlib.sha256(raw).hexdigest()


def open_doc(
    source: str | Path | bytes,
    project_root: Path | None = None,
    verify_dependencies: bool = False,
) -> dict[str, Any]:
    if isinstance(source, bytes):
        raw_bytes = source
    else:
        p = Path(source)
        if not p.is_file():
            raise PosterValidationError("DOC_NOT_FOUND", f"Poster document not found: {p}")
        if p.stat().st_size > MAX_DOC_BYTES:
            raise PosterValidationError("DOC_TOO_LARGE", f"Document exceeds {MAX_DOC_BYTES} bytes.")
        raw_bytes = p.read_bytes()
    parsed = strict_json_loads(raw_bytes)
    return validate_doc(parsed, project_root=project_root, verify_dependencies=verify_dependencies)


def modify_layer(
    doc: dict[str, Any],
    layer_id: str,
    changes: dict[str, Any],
    actor: str,
    edit_intent: str,
    parent_bytes: bytes | None = None,
) -> dict[str, Any]:
    base = validate_doc(doc)
    parent_hash = hashlib.sha256(parent_bytes).hexdigest() if parent_bytes is not None else doc_sha256(base)
    if not isinstance(changes, dict) or not changes:
        raise PosterValidationError("EMPTY_LAYER_CHANGES", "changes must be a non-empty dict.")

    disallowed_change_keys = {"layer_id"}
    if any(k in disallowed_change_keys for k in changes):
        raise PosterValidationError("IMMUTABLE_LAYER_ID", "layer_id cannot be mutated in modify_layer.")

    updated = copy.deepcopy(base)
    found = False
    for layer in updated["layers"]:
        if layer["layer_id"] == layer_id:
            found = True
            for k, v in changes.items():
                if k == "typography":
                    if not isinstance(v, dict) or not v:
                        raise PosterValidationError("INVALID_TYPO_UPDATE", "typography update must be non-empty dict.")
                    for tk, tv in v.items():
                        if tk not in _ALLOWED_TYPO_KEYS:
                            raise PosterValidationError("UNKNOWN_TYPO_KEY", f"Unknown typography key {tk!r}.")
                        layer["typography"][tk] = tv
                elif k in _ALLOWED_LAYER_KEYS:
                    layer[k] = v
                else:
                    raise PosterValidationError("UNKNOWN_LAYER_KEY", f"Unknown layer key {k!r}.")
            break

    if not found:
        raise PosterValidationError("LAYER_NOT_FOUND", f"Layer {layer_id!r} does not exist.")

    updated["revision"] = base["revision"] + 1
    updated["parent_doc_sha256"] = parent_hash
    updated["author_actor"] = actor
    updated["edit_intent"] = edit_intent
    updated["tool_version"] = TOOL_VERSION
    updated["edit_history"].append(
        {
            "revision": updated["revision"],
            "actor": actor,
            "operation": "modify_layer",
            "summary": edit_intent,
            "changed_layers": [layer_id],
            "tool_version": TOOL_VERSION,
        }
    )
    return validate_doc(updated)


def add_layer(
    doc: dict[str, Any],
    layer_spec: dict[str, Any],
    actor: str,
    edit_intent: str,
    parent_bytes: bytes | None = None,
) -> dict[str, Any]:
    base = validate_doc(doc)
    parent_hash = hashlib.sha256(parent_bytes).hexdigest() if parent_bytes is not None else doc_sha256(base)
    updated = copy.deepcopy(base)
    updated["layers"].append(copy.deepcopy(layer_spec))
    updated["revision"] = base["revision"] + 1
    updated["parent_doc_sha256"] = parent_hash
    updated["author_actor"] = actor
    updated["edit_intent"] = edit_intent
    updated["tool_version"] = TOOL_VERSION
    lid = str(layer_spec.get("layer_id", ""))
    updated["edit_history"].append(
        {
            "revision": updated["revision"],
            "actor": actor,
            "operation": "add_layer",
            "summary": edit_intent,
            "changed_layers": [lid],
            "tool_version": TOOL_VERSION,
        }
    )
    return validate_doc(updated)


def stage_format_revision(
    doc: dict[str, Any],
    format_profile: str,
    canvas_width: int,
    canvas_height: int,
    layer_updates: dict[str, dict[str, Any]],
    actor: str,
    edit_intent: str,
    extra_layers: list[dict[str, Any]] | None = None,
    parent_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Revise canvas format and reposition layers while preserving pinned typography families."""
    base = validate_doc(doc)
    parent_hash = hashlib.sha256(parent_bytes).hexdigest() if parent_bytes is not None else doc_sha256(base)
    updated = copy.deepcopy(base)
    updated["format_profile"] = format_profile
    updated["canvas"]["width"] = canvas_width
    updated["canvas"]["height"] = canvas_height

    changed_ids: list[str] = []
    existing_by_id = {l["layer_id"]: l for l in updated["layers"]}
    for lid, patch in layer_updates.items():
        if lid not in existing_by_id:
            raise PosterValidationError("LAYER_NOT_FOUND", f"Layer {lid!r} not found in document.")
        target = existing_by_id[lid]
        orig_family = target["typography"]["font_family"]
        for k, v in patch.items():
            if k == "typography":
                if not isinstance(v, dict):
                    raise PosterValidationError("INVALID_TYPO_UPDATE", "typography patch must be dict.")
                if "font_family" in v and v["font_family"] != orig_family:
                    raise PosterValidationError(
                        "TYPOGRAPHY_FAMILY_CHANGED",
                        f"stage_format_revision preserves font_family {orig_family!r}; got {v['font_family']!r}.",
                    )
                for tk, tv in v.items():
                    if tk not in _ALLOWED_TYPO_KEYS:
                        raise PosterValidationError("UNKNOWN_TYPO_KEY", f"Unknown typography key {tk!r}.")
                    target["typography"][tk] = tv
            elif k in _ALLOWED_LAYER_KEYS and k != "layer_id":
                target[k] = v
            else:
                raise PosterValidationError("UNKNOWN_LAYER_KEY", f"Disallowed layer patch key {k!r}.")
        changed_ids.append(lid)

    if extra_layers:
        for extra in extra_layers:
            updated["layers"].append(copy.deepcopy(extra))
            changed_ids.append(str(extra.get("layer_id", "")))

    updated["revision"] = base["revision"] + 1
    updated["parent_doc_sha256"] = parent_hash
    updated["author_actor"] = actor
    updated["edit_intent"] = edit_intent
    updated["tool_version"] = TOOL_VERSION
    updated["edit_history"].append(
        {
            "revision": updated["revision"],
            "actor": actor,
            "operation": "stage_format_revision",
            "summary": edit_intent,
            "changed_layers": changed_ids,
            "tool_version": TOOL_VERSION,
        }
    )
    return validate_doc(updated)


def _svg_anchor_and_x(layer: dict[str, Any]) -> tuple[str, int]:
    align = layer["typography"]["align"]
    if align == "center":
        return "middle", layer["x"] + (layer["width"] // 2)
    if align == "right":
        return "end", layer["x"] + layer["width"]
    return "start", layer["x"]


def render_svg_bytes(doc: dict[str, Any]) -> bytes:
    """Render deterministic, XML-safe UTF-8 SVG preview bound to canonical input document digest."""
    validated = validate_doc(doc)
    d_sha = doc_sha256(validated)
    c = validated["canvas"]
    w = c["width"]
    h = c["height"]
    bg = c["background_fill"]

    lines: list[str] = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
            f'viewBox="0 0 {w} {h}" data-solace-doc-id="{html.escape(validated["doc_id"], quote=True)}" '
            f'data-solace-revision="{validated["revision"]}" '
            f'data-solace-format="{html.escape(validated["format_profile"], quote=True)}" '
            f'data-solace-doc-sha256="{d_sha}">'
        ),
        (
            f"  <desc>SolaceOS Layered Poster Preview | doc={html.escape(validated['doc_id'])} "
            f"| rev={validated['revision']} | sha256={d_sha}</desc>"
        ),
        f'  <rect id="canvas-bg" x="0" y="0" width="{w}" height="{h}" fill="{bg}"/>',
    ]

    indexed_layers = list(enumerate(validated["layers"]))
    ordered = sorted(indexed_layers, key=lambda pair: (pair[1]["z_index"], pair[0], pair[1]["layer_id"]))

    for _, layer in ordered:
        if not layer["visible"]:
            continue
        lid = html.escape(layer["layer_id"], quote=True)
        role = html.escape(layer["role"], quote=True)
        op_val = f"{layer['opacity_pct'] / 100:.2f}"
        lx, ly, lw, lh = layer["x"], layer["y"], layer["width"], layer["height"]
        fill = layer["fill_color"]
        stroke = layer["stroke_color"]
        tcol = layer["text_color"]
        typo = layer["typography"]
        ff = html.escape(typo["font_family"], quote=True)
        fs = typo["font_size_px"]
        fw = typo["font_weight"]
        ls = typo["letter_spacing_px"]

        lines.append(f'  <g id="layer-{lid}" data-role="{role}" data-z="{layer["z_index"]}" opacity="{op_val}">')
        if layer["kind"] in ("rect", "badge") and (fill != "none" or stroke != "none"):
            rx = 12 if layer["kind"] == "badge" else 0
            stroke_attr = f' stroke="{stroke}" stroke-width="2"' if stroke != "none" else ""
            lines.append(
                f'    <rect x="{lx}" y="{ly}" width="{lw}" height="{lh}" rx="{rx}" fill="{fill}"{stroke_attr}/>'
            )

        if layer["kind"] in ("text", "badge") and layer["text"]:
            anchor, tx = _svg_anchor_and_x(layer)
            text_lines = layer["text"].split("\n")
            base_y = (
                ly + (lh // 2) + (fs // 3)
                if layer["kind"] == "badge"
                else ly + fs
            )
            for l_idx, raw_line in enumerate(text_lines):
                safe_line = html.escape(raw_line, quote=True)
                line_y = base_y + (l_idx * int(fs * 1.25))
                lines.append(
                    f'    <text x="{tx}" y="{line_y}" fill="{tcol}" font-family="{ff}" '
                    f'font-size="{fs}" font-weight="{fw}" letter-spacing="{ls}" '
                    f'text-anchor="{anchor}">{safe_line}</text>'
                )
        lines.append("  </g>")

    lines.append("</svg>")
    return ("\n".join(lines) + "\n").encode("utf-8", errors="strict")


def reopen_and_explain_diff(
    older_source: str | Path | bytes | dict[str, Any],
    newer_source: str | Path | bytes | dict[str, Any],
) -> dict[str, Any]:
    """Reopen two editable layered documents and explain exact structural and layer diffs."""
    old_doc = validate_doc(older_source) if isinstance(older_source, dict) else open_doc(older_source)
    new_doc = validate_doc(newer_source) if isinstance(newer_source, dict) else open_doc(newer_source)

    old_sha = doc_sha256(old_doc)
    new_sha = doc_sha256(new_doc)

    canvas_changes: dict[str, dict[str, Any]] = {}
    if old_doc["format_profile"] != new_doc["format_profile"]:
        canvas_changes["format_profile"] = {
            "before": old_doc["format_profile"],
            "after": new_doc["format_profile"],
        }
    for ck in ("width", "height", "background_fill"):
        if old_doc["canvas"][ck] != new_doc["canvas"][ck]:
            canvas_changes[ck] = {"before": old_doc["canvas"][ck], "after": new_doc["canvas"][ck]}

    old_deps = {d["dep_id"]: d for d in old_doc["dependencies"]}
    new_deps = {d["dep_id"]: d for d in new_doc["dependencies"]}
    dep_diffs: list[dict[str, Any]] = []
    for did in sorted(set(old_deps) | set(new_deps)):
        if did not in old_deps:
            dep_diffs.append({"dep_id": did, "change": "added", "after": new_deps[did]})
        elif did not in new_deps:
            dep_diffs.append({"dep_id": did, "change": "removed", "before": old_deps[did]})
        elif old_deps[did] != new_deps[did]:
            dep_diffs.append(
                {"dep_id": did, "change": "modified", "before": old_deps[did], "after": new_deps[did]}
            )

    old_fonts = {d["dep_id"]: (d.get("family"), d["sha256"]) for d in old_doc["dependencies"] if d["kind"] == "font"}
    new_fonts = {d["dep_id"]: (d.get("family"), d["sha256"]) for d in new_doc["dependencies"] if d["kind"] == "font"}
    typography_preserved = old_fonts == new_fonts

    old_layers = {l["layer_id"]: l for l in old_doc["layers"]}
    new_layers = {l["layer_id"]: l for l in new_doc["layers"]}
    added_layers = [lid for lid in [l["layer_id"] for l in new_doc["layers"]] if lid not in old_layers]
    removed_layers = [lid for lid in [l["layer_id"] for l in old_doc["layers"]] if lid not in new_layers]

    modified_layers: list[dict[str, Any]] = []
    for l_obj in new_doc["layers"]:
        lid = l_obj["layer_id"]
        if lid not in old_layers:
            continue
        prev = old_layers[lid]
        field_diffs: dict[str, dict[str, Any]] = {}
        for k in (
            "role",
            "kind",
            "x",
            "y",
            "width",
            "height",
            "z_index",
            "visible",
            "opacity_pct",
            "fill_color",
            "stroke_color",
            "text_color",
            "text",
            "layer_note",
        ):
            if prev[k] != l_obj[k]:
                field_diffs[k] = {"before": prev[k], "after": l_obj[k]}
        for tk in ("font_family", "font_size_px", "font_weight", "letter_spacing_px", "align"):
            if prev["typography"][tk] != l_obj["typography"][tk]:
                field_diffs[f"typography.{tk}"] = {
                    "before": prev["typography"][tk],
                    "after": l_obj["typography"][tk],
                }
        if field_diffs:
            modified_layers.append({"layer_id": lid, "changes": field_diffs})

    summary_parts: list[str] = [
        f"Document '{new_doc['doc_id']}' rev {old_doc['revision']} ({old_sha[:12]}) -> rev {new_doc['revision']} ({new_sha[:12]}).",
        f"Typography pinned fonts preserved: {typography_preserved}.",
    ]
    if canvas_changes:
        summary_parts.append(f"Canvas/format updates: {sorted(canvas_changes.keys())}.")
    if added_layers:
        summary_parts.append(f"Added layers: {added_layers}.")
    if removed_layers:
        summary_parts.append(f"Removed layers: {removed_layers}.")
    for ml in modified_layers:
        summary_parts.append(f"Layer '{ml['layer_id']}' modified fields: {sorted(ml['changes'].keys())}.")

    return {
        "doc_id": new_doc["doc_id"],
        "old_revision": old_doc["revision"],
        "new_revision": new_doc["revision"],
        "old_sha256": old_sha,
        "new_sha256": new_sha,
        "direct_parent_link": new_doc["parent_doc_sha256"] == old_sha,
        "typography_pinned_fonts_preserved": typography_preserved,
        "canvas_changes": canvas_changes,
        "dependency_changes": dep_diffs,
        "added_layers": added_layers,
        "removed_layers": removed_layers,
        "modified_layers": modified_layers,
        "new_history_entries": new_doc["edit_history"][len(old_doc["edit_history"]) :],
        "explanation": " ".join(summary_parts),
    }


def create_baseline_poster(font_sha256: str, motif_sha256: str) -> dict[str, Any]:
    """Construct the canonical Revision 1 layered poster asset with 5 ordered layers."""
    doc = {
        "schema": SCHEMA_ID,
        "doc_id": "solace-hearth-poster-01",
        "title": "SolaceOS Hearth — Return to Work Without Reconstructing History",
        "format_profile": "print-a3-portrait",
        "revision": 1,
        "parent_doc_sha256": None,
        "author_actor": "STUDIO",
        "edit_intent": "Initial canonical A3 portrait layered poster with pinned Solace Serif typography.",
        "tool_version": TOOL_VERSION,
        "canvas": {
            "width": 1200,
            "height": 1700,
            "units": "px",
            "background_fill": "#0F172A",
        },
        "dependencies": [
            {
                "dep_id": "font-solace-serif",
                "kind": "font",
                "relpath": "vault/private_font.otf",
                "family": "Solace Serif",
                "sha256": font_sha256,
                "classification": "private",
            },
            {
                "dep_id": "motif-civic-seal",
                "kind": "vector_motif",
                "relpath": "vault/civic_motif.svg",
                "sha256": motif_sha256,
                "classification": "project",
            },
        ],
        "layers": [
            {
                "layer_id": "background",
                "role": "background",
                "kind": "rect",
                "x": 40,
                "y": 40,
                "width": 1120,
                "height": 1620,
                "z_index": 0,
                "visible": True,
                "opacity_pct": 100,
                "fill_color": "#16213E",
                "stroke_color": "#334155",
                "text_color": "#F8FAFC",
                "typography": {
                    "font_family": "Solace Serif",
                    "font_size_px": 18,
                    "font_weight": 400,
                    "letter_spacing_px": 0,
                    "align": "left",
                },
                "text": "",
                "layer_note": "Inner slate frame framing the Hearth poster.",
            },
            {
                "layer_id": "badge",
                "role": "badge",
                "kind": "badge",
                "x": 96,
                "y": 110,
                "width": 320,
                "height": 54,
                "z_index": 10,
                "visible": True,
                "opacity_pct": 100,
                "fill_color": "#1E3A5F",
                "stroke_color": "#60A5FA",
                "text_color": "#E0F2FE",
                "typography": {
                    "font_family": "Solace Serif",
                    "font_size_px": 20,
                    "font_weight": 700,
                    "letter_spacing_px": 2,
                    "align": "center",
                },
                "text": "SOLACE WORKSHOP · GATE 2",
                "layer_note": "Top edition badge.",
            },
            {
                "layer_id": "headline",
                "role": "headline",
                "kind": "text",
                "x": 96,
                "y": 260,
                "width": 1008,
                "height": 220,
                "z_index": 20,
                "visible": True,
                "opacity_pct": 100,
                "fill_color": "none",
                "stroke_color": "none",
                "text_color": "#F8FAFC",
                "typography": {
                    "font_family": "Solace Serif",
                    "font_size_px": 72,
                    "font_weight": 700,
                    "letter_spacing_px": 1,
                    "align": "left",
                },
                "text": "Work That Outlives\nAny Single Session",
                "layer_note": "Primary display headline.",
            },
            {
                "layer_id": "subhead",
                "role": "subhead",
                "kind": "text",
                "x": 96,
                "y": 520,
                "width": 960,
                "height": 140,
                "z_index": 30,
                "visible": True,
                "opacity_pct": 95,
                "fill_color": "none",
                "stroke_color": "none",
                "text_color": "#CBD5E1",
                "typography": {
                    "font_family": "Solace Serif",
                    "font_size_px": 32,
                    "font_weight": 400,
                    "letter_spacing_px": 0,
                    "align": "left",
                },
                "text": "Editable originals, scoped authority, and verifiable handoff.",
                "layer_note": "Supporting deck copy.",
            },
            {
                "layer_id": "footer",
                "role": "footer",
                "kind": "text",
                "x": 96,
                "y": 1560,
                "width": 1008,
                "height": 60,
                "z_index": 40,
                "visible": True,
                "opacity_pct": 90,
                "fill_color": "none",
                "stroke_color": "none",
                "text_color": "#94A3B8",
                "typography": {
                    "font_family": "Solace Serif",
                    "font_size_px": 22,
                    "font_weight": 400,
                    "letter_spacing_px": 1,
                    "align": "left",
                },
                "text": "CIVIC LAB · STUDIO · DECEMBER 2026",
                "layer_note": "Bottom attribution line.",
            },
        ],
        "edit_history": [
            {
                "revision": 1,
                "actor": "STUDIO",
                "operation": "create_baseline",
                "summary": "Created initial A3 portrait layered poster.",
                "changed_layers": ["background", "badge", "headline", "subhead", "footer"],
                "tool_version": TOOL_VERSION,
            }
        ],
    }
    return validate_doc(doc)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SolaceOS native layered poster tool (v2).")
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent),
        help="Default root directory (defaults to package directory).",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("validate", help="Validate a .solace-doc.json file.")
    p_val.add_argument("--doc", required=True)
    p_val.add_argument("--project-root", default=None)
    p_val.add_argument("--verify-deps", action="store_true")

    p_svg = sub.add_parser("render-svg", help="Render deterministic SVG preview from a .solace-doc.json file.")
    p_svg.add_argument("--doc", required=True)
    p_svg.add_argument("--out", required=True)

    p_mod = sub.add_parser("modify-layer", help="Modify a single layer and write updated .solace-doc.json.")
    p_mod.add_argument("--doc", required=True)
    p_mod.add_argument("--out", required=True)
    p_mod.add_argument("--layer-id", required=True)
    p_mod.add_argument("--changes-json", required=True)
    p_mod.add_argument("--actor", required=True)
    p_mod.add_argument("--intent", required=True)

    p_diff = sub.add_parser("diff", help="Reopen two .solace-doc.json files and explain structured layer diffs.")
    p_diff.add_argument("--old", required=True)
    p_diff.add_argument("--new", required=True)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "validate":
            proj = Path(args.project_root) if args.project_root else None
            doc = open_doc(args.doc, project_root=proj, verify_dependencies=args.verify_deps)
            print(
                json.dumps(
                    {
                        "status": "VALID",
                        "doc_id": doc["doc_id"],
                        "revision": doc["revision"],
                        "sha256": doc_sha256(doc),
                        "layer_count": len(doc["layers"]),
                    }
                )
            )
            return 0
        if args.cmd == "render-svg":
            doc = open_doc(args.doc)
            svg_bytes = render_svg_bytes(doc)
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(svg_bytes)
            print(
                json.dumps(
                    {
                        "status": "RENDERED",
                        "doc_sha256": doc_sha256(doc),
                        "svg_sha256": hashlib.sha256(svg_bytes).hexdigest(),
                        "svg_bytes": len(svg_bytes),
                    }
                )
            )
            return 0
        if args.cmd == "modify-layer":
            p_doc = Path(args.doc)
            if not p_doc.is_file() or p_doc.stat().st_size > MAX_DOC_BYTES:
                raise PosterValidationError("DOC_NOT_FOUND", "Input document missing or exceeds size limit.")
            raw_parent = p_doc.read_bytes()
            doc = open_doc(raw_parent)
            changes = strict_json_loads(args.changes_json)
            updated = modify_layer(
                doc,
                layer_id=args.layer_id,
                changes=changes,
                actor=args.actor,
                edit_intent=args.intent,
                parent_bytes=raw_parent,
            )
            out_bytes = canonical_doc_bytes(updated)
            Path(args.out).write_bytes(out_bytes)
            print(
                json.dumps(
                    {
                        "status": "MODIFIED",
                        "revision": updated["revision"],
                        "sha256": hashlib.sha256(out_bytes).hexdigest(),
                    }
                )
            )
            return 0
        if args.cmd == "diff":
            report = reopen_and_explain_diff(args.old, args.new)
            print(json.dumps({"status": "DIFF_OK", "diff": report}, indent=2))
            return 0
    except KeyboardInterrupt:
        print(json.dumps({"status": "INTERRUPTED", "code": "KEYBOARD_INTERRUPT"}))
        return 130
    except PosterValidationError as exc:
        print(json.dumps({"status": "REFUSED", "code": exc.code, "message": exc.message}))
        return 2
    except OSError as exc:
        print(json.dumps({"status": "ERROR", "code": "IO_ERROR", "message": str(exc)}))
        return 3
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
