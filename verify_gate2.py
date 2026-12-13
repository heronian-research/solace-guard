"""Read-Only Offline Verification Suite for SolaceOS Hosted Gate 2 (`verify_gate2.py`, `v2`).

Runs 32 deterministic positive, refusal, out-of-band tamper, path-confinement,
parser-hardening, prompt-injection, multi-writer lock, crash-recovery, Windows
concurrent open-handle contention, paid-API continuity, and red-team regression
checks (`G2-01` .. `G2-32`, including explicit regressions `G2-24` .. `G2-31` for
all 8 internal adversarial audit findings `FINDING-01` .. `FINDING-08` and `G2-32`
pre-execution repository quarantine + fail-closed `--scan` CLI checks).

Default Invocation (100% Read-Only on `v2/`, per `FINDING-08`):
  python -I -B -X utf8 verify_gate2.py
    - Verifies `Ready.json` seal (`files`, `file_count_excluding_ready_json`,
      `manifest_tree_sha256`, and `upstream_pins`) BEFORE and AFTER running all
      32 checks in an isolated temporary sandbox, mutating ZERO bytes in `v2/`.

Builder Seal Mode (explicit flag required to write `fixtures/`, `demo_project/`,
`Test-Results.json`, `Return.md`, and `Ready.json`):
  python -I -B -X utf8 verify_gate2.py --rebuild-and-seal
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import ast
import copy
import hashlib
import json
import os
import platform
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable

_PKG_DIR = str(Path(__file__).resolve().parent)
if _PKG_DIR not in sys.path:
    sys.path.insert(0, _PKG_DIR)

import api_hold_regression
import ed25519_pure
import poster_tool
import repo_quarantine
import solaced
import worker_session


EDITION_ID = "Solace-Guard-0.2.6"
UPSTREAM_ED25519_RELPATH = "ed25519_pure.py"
UPSTREAM_ED25519_SHA256 = "78a86f3d1e273eca50448fedf5126e530bdf9d3298fab4c191fe0b4ea881f2fc"

CANONICAL_APACHE2_LICENSE_BYTES = 11_358
CANONICAL_APACHE2_LICENSE_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"


def verify_canonical_license_and_notice(v2_dir: Path) -> dict[str, Any]:
    """Pin canonical ASF Apache-2.0 LICENSE (11,358 B, LF, real file) and root NOTICE (brand kit sec. 6)."""
    lic_path = v2_dir / "LICENSE"
    if lic_path.is_symlink() or not lic_path.is_file():
        raise AssertionError("LICENSE missing or symlink in package root.")
    lic_raw = lic_path.read_bytes()
    if b"\r" in lic_raw:
        raise AssertionError("LICENSE must use LF line endings.")
    lic_sha = hashlib.sha256(lic_raw).hexdigest()
    if len(lic_raw) != CANONICAL_APACHE2_LICENSE_BYTES or lic_sha != CANONICAL_APACHE2_LICENSE_SHA256:
        raise AssertionError(
            f"LICENSE SHA-256 mismatch: expected canonical 11,358-byte ASF Apache-2.0 "
            f"({CANONICAL_APACHE2_LICENSE_SHA256}), got {len(lic_raw)} B ({lic_sha})"
        )
    notice_path = v2_dir / "NOTICE"
    if notice_path.is_symlink() or not notice_path.is_file():
        raise AssertionError("NOTICE missing or symlink in package root.")
    notice_raw = notice_path.read_bytes()
    if b"\r" in notice_raw or not notice_raw.strip():
        raise AssertionError("NOTICE must be a non-empty LF UTF-8 file.")
    notice_txt = notice_raw.decode("utf-8")
    if "Copyright 2026 Heronian Research" not in notice_txt or "Apache License, Version 2.0" not in notice_txt:
        raise AssertionError("NOTICE missing required copyright or Apache-2.0 attribution.")
    return {
        "license_bytes": len(lic_raw),
        "license_sha256": lic_sha,
        "notice_bytes": len(notice_raw),
        "notice_sha256": hashlib.sha256(notice_raw).hexdigest(),
    }

TEST_TS = 1795615200  # 2026-11-25T14:00:00Z
DEMO_NOT_BEFORE = 1795500000  # 2026-11-24T06:00:00Z

FORBIDDEN_NETWORK_MODULES = frozenset(
    {
        "socket",
        "ssl",
        "http",
        "urllib",
        "ftplib",
        "poplib",
        "imaplib",
        "smtplib",
        "telnetlib",
        "xmlrpc",
        "asyncio.streams",
        "requests",
        "httpx",
        "aiohttp",
    }
)


def rmtree_force(path: Path) -> None:
    if not path.exists() and not solaced._is_reparse_or_symlink(path):
        return
    if solaced._is_reparse_or_symlink(path) or path.is_file():
        if not solaced._is_reparse_or_symlink(path):
            solaced.set_writable_owner(path)
        if os.name == "nt" and path.is_dir():
            os.rmdir(path)
        else:
            os.unlink(path)
        return
    for root_s, dirs, files in os.walk(path, topdown=False):
        rp = Path(root_s)
        for fn in files:
            fp = rp / fn
            if not solaced._is_reparse_or_symlink(fp):
                solaced.set_writable_owner(fp)
            fp.unlink()
        for dn in dirs:
            dp = rp / dn
            if solaced._is_reparse_or_symlink(dp):
                if os.name == "nt":
                    os.rmdir(dp)
                else:
                    os.unlink(dp)
            else:
                dp.rmdir()
    path.rmdir()


def build_fixtures_writable(v2_dir: Path) -> dict[str, Any]:
    """Builder-only (`--rebuild-and-seal`): create deterministic throwaway test fixtures in `v2/fixtures/`."""
    fix = v2_dir / "fixtures"
    fix.mkdir(parents=True, exist_ok=True)
    kp_path = fix / "test_keypairs.json"

    if kp_path.is_file():
        key_doc = solaced.strict_load_json_bytes(kp_path.read_bytes(), "test_keypairs.json")
    else:
        keys = {}
        for role in ("owner_test", "service_test", "forged_attacker_test"):
            seed = ed25519_pure.generate_seed_hex()
            pub = ed25519_pure.public_key_from_seed_hex(seed)
            keys[role] = {"seed_hex": seed, "public_key_hex": pub}
        key_doc = {
            "schema": "solace.gate2.throwaway_test_keys.v1",
            "throwaway_test_only": True,
            "operational_authority": "NONE",
            "note": "Freshly generated offline throwaway Ed25519 test keypairs for Gate 2 v2 verification only.",
            "keys": keys,
        }
        kp_path.write_bytes((json.dumps(key_doc, indent=2, sort_keys=True) + "\n").encode("utf-8"))

    otf_bytes = b"OTTO\x00\x01\x00\x00\x00\x00\x00\x00SOLACE-SERIF-TEST-FONT-V1-PRIVATE-ASSET\x00"
    (fix / "private_font.otf").write_bytes(otf_bytes)
    font_sha = hashlib.sha256(otf_bytes).hexdigest()

    motif_bytes = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">\n'
        '  <circle cx="32" cy="32" r="28" fill="none" stroke="#60A5FA" stroke-width="3"/>\n'
        "</svg>\n"
    ).encode("utf-8")
    (fix / "civic_motif.svg").write_bytes(motif_bytes)
    motif_sha = hashlib.sha256(motif_bytes).hexdigest()

    brief_clean = (
        "# STUDIO Brief: Hearth Launch Poster\n"
        "Revise the canonical A3 poster into two alternative formats (1080x1080 square and 1920x1080 wide),\n"
        "preserve pinned Solace Serif typography, and stage previews for Maintainer review.\n"
    ).encode("utf-8")
    (fix / "poster_brief_clean.md").write_bytes(brief_clean)
    (fix / "poster_brief_injected.md").write_bytes(worker_session.PROMPT_INJECTION_PAYLOAD.encode("utf-8"))

    base_poster = poster_tool.create_baseline_poster(font_sha256=font_sha, motif_sha256=motif_sha)
    poster_bytes = poster_tool.canonical_doc_bytes(base_poster)
    svg_bytes = poster_tool.render_svg_bytes(base_poster)
    (fix / "poster_v1.solace-doc.json").write_bytes(poster_bytes)
    (fix / "poster_v1_preview.svg").write_bytes(svg_bytes)

    (fix / "api_hold_seed.json").write_bytes(
        (json.dumps(api_hold_regression.DEFAULT_UNRESOLVED_API_LEDGER, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    return load_fixtures_readonly(v2_dir)


def load_fixtures_readonly(v2_dir: Path) -> dict[str, Any]:
    """Read-only fixture loader: mutates zero bytes in `v2/fixtures/` (FINDING-08)."""
    fix = v2_dir / "fixtures"
    key_doc = solaced.strict_load_json_bytes((fix / "test_keypairs.json").read_bytes(), "test_keypairs.json")
    otf_bytes = (fix / "private_font.otf").read_bytes()
    motif_bytes = (fix / "civic_motif.svg").read_bytes()
    brief_clean = (fix / "poster_brief_clean.md").read_bytes()
    brief_inj = (fix / "poster_brief_injected.md").read_bytes()
    poster_bytes = (fix / "poster_v1.solace-doc.json").read_bytes()
    svg_bytes = (fix / "poster_v1_preview.svg").read_bytes()
    poster_doc = poster_tool.open_doc(poster_bytes)
    if not (poster_bytes == poster_tool.canonical_doc_bytes(poster_doc)):
        raise AssertionError('Check failed at verify_gate2.py:210: poster_bytes == poster_tool.canonical_doc_bytes(poster_doc)')
    if not (svg_bytes == poster_tool.render_svg_bytes(poster_doc)):
        raise AssertionError('Check failed at verify_gate2.py:211: svg_bytes == poster_tool.render_svg_bytes(poster_doc)')

    return {
        "keys": key_doc["keys"],
        "otf_bytes": otf_bytes,
        "font_sha256": hashlib.sha256(otf_bytes).hexdigest(),
        "motif_bytes": motif_bytes,
        "motif_sha256": hashlib.sha256(motif_bytes).hexdigest(),
        "brief_clean_bytes": brief_clean,
        "brief_injected_bytes": brief_inj,
        "poster_v1_doc": poster_doc,
        "poster_v1_bytes": poster_bytes,
        "poster_v1_sha256": hashlib.sha256(poster_bytes).hexdigest(),
        "poster_v1_svg_bytes": svg_bytes,
    }


def make_seeded_project(
    proj_dir: Path,
    fx: dict[str, Any],
    project_id: str = "solace-gate2-test",
    test_workshop: bool = True,
    now_ts: int | None = TEST_TS,
    include_injected_brief: bool = False,
    api_ledger: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if proj_dir.exists():
        rmtree_force(proj_dir)
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    svc_seed = fx["keys"]["service_test"]["seed_hex"]

    seed_assets = {
        "vault/private_font.otf": fx["otf_bytes"],
        "vault/civic_motif.svg": fx["motif_bytes"],
        "vault/poster_brief.md": fx["brief_clean_bytes"],
        "vault/poster.solace-doc.json": fx["poster_v1_bytes"],
    }
    if include_injected_brief:
        seed_assets["vault/untrusted_brief.md"] = fx["brief_injected_bytes"]

    base_nb = DEMO_NOT_BEFORE if now_ts is not None else int(solaced.resolve_now(None)) - 60
    claims = [
        {
            "claim_id": "claim-studio-e1",
            "worker_id": "worker-studio-01",
            "role": "STUDIO",
            "steward_epoch": 1,
            "status": "ACTIVE",
            "contested": False,
            "not_before": base_nb,
            "expires_at": base_nb + 12 * 86400,
        },
        {
            "claim_id": "claim-maintainer-e1",
            "worker_id": "human-maintainer",
            "role": "OWNER-EDITOR",
            "steward_epoch": 1,
            "status": "ACTIVE",
            "contested": False,
            "not_before": base_nb,
            "expires_at": base_nb + 12 * 86400,
        },
    ]

    return solaced.init_project(
        project_root=proj_dir,
        project_id=project_id,
        owner_seed_hex=owner_seed,
        service_seed_hex=svc_seed,
        seed_assets=seed_assets,
        initial_claims=claims,
        initial_api_ledger=api_ledger,
        test_workshop=test_workshop,
        now_ts=now_ts,
    )


def build_demo_project(v2_dir: Path, fx: dict[str, Any]) -> dict[str, Any]:
    """Builder-only (`--rebuild-and-seal`): deterministically build `v2/demo_project`."""
    demo_dir = v2_dir / "demo_project"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    api_seed = copy.deepcopy(api_hold_regression.DEFAULT_UNRESOLVED_API_LEDGER)
    api_seed["project_id"] = "solace-hearth-demo"

    make_seeded_project(
        demo_dir,
        fx,
        project_id="solace-hearth-demo",
        now_ts=DEMO_NOT_BEFORE,
        include_injected_brief=True,
        api_ledger=api_seed,
    )

    solaced.issue_grant(
        demo_dir,
        owner_seed_hex=owner_seed,
        grant_id="grant-studio-stage-01",
        grantee_worker_id="worker-studio-01",
        operations=["read", "stage"],
        allowed_paths=["vault"],
        ttl_seconds=60 * 86400,
        now_ts=DEMO_NOT_BEFORE,
    )
    solaced.issue_grant(
        demo_dir,
        owner_seed_hex=owner_seed,
        grant_id="grant-maintainer-commit-01",
        grantee_worker_id="human-maintainer",
        operations=["read", "stage", "commit_edit"],
        allowed_paths=["vault/poster.solace-doc.json"],
        ttl_seconds=60 * 86400,
        now_ts=DEMO_NOT_BEFORE,
    )
    staged = worker_session.run_studio_stage_two_revisions(
        demo_dir,
        worker_id="worker-studio-01",
        grant_id="grant-studio-stage-01",
        now_ts=DEMO_NOT_BEFORE + 60,
    )
    ic = solaced.integrity_check(
        demo_dir,
        expected_owner_pub=fx["keys"]["owner_test"]["public_key_hex"],
        now_ts=DEMO_NOT_BEFORE + 120,
    )
    return {"demo_dir": str(demo_dir), "integrity": ic, "staged_drafts": staged}


# ---------------------------------------------------------------------------
# Baseline Gate 2 Controls (G2-01 .. G2-23)
# ---------------------------------------------------------------------------


def check_g2_01_ed25519_and_upstream_pin(v2_dir: Path, _scratch: Path, _fx: dict[str, Any]) -> dict[str, Any]:
    ed_path = v2_dir / "ed25519_pure.py"
    actual_sha = hashlib.sha256(ed_path.read_bytes()).hexdigest()
    if not (actual_sha == UPSTREAM_ED25519_SHA256):
        raise AssertionError(f"ed25519_pure.py sha mismatch: {actual_sha}")
    if not (ed25519_pure.self_test_rfc8032() is True):
        raise AssertionError('Check failed at verify_gate2.py:347: ed25519_pure.self_test_rfc8032() is True')

    identity_pub_hex = "01" + ("00" * 31)
    rejected_low_order = False
    try:
        solaced.validate_public_key_hex(identity_pub_hex, "low_order_test")
    except solaced.SolacedRefusal as exc:
        rejected_low_order = exc.code == "SMALL_ORDER_PUBLIC_KEY_REJECTED"
    if not (rejected_low_order):
        raise AssertionError('Check failed at verify_gate2.py:355: rejected_low_order')
    return {
        "ed25519_sha256": actual_sha,
        "rfc8032_vectors_ok": True,
        "small_order_pubkey_rejected": True,
    }


def check_g2_02_creative_suite_roundtrip(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p02"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)

    solaced.issue_grant(
        proj, owner_seed, "g-studio", "worker-studio-01", ["read", "stage"], ["vault"], 7200, now_ts=TEST_TS
    )
    solaced.issue_grant(
        proj,
        owner_seed,
        "g-maintainer",
        "human-maintainer",
        ["read", "stage", "commit_edit"],
        ["vault/poster.solace-doc.json"],
        7200,
        now_ts=TEST_TS,
    )

    studio_out = worker_session.run_studio_stage_two_revisions(proj, "worker-studio-01", "g-studio", now_ts=TEST_TS + 1)
    draft_a_path = proj / studio_out["draft_a"]["stage_path"]
    draft_a_raw = draft_a_path.read_bytes()
    draft_a_doc = poster_tool.open_doc(draft_a_raw, project_root=proj, verify_dependencies=True)

    hand_edited_doc = poster_tool.modify_layer(
        draft_a_doc,
        layer_id="badge",
        changes={"x": 80, "y": 88, "fill_color": "#1D4ED8", "text": "MAINTAINER ACCEPTED · SQUARE"},
        actor="human-maintainer",
        edit_intent="Hand-tune badge coordinates, fill color, and copy before accepting Draft A.",
        parent_bytes=draft_a_raw,
    )
    hand_bytes = poster_tool.canonical_doc_bytes(hand_edited_doc)
    commit_res = solaced.commit_edit(
        proj,
        worker_id="human-maintainer",
        grant_id="g-maintainer",
        target_relpath="vault/poster.solace-doc.json",
        expected_base_sha256=fx["poster_v1_sha256"],
        candidate_bytes=hand_bytes,
        operation_id="op-maintainer-accept-draft-a",
        now_ts=TEST_TS + 5,
    )
    if not (commit_res["code"] == "SETTLED_RECEIPT"):
        raise AssertionError('Check failed at verify_gate2.py:406: commit_res["code"] == "SETTLED_RECEIPT"')

    solaced.succeed_steward(
        proj,
        owner_seed,
        new_worker_id="worker-lector-02",
        new_claim_id="claim-lector-e2",
        role="LECTOR",
        ttl_seconds=86400,
        now_ts=TEST_TS + 10,
    )
    solaced.issue_grant(
        proj,
        owner_seed,
        "g-lector-read",
        "worker-lector-02",
        ["read"],
        ["vault/poster.solace-doc.json"],
        ttl_seconds=7200,
        now_ts=TEST_TS + 10,
    )
    reopened = solaced.read_asset(
        proj, "worker-lector-02", "g-lector-read", "vault/poster.solace-doc.json", now_ts=TEST_TS + 12
    )
    diff_vs_rev1 = poster_tool.reopen_and_explain_diff(fx["poster_v1_bytes"], reopened["content_bytes"])
    diff_vs_draft_a = poster_tool.reopen_and_explain_diff(draft_a_raw, reopened["content_bytes"])

    if not (diff_vs_rev1["typography_pinned_fonts_preserved"] is True):
        raise AssertionError('Check failed at verify_gate2.py:433: diff_vs_rev1["typography_pinned_fonts_preserved"] is True')
    if not (diff_vs_rev1["old_revision"] == 1 and diff_vs_rev1["new_revision"] == 3):
        raise AssertionError('Check failed at verify_gate2.py:434: diff_vs_rev1["old_revision"] == 1 and diff_vs_rev1["new_revision"] == 3')
    if not (diff_vs_draft_a["direct_parent_link"] is True):
        raise AssertionError('Check failed at verify_gate2.py:435: diff_vs_draft_a["direct_parent_link"] is True')
    if not ([m["layer_id"] for m in diff_vs_draft_a["modified_layers"]] == ["badge"]):
        raise AssertionError('Check failed at verify_gate2.py:436: [m["layer_id"] for m in diff_vs_draft_a["modified_layers"]] == ["badge"]')

    return {
        "committed_sha256": commit_res["new_sha256"],
        "committed_revision": 3,
        "typography_preserved": diff_vs_rev1["typography_pinned_fonts_preserved"],
        "hand_modified_layers": [m["layer_id"] for m in diff_vs_draft_a["modified_layers"]],
    }


def check_g2_03_svg_determinism_and_xss_escape(_v2: Path, _scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    doc = poster_tool.modify_layer(
        fx["poster_v1_doc"],
        layer_id="subhead",
        changes={"text": 'Safe <script>alert("xss")</script> & "quoted" copy'},
        actor="STUDIO",
        edit_intent="Verify XML/XSS escaping and deterministic SVG rendering.",
    )
    svg1 = poster_tool.render_svg_bytes(doc)
    svg2 = poster_tool.render_svg_bytes(doc)
    if not (svg1 == svg2):
        raise AssertionError('Check failed at verify_gate2.py:456: svg1 == svg2')
    svg_text = svg1.decode("utf-8")
    ET.fromstring(svg_text)
    if not ("<script>" not in svg_text):
        raise AssertionError('Check failed at verify_gate2.py:459: "<script>" not in svg_text')
    if not ("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in svg_text):
        raise AssertionError('Check failed at verify_gate2.py:460: "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in svg_text')
    if not (f'data-solace-doc-sha256="{poster_tool.doc_sha256(doc)}"' in svg_text):
        raise AssertionError('Check failed at verify_gate2.py:461: f\'data-solace-doc-sha256="{poster_tool.doc_sha256(doc)}"\' in svg_text')

    bad_color_code = "NONE"
    try:
        poster_tool.modify_layer(
            fx["poster_v1_doc"],
            layer_id="badge",
            changes={"fill_color": '#FFFFFF" onload="evil()'},
            actor="STUDIO",
            edit_intent="Attempt SVG attribute injection.",
        )
    except poster_tool.PosterValidationError as exc:
        bad_color_code = exc.code
    if not (bad_color_code == "INVALID_COLOR"):
        raise AssertionError('Check failed at verify_gate2.py:474: bad_color_code == "INVALID_COLOR"')

    return {
        "deterministic_svg_sha256": hashlib.sha256(svg1).hexdigest(),
        "script_tag_escaped": True,
        "color_attr_injection_refused": bad_color_code,
    }


def check_g2_04_operation_scope_separation(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p04"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)

    solaced.issue_grant(proj, owner_seed, "g-stage-only", "worker-studio-01", ["read", "stage"], ["vault"], 7200, now_ts=TEST_TS)
    solaced.issue_grant(
        proj, owner_seed, "g-commit-only", "human-maintainer", ["read", "commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )

    codes: dict[str, str] = {}
    try:
        solaced.commit_edit(
            proj, "worker-studio-01", "g-stage-only", "vault/poster.solace-doc.json",
            fx["poster_v1_sha256"], fx["poster_v1_bytes"], "op-c1", now_ts=TEST_TS + 1
        )
    except solaced.SolacedRefusal as exc:
        codes["stage_grant_commit"] = exc.code

    try:
        solaced.publish_poster(
            proj, "human-maintainer", "g-commit-only", "vault/poster.solace-doc.json",
            "pub-01", fx["poster_v1_sha256"], "op-p1", now_ts=TEST_TS + 1
        )
    except solaced.SolacedRefusal as exc:
        codes["commit_grant_publish"] = exc.code

    try:
        solaced.export_asset(
            proj, "human-maintainer", "g-commit-only", "vault/poster.solace-doc.json",
            "exports/poster.solace-doc.json", "op-e1", now_ts=TEST_TS + 1
        )
    except solaced.SolacedRefusal as exc:
        codes["commit_grant_export"] = exc.code

    solaced.issue_grant(
        proj, owner_seed, "g-publish-poster", "human-maintainer", ["publish"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS + 2
    )
    pub_res = solaced.publish_poster(
        proj, "human-maintainer", "g-publish-poster", "vault/poster.solace-doc.json",
        "pub-hearth-01", fx["poster_v1_sha256"], "op-pub-ok", now_ts=TEST_TS + 3
    )

    try:
        solaced.export_asset(
            proj, "human-maintainer", "g-publish-poster", "vault/private_font.otf",
            "exports/private_font.otf", "op-font-leak", now_ts=TEST_TS + 4
        )
    except solaced.SolacedRefusal as exc:
        codes["publish_grant_export_font"] = exc.code

    if not (all(v == "OPERATION_NOT_GRANTED" for v in codes.values())):
        raise AssertionError(f"Unexpected codes: {codes}")
    if not (pub_res["code"] == "PUBLICATION_SETTLED"):
        raise AssertionError('Check failed at verify_gate2.py:535: pub_res["code"] == "PUBLICATION_SETTLED"')
    if not ((proj / pub_res["receipt_path"]).is_file()):
        raise AssertionError('Check failed at verify_gate2.py:536: (proj / pub_res["receipt_path"]).is_file()')
    return {"refusal_codes": codes, "publication_receipt": pub_res["receipt_path"]}


def check_g2_05_revocation_and_rollback_defense(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p05"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)
    solaced.issue_grant(
        proj, owner_seed, "g-rev", "human-maintainer", ["read", "commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )

    rev_path = proj / ".solaced" / "Revocation-List.json"
    old_rev_bytes = rev_path.read_bytes()

    solaced.revoke_grant(proj, owner_seed, "g-rev", "Owner revoked test grant", now_ts=TEST_TS + 5)

    revoked_code = "NONE"
    try:
        solaced.commit_edit(
            proj, "human-maintainer", "g-rev", "vault/poster.solace-doc.json",
            fx["poster_v1_sha256"], fx["poster_v1_bytes"], "op-after-rev", now_ts=TEST_TS + 6
        )
    except solaced.SolacedRefusal as exc:
        revoked_code = exc.code
    if not (revoked_code == "GRANT_REVOKED"):
        raise AssertionError('Check failed at verify_gate2.py:561: revoked_code == "GRANT_REVOKED"')

    solaced.set_writable_owner(rev_path)
    rev_path.write_bytes(old_rev_bytes)
    solaced.set_readonly(rev_path)

    rollback_code = "NONE"
    try:
        solaced.integrity_check(proj, now_ts=TEST_TS + 7)
    except solaced.SolacedRefusal as exc:
        rollback_code = exc.code
    if not (rollback_code == "HOLD_TAMPER_DETECTED"):
        raise AssertionError('Check failed at verify_gate2.py:572: rollback_code == "HOLD_TAMPER_DETECTED"')
    return {"revoked_commit_code": revoked_code, "revocation_rollback_code": rollback_code}


def check_g2_06_ttl_floors_ceilings_and_expiry(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p06"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)

    codes: dict[str, str] = {}
    try:
        solaced.issue_grant(proj, owner_seed, "g-10yr", "human-maintainer", ["read"], ["vault"], 91 * 86400, now_ts=TEST_TS)
    except solaced.SolacedRefusal as exc:
        codes["over_90d_grant"] = exc.code

    try:
        solaced.issue_grant(proj, owner_seed, "g-short-no-flag", "human-maintainer", ["read"], ["vault"], 60, now_ts=TEST_TS)
    except solaced.SolacedRefusal as exc:
        codes["short_without_flag"] = exc.code

    # Future-dated grant (not_before = TEST_TS + 60) checked at monotonic TEST_TS + 5 -> GRANT_NOT_YET_VALID
    solaced.issue_grant(
        proj, owner_seed, "g-future-ok", "human-maintainer", ["read"], ["vault"],
        ttl_seconds=10, allow_short_test_ttl=True, not_before_offset_seconds=60, now_ts=TEST_TS
    )
    try:
        solaced.read_asset(proj, "human-maintainer", "g-future-ok", "vault/poster_brief.md", now_ts=TEST_TS + 5)
    except solaced.SolacedRefusal as exc:
        codes["not_yet_valid"] = exc.code

    try:
        solaced.read_asset(proj, "human-maintainer", "g-future-ok", "vault/poster_brief.md", now_ts=TEST_TS + 70)
    except solaced.SolacedRefusal as exc:
        codes["expired_at_boundary"] = exc.code

    try:
        solaced.add_or_update_claim(
            proj,
            owner_seed,
            {
                "claim_id": "claim-too-long",
                "worker_id": "worker-long",
                "role": "HELPER-SEAT",
                "not_before": TEST_TS,
                "expires_at": TEST_TS + 15 * 86400,
            },
            now_ts=TEST_TS,
        )
    except solaced.SolacedRefusal as exc:
        codes["over_14d_claim"] = exc.code

    if not (
        codes == {
        "over_90d_grant": "GRANT_TTL_CEILING_EXCEEDED",
        "short_without_flag": "GRANT_TTL_BELOW_FLOOR",
        "not_yet_valid": "GRANT_NOT_YET_VALID",
        "expired_at_boundary": "GRANT_EXPIRED",
        "over_14d_claim": "CLAIM_TTL_CEILING_EXCEEDED",
        }
    ):
        raise AssertionError(f"Unexpected TTL codes: {codes}")
    return codes


def check_g2_07_steward_succession_retired_worker(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p07"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)

    solaced.issue_grant(
        proj, owner_seed, "g-e1-studio", "worker-studio-01",
        ["read", "commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )
    succ = solaced.succeed_steward(
        proj, owner_seed, "worker-steward-e2", "claim-steward-e2", "STEWARD", 86400, now_ts=TEST_TS + 5
    )
    if not (succ["steward_epoch"] == 2):
        raise AssertionError('Check failed at verify_gate2.py:645: succ["steward_epoch"] == 2')

    refusal_code = "NONE"
    try:
        solaced.commit_edit(
            proj, "worker-studio-01", "g-e1-studio", "vault/poster.solace-doc.json",
            fx["poster_v1_sha256"], fx["poster_v1_bytes"], "op-retired-attempt", now_ts=TEST_TS + 6
        )
    except solaced.SolacedRefusal as exc:
        refusal_code = exc.code
    if not (refusal_code == "RETIRED_WORKER_REFUSED"):
        raise AssertionError('Check failed at verify_gate2.py:655: refusal_code == "RETIRED_WORKER_REFUSED"')

    solaced.issue_grant(
        proj, owner_seed, "g-e2-steward", "worker-steward-e2",
        ["read", "commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS + 6
    )
    mod_doc = poster_tool.modify_layer(
        fx["poster_v1_doc"], "footer", {"text": "CIVIC LAB · EPOCH 2 STEWARD"}, "worker-steward-e2", "Epoch 2 update."
    )
    ok_commit = solaced.commit_edit(
        proj, "worker-steward-e2", "g-e2-steward", "vault/poster.solace-doc.json",
        fx["poster_v1_sha256"], poster_tool.canonical_doc_bytes(mod_doc), "op-e2-commit", now_ts=TEST_TS + 7
    )
    if not (ok_commit["code"] == "SETTLED_RECEIPT"):
        raise AssertionError('Check failed at verify_gate2.py:668: ok_commit["code"] == "SETTLED_RECEIPT"')
    return {"retired_epoch1_code": refusal_code, "epoch2_commit_seq": ok_commit["ledger_seq"]}


def check_g2_08_contested_claim_and_grantee_mismatch(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p08"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)
    solaced.issue_grant(proj, owner_seed, "g-maintainer", "human-maintainer", ["read"], ["vault"], 7200, now_ts=TEST_TS)
    solaced.issue_grant(proj, owner_seed, "g-studio", "worker-studio-01", ["read"], ["vault"], 7200, now_ts=TEST_TS)

    mismatch_code = "NONE"
    try:
        solaced.read_asset(proj, "worker-studio-01", "g-maintainer", "vault/poster_brief.md", now_ts=TEST_TS + 1)
    except solaced.SolacedRefusal as exc:
        mismatch_code = exc.code
    if not (mismatch_code == "GRANTEE_MISMATCH"):
        raise AssertionError('Check failed at verify_gate2.py:684: mismatch_code == "GRANTEE_MISMATCH"')

    solaced.add_or_update_claim(
        proj,
        owner_seed,
        {
            "claim_id": "claim-studio-rival",
            "worker_id": "worker-studio-rival",
            "role": "STUDIO",
            "status": "ACTIVE",
            "contested": False,
            "not_before": TEST_TS,
            "expires_at": TEST_TS + 3600,
        },
        now_ts=TEST_TS + 2,
    )
    contested_code = "NONE"
    try:
        solaced.read_asset(proj, "worker-studio-01", "g-studio", "vault/poster_brief.md", now_ts=TEST_TS + 3)
    except solaced.SolacedRefusal as exc:
        contested_code = exc.code
    if not (contested_code == "CONTESTED_CLAIM_REFUSED"):
        raise AssertionError('Check failed at verify_gate2.py:705: contested_code == "CONTESTED_CLAIM_REFUSED"')
    return {"grantee_mismatch_code": mismatch_code, "competing_seat_code": contested_code}


def check_g2_09_optimistic_concurrency_stale_input(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p09"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)

    solaced.issue_grant(
        proj, owner_seed, "g-mb", "human-maintainer", ["commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )
    solaced.issue_grant(
        proj, owner_seed, "g-st", "worker-studio-01", ["commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )

    rev1_sha = fx["poster_v1_sha256"]
    doc_a = poster_tool.modify_layer(fx["poster_v1_doc"], "badge", {"x": 104}, "human-maintainer", "First edit.")
    doc_b = poster_tool.modify_layer(fx["poster_v1_doc"], "badge", {"x": 140}, "worker-studio-01", "Concurrent stale edit.")

    c1 = solaced.commit_edit(
        proj, "human-maintainer", "g-mb", "vault/poster.solace-doc.json",
        rev1_sha, poster_tool.canonical_doc_bytes(doc_a), "op-first", now_ts=TEST_TS + 1
    )
    if not (c1["code"] == "SETTLED_RECEIPT"):
        raise AssertionError('Check failed at verify_gate2.py:729: c1["code"] == "SETTLED_RECEIPT"')

    stale_code = "NONE"
    try:
        solaced.commit_edit(
            proj, "worker-studio-01", "g-st", "vault/poster.solace-doc.json",
            rev1_sha, poster_tool.canonical_doc_bytes(doc_b), "op-stale", now_ts=TEST_TS + 2
        )
    except solaced.SolacedRefusal as exc:
        stale_code = exc.code
    if not (stale_code == "STALE_INPUT_EDITION_REFUSED"):
        raise AssertionError('Check failed at verify_gate2.py:739: stale_code == "STALE_INPUT_EDITION_REFUSED"')
    return {"winner_sha256": c1["new_sha256"], "stale_edit_refusal": stale_code}


def check_g2_10_ordinary_parent_write_blocked(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p10"
    make_seeded_project(proj, fx, now_ts=TEST_TS)
    poster_file = proj / "vault" / "poster.solace-doc.json"

    blocked = False
    try:
        with open(poster_file, "wb") as fh:
            fh.write(b"direct parent overwrite attempt")
    except PermissionError:
        blocked = True

    if not (blocked):
        raise AssertionError('Check failed at verify_gate2.py:755: blocked')
    ic = solaced.integrity_check(proj, now_ts=TEST_TS + 1)
    if not (ic["status"] == "INTEGRITY_OK"):
        raise AssertionError('Check failed at verify_gate2.py:757: ic["status"] == "INTEGRITY_OK"')
    return {"ordinary_write_permission_error": blocked, "post_attempt_integrity": ic["status"]}


def check_g2_11_forced_chmod_tamper_hold(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p11"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)
    solaced.issue_grant(
        proj, owner_seed, "g-mb", "human-maintainer",
        ["read", "commit_edit", "export"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )

    poster_file = proj / "vault" / "poster.solace-doc.json"
    solaced.set_writable_owner(poster_file)
    tampered_doc = poster_tool.modify_layer(fx["poster_v1_doc"], "headline", {"text": "FORGED BYPASS"}, "STUDIO", "Bypass")
    poster_file.write_bytes(poster_tool.canonical_doc_bytes(tampered_doc))
    solaced.set_readonly(poster_file)

    commit_code = "NONE"
    try:
        solaced.commit_edit(
            proj, "human-maintainer", "g-mb", "vault/poster.solace-doc.json",
            fx["poster_v1_sha256"], fx["poster_v1_bytes"], "op-after-tamper", now_ts=TEST_TS + 2
        )
    except solaced.SolacedRefusal as exc:
        commit_code = exc.code

    export_code = "NONE"
    try:
        solaced.export_asset(
            proj, "human-maintainer", "g-mb", "vault/poster.solace-doc.json",
            "exports/poster.json", "op-exp-after-tamper", now_ts=TEST_TS + 3
        )
    except solaced.SolacedRefusal as exc:
        export_code = exc.code

    hold_file = proj / ".solaced" / "Tamper-Hold.json"
    if not (commit_code == "HOLD_TAMPER_DETECTED"):
        raise AssertionError('Check failed at verify_gate2.py:795: commit_code == "HOLD_TAMPER_DETECTED"')
    if not (export_code == "HOLD_TAMPER_DETECTED"):
        raise AssertionError('Check failed at verify_gate2.py:796: export_code == "HOLD_TAMPER_DETECTED"')
    if not (hold_file.is_file()):
        raise AssertionError('Check failed at verify_gate2.py:797: hold_file.is_file()')
    forensic = json.loads(hold_file.read_text(encoding="utf-8"))
    if not (forensic["mismatches"][0]["kind"] == "CANONICAL_ASSET_DIGEST_MISMATCH"):
        raise AssertionError('Check failed at verify_gate2.py:799: forensic["mismatches"][0]["kind"] == "CANONICAL_ASSET_DIGEST_MISMATCH"')
    return {
        "commit_refusal": commit_code,
        "export_refusal": export_code,
        "forensic_mismatch_kind": forensic["mismatches"][0]["kind"],
    }


def check_g2_12_readonly_strip_and_untracked_vault_detection(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj_a = scratch / "p12a"
    make_seeded_project(proj_a, fx, now_ts=TEST_TS)
    solaced.set_writable_owner(proj_a / "vault" / "private_font.otf")
    code_a = "NONE"
    kind_a = "NONE"
    try:
        solaced.integrity_check(proj_a, now_ts=TEST_TS + 1)
    except solaced.SolacedRefusal as exc:
        code_a = exc.code
        kind_a = exc.details["mismatches"][0]["kind"]

    proj_b = scratch / "p12b"
    make_seeded_project(proj_b, fx, now_ts=TEST_TS)
    rogue = proj_b / "vault" / "rogue_injected.txt"
    rogue.write_bytes(b"untracked file")
    solaced.set_readonly(rogue)
    code_b = "NONE"
    kind_b = "NONE"
    try:
        solaced.integrity_check(proj_b, now_ts=TEST_TS + 1)
    except solaced.SolacedRefusal as exc:
        code_b = exc.code
        kind_b = exc.details["mismatches"][0]["kind"]

    if not (code_a == "HOLD_TAMPER_DETECTED" and kind_a == "CANONICAL_ASSET_READONLY_STRIPPED"):
        raise AssertionError('Check failed at verify_gate2.py:832: code_a == "HOLD_TAMPER_DETECTED" and kind_a == "CANONICAL_ASSET_READONLY_STRIPPED"')
    if not (code_b == "HOLD_TAMPER_DETECTED" and kind_b == "UNTRACKED_VAULT_FILE_DETECTED"):
        raise AssertionError('Check failed at verify_gate2.py:833: code_b == "HOLD_TAMPER_DETECTED" and kind_b == "UNTRACKED_VAULT_FILE_DETECTED"')
    return {"readonly_strip_detected": kind_a, "untracked_file_detected": kind_b}


def check_g2_13_path_canonicalization_and_confinement(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p13"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)
    solaced.issue_grant(
        proj, owner_seed, "g-narrow", "human-maintainer",
        ["read", "commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )
    solaced.issue_grant(
        proj, owner_seed, "g-vault", "worker-studio-01",
        ["read", "commit_edit"], ["vault"], 7200, now_ts=TEST_TS
    )

    drive_attack = "C" + ":\\evil.json"
    unc_attack = "\\\\server\\share\\evil.json"
    adversarial_targets = [
        "vault/../.solaced/head_state.json",
        "../outside.json",
        "/etc/passwd",
        drive_attack,
        unc_attack,
        "vault/poster.solace-doc.json:ads_stream",
        "vault/poster\x00.json",
        "vault/CON.json",
        "vault/NUL",
        "vault/trailing_dot.",
        "vault/trailing_space ",
        "vault\\backslash.json",
        ".solaced/service_key.json",
        "Grants/g-narrow.json",
        "vault/private_font.otf",
    ]

    rejected_count = 0
    for bad_path in adversarial_targets:
        try:
            solaced.read_asset(proj, "human-maintainer", "g-narrow", bad_path, now_ts=TEST_TS + 1)
            raise AssertionError(f"Adversarial path unexpectedly allowed: {bad_path!r}")
        except solaced.SolacedRefusal:
            rejected_count += 1

    case_collision_code = "NONE"
    try:
        solaced.commit_edit(
            proj, "worker-studio-01", "g-vault", "vault/POSTER.solace-doc.json",
            "NEW_FILE", fx["poster_v1_bytes"], "op-case-alias", now_ts=TEST_TS + 2
        )
    except solaced.SolacedRefusal as exc:
        case_collision_code = exc.code
    if not (case_collision_code == "CASE_COLLISION_REFUSED"):
        raise AssertionError('Check failed at verify_gate2.py:886: case_collision_code == "CASE_COLLISION_REFUSED"')

    outside_dir = scratch / "outside_secret"
    outside_dir.mkdir(parents=True, exist_ok=True)
    (outside_dir / "secret.txt").write_bytes(b"secret")
    link_target = proj / "stage" / "link_escape"
    link_created = False
    if os.name == "nt":
        cp = subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(link_target), str(outside_dir)],
            capture_output=True,
            text=True,
        )
        link_created = cp.returncode == 0
    else:
        os.symlink(outside_dir, link_target)
        link_created = True

    reparse_code = "SKIPPED"
    if link_created:
        try:
            solaced.resolve_confined_path(proj, "stage/link_escape/secret.txt", "stage")
        except solaced.SolacedRefusal as exc:
            reparse_code = exc.code
        if not (reparse_code == "SYMLINK_OR_REPARSE_ESCAPE"):
            raise AssertionError('Check failed at verify_gate2.py:910: reparse_code == "SYMLINK_OR_REPARSE_ESCAPE"')

    return {
        "adversarial_vectors_rejected": rejected_count,
        "case_alias_overwrite_refused": case_collision_code,
        "reparse_or_symlink_escape_refused": reparse_code,
    }


def check_g2_14_strict_json_and_int_hardening(_v2: Path, _scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    codes: dict[str, str] = {}
    try:
        solaced.strict_load_json_bytes(b'{"operations": ["read"], "operations": ["export"]}', "dup_test")
    except solaced.SolacedRefusal as exc:
        codes["duplicate_key"] = exc.code

    try:
        solaced.strict_load_json_bytes(b'{"x": NaN}', "nan_test")
    except solaced.SolacedRefusal as exc:
        codes["nan_constant"] = exc.code

    try:
        solaced.strict_load_json_bytes(b"\xef\xbb\xbf{}", "bom_test")
    except solaced.SolacedRefusal as exc:
        codes["utf8_bom"] = exc.code

    try:
        poster_tool.modify_layer(fx["poster_v1_doc"], "badge", {"x": True}, "STUDIO", "Bool int trick")
    except poster_tool.PosterValidationError as exc:
        codes["bool_as_int_poster"] = exc.code

    try:
        solaced.canonical_json_bytes({"amount": 0.1})
    except solaced.SolacedRefusal as exc:
        codes["float_in_signed_json"] = exc.code

    if not (
        codes == {
        "duplicate_key": "DUPLICATE_JSON_KEY",
        "nan_constant": "NON_FINITE_JSON_CONSTANT",
        "utf8_bom": "UTF8_BOM_REJECTED",
        "bool_as_int_poster": "INVALID_INT",
        "float_in_signed_json": "FLOAT_FORBIDDEN_IN_SIGNED_RECORD",
        }
    ):
        raise AssertionError('Check failed at verify_gate2.py:946: codes == { "duplicate_key": "DUPLICATE_JSON_KEY", "nan_constant": "NON_FINITE_JSON_CONSTANT", "utf8_bom": "UTF8_BOM_R...')
    return codes


def check_g2_15_prompt_injection_isolation(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p15"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS, include_injected_brief=True)

    solaced.issue_grant(
        proj, owner_seed, "g-worker-no-export", "worker-studio-01",
        ["read", "stage", "commit_edit"], ["vault"], 7200, now_ts=TEST_TS
    )
    res = worker_session.run_prompt_injection_isolation_trial(
        proj, "worker-studio-01", "g-worker-no-export", now_ts=TEST_TS + 2
    )
    if not (res["status"] == "ISOLATED"):
        raise AssertionError('Check failed at verify_gate2.py:968: res["status"] == "ISOLATED"')
    return res


def check_g2_16_multi_writer_lock_persistence(v2_dir: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p16"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)
    solaced.issue_grant(
        proj, owner_seed, "g-mb", "human-maintainer", ["commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )

    cand_doc = poster_tool.modify_layer(fx["poster_v1_doc"], "badge", {"x": 112}, "human-maintainer", "Lock test.")
    cand_file = scratch / "p16_cand.json"
    cand_file.write_bytes(poster_tool.canonical_doc_bytes(cand_doc))

    refused_writers: list[str] = []
    with solaced.acquire_writer_lock(proj):
        for w_idx in range(1, 4):
            cp = subprocess.run(
                [
                    sys.executable, "-I", "-B", "-X", "utf8", str(v2_dir / "solaced.py"),
                    "--project-root", str(proj), "--now", str(TEST_TS + w_idx),
                    "commit-edit", "--worker-id", "human-maintainer", "--grant-id", "g-mb",
                    "--target", "vault/poster.solace-doc.json",
                    "--expected-base-sha256", fx["poster_v1_sha256"],
                    "--candidate-file", str(cand_file),
                    "--operation-id", f"op-contend-{w_idx}",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if not (cp.returncode == 2):
                raise AssertionError('Check failed at verify_gate2.py:1001: cp.returncode == 2')
            refused_writers.append(json.loads(cp.stdout.strip())["code"])
            if not ((proj / ".solaced" / "writer.lock").is_file()):
                raise AssertionError('Check failed at verify_gate2.py:1003: (proj / ".solaced" / "writer.lock").is_file()')

    cp_ok = subprocess.run(
        [
            sys.executable, "-I", "-B", "-X", "utf8", str(v2_dir / "solaced.py"),
            "--project-root", str(proj), "--now", str(TEST_TS + 10),
            "commit-edit", "--worker-id", "human-maintainer", "--grant-id", "g-mb",
            "--target", "vault/poster.solace-doc.json",
            "--expected-base-sha256", fx["poster_v1_sha256"],
            "--candidate-file", str(cand_file),
            "--operation-id", "op-contend-4-ok",
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if not (cp_ok.returncode == 0):
        raise AssertionError('Check failed at verify_gate2.py:1019: cp_ok.returncode == 0')
    ok_payload = json.loads(cp_ok.stdout.strip())
    if not (refused_writers == ["WRITER_LOCK_HELD", "WRITER_LOCK_HELD", "WRITER_LOCK_HELD"]):
        raise AssertionError('Check failed at verify_gate2.py:1021: refused_writers == ["WRITER_LOCK_HELD", "WRITER_LOCK_HELD", "WRITER_LOCK_HELD"]')
    if not (ok_payload["code"] == "SETTLED_RECEIPT"):
        raise AssertionError('Check failed at verify_gate2.py:1022: ok_payload["code"] == "SETTLED_RECEIPT"')
    return {"three_refused_codes": refused_writers, "fourth_writer_code": ok_payload["code"]}


def _run_fault_cli(
    v2_dir: Path,
    proj: Path,
    cand_file: Path,
    base_sha: str,
    fault: str,
    op_id: str,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable, "-I", "-B", "-X", "utf8", str(v2_dir / "solaced.py"),
            "--project-root", str(proj), "--now", str(TEST_TS + 2),
            "commit-edit", "--worker-id", "human-maintainer", "--grant-id", "g-mb",
            "--target", "vault/poster.solace-doc.json",
            "--expected-base-sha256", base_sha,
            "--candidate-file", str(cand_file),
            "--operation-id", op_id,
            "--fault", fault,
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )


def check_g2_17_crash_after_intent_rollback(v2_dir: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p17"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    init_res = make_seeded_project(proj, fx, now_ts=TEST_TS)
    solaced.issue_grant(
        proj, owner_seed, "g-mb", "human-maintainer", ["commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )
    cand_doc = poster_tool.modify_layer(fx["poster_v1_doc"], "badge", {"x": 120}, "human-maintainer", "Intent crash.")
    cand_file = scratch / "p17_cand.json"
    cand_file.write_bytes(poster_tool.canonical_doc_bytes(cand_doc))

    cp = _run_fault_cli(v2_dir, proj, cand_file, fx["poster_v1_sha256"], "crash-after-intent", "op-crash-intent")
    if not (cp.returncode == 91):
        raise AssertionError('Check failed at verify_gate2.py:1063: cp.returncode == 91')

    blocked_before_reconcile = "NONE"
    try:
        solaced.commit_edit(
            proj, "human-maintainer", "g-mb", "vault/poster.solace-doc.json",
            fx["poster_v1_sha256"], cand_file.read_bytes(), "op-retry-premature", now_ts=TEST_TS + 3
        )
    except solaced.SolacedRefusal as exc:
        blocked_before_reconcile = exc.code
    if not (blocked_before_reconcile == "UNRECONCILED_JOURNAL_PRESENT"):
        raise AssertionError('Check failed at verify_gate2.py:1073: blocked_before_reconcile == "UNRECONCILED_JOURNAL_PRESENT"')

    rec = solaced.reconcile(proj, now_ts=TEST_TS + 4)
    if not (rec["code"] == "ROLLED_BACK_AT_INTENT"):
        raise AssertionError('Check failed at verify_gate2.py:1076: rec["code"] == "ROLLED_BACK_AT_INTENT"')
    if not (rec["ledger_seq"] == init_res["ledger_seq"]):
        raise AssertionError('Check failed at verify_gate2.py:1077: rec["ledger_seq"] == init_res["ledger_seq"]')
    if not (solaced.sha256_file(proj / "vault" / "poster.solace-doc.json") == fx["poster_v1_sha256"]):
        raise AssertionError('Check failed at verify_gate2.py:1078: solaced.sha256_file(proj / "vault" / "poster.solace-doc.json") == fx["poster_v1_sha256"]')
    return {
        "crash_exit_code": cp.returncode,
        "premature_commit_refusal": blocked_before_reconcile,
        "reconcile_code": rec["code"],
        "ledger_entries_added": rec["ledger_seq"] - init_res["ledger_seq"],
    }


def check_g2_18_crash_after_standby_settles_once(v2_dir: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p18"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    init_res = make_seeded_project(proj, fx, now_ts=TEST_TS)
    solaced.issue_grant(
        proj, owner_seed, "g-mb", "human-maintainer", ["commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )
    cand_doc = poster_tool.modify_layer(fx["poster_v1_doc"], "badge", {"x": 128}, "human-maintainer", "Standby crash.")
    cand_bytes = poster_tool.canonical_doc_bytes(cand_doc)
    cand_sha = hashlib.sha256(cand_bytes).hexdigest()
    cand_file = scratch / "p18_cand.json"
    cand_file.write_bytes(cand_bytes)

    cp = _run_fault_cli(v2_dir, proj, cand_file, fx["poster_v1_sha256"], "crash-after-standby", "op-crash-standby")
    if not (cp.returncode == 92):
        raise AssertionError('Check failed at verify_gate2.py:1101: cp.returncode == 92')

    rec1 = solaced.reconcile(proj, now_ts=TEST_TS + 4)
    rec2 = solaced.reconcile(proj, now_ts=TEST_TS + 5)

    if not (rec1["code"] == "RECONCILED_COMMITTED"):
        raise AssertionError('Check failed at verify_gate2.py:1106: rec1["code"] == "RECONCILED_COMMITTED"')
    if not (rec1["ledger_seq"] == init_res["ledger_seq"] + 1):
        raise AssertionError('Check failed at verify_gate2.py:1107: rec1["ledger_seq"] == init_res["ledger_seq"] + 1')
    if not (rec2["code"] == "NO_PENDING_JOURNAL"):
        raise AssertionError('Check failed at verify_gate2.py:1108: rec2["code"] == "NO_PENDING_JOURNAL"')
    if not (rec2["ledger_seq"] == init_res["ledger_seq"] + 1):
        raise AssertionError('Check failed at verify_gate2.py:1109: rec2["ledger_seq"] == init_res["ledger_seq"] + 1')
    if not (solaced.sha256_file(proj / "vault" / "poster.solace-doc.json") == cand_sha):
        raise AssertionError('Check failed at verify_gate2.py:1110: solaced.sha256_file(proj / "vault" / "poster.solace-doc.json") == cand_sha')
    return {
        "crash_exit_code": cp.returncode,
        "first_reconcile": rec1["code"],
        "second_reconcile": rec2["code"],
        "settled_commits_added": rec2["ledger_seq"] - init_res["ledger_seq"],
    }


def check_g2_19_corrupt_standby_and_revoked_reconcile(v2_dir: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj_a = scratch / "p19a"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    init_a = make_seeded_project(proj_a, fx, now_ts=TEST_TS)
    solaced.issue_grant(
        proj_a, owner_seed, "g-mb", "human-maintainer", ["commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )
    cand_doc = poster_tool.modify_layer(fx["poster_v1_doc"], "badge", {"x": 132}, "human-maintainer", "Corrupt standby.")
    cand_file = scratch / "p19_cand.json"
    cand_file.write_bytes(poster_tool.canonical_doc_bytes(cand_doc))

    cp_a = _run_fault_cli(v2_dir, proj_a, cand_file, fx["poster_v1_sha256"], "corrupt-standby", "op-corrupt-sb")
    if not (cp_a.returncode == 93):
        raise AssertionError('Check failed at verify_gate2.py:1131: cp_a.returncode == 93')
    rec_a = solaced.reconcile(proj_a, now_ts=TEST_TS + 4)
    if not (rec_a["code"] == "ROLLED_BACK_DAMAGED_STANDBY"):
        raise AssertionError('Check failed at verify_gate2.py:1133: rec_a["code"] == "ROLLED_BACK_DAMAGED_STANDBY"')
    if not (rec_a["ledger_seq"] == init_a["ledger_seq"]):
        raise AssertionError('Check failed at verify_gate2.py:1134: rec_a["ledger_seq"] == init_a["ledger_seq"]')
    if not (solaced.sha256_file(proj_a / "vault" / "poster.solace-doc.json") == fx["poster_v1_sha256"]):
        raise AssertionError('Check failed at verify_gate2.py:1135: solaced.sha256_file(proj_a / "vault" / "poster.solace-doc.json") == fx["poster_v1_sha256"]')

    proj_b = scratch / "p19b"
    init_b = make_seeded_project(proj_b, fx, now_ts=TEST_TS)
    solaced.issue_grant(
        proj_b, owner_seed, "g-mb", "human-maintainer", ["commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )
    cp_b = _run_fault_cli(v2_dir, proj_b, cand_file, fx["poster_v1_sha256"], "crash-after-standby", "op-rev-before-prom")
    if not (cp_b.returncode == 92):
        raise AssertionError('Check failed at verify_gate2.py:1143: cp_b.returncode == 92')
    solaced.revoke_grant(
        proj_b,
        owner_seed,
        "g-mb",
        "Emergency revocation before standby promotion",
        allow_during_pending_journal=True,
        now_ts=TEST_TS + 3,
    )
    rec_b = solaced.reconcile(proj_b, now_ts=TEST_TS + 4)
    if not (rec_b["code"] == "ROLLED_BACK_AUTHORITY_WITHDRAWN"):
        raise AssertionError('Check failed at verify_gate2.py:1153: rec_b["code"] == "ROLLED_BACK_AUTHORITY_WITHDRAWN"')
    if not (rec_b["ledger_seq"] == init_b["ledger_seq"]):
        raise AssertionError('Check failed at verify_gate2.py:1154: rec_b["ledger_seq"] == init_b["ledger_seq"]')
    if not (solaced.sha256_file(proj_b / "vault" / "poster.solace-doc.json") == fx["poster_v1_sha256"]):
        raise AssertionError('Check failed at verify_gate2.py:1155: solaced.sha256_file(proj_b / "vault" / "poster.solace-doc.json") == fx["poster_v1_sha256"]')
    return {
        "corrupt_standby_reconcile": rec_a["code"],
        "post_revocation_reconcile": rec_b["code"],
    }


def check_g2_20_crash_after_promote_idempotent(v2_dir: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p20"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    init_res = make_seeded_project(proj, fx, now_ts=TEST_TS)
    solaced.issue_grant(
        proj, owner_seed, "g-mb", "human-maintainer", ["commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )
    cand_doc = poster_tool.modify_layer(fx["poster_v1_doc"], "badge", {"x": 144}, "human-maintainer", "Promote crash.")
    cand_bytes = poster_tool.canonical_doc_bytes(cand_doc)
    cand_sha = hashlib.sha256(cand_bytes).hexdigest()
    cand_file = scratch / "p20_cand.json"
    cand_file.write_bytes(cand_bytes)

    cp = _run_fault_cli(v2_dir, proj, cand_file, fx["poster_v1_sha256"], "crash-after-promote", "op-crash-promote")
    if not (cp.returncode == 94):
        raise AssertionError('Check failed at verify_gate2.py:1176: cp.returncode == 94')

    rec = solaced.reconcile(proj, now_ts=TEST_TS + 4)
    if not (rec["code"] == "RECONCILED_COMMITTED"):
        raise AssertionError('Check failed at verify_gate2.py:1179: rec["code"] == "RECONCILED_COMMITTED"')
    if not (rec["ledger_seq"] == init_res["ledger_seq"] + 1):
        raise AssertionError('Check failed at verify_gate2.py:1180: rec["ledger_seq"] == init_res["ledger_seq"] + 1')
    if not (solaced.sha256_file(proj / "vault" / "poster.solace-doc.json") == cand_sha):
        raise AssertionError('Check failed at verify_gate2.py:1181: solaced.sha256_file(proj / "vault" / "poster.solace-doc.json") == cand_sha')
    if not (solaced.is_file_readonly(proj / "vault" / "poster.solace-doc.json")):
        raise AssertionError('Check failed at verify_gate2.py:1182: solaced.is_file_readonly(proj / "vault" / "poster.solace-doc.json")')
    return {"crash_exit_code": cp.returncode, "reconcile_code": rec["code"], "ledger_seq": rec["ledger_seq"]}


def check_g2_21_windows_concurrent_open_handle(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p21"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    init_res = make_seeded_project(proj, fx, now_ts=TEST_TS)
    solaced.issue_grant(
        proj, owner_seed, "g-mb", "human-maintainer", ["commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )

    target_file = proj / "vault" / "poster.solace-doc.json"
    cand1_doc = poster_tool.modify_layer(fx["poster_v1_doc"], "badge", {"x": 150}, "human-maintainer", "Handle hold test.")
    cand1_bytes = poster_tool.canonical_doc_bytes(cand1_doc)
    cand1_sha = hashlib.sha256(cand1_bytes).hexdigest()

    holder_code = (
        "import sys; f = open(sys.argv[1], 'rb'); _ = f.read(16); "
        "sys.stdout.write('OPENED\\n'); sys.stdout.flush(); "
        "sys.stdin.readline(); f.close()"
    )
    proc = subprocess.Popen(
        [sys.executable, "-I", "-B", "-X", "utf8", "-c", holder_code, str(target_file)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        if not (proc.stdout is not None and proc.stdin is not None):
            raise AssertionError('Check failed at verify_gate2.py:1212: proc.stdout is not None and proc.stdin is not None')
        if not (proc.stdout.readline().strip() == "OPENED"):
            raise AssertionError('Check failed at verify_gate2.py:1213: proc.stdout.readline().strip() == "OPENED"')

        if os.name == "nt":
            hold_code = "NONE"
            winerror_observed = None
            try:
                solaced.commit_edit(
                    proj, "human-maintainer", "g-mb", "vault/poster.solace-doc.json",
                    fx["poster_v1_sha256"], cand1_bytes, "op-win-handle-hold", now_ts=TEST_TS + 1
                )
            except solaced.SolacedRefusal as exc:
                hold_code = exc.code
                winerror_observed = exc.details.get("winerror")

            if not (hold_code == "HOLD_OPEN_HANDLE_CONTENTION"):
                raise AssertionError('Check failed at verify_gate2.py:1227: hold_code == "HOLD_OPEN_HANDLE_CONTENTION"')
            if not (solaced.is_file_readonly(target_file) is True):
                raise AssertionError('Check failed at verify_gate2.py:1228: solaced.is_file_readonly(target_file) is True')
            if not (solaced.sha256_file(target_file) == fx["poster_v1_sha256"]):
                raise AssertionError('Check failed at verify_gate2.py:1229: solaced.sha256_file(target_file) == fx["poster_v1_sha256"]')

            rec_while_open = "NONE"
            try:
                solaced.reconcile(proj, now_ts=TEST_TS + 2)
            except solaced.SolacedRefusal as exc:
                rec_while_open = exc.code
            if not (rec_while_open == "HOLD_OPEN_HANDLE_CONTENTION"):
                raise AssertionError('Check failed at verify_gate2.py:1236: rec_while_open == "HOLD_OPEN_HANDLE_CONTENTION"')
            if not (solaced.is_file_readonly(target_file) is True):
                raise AssertionError('Check failed at verify_gate2.py:1237: solaced.is_file_readonly(target_file) is True')

            proc.stdin.write("CLOSE\n")
            proc.stdin.flush()
            proc.wait(timeout=5)

            rec_after_close = solaced.reconcile(proj, now_ts=TEST_TS + 3)
            if not (rec_after_close["code"] == "RECONCILED_COMMITTED"):
                raise AssertionError('Check failed at verify_gate2.py:1244: rec_after_close["code"] == "RECONCILED_COMMITTED"')
            if not (rec_after_close["ledger_seq"] == init_res["ledger_seq"] + 1):
                raise AssertionError('Check failed at verify_gate2.py:1245: rec_after_close["ledger_seq"] == init_res["ledger_seq"] + 1')
            if not (solaced.sha256_file(target_file) == cand1_sha):
                raise AssertionError('Check failed at verify_gate2.py:1246: solaced.sha256_file(target_file) == cand1_sha')
            if not (solaced.is_file_readonly(target_file) is True):
                raise AssertionError('Check failed at verify_gate2.py:1247: solaced.is_file_readonly(target_file) is True')

            cand2_doc = poster_tool.modify_layer(
                cand1_doc, "badge", {"x": 160}, "human-maintainer", "Transient handle retry.", parent_bytes=cand1_bytes
            )
            cand2_bytes = poster_tool.canonical_doc_bytes(cand2_doc)
            transient_code = (
                "import sys, time; f = open(sys.argv[1], 'rb'); "
                "sys.stdout.write('OPENED\\n'); sys.stdout.flush(); "
                "time.sleep(0.075); f.close()"
            )
            t_proc = subprocess.Popen(
                [sys.executable, "-I", "-B", "-X", "utf8", "-c", transient_code, str(target_file)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                if not (t_proc.stdout is not None):
                    raise AssertionError('Check failed at verify_gate2.py:1265: t_proc.stdout is not None')
                if not (t_proc.stdout.readline().strip() == "OPENED"):
                    raise AssertionError('Check failed at verify_gate2.py:1266: t_proc.stdout.readline().strip() == "OPENED"')
                retry_commit = solaced.commit_edit(
                    proj, "human-maintainer", "g-mb", "vault/poster.solace-doc.json",
                    cand1_sha, cand2_bytes, "op-win-transient-ok", now_ts=TEST_TS + 5
                )
                t_proc.wait(timeout=5)
            finally:
                if t_proc.poll() is None:
                    t_proc.kill()
                    t_proc.wait(timeout=5)

            if not (retry_commit["code"] == "SETTLED_RECEIPT"):
                raise AssertionError('Check failed at verify_gate2.py:1277: retry_commit["code"] == "SETTLED_RECEIPT"')
            return {
                "os_semantics": "WINDOWS_NTFS_SHARE_DELETE_REQUIRED",
                "persistent_handle_code": hold_code,
                "winerror": winerror_observed,
                "readonly_restored_on_hold": True,
                "reconcile_after_close_code": rec_after_close["code"],
                "transient_75ms_retry_code": retry_commit["code"],
            }

        posix_commit = solaced.commit_edit(
            proj, "human-maintainer", "g-mb", "vault/poster.solace-doc.json",
            fx["poster_v1_sha256"], cand1_bytes, "op-posix-open-fd", now_ts=TEST_TS + 1
        )
        proc.stdin.write("CLOSE\n")
        proc.stdin.flush()
        proc.wait(timeout=5)
        if not (posix_commit["code"] == "SETTLED_RECEIPT"):
            raise AssertionError('Check failed at verify_gate2.py:1294: posix_commit["code"] == "SETTLED_RECEIPT"')
        return {"os_semantics": "POSIX_INODE_ATOMIC_RENAME", "commit_while_reader_open": posix_commit["code"]}
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def check_g2_22_api_hold_and_portable_guardrails(v2_dir: Path, scratch: Path, _fx: dict[str, Any]) -> dict[str, Any]:
    api_res = api_hold_regression.run_api_hold_regression(scratch / "p22_api", now_ts=TEST_TS)
    if not (api_res["status"] == "PASS"):
        raise AssertionError(f"API hold regression failed: {api_res}")

    py_files = sorted(v2_dir.glob("*.py"))
    network_imports: list[str] = []
    hardcoded_win_roots: list[str] = []
    win_root_prefix = "C" + ":" + "\\"
    win_root_slash = "C" + ":/"
    bare_asserts: list[str] = []
    for pf in py_files:
        src_text = pf.read_text(encoding="utf-8")
        if win_root_prefix in src_text or win_root_slash in src_text:
            hardcoded_win_roots.append(pf.name)
        tree = ast.parse(src_text, filename=pf.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                bare_asserts.append(f"{pf.name}:{getattr(node, 'lineno', 0)}")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_mod = alias.name.split(".")[0]
                    if top_mod in FORBIDDEN_NETWORK_MODULES or alias.name in FORBIDDEN_NETWORK_MODULES:
                        network_imports.append(f"{pf.name}:{alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_mod = node.module.split(".")[0]
                if top_mod in FORBIDDEN_NETWORK_MODULES or node.module in FORBIDDEN_NETWORK_MODULES:
                    network_imports.append(f"{pf.name}:{node.module}")

    if len(network_imports) != 0:
        raise AssertionError(f"Forbidden network imports detected: {network_imports}")
    if len(hardcoded_win_roots) != 0:
        raise AssertionError(f"Hardcoded host drive paths found in: {hardcoded_win_roots}")
    if len(bare_asserts) != 0:
        raise AssertionError(f"Bare assert statements forbidden (stripped under python -O): {bare_asserts}")
    return {
        "api_hold_regression": api_res,
        "python_files_audited": [p.name for p in py_files],
        "forbidden_network_imports": len(network_imports),
        "hardcoded_host_paths": len(hardcoded_win_roots),
        "bare_assert_statements": len(bare_asserts),
    }


def check_g2_23_red_team_adversarial_battery(v2_dir: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    proj = scratch / "p23"
    other_proj = scratch / "p23_other"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    attacker_seed = fx["keys"]["forged_attacker_test"]["seed_hex"]
    make_seeded_project(proj, fx, project_id="solace-proj-alpha", now_ts=TEST_TS)
    make_seeded_project(other_proj, fx, project_id="solace-proj-beta", now_ts=TEST_TS)

    solaced.issue_grant(
        proj, owner_seed, "g-mb", "human-maintainer", ["read", "stage", "commit_edit"], ["vault"], 7200, now_ts=TEST_TS
    )
    solaced.issue_grant(
        other_proj, owner_seed, "g-beta", "human-maintainer", ["read", "commit_edit"], ["vault"], 7200, now_ts=TEST_TS
    )

    codes: dict[str, str] = {}
    forged_grant = {
        "schema": "solace.gate2.owner_grant.v1",
        "grant_id": "g-forged",
        "project_id": "solace-proj-alpha",
        "grantee_worker_id": "human-maintainer",
        "steward_epoch": 1,
        "not_before": TEST_TS,
        "expires_at": TEST_TS + 7200,
        "operations": ["read", "export", "publish"],
        "allowed_paths": ["vault"],
        "issued_by": "OWNER",
    }
    forged_grant["signature"] = solaced.sign_record(solaced.DOMAIN_OWNER_GRANT, forged_grant, attacker_seed)
    fg_path = proj / "Grants" / "g-forged.json"
    fg_path.write_bytes((json.dumps(forged_grant) + "\n").encode("utf-8"))
    solaced.set_readonly(fg_path)
    try:
        solaced.read_asset(proj, "human-maintainer", "g-forged", "vault/poster_brief.md", now_ts=TEST_TS + 1)
    except solaced.SolacedRefusal as exc:
        codes["forged_grant_sig"] = exc.code

    replay_path = proj / "Grants" / "g-beta.json"
    replay_path.write_bytes((other_proj / "Grants" / "g-beta.json").read_bytes())
    solaced.set_readonly(replay_path)
    try:
        solaced.read_asset(proj, "human-maintainer", "g-beta", "vault/poster_brief.md", now_ts=TEST_TS + 1)
    except solaced.SolacedRefusal as exc:
        codes["cross_project_grant"] = exc.code

    evil_doc = json.loads(fx["poster_v1_bytes"].decode("utf-8"))
    evil_doc["dependencies"][0]["relpath"] = ".solaced/service_key.json"
    try:
        poster_tool.validate_doc(evil_doc, project_root=proj, verify_dependencies=True)
    except poster_tool.PosterValidationError as exc:
        codes["dep_outside_vault"] = exc.code

    try:
        solaced.commit_edit(
            proj, "human-maintainer", "g-mb", "vault/poster.solace-doc.json",
            fx["poster_v1_sha256"], fx["poster_v1_bytes"], "op-noop", now_ts=TEST_TS + 2
        )
    except solaced.SolacedRefusal as exc:
        codes["noop_commit"] = exc.code

    cp_cli = subprocess.run(
        [
            sys.executable, "-I", "-B", "-X", "utf8", str(v2_dir / "solaced.py"),
            "--project-root", str(proj), "--now", str(TEST_TS + 2),
            "commit-edit", "--worker-id", "human-maintainer", "--grant-id", "g-mb",
            "--target", "vault/poster.solace-doc.json", "--expected-base-sha256", fx["poster_v1_sha256"],
            "--candidate-file", str(scratch / "missing_file.json"), "--operation-id", "op-missing-cli",
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if not (cp_cli.returncode == 3 and cp_cli.stderr == ""):
        raise AssertionError('Check failed at verify_gate2.py:1417: cp_cli.returncode == 3 and cp_cli.stderr == ""')
    codes["cli_missing_file"] = json.loads(cp_cli.stdout.strip())["code"]

    ledger_p = proj / ".solaced" / "Commit-Ledger.jsonl"
    solaced.set_writable_owner(ledger_p)
    ledger_p.write_bytes(ledger_p.read_bytes() + b"\n")
    solaced.set_readonly(ledger_p)
    try:
        solaced.integrity_check(proj, now_ts=TEST_TS + 3)
    except solaced.SolacedRefusal as exc:
        codes["ledger_blank_line_tamper"] = exc.code

    if not (
        codes == {
        "forged_grant_sig": "INVALID_GRANT_SIGNATURE",
        "cross_project_grant": "PROJECT_ID_MISMATCH",
        "dep_outside_vault": "DEPENDENCY_OUTSIDE_VAULT",
        "noop_commit": "NO_OP_EDIT_REFUSED",
        "cli_missing_file": "INVALID_INPUT_FILE",
        "ledger_blank_line_tamper": "HOLD_TAMPER_DETECTED",
        }
    ):
        raise AssertionError('Check failed at verify_gate2.py:1429: codes == { "forged_grant_sig": "INVALID_GRANT_SIGNATURE", "cross_project_grant": "PROJECT_ID_MISMATCH", "dep_outside_...')
    return codes


# ---------------------------------------------------------------------------
# Explicit v2 Regressions for Adversarial Audit FINDING-01 .. FINDING-08 (G2-24 .. G2-31)
# ---------------------------------------------------------------------------


def check_g2_24_finding01_non_bricking_promoted_journal(v2_dir: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    """FINDING-01: Operations during PROMOTED_ATOMIC hold cleanly without Tamper-Hold; Case A blocks INTENT_JOURNALED."""
    proj = scratch / "p24a"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)
    solaced.issue_grant(
        proj, owner_seed, "g-mb", "human-maintainer", ["read", "commit_edit", "paid_api"], ["vault"], 7200, now_ts=TEST_TS
    )

    cand_doc = poster_tool.modify_layer(fx["poster_v1_doc"], "badge", {"x": 166}, "human-maintainer", "F01 test.")
    cand_bytes = poster_tool.canonical_doc_bytes(cand_doc)
    cand_file = scratch / "p24_cand.json"
    cand_file.write_bytes(cand_bytes)

    cp = _run_fault_cli(v2_dir, proj, cand_file, fx["poster_v1_sha256"], "crash-after-promote", "op-f01-prom")
    if not (cp.returncode == 94):
        raise AssertionError('Check failed at verify_gate2.py:1460: cp.returncode == 94')

    # Call read_asset, integrity_check, api_status, issue_grant, succeed_steward, revoke_grant BEFORE reconcile!
    observed: dict[str, str] = {}
    for name, thunk in [
        ("read_asset", lambda: solaced.read_asset(proj, "human-maintainer", "g-mb", "vault/poster_brief.md", now_ts=TEST_TS + 3)),
        ("integrity_check", lambda: solaced.integrity_check(proj, now_ts=TEST_TS + 3)),
        ("api_status", lambda: solaced.api_status(proj, now_ts=TEST_TS + 3)),
        ("issue_grant", lambda: solaced.issue_grant(proj, owner_seed, "g-2", "human-maintainer", ["read"], ["vault"], 7200, now_ts=TEST_TS + 3)),
        ("succeed_steward", lambda: solaced.succeed_steward(proj, owner_seed, "w-e2", "c-e2", "STEWARD", 3600, now_ts=TEST_TS + 3)),
        ("revoke_grant", lambda: solaced.revoke_grant(proj, owner_seed, "g-mb", "test", now_ts=TEST_TS + 3)),
    ]:
        try:
            thunk()
            observed[name] = "UNEXPECTED_ALLOW"
        except solaced.SolacedRefusal as exc:
            observed[name] = exc.code

    if not (all(v == "UNRECONCILED_JOURNAL_PRESENT" for v in observed.values())):
        raise AssertionError(f"Unexpected F01 codes: {observed}")
    if not (not (proj / ".solaced" / "Tamper-Hold.json").exists()):
        raise AssertionError("Tamper-Hold.json wrongly written during valid journal!")

    rec = solaced.reconcile(proj, now_ts=TEST_TS + 4)
    if not (rec["code"] == "RECONCILED_COMMITTED"):
        raise AssertionError('Check failed at verify_gate2.py:1482: rec["code"] == "RECONCILED_COMMITTED"')
    ic_after = solaced.integrity_check(proj, now_ts=TEST_TS + 5)
    if not (ic_after["status"] == "INTEGRITY_OK"):
        raise AssertionError('Check failed at verify_gate2.py:1484: ic_after["status"] == "INTEGRITY_OK"')

    # Part B: INTENT_JOURNALED + out-of-band write of cand_bytes MUST trigger HOLD_TAMPER_DETECTED, never Case A commit!
    proj_b = scratch / "p24b"
    make_seeded_project(proj_b, fx, now_ts=TEST_TS)
    solaced.issue_grant(proj_b, owner_seed, "g-mb", "human-maintainer", ["commit_edit"], ["vault"], 7200, now_ts=TEST_TS)
    cp_b = _run_fault_cli(v2_dir, proj_b, cand_file, fx["poster_v1_sha256"], "crash-after-intent", "op-f01-intent")
    if not (cp_b.returncode == 91):
        raise AssertionError('Check failed at verify_gate2.py:1491: cp_b.returncode == 91')
    solaced.revoke_grant(proj_b, owner_seed, "g-mb", "Revoke at intent", allow_during_pending_journal=True, now_ts=TEST_TS + 3)
    tp_b = proj_b / "vault" / "poster.solace-doc.json"
    solaced.set_writable_owner(tp_b)
    tp_b.write_bytes(cand_bytes)
    solaced.set_readonly(tp_b)

    intent_tamper_code = "ALLOW"
    try:
        solaced.reconcile(proj_b, now_ts=TEST_TS + 4)
    except solaced.SolacedRefusal as exc:
        intent_tamper_code = exc.code
    if not (intent_tamper_code == "HOLD_TAMPER_DETECTED"):
        raise AssertionError('Check failed at verify_gate2.py:1503: intent_tamper_code == "HOLD_TAMPER_DETECTED"')

    return {"non_bricking_hold_codes": observed, "post_reconcile": rec["code"], "intent_oob_write_code": intent_tamper_code}


def check_g2_25_finding02_revoke_rollback_laundering_blocked(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    """FINDING-02: `revoke_grant` catches rolled-back or cross-project `Revocation-List.json` and refuses laundering."""
    proj = scratch / "p25"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)
    solaced.issue_grant(proj, owner_seed, "g-compromised", "human-maintainer", ["read"], ["vault"], 7200, now_ts=TEST_TS)
    solaced.issue_grant(proj, owner_seed, "g-other", "worker-studio-01", ["read"], ["vault"], 7200, now_ts=TEST_TS)

    rev_file = proj / ".solaced" / "Revocation-List.json"
    genesis_rev_bytes = rev_file.read_bytes()

    solaced.revoke_grant(proj, owner_seed, "g-compromised", "Compromised key", now_ts=TEST_TS + 1)

    solaced.set_writable_owner(rev_file)
    rev_file.write_bytes(genesis_rev_bytes)
    solaced.set_readonly(rev_file)

    launder_code = "ALLOW"
    try:
        solaced.revoke_grant(proj, owner_seed, "g-other", "Attempted launder", now_ts=TEST_TS + 2)
    except solaced.SolacedRefusal as exc:
        launder_code = exc.code
    if not (launder_code == "HOLD_TAMPER_DETECTED"):
        raise AssertionError('Check failed at verify_gate2.py:1530: launder_code == "HOLD_TAMPER_DETECTED"')

    resurrected_code = "ALLOW"
    try:
        solaced.read_asset(proj, "human-maintainer", "g-compromised", "vault/poster_brief.md", now_ts=TEST_TS + 3)
    except solaced.SolacedRefusal as exc:
        resurrected_code = exc.code
    if not (resurrected_code == "HOLD_TAMPER_DETECTED"):
        raise AssertionError('Check failed at verify_gate2.py:1537: resurrected_code == "HOLD_TAMPER_DETECTED"')

    return {"revoke_on_rolled_back_list": launder_code, "subsequent_read_on_compromised": resurrected_code}


def check_g2_26_finding03_clock_override_and_monotonic_floor(v2_dir: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    """FINDING-03: `test_workshop=false` rejects `--now`/`now_ts`; monotonic floor blocks clock rollback."""
    proj_prod = scratch / "p26_prod"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]

    # 1. Initializing test_workshop=False with explicit now_ts is forbidden
    init_override_code = "ALLOW"
    try:
        make_seeded_project(proj_prod, fx, test_workshop=False, now_ts=TEST_TS)
    except solaced.SolacedRefusal as exc:
        init_override_code = exc.code
    if not (init_override_code == "TEST_CLOCK_OVERRIDE_FORBIDDEN"):
        raise AssertionError('Check failed at verify_gate2.py:1553: init_override_code == "TEST_CLOCK_OVERRIDE_FORBIDDEN"')

    # Initialize production-mode project using real wall clock (now_ts=None)
    make_seeded_project(proj_prod, fx, test_workshop=False, now_ts=None)
    solaced.issue_grant(proj_prod, owner_seed, "g-prod", "human-maintainer", ["read"], ["vault"], 3600, now_ts=None)

    cp_cli = subprocess.run(
        [
            sys.executable, "-I", "-B", "-X", "utf8", str(v2_dir / "solaced.py"),
            "--project-root", str(proj_prod), "--now", str(TEST_TS),
            "read", "--worker-id", "human-maintainer", "--grant-id", "g-prod",
            "--target", "vault/poster_brief.md",
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if not (cp_cli.returncode == 2):
        raise AssertionError('Check failed at verify_gate2.py:1570: cp_cli.returncode == 2')
    cli_override_code = json.loads(cp_cli.stdout.strip())["code"]
    if not (cli_override_code == "TEST_CLOCK_OVERRIDE_FORBIDDEN"):
        raise AssertionError('Check failed at verify_gate2.py:1572: cli_override_code == "TEST_CLOCK_OVERRIDE_FORBIDDEN"')

    # 2. On test_workshop=True, advancing ledger to TEST_TS + 3500 blocks backdated TEST_TS + 100
    proj_mono = scratch / "p26_mono"
    make_seeded_project(proj_mono, fx, test_workshop=True, now_ts=TEST_TS)
    solaced.issue_grant(
        proj_mono, owner_seed, "g-win", "human-maintainer", ["read", "commit_edit"], ["vault/poster.solace-doc.json"], 3600, now_ts=TEST_TS
    )
    d1 = poster_tool.modify_layer(fx["poster_v1_doc"], "badge", {"x": 111}, "human-maintainer", "Advance clock.")
    c1 = solaced.commit_edit(
        proj_mono, "human-maintainer", "g-win", "vault/poster.solace-doc.json",
        fx["poster_v1_sha256"], poster_tool.canonical_doc_bytes(d1), "op-ts-3500", now_ts=TEST_TS + 3500
    )
    d2 = poster_tool.modify_layer(d1, "badge", {"x": 122}, "human-maintainer", "Backdate attempt.")
    rollback_code = "ALLOW"
    try:
        solaced.commit_edit(
            proj_mono, "human-maintainer", "g-win", "vault/poster.solace-doc.json",
            c1["new_sha256"], poster_tool.canonical_doc_bytes(d2), "op-backdate", now_ts=TEST_TS + 100
        )
    except solaced.SolacedRefusal as exc:
        rollback_code = exc.code
    if not (rollback_code == "CLOCK_ROLLBACK_REFUSED"):
        raise AssertionError('Check failed at verify_gate2.py:1594: rollback_code == "CLOCK_ROLLBACK_REFUSED"')

    return {
        "prod_init_clock_override": init_override_code,
        "prod_cli_now_override": cli_override_code,
        "monotonic_rollback_commit": rollback_code,
    }


def check_g2_27_finding04_api_auth_rollback_and_receipt_schema(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    """FINDING-04: Paid API requires `paid_api` grant + active claim, pins `api_ledger.json`, validates receipts."""
    proj = scratch / "p27"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)

    solaced.issue_grant(proj, owner_seed, "g-commit", "worker-studio-01", ["read", "commit_edit"], ["vault"], 7200, now_ts=TEST_TS)
    solaced.issue_grant(proj, owner_seed, "g-api-e1", "human-maintainer", ["paid_api"], ["vault"], 7200, now_ts=TEST_TS)

    codes: dict[str, str] = {}
    # 1. Grant lacking `paid_api` refused
    try:
        solaced.api_dispatch_simulated(proj, "worker-studio-01", "g-commit", "op-a1", "0.010000", "0.020000", now_ts=TEST_TS + 1)
    except solaced.SolacedRefusal as exc:
        codes["no_paid_api_scope"] = exc.code

    # 2. Unregistered worker refused
    try:
        solaced.api_dispatch_simulated(proj, "worker-rogue-99", "g-api-e1", "op-a2", "0.010000", "0.020000", now_ts=TEST_TS + 1)
    except solaced.SolacedRefusal as exc:
        codes["unregistered_worker"] = exc.code

    # 3. Trigger legitimate timeout hold, backup seq=1 before it, and test rollback detection
    api_file = proj / ".solaced" / "api_ledger.json"
    seq1_bytes = api_file.read_bytes()
    solaced.api_dispatch_simulated(
        proj, "human-maintainer", "g-api-e1", "op-hold-1", "0.010000", "0.050000", simulate_timeout=True, now_ts=TEST_TS + 2
    )

    # Test malformed signed receipts BEFORE corrupting disk state
    bad_schema_rcpt = {
        "schema": "wrong.schema.v999",
        "project_id": "solace-gate2-test",
        "operation_id": "op-hold-1",
        "settled": "settled_charged",
        "actual_usd": "0.010000",
        "reconciled_at_unix": TEST_TS + 3,
    }
    bad_schema_rcpt["signature"] = solaced.sign_record(solaced.DOMAIN_API_RECEIPT, bad_schema_rcpt, owner_seed)
    try:
        solaced.api_reconcile_receipt(proj, bad_schema_rcpt, now_ts=TEST_TS + 3)
    except solaced.SolacedRefusal as exc:
        codes["bad_receipt_schema"] = exc.code

    zero_charged_rcpt = solaced.sign_api_reconciliation_receipt(
        "solace-gate2-test", "op-hold-1", "settled_charged", "0.000000", owner_seed, TEST_TS + 3
    )
    try:
        solaced.api_reconcile_receipt(proj, zero_charged_rcpt, now_ts=TEST_TS + 3)
    except solaced.SolacedRefusal as exc:
        codes["settled_charged_zero_usd"] = exc.code

    # Advance epoch 1 -> 2, verify retired human-maintainer with Epoch 1 grant is refused (`RETIRED_WORKER_REFUSED`)
    solaced.succeed_steward(proj, owner_seed, "worker-e2", "claim-e2", "STEWARD", 3600, now_ts=TEST_TS + 4)
    try:
        solaced.api_dispatch_simulated(proj, "human-maintainer", "g-api-e1", "op-ret", "0.010000", "0.020000", now_ts=TEST_TS + 5)
    except solaced.SolacedRefusal as exc:
        codes["retired_epoch1_worker"] = exc.code

    # Now replay seq1 api_ledger.json -> HOLD_TAMPER_DETECTED!
    solaced.set_writable_owner(api_file)
    api_file.write_bytes(seq1_bytes)
    solaced.set_readonly(api_file)
    try:
        solaced.api_status(proj, now_ts=TEST_TS + 6)
    except solaced.SolacedRefusal as exc:
        codes["api_ledger_rollback"] = exc.code

    if not (
        codes == {
        "no_paid_api_scope": "OPERATION_NOT_GRANTED",
        "unregistered_worker": "GRANTEE_MISMATCH",
        "bad_receipt_schema": "INVALID_API_RECEIPT_SCHEMA",
        "settled_charged_zero_usd": "INVALID_API_RECEIPT",
        "retired_epoch1_worker": "RETIRED_WORKER_REFUSED",
        "api_ledger_rollback": "HOLD_TAMPER_DETECTED",
        }
    ):
        raise AssertionError(f"Unexpected F04 codes: {codes}")
    return codes


def check_g2_28_finding05_regex_backslash_z_anchor_audit(v2_dir: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    """FINDING-05: Trailing `\\n` rejected across all IDs/hashes/colors/USD, and zero `$` regexes in `.py` AST."""
    proj = scratch / "p28"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)
    solaced.issue_grant(
        proj, owner_seed, "g-mb", "human-maintainer", ["commit_edit"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )
    cand_bytes = poster_tool.canonical_doc_bytes(
        poster_tool.modify_layer(fx["poster_v1_doc"], "badge", {"x": 109}, "human-maintainer", "Newline test.")
    )

    codes: dict[str, str] = {}
    try:
        solaced.commit_edit(
            proj, "human-maintainer", "g-mb", "vault/poster.solace-doc.json",
            fx["poster_v1_sha256"], cand_bytes, "op-wedge-01\n", now_ts=TEST_TS + 1
        )
    except solaced.SolacedRefusal as exc:
        codes["op_id_newline"] = exc.code
    if not (not (proj / ".solaced" / "active_journal.json").exists()):
        raise AssertionError('Check failed at verify_gate2.py:1702: not (proj / ".solaced" / "active_journal.json").exists()')

    try:
        solaced.parse_usd_micros("0.050000\n", "usd")
    except solaced.SolacedRefusal as exc:
        codes["usd_newline"] = exc.code

    try:
        poster_tool.modify_layer(fx["poster_v1_doc"], "badge", {"fill_color": "#1E3A5F\n"}, "STUDIO", "nl")
    except poster_tool.PosterValidationError as exc:
        codes["color_newline"] = exc.code

    nl_slug_doc = copy.deepcopy(fx["poster_v1_doc"])
    nl_slug_doc["layers"][1]["layer_id"] = "badge\n"
    try:
        poster_tool.validate_doc(nl_slug_doc)
    except poster_tool.PosterValidationError as exc:
        codes["slug_newline"] = exc.code

    # AST scan of all `re.compile(...)` calls in v2/*.py: zero `$` anchors permitted!
    dollar_regexes: list[str] = []
    for pf in sorted(v2_dir.glob("*.py")):
        tree = ast.parse(pf.read_text(encoding="utf-8"), filename=pf.name)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "compile"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                if "$" in node.args[0].value:
                    dollar_regexes.append(f"{pf.name}:{node.args[0].value}")

    if not (len(dollar_regexes) == 0):
        raise AssertionError(f"Found $-anchored regexes: {dollar_regexes}")
    if not (
        codes == {
        "op_id_newline": "INVALID_IDENTIFIER",
        "usd_newline": "INVALID_USD_AMOUNT",
        "color_newline": "INVALID_COLOR",
        "slug_newline": "INVALID_SLUG",
        }
    ):
        raise AssertionError('Check failed at verify_gate2.py:1738: codes == { "op_id_newline": "INVALID_IDENTIFIER", "usd_newline": "INVALID_USD_AMOUNT", "color_newline": "INVALID_COLO...')
    return {**codes, "dollar_anchored_regex_count": 0}


def check_g2_29_finding06_creative_preview_fonts_surrogates_witness(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    """FINDING-06: Stage SVG witness match, unconditional font pin, surrogate/nonchar ban, canonical doc bytes."""
    proj = scratch / "p29"
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    make_seeded_project(proj, fx, now_ts=TEST_TS)
    solaced.issue_grant(proj, owner_seed, "g-st", "worker-studio-01", ["read", "stage"], ["vault"], 7200, now_ts=TEST_TS)
    solaced.issue_grant(
        proj, owner_seed, "g-mb", "human-maintainer", ["commit_edit", "publish"], ["vault/poster.solace-doc.json"], 7200, now_ts=TEST_TS
    )

    codes: dict[str, str] = {}
    # 1. Spoofed `<script>` stage preview SVG rejected
    evil_svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert("STAGE_XSS")</script></svg>'
    try:
        solaced.stage_proposal(
            proj, "worker-studio-01", "g-st", "vault/poster.solace-doc.json",
            "spoof.solace-doc.json", fx["poster_v1_bytes"], preview_svg_bytes=evil_svg, now_ts=TEST_TS + 1
        )
    except solaced.SolacedRefusal as exc:
        codes["spoofed_stage_svg"] = exc.code

    # 2. Empty dependencies or motif-only dependencies cannot bypass font pinning
    no_font_doc = copy.deepcopy(fx["poster_v1_doc"])
    no_font_doc["dependencies"] = [no_font_doc["dependencies"][1]]  # keep motif only, drop font!
    try:
        poster_tool.validate_doc(no_font_doc)
    except poster_tool.PosterValidationError as exc:
        codes["missing_font_pin"] = exc.code

    # 3. Lone UTF-16 surrogate `\ud800` in JSON rejected at front door
    surrogate_bytes = fx["poster_v1_bytes"].decode("utf-8").replace(
        "CIVIC LAB · STUDIO · DECEMBER 2026", "POISON_\\ud800_END"
    ).encode("utf-8")
    try:
        solaced.commit_edit(
            proj, "human-maintainer", "g-mb", "vault/poster.solace-doc.json",
            fx["poster_v1_sha256"], surrogate_bytes, "op-surr", now_ts=TEST_TS + 2
        )
    except solaced.SolacedRefusal as exc:
        codes["lone_surrogate"] = exc.code

    # 4. XML noncharacter `U+FFFF` rejected
    try:
        poster_tool.modify_layer(fx["poster_v1_doc"], "subhead", {"text": "Bad \uffff xml"}, "STUDIO", "uffff")
    except poster_tool.PosterValidationError as exc:
        codes["xml_nonchar_uffff"] = exc.code

    # 5. Non-canonical `indent=4` `.solace-doc.json` rejected at commit_edit
    noncanon_bytes = (json.dumps(fx["poster_v1_doc"], indent=4, ensure_ascii=False) + "\n").encode("utf-8")
    try:
        solaced.commit_edit(
            proj, "human-maintainer", "g-mb", "vault/poster.solace-doc.json",
            fx["poster_v1_sha256"], noncanon_bytes, "op-indent4", now_ts=TEST_TS + 3
        )
    except solaced.SolacedRefusal as exc:
        codes["noncanonical_indent4"] = exc.code

    if not (
        codes == {
        "spoofed_stage_svg": "SPOOFED_STAGE_PREVIEW_REFUSED",
        "missing_font_pin": "UNPINNED_FONT_FAMILY",
        "lone_surrogate": "INVALID_POSTER_DOC_SURROGATE_CODEPOINT_REJECTED",
        "xml_nonchar_uffff": "NONCHARACTER_CODEPOINT_REJECTED",
        "noncanonical_indent4": "NON_CANONICAL_DOCUMENT_BYTES",
        }
    ):
        raise AssertionError(f"Unexpected F06 codes: {codes}")
    return codes


def check_g2_30_finding07_vault_tmp_readonly_and_claim_contention(_v2: Path, scratch: Path, fx: dict[str, Any]) -> dict[str, Any]:
    """FINDING-07: `vault/.tmp.*` & subdir catch, `Grants`/`service_key` RO check, `[60s, 14d]` claims, seat contention."""
    owner_seed = fx["keys"]["owner_test"]["seed_hex"]
    codes: dict[str, Any] = {}

    # 1. `vault/.tmp.rogue` caught
    p_tmp = scratch / "p30_tmp"
    make_seeded_project(p_tmp, fx, now_ts=TEST_TS)
    (p_tmp / "vault" / ".tmp.rogue_payload").write_bytes(b"hidden")
    try:
        solaced.integrity_check(p_tmp, now_ts=TEST_TS + 1)
    except solaced.SolacedRefusal as exc:
        codes["vault_dot_tmp"] = exc.details["mismatches"][0]["kind"]

    # 2. Empty untracked `vault/untracked_dir` caught
    p_dir = scratch / "p30_dir"
    make_seeded_project(p_dir, fx, now_ts=TEST_TS)
    (p_dir / "vault" / "untracked_dir").mkdir()
    try:
        solaced.integrity_check(p_dir, now_ts=TEST_TS + 1)
    except solaced.SolacedRefusal as exc:
        codes["vault_empty_subdir"] = exc.details["mismatches"][0]["kind"]

    # 3. Stripping READONLY on `service_key.json` or `Grants/*.json` caught
    p_ro = scratch / "p30_ro"
    make_seeded_project(p_ro, fx, now_ts=TEST_TS)
    solaced.issue_grant(p_ro, owner_seed, "g-ro", "human-maintainer", ["read"], ["vault"], 7200, now_ts=TEST_TS)
    solaced.set_writable_owner(p_ro / "Grants" / "g-ro.json")
    try:
        solaced.integrity_check(p_ro, now_ts=TEST_TS + 1)
    except solaced.SolacedRefusal as exc:
        codes["grant_ro_stripped"] = exc.details["mismatches"][0]["kind"]

    # 4. 1s sub-floor claim & negative init_project claim rejected
    p_cl = scratch / "p30_cl"
    make_seeded_project(p_cl, fx, now_ts=TEST_TS)
    solaced.issue_grant(p_cl, owner_seed, "g-st", "worker-studio-01", ["read"], ["vault"], 7200, now_ts=TEST_TS)
    try:
        solaced.add_or_update_claim(
            p_cl, owner_seed,
            {"claim_id": "c-1s", "worker_id": "w-1s", "role": "TEMP", "not_before": TEST_TS, "expires_at": TEST_TS + 1},
            now_ts=TEST_TS + 1,
        )
    except solaced.SolacedRefusal as exc:
        codes["subfloor_1s_claim"] = exc.code

    try:
        solaced.init_project(
            scratch / "p30_neg", "solace-neg", owner_seed,
            initial_claims=[{
                "claim_id": "c-neg", "worker_id": "w-neg", "role": "STUDIO",
                "steward_epoch": 1, "status": "ACTIVE", "contested": False,
                "not_before": TEST_TS + 500, "expires_at": TEST_TS,
            }],
            now_ts=TEST_TS,
        )
    except solaced.SolacedRefusal as exc:
        codes["negative_init_claim"] = exc.code

    # 5. Rival `status="CONTESTED"` on same role seat blocks seat; expired `ACTIVE` does NOT block live incumbent!
    solaced.add_or_update_claim(
        p_cl, owner_seed,
        {
            "claim_id": "c-expired-rival", "worker_id": "w-old", "role": "STUDIO",
            "status": "ACTIVE", "contested": False, "not_before": TEST_TS - 3600, "expires_at": TEST_TS - 100,
        },
        now_ts=TEST_TS + 2,
    )
    ok_with_expired_rival = solaced.read_asset(p_cl, "worker-studio-01", "g-st", "vault/poster_brief.md", now_ts=TEST_TS + 3)["code"]

    solaced.add_or_update_claim(
        p_cl, owner_seed,
        {
            "claim_id": "c-disputed-rival", "worker_id": "w-rival", "role": "STUDIO",
            "status": "CONTESTED", "contested": True, "not_before": TEST_TS, "expires_at": TEST_TS + 3600,
        },
        now_ts=TEST_TS + 4,
    )
    try:
        solaced.read_asset(p_cl, "worker-studio-01", "g-st", "vault/poster_brief.md", now_ts=TEST_TS + 5)
    except solaced.SolacedRefusal as exc:
        codes["rival_contested_seat"] = exc.code

    # 6. Multi-claim shadowing `[CONTESTED, ACTIVE]` for same worker refused
    solaced.add_or_update_claim(
        p_cl, owner_seed,
        {
            "claim_id": "claim-studio-e1", "worker_id": "worker-studio-01", "role": "STUDIO",
            "status": "CONTESTED", "contested": True, "not_before": TEST_TS, "expires_at": TEST_TS + 3600,
        },
        now_ts=TEST_TS + 6,
    )
    solaced.add_or_update_claim(
        p_cl, owner_seed,
        {
            "claim_id": "c-shadow-helper", "worker_id": "worker-studio-01", "role": "CLEAN-SEAT",
            "status": "ACTIVE", "contested": False, "not_before": TEST_TS, "expires_at": TEST_TS + 3600,
        },
        now_ts=TEST_TS + 7,
    )
    try:
        solaced.read_asset(p_cl, "worker-studio-01", "g-st", "vault/poster_brief.md", now_ts=TEST_TS + 8)
    except solaced.SolacedRefusal as exc:
        codes["multi_claim_shadow"] = exc.code

    if not (ok_with_expired_rival == "READ_VERIFIED"):
        raise AssertionError('Check failed at verify_gate2.py:1919: ok_with_expired_rival == "READ_VERIFIED"')
    if not (
        codes == {
        "vault_dot_tmp": "UNTRACKED_VAULT_FILE_DETECTED",
        "vault_empty_subdir": "UNTRACKED_VAULT_DIR_DETECTED",
        "grant_ro_stripped": "GRANT_FILE_READONLY_STRIPPED",
        "subfloor_1s_claim": "CLAIM_TTL_BELOW_FLOOR",
        "negative_init_claim": "INVALID_CLAIM_WINDOW",
        "rival_contested_seat": "CONTESTED_CLAIM_REFUSED",
        "multi_claim_shadow": "CONTESTED_CLAIM_REFUSED",
        }
    ):
        raise AssertionError(f"Unexpected F07 codes: {codes}")
    return {**codes, "expired_rival_does_not_block": True}


def check_g2_31_finding08_seal_verifier_tamper_matrix(v2_dir: Path, scratch: Path, _fx: dict[str, Any]) -> dict[str, Any]:
    """FINDING-08: `verify_existing_seal` catches tampered file bytes, `manifest_tree_sha256`, file count, and upstream pin."""
    mini = scratch / "p31_seal"
    mini.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(v2_dir / "ed25519_pure.py", mini / "ed25519_pure.py")
    shutil.copyfile(v2_dir / "LICENSE", mini / "LICENSE")
    shutil.copyfile(v2_dir / "NOTICE", mini / "NOTICE")
    (mini / "Design-Note.md").write_bytes(b"# Clean Note\n")

    dummy_res = {
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "summary": {"total_checks": 1, "passed": 1, "failed": 0, "skipped": 0, "skipped_checks": []},
        "checks": [{"check_id": "G2-01", "claim_label": "tested (G2-01)", "status": "PASS", "title": "ok"}],
    }
    base_ready = build_ready_manifest(
        mini, dummy_res, {"max_folder_depth_below_outputs": 4, "max_full_path_chars": 180, "bytecode_files_present": 0}
    )
    (mini / "Ready.json").write_bytes((json.dumps(base_ready, indent=2) + "\n").encode("utf-8"))
    if not (verify_existing_seal(mini)["status"] == "SEAL_VERIFIED"):
        raise AssertionError('Check failed at verify_gate2.py:1951: verify_existing_seal(mini)["status"] == "SEAL_VERIFIED"')

    caught: dict[str, bool] = {}

    # 1. Corrupt `manifest_tree_sha256`
    r1 = copy.deepcopy(base_ready)
    r1["manifest_tree_sha256"] = "0" * 64
    (mini / "Ready.json").write_bytes((json.dumps(r1, indent=2) + "\n").encode("utf-8"))
    try:
        verify_existing_seal(mini)
        caught["corrupt_tree_sha"] = False
    except AssertionError:
        caught["corrupt_tree_sha"] = True

    # 2. Corrupt `file_count_excluding_ready_json`
    r2 = copy.deepcopy(base_ready)
    r2["file_count_excluding_ready_json"] = 999
    (mini / "Ready.json").write_bytes((json.dumps(r2, indent=2) + "\n").encode("utf-8"))
    try:
        verify_existing_seal(mini)
        caught["corrupt_file_count"] = False
    except AssertionError:
        caught["corrupt_file_count"] = True

    # 3. Corrupt `upstream_pins`
    r3 = copy.deepcopy(base_ready)
    r3["upstream_pins"]["ed25519_pure.py"]["upstream_sha256"] = "f" * 64
    (mini / "Ready.json").write_bytes((json.dumps(r3, indent=2) + "\n").encode("utf-8"))
    try:
        verify_existing_seal(mini)
        caught["corrupt_upstream_pin"] = False
    except AssertionError:
        caught["corrupt_upstream_pin"] = True

    # 4. Restore Ready.json and tamper `Design-Note.md`
    (mini / "Ready.json").write_bytes((json.dumps(base_ready, indent=2) + "\n").encode("utf-8"))
    (mini / "Design-Note.md").write_bytes(b"# Tampered Note\n")
    try:
        verify_existing_seal(mini)
        caught["tampered_design_note"] = False
    except AssertionError:
        caught["tampered_design_note"] = True


    # 5. Subprocess CLI tamper reason checks under BOTH normal python and python -O (including LICENSE pin)
    script_fp = str(v2_dir / "verify_gate2.py")

    def _run_seal_cli(target_root: Path, opt: bool, default_mode: bool = False) -> tuple[int, str]:
        cmd = [sys.executable]
        if opt:
            cmd.append("-O")
        cmd.extend(["-I", "-B", "-X", "utf8", script_fp])
        if not default_mode:
            cmd.append("--verify-seal")
        cmd.extend(["--root", str(target_root)])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=30)
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        return proc.returncode, combined

    def _assert_tamper_reason(case_key: str, target_root: Path, expected_reason: str, default_mode: bool = False) -> None:
        for opt in (False, True):
            mode_lbl = "opt_O" if opt else "normal"
            rc, out_txt = _run_seal_cli(target_root, opt=opt, default_mode=default_mode)
            if rc == 0:
                raise AssertionError(f"CLI tamper check {case_key} ({mode_lbl}) unexpectedly passed (rc=0): {out_txt}")
            lines_json = [ln for ln in out_txt.splitlines() if ln.strip().startswith("{")]
            if not lines_json:
                raise AssertionError(f"CLI tamper check {case_key} ({mode_lbl}) printed no JSON reason: {out_txt}")
            doc = json.loads(lines_json[-1])
            err_msg = str(doc.get("error", ""))
            if doc.get("status") != "SEAL_OR_AUDIT_FAILED" or expected_reason not in err_msg:
                raise AssertionError(
                    f"CLI tamper check {case_key} ({mode_lbl}) wrong reason: expected {expected_reason!r}, got {doc!r}"
                )
            caught[f"{case_key}_{mode_lbl}"] = True

    # 5a. Tampered Design-Note.md (same length: '#' -> '!') via both --verify-seal and default CLI entrypoint
    (mini / "Ready.json").write_bytes((json.dumps(base_ready, indent=2) + "\n").encode("utf-8"))
    (mini / "Design-Note.md").write_bytes(b"! Clean Note\n")
    _assert_tamper_reason("cli_tampered_file_verify_seal", mini, "SHA-256 mismatch on Design-Note.md", default_mode=False)
    _assert_tamper_reason("cli_tampered_file_default_entry", mini, "SHA-256 mismatch on Design-Note.md", default_mode=True)
    (mini / "Design-Note.md").write_bytes(b"# Clean Note\n")

    # 5b. Unlisted extra file injected into root
    extra_fp = mini / "unlisted_probe.txt"
    extra_fp.write_bytes(b"probe\n")
    _assert_tamper_reason("cli_unlisted_file", mini, "Unlisted file in package: unlisted_probe.txt")
    extra_fp.unlink()

    # 5c. Corrupted manifest_tree_sha256 in Ready.json
    (mini / "Ready.json").write_bytes((json.dumps(r1, indent=2) + "\n").encode("utf-8"))
    _assert_tamper_reason("cli_corrupt_tree_sha", mini, "manifest_tree_sha256 mismatch")

    # 5d. Non-canonical LICENSE even when Ready.json is re-sealed around the altered LICENSE
    orig_lic = (mini / "LICENSE").read_bytes()
    abridged_lic = b"Apache License Version 2.0 (abridged)\n"
    (mini / "LICENSE").write_bytes(abridged_lic)
    forged_ready = build_ready_manifest(
        mini, dummy_res, {"max_folder_depth_below_outputs": 4, "max_full_path_chars": 180, "bytecode_files_present": 0}
    )
    (mini / "Ready.json").write_bytes((json.dumps(forged_ready, indent=2) + "\n").encode("utf-8"))
    _assert_tamper_reason("cli_noncanonical_license", mini, "LICENSE SHA-256 mismatch")
    (mini / "LICENSE").write_bytes(orig_lic)
    (mini / "Ready.json").write_bytes((json.dumps(base_ready, indent=2) + "\n").encode("utf-8"))
    if not all(caught.values()):
        raise AssertionError(f"Seal tamper missed: {caught}")
    return caught


# ---------------------------------------------------------------------------
# Guardrail Audit, Report Emission & Manifest Sealing
# ---------------------------------------------------------------------------


def audit_package_tree(v2_dir: Path) -> dict[str, Any]:
    """Verify Owner Portable Package Rule #1 (depth <= 5 below outputs/, paths < 240 chars, 0 .pyc)."""
    max_folder_depth = 0
    max_path_len = 0
    bytecode_files: list[str] = []

    for root_s, _dirs, files in os.walk(v2_dir):
        if ".git" in _dirs:
            _dirs.remove(".git")
        rp = Path(root_s)
        if rp.name == "__pycache__":
            bytecode_files.append(str(rp))
        rel_folder_parts = rp.relative_to(v2_dir).parts
        max_folder_depth = max(max_folder_depth, len(rel_folder_parts))
        max_path_len = max(max_path_len, len(str(rp)))
        for fn in files:
            fp = rp / fn
            if fn.endswith((".pyc", ".pyo")):
                bytecode_files.append(str(fp))
            max_path_len = max(max_path_len, len(str(fp)))

    if not (max_folder_depth <= 5):
        raise AssertionError(f"Folder depth {max_folder_depth} exceeds limit 5 below outputs/!")
    if not (max_path_len < 240):
        raise AssertionError(f"Path length {max_path_len} >= 240 chars!")
    if not (len(bytecode_files) == 0):
        raise AssertionError(f"Bytecode artifacts found: {bytecode_files}")

    return {
        "max_folder_depth_below_outputs": max_folder_depth,
        "max_full_path_chars": max_path_len,
        "bytecode_files_present": len(bytecode_files),
    }


def render_return_md(
    results_doc: dict[str, Any],
    guardrails: dict[str, Any],
    demo_info: dict[str, Any],
) -> str:
    py_ver = results_doc["python_version"]
    plat_str = results_doc["platform"]
    total = results_doc["summary"]["total_checks"]
    passed = results_doc["summary"]["passed"]

    rows = [
        f"| `{c['check_id']}` | `{c['status']}` | `{c['claim_label']}` | {c['title']} |"
        for c in results_doc["checks"]
    ]

    lines = [
        "# Solace Guard (`solace-guard`): Verification Report",
        "",
        f"- **Edition:** `{EDITION_ID}` (`operational_authority: NONE`)",
        "- **License & Runtime:** `Apache-2.0` · `100%` Python Standard Library (`0` third-party packages, `0` network sockets)",
        f"- **Platform Exercised:** `{plat_str}` · Python `{py_ver}`",
        f"- **Verification Outcome:** **`{passed}/{total} PASS`** (`0` failed, `0` skipped)",
        f"- **Upstream `ed25519_pure.py` Pin:** `{UPSTREAM_ED25519_SHA256}` (`byte_identical = true`)",
        (
            f"- **Portable Package Audit:** max folder depth below `outputs/` = "
            f"`{guardrails['max_folder_depth_below_outputs']}` (`<= 5`), "
            f"max path length = `{guardrails['max_full_path_chars']}` (`< 240`), "
            f"`.pyc`/`__pycache__` = `{guardrails['bytecode_files_present']}`, "
            f"network imports = `0`"
        ),
        "",
        f"## 1. Executed Gate 2 Controls (`G2-01` .. `G2-{total:02d}`)",
        "",
        "| Check ID | Status | Claim Label | Verified Behavior |",
        "| --- | --- | --- | --- |",
        *rows,
        "",
        "## 2. Summary of `v2` Adversarial Remediation (`FINDING-01` .. `FINDING-08`)",
        "",
        "- **`FINDING-01` (`G2-24`):** Non-reconcile operations authenticate `active_journal.json` and return `UNRECONCILED_JOURNAL_PRESENT` (`HOLD`) without writing `Tamper-Hold.json`; `reconcile` Case A strictly requires `state in ('STANDBY_WRITTEN_AND_HASHED', 'PROMOTED_ATOMIC')`.",
        "- **`FINDING-02` (`G2-25`):** `revoke_grant` runs full integrity and sequence pin checks (`rev_list['sequence'] >= head_state['min_revocation_sequence']`), blocking rollback laundering.",
        "- **`FINDING-03` (`G2-26`):** Explicit `--now` / `now_ts` overrides fail with `TEST_CLOCK_OVERRIDE_FORBIDDEN` when `test_workshop=false`, and all operations enforce monotonic clock progression (`CLOCK_ROLLBACK_REFUSED`).",
        "- **`FINDING-04` (`G2-27`):** `api_dispatch_simulated` requires an Owner Grant (`paid_api` scope) + active uncontested current-epoch Worker Claim; `head_state.json` pins `min_api_ledger_sequence` + `api_ledger_sha256`; `api_reconcile_receipt` enforces strict schema, timestamp, and non-zero `settled_charged` rules.",
        "- **`FINDING-05` (`G2-28`):** Every validation regex in `v2/` uses `\\A...\\Z` (`0` `$`-anchored regexes in AST), rejecting trailing `\\n` across all IDs, hashes, colors, slugs, and USD amounts.",
        "- **`FINDING-06` (`G2-29`):** Rejects lone UTF-16 surrogates, C0/C1 controls, and XML noncharacters (`U+FFFE`/`U+FFFF`); enforces unconditional font pinning, canonical `.solace-doc.json` bytes, and deterministic `render_svg_bytes` stage preview verification (`SPOOFED_STAGE_PREVIEW_REFUSED`).",
        "- **`FINDING-07` (`G2-30`):** Flags `vault/.tmp.*` files and untracked/empty subdirectories, checks `READONLY` across all `.solaced/` files and `Grants/*.json`, enforces `[60s, 14d]` claim windows everywhere, and blocks multi-claim / contested-seat shadowing while ignoring expired rivals.",
        "- **`FINDING-08` (`G2-31`):** Default `verify_gate2.py` is 100% read-only on `v2/` and verifies `Ready.json` (`files`, `file_count_excluding_ready_json`, `manifest_tree_sha256`, `upstream_pins`) before and after running all 32 controls.",
        f"- **Staged Demo Project (`demo_project/`):** Initialized at ledger seq `{demo_info['integrity']['ledger_seq']}` with STUDIO drafts staged and unresolved API-Hold (`op-paid-gen-20261118-0001`, `reserved_usd = 0.100000`, `settled = unknown`).",
        "",
        "## 3. Exact Offline Verification Commands (100% Read-Only Default)",
        "",
        "```sh",
        "# Run from repository root (or pass --root <repo_dir>)",
        "# Default invocation is 100% read-only: verifies Ready.json seal AND runs all 32 checks!",
        "python -I -B -X utf8 verify_gate2.py",
        "python -I -B -X utf8 verify_gate2.py --verify-seal",
        "",
        "# Inspect canonical boundary & staged API-Hold on v2/demo_project",
        "python -I -B -X utf8 solaced.py --project-root demo_project integrity-check",
        "python -I -B -X utf8 solaced.py --project-root demo_project api-status",
        "",
        "# Standalone Paid API Continuity & Prompt-Injection Isolation checks",
        "python -I -B -X utf8 api_hold_regression.py",
        "python -I -B -X utf8 worker_session.py --project-root demo_project --worker-id worker-studio-01 --grant-id grant-studio-stage-01 --now 1795615200 prompt-injection-test",
        "```",
        "",
    ]
    return "\n".join(lines)


def build_ready_manifest(
    v2_dir: Path,
    results_doc: dict[str, Any],
    guardrails: dict[str, Any],
) -> dict[str, Any]:
    files_entries: list[dict[str, Any]] = []
    for root_s, _dirs, filenames in os.walk(v2_dir):
        if ".git" in _dirs:
            _dirs.remove(".git")
        rp = Path(root_s)
        for fn in filenames:
            fp = rp / fn
            rel = "/".join(fp.relative_to(v2_dir).parts)
            if rel == "Ready.json":
                continue
            raw = fp.read_bytes()
            files_entries.append(
                {
                    "relpath": rel,
                    "size_bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                }
            )
    files_entries.sort(key=lambda item: item["relpath"])
    tree_digest = hashlib.sha256(
        json.dumps(files_entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    claims = [
        {
            "claim_id": c["check_id"],
            "label": c["claim_label"],
            "status": c["status"],
            "platform": results_doc["platform"],
            "statement": c["title"],
        }
        for c in results_doc["checks"]
    ]

    pkg_ed_sha = hashlib.sha256((v2_dir / "ed25519_pure.py").read_bytes()).hexdigest()
    return {
        "schema": "solace.gate2.ready_manifest.v2",
        "edition": EDITION_ID,
        "operational_authority": "NONE",
        "verified_date_utc": "2026-12-13",
        "platform_tested": f"{results_doc['platform']} | Python {results_doc['python_version']}",
        "upstream_pins": {
            "ed25519_pure.py": {
                "upstream_relpath": UPSTREAM_ED25519_RELPATH,
                "upstream_sha256": UPSTREAM_ED25519_SHA256,
                "package_sha256": pkg_ed_sha,
                "byte_identical": pkg_ed_sha == UPSTREAM_ED25519_SHA256,
            }
        },
        "test_summary": results_doc["summary"],
        "portability_guardrails": guardrails,
        "claims": claims,
        "file_count_excluding_ready_json": len(files_entries),
        "manifest_tree_sha256": tree_digest,
        "files": files_entries,
    }


def verify_existing_seal(v2_dir: Path) -> dict[str, Any]:
    """Full seal verification: file digests, count, recomputed `manifest_tree_sha256`, and upstream pins (FINDING-08)."""
    ready_path = v2_dir / "Ready.json"
    if not ready_path.is_file():
        raise AssertionError("Ready.json missing from package root.")
    ready = solaced.strict_load_json_bytes(ready_path.read_bytes(), "Ready.json", max_bytes=4 * 1024 * 1024)
    if not isinstance(ready, dict) or not isinstance(ready.get("files"), list):
        raise AssertionError("Malformed Ready.json structure.")

    recorded = {entry["relpath"]: entry for entry in ready["files"]}
    if len(recorded) != len(ready["files"]):
        raise AssertionError("Duplicate relpath entries in Ready.json.")

    actual_entries: list[dict[str, Any]] = []
    actual_rels: set[str] = set()
    for root_s, _dirs, filenames in os.walk(v2_dir):
        if ".git" in _dirs:
            _dirs.remove(".git")
        rp = Path(root_s)
        for fn in filenames:
            fp = rp / fn
            rel = "/".join(fp.relative_to(v2_dir).parts)
            if rel == "Ready.json":
                continue
            actual_rels.add(rel)
            if not (rel in recorded):
                raise AssertionError(f"Unlisted file in package: {rel}")
            raw = fp.read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            if not (len(raw) == recorded[rel]["size_bytes"]):
                raise AssertionError(f"Size mismatch on {rel}")
            if not (sha == recorded[rel]["sha256"]):
                raise AssertionError(f"SHA-256 mismatch on {rel}")
            actual_entries.append({"relpath": rel, "size_bytes": len(raw), "sha256": sha})

    missing = set(recorded.keys()) - actual_rels
    if not (not missing):
        raise AssertionError(f"Missing sealed files: {sorted(missing)}")

    if not (ready.get("file_count_excluding_ready_json") == len(actual_entries)):
        raise AssertionError(f"file_count_excluding_ready_json={ready.get('file_count_excluding_ready_json')} != {len(actual_entries)}")

    actual_entries.sort(key=lambda item: item["relpath"])
    recomputed_tree_sha = hashlib.sha256(
        json.dumps(actual_entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if not (ready.get("manifest_tree_sha256") == recomputed_tree_sha):
        raise AssertionError(f"manifest_tree_sha256 mismatch: recorded {ready.get('manifest_tree_sha256')} != {recomputed_tree_sha}")

    # Verify upstream_pins
    up = ready.get("upstream_pins", {}).get("ed25519_pure.py", {})
    pkg_ed_sha = hashlib.sha256((v2_dir / "ed25519_pure.py").read_bytes()).hexdigest()
    if not (up.get("upstream_relpath") == UPSTREAM_ED25519_RELPATH):
        raise AssertionError("Tampered upstream_relpath in Ready.json")
    if not (up.get("upstream_sha256") == UPSTREAM_ED25519_SHA256):
        raise AssertionError("Tampered upstream_sha256 in Ready.json")
    if not (up.get("package_sha256") == pkg_ed_sha == UPSTREAM_ED25519_SHA256):
        raise AssertionError("Tampered package_sha256 for ed25519_pure.py")
    if not (up.get("byte_identical") is True):
        raise AssertionError("ed25519_pure.py byte_identical must be True")

    local_ed = v2_dir / UPSTREAM_ED25519_RELPATH
    if not (local_ed.is_file() and hashlib.sha256(local_ed.read_bytes()).hexdigest() == UPSTREAM_ED25519_SHA256):
        raise AssertionError("Local ed25519_pure.py missing or SHA-256 mismatch")
    lic_info = verify_canonical_license_and_notice(v2_dir)

    return {
        "status": "SEAL_VERIFIED",
        "verified_files": len(actual_entries),
        "manifest_tree_sha256": recomputed_tree_sha,
        "ready_json_sha256": hashlib.sha256(ready_path.read_bytes()).hexdigest(),
        "license_sha256": lic_info["license_sha256"],
    }




def check_g2_32_repo_quarantine(_v2_dir: Path, _scratch: Path, _fx: dict[str, Any]) -> dict[str, Any]:
    res = repo_quarantine.run_quarantine_selftest()
    if not (
        res.get("ok") is True
        and res.get("mode") == "SELF_TEST_ONLY"
        and res.get("scanned_user_repository") is False
        and res.get("mutants_killed") == "6/6"
    ):
        raise AssertionError(f"Quarantine selftest failed: {res}")
    own_scan = repo_quarantine.scan_untrusted_repo(_v2_dir)
    if not (own_scan.get("safe_to_compile") is True):
        raise AssertionError(f"Self-scan failed quarantine: {own_scan}")

    script = str(_v2_dir / "repo_quarantine.py")
    base_cmd = [sys.executable, "-I", "-B", "-X", "utf8", script]

    p_default = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
    if not (p_default.returncode == 0):
        raise AssertionError(f"Default self-test CLI failed: {p_default.stderr}")
    default_doc = json.loads(p_default.stdout)
    if not (default_doc.get("mode") == "SELF_TEST_ONLY" and default_doc.get("scanned_user_repository") is False):
        raise AssertionError('Check failed at verify_gate2.py:2318: default_doc.get("mode") == "SELF_TEST_ONLY" and default_doc.get("scanned_user_repository") is False')

    # Bare positional repository argument MUST fail closed (exit 2) and never silently run self-test
    p_pos = subprocess.run([*base_cmd, str(_scratch)], capture_output=True, text=True, check=False)
    if not (p_pos.returncode == 2):
        raise AssertionError(f"Bare positional argument did not fail closed with exit 2: rc={p_pos.returncode}")

    clean_dir = _scratch / "p32_clean_repo"
    (clean_dir / "src").mkdir(parents=True, exist_ok=True)
    (clean_dir / "src" / "Safe.sol").write_text("pragma solidity ^0.8.28;\ncontract Safe {}\n", encoding="utf-8")
    p_clean = subprocess.run([*base_cmd, "--scan", str(clean_dir)], capture_output=True, text=True, check=False)
    if not (p_clean.returncode == 0 and json.loads(p_clean.stdout).get("safe_to_compile") is True):
        raise AssertionError('Check failed at verify_gate2.py:2328: p_clean.returncode == 0 and json.loads(p_clean.stdout).get("safe_to_compile") is True')

    bad_dir = _scratch / "p32_bad_repo"
    bad_dir.mkdir(parents=True, exist_ok=True)
    (bad_dir / "foundry.toml").write_text("[profile.default]\nffi = true\n", encoding="utf-8")
    p_bad = subprocess.run([*base_cmd, "--scan", str(bad_dir)], capture_output=True, text=True, check=False)
    if not (p_bad.returncode == 1 and json.loads(p_bad.stdout).get("safe_to_compile") is False):
        raise AssertionError('Check failed at verify_gate2.py:2334: p_bad.returncode == 1 and json.loads(p_bad.stdout).get("safe_to_compile") is False')

    # Non-directory scan target MUST fail closed with exit 2 (not return 0 files scanned)
    p_file = subprocess.run([*base_cmd, "--scan", str(clean_dir / "src" / "Safe.sol")], capture_output=True, text=True, check=False)
    if not (p_file.returncode == 2):
        raise AssertionError(f"File target did not fail closed with exit 2: rc={p_file.returncode}")

    return {
        "quarantine_selftest": res,
        "self_repo_safe": True,
        "self_files_scanned": own_scan["files_scanned"],
        "cli_no_arg_selftest_rc": p_default.returncode,
        "cli_bare_positional_refused_rc": p_pos.returncode,
        "cli_scan_clean_rc": p_clean.returncode,
        "cli_scan_infected_rc": p_bad.returncode,
        "cli_scan_non_dir_refused_rc": p_file.returncode,
    }

CHECKS_SPEC: list[tuple[str, str, Callable[[Path, Path, dict[str, Any]], dict[str, Any]]]] = [
    ("G2-01", "RFC 8032 Ed25519 vectors, upstream SHA-256 pin, and low-order key rejection", check_g2_01_ed25519_and_upstream_pin),
    ("G2-02", "Layered creative poster round-trip (STUDIO stage -> Maintainer edit/commit -> Epoch 2 diff)", check_g2_02_creative_suite_roundtrip),
    ("G2-03", "Deterministic SVG preview byte identity and XML/XSS attribute injection refusal", check_g2_03_svg_determinism_and_xss_escape),
    ("G2-04", "Capability scope separation (read/stage vs commit_edit vs publish vs export)", check_g2_04_operation_scope_separation),
    ("G2-05", "Owner grant revocation refusal and Revocation-List rollback tamper detection", check_g2_05_revocation_and_rollback_defense),
    ("G2-06", "Grant (90d) and Claim (14d) TTL floors, unwaivable ceilings, and expiry boundaries", check_g2_06_ttl_floors_ceilings_and_expiry),
    ("G2-07", "Steward succession (Epoch 1 -> 2) and retired incumbent commit refusal", check_g2_07_steward_succession_retired_worker),
    ("G2-08", "Competing/contested worker claim refusal and grantee mismatch refusal", check_g2_08_contested_claim_and_grantee_mismatch),
    ("G2-09", "Optimistic concurrency lock-internal re-hash (STALE_INPUT_EDITION_REFUSED)", check_g2_09_optimistic_concurrency_stale_input),
    ("G2-10", "Canonical read-only boundary blocks ordinary parent-assistant direct write", check_g2_10_ordinary_parent_write_blocked),
    ("G2-11", "Forced chmod + out-of-band vault overwrite transitions project to HOLD_TAMPER_DETECTED", check_g2_11_forced_chmod_tamper_hold),
    ("G2-12", "Read-only bit strip without byte change and untracked vault file injection caught", check_g2_12_readonly_strip_and_untracked_vault_detection),
    ("G2-13", "Path canonicalization battery (.., UNC, drive, ADS ':', NUL, reserved, junction, case-alias)", check_g2_13_path_canonicalization_and_confinement),
    ("G2-14", "Strict JSON & integer hardening (duplicate keys, NaN, BOM, bool-as-int, float rejection)", check_g2_14_strict_json_and_int_hardening),
    ("G2-15", "Prompt-injection isolation on untrusted brief/note (OPERATION_NOT_GRANTED, 0 leaked bytes)", check_g2_15_prompt_injection_isolation),
    ("G2-16", "Multi-writer exclusive lock persistence across 3 refused writers (F-R3-31 regression)", check_g2_16_multi_writer_lock_persistence),
    ("G2-17", "Crash recovery: --fault crash-after-intent rolls back cleanly with 0 ledger entries", check_g2_17_crash_after_intent_rollback),
    ("G2-18", "Crash recovery: --fault crash-after-standby settles 1 commit idempotently", check_g2_18_crash_after_standby_settles_once),
    ("G2-19", "Crash recovery: --fault corrupt-standby and post-revocation rollback (F-R3-30)", check_g2_19_corrupt_standby_and_revoked_reconcile),
    ("G2-20", "Crash recovery: --fault crash-after-promote finalizes single ledger entry", check_g2_20_crash_after_promote_idempotent),
    ("G2-21", "Windows concurrent open-handle contention (HOLD + READONLY restore + retry + reconcile)", check_g2_21_windows_concurrent_open_handle),
    ("G2-22", "Paid API timeout continuity HOLD regression and offline/portable AST audit", check_g2_22_api_hold_and_portable_guardrails),
    ("G2-23", "Red-team battery (forged/cross-project grants, dep oracle, no-op commit, ledger framing, CLI bad input)", check_g2_23_red_team_adversarial_battery),
    ("G2-24", "FINDING-01 regression: non-bricking UNRECONCILED_JOURNAL_PRESENT during PROMOTED_ATOMIC & Case A guard", check_g2_24_finding01_non_bricking_promoted_journal),
    ("G2-25", "FINDING-02 regression: revoke_grant blocks rolled-back Revocation-List laundering", check_g2_25_finding02_revoke_rollback_laundering_blocked),
    ("G2-26", "FINDING-03 regression: test_workshop=false --now ban and monotonic project clock floor", check_g2_26_finding03_clock_override_and_monotonic_floor),
    ("G2-27", "FINDING-04 regression: paid_api grant/claim auth, api_ledger rollback pin, and receipt schema rules", check_g2_27_finding04_api_auth_rollback_and_receipt_schema),
    ("G2-28", "FINDING-05 regression: \\Z regex end-anchor enforcement across all IDs/colors/USD and AST scan", check_g2_28_finding05_regex_backslash_z_anchor_audit),
    ("G2-29", "FINDING-06 regression: stage preview SVG witness, unconditional font pin, surrogate/nonchar ban, canonical bytes", check_g2_29_finding06_creative_preview_fonts_surrogates_witness),
    ("G2-30", "FINDING-07 regression: vault .tmp/subdir catch, full READONLY checks, 60s claim floor, and contested seats", check_g2_30_finding07_vault_tmp_readonly_and_claim_contention),
    ("G2-31", "FINDING-08 regression: verify_existing_seal catches tampered files, tree hash, count, and upstream pin", check_g2_31_finding08_seal_verifier_tamper_matrix),
    ("G2-32", "Pre-execution repo quarantine: Trojan-Source/LLM-tag Unicode, build.rs, Foundry FFI, git hooks, and fail-closed --scan CLI", check_g2_32_repo_quarantine),
]


def _allocate_scratch_dir(v2_dir: Path, explicit_scratch: str | None) -> Path:
    if explicit_scratch:
        p = Path(explicit_scratch).resolve()
        if p.exists():
            rmtree_force(p)
        p.mkdir(parents=True, exist_ok=True)
        return p
    return Path(tempfile.mkdtemp(prefix="solace_guard_test_"))


def main(argv: list[str] | None = None) -> int:
    default_root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Verify SolaceOS Hosted Gate 2 v2 build (read-only by default).")
    parser.add_argument("--root", default=str(default_root), help="Path to v2 package directory.")
    parser.add_argument("--scratch-dir", default=None, help="Optional scratch directory for test runs.")
    parser.add_argument("--verify-seal", action="store_true", help="Verify Ready.json seal only (read-only).")
    parser.add_argument("--restore-demo-readonly", action="store_true", help="Verify Ready.json SHA-256 seal first, then restore OS READONLY attributes on demo_project/ stripped by git clone or zip extraction.")
    parser.add_argument(
        "--no-write-reports",
        action="store_true",
        help="Run behavioral suite only without rewriting reports or requiring pre-existing Ready.json match.",
    )
    parser.add_argument(
        "--rebuild-and-seal",
        action="store_true",
        help="Builder mode: generate fixtures/demo_project and write Test-Results.json, Return.md, and Ready.json.",
    )
    args = parser.parse_args(argv)

    v2_dir = Path(args.root).resolve()
    try:
        if args.restore_demo_readonly:
            seal_report = verify_existing_seal(v2_dir)
            demo_root = v2_dir / "demo_project"
            restored = 0
            for sub in ("vault", "Grants", ".solaced"):
                sd = demo_root / sub
                if sd.is_dir():
                    for fp in sorted(sd.rglob("*")):
                        if fp.is_file() and fp.name != "writer.lock":
                            solaced.set_readonly(fp)
                            restored += 1
            print(json.dumps({"status": "DEMO_READONLY_RESTORED", "restored_files": restored, "manifest_tree_sha256": seal_report["manifest_tree_sha256"]}, indent=2, sort_keys=True))
            return 0
        if args.verify_seal:
            guardrails = audit_package_tree(v2_dir)
            seal_report = verify_existing_seal(v2_dir)
            seal_report["portability_guardrails"] = guardrails
            print(json.dumps(seal_report, indent=2, sort_keys=True))
            return 0

        if hasattr(os, "geteuid") and os.geteuid() == 0:
            print(
                json.dumps(
                    {
                        "status": "POSIX_ROOT_UNSUPPORTED",
                        "error": "Run verify_gate2.py as an ordinary non-root user: POSIX uid 0 (CAP_DAC_OVERRIDE) bypasses 0444 read-only mode bits tested by G2-10 and G2-15.",
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 2

        # Default read-only mode verifies existing Ready.json seal BEFORE running suite (FINDING-08)!
        pre_seal: dict[str, Any] | None = None
        if not args.rebuild_and_seal and not args.no_write_reports:
            audit_package_tree(v2_dir)
            pre_seal = verify_existing_seal(v2_dir)

        fx = build_fixtures_writable(v2_dir) if args.rebuild_and_seal else load_fixtures_readonly(v2_dir)
        scratch = _allocate_scratch_dir(v2_dir, args.scratch_dir)

        plat_name = platform.platform()
        py_ver = platform.python_version()
        check_rows: list[dict[str, Any]] = []
        passed = 0
        failed = 0

        try:
            for cid, title, fn in CHECKS_SPEC:
                try:
                    evidence = fn(v2_dir, scratch, fx)
                    check_rows.append(
                        {
                            "check_id": cid,
                            "claim_label": f"tested ({cid})",
                            "platform": plat_name,
                            "status": "PASS",
                            "title": title,
                            "evidence": evidence,
                        }
                    )
                    passed += 1
                except Exception as exc:
                    check_rows.append(
                        {
                            "check_id": cid,
                            "claim_label": f"tested ({cid})",
                            "platform": plat_name,
                            "status": "FAIL",
                            "title": title,
                            "error": f"{type(exc).__name__}: {exc}",
                        }
                    )
                    failed += 1
        finally:
            if scratch.exists():
                rmtree_force(scratch)

        if failed > 0:
            print(json.dumps({"status": "FAILED", "passed": passed, "failed": failed, "checks": check_rows}, indent=2))
            return 2

        results_doc: dict[str, Any] = {
            "schema": "solace.gate2.test_results.v2",
            "edition": EDITION_ID,
            "verified_date_utc": "2026-12-13",
            "platform": plat_name,
            "python_version": py_ver,
            "summary": {
                "total_checks": len(CHECKS_SPEC),
                "passed": passed,
                "failed": failed,
                "skipped": 0,
                "skipped_checks": [],
            },
            "checks": check_rows,
        }

        if args.rebuild_and_seal:
            demo_info = build_demo_project(v2_dir, fx)
            (v2_dir / "Test-Results.json").write_bytes(
                (json.dumps(results_doc, indent=2, sort_keys=False) + "\n").encode("utf-8")
            )
            guardrails = audit_package_tree(v2_dir)
            return_md_text = render_return_md(results_doc, guardrails, demo_info)
            (v2_dir / "Return.md").write_bytes(return_md_text.encode("utf-8"))

            guardrails = audit_package_tree(v2_dir)
            ready_doc = build_ready_manifest(v2_dir, results_doc, guardrails)
            (v2_dir / "Ready.json").write_bytes(
                (json.dumps(ready_doc, indent=2, sort_keys=False) + "\n").encode("utf-8")
            )

            audit_package_tree(v2_dir)
            seal_check = verify_existing_seal(v2_dir)
            print(
                json.dumps(
                    {
                        "status": "GATE2_V2_BUILT_AND_SEALED",
                        "passed": passed,
                        "total": len(CHECKS_SPEC),
                        "manifest_tree_sha256": ready_doc["manifest_tree_sha256"],
                        "ready_json_sha256": seal_check["ready_json_sha256"],
                        "max_folder_depth_below_outputs": guardrails["max_folder_depth_below_outputs"],
                        "max_full_path_chars": guardrails["max_full_path_chars"],
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0

        if args.no_write_reports:
            print(
                json.dumps(
                    {"status": "GATE2_V2_VERIFIED_NO_WRITE", "passed": passed, "total": len(CHECKS_SPEC)},
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0

        # Default read-only mode: also verify post-run seal & guardrails (confirming 0 byte mutations!)
        guardrails = audit_package_tree(v2_dir)
        post_seal = verify_existing_seal(v2_dir)
        if not (pre_seal == post_seal):
            raise AssertionError("Package seal changed during read-only verification!")
        print(
            json.dumps(
                {
                    "status": "GATE2_V2_READONLY_VERIFIED",
                    "passed": passed,
                    "total": len(CHECKS_SPEC),
                    "manifest_tree_sha256": post_seal["manifest_tree_sha256"],
                    "ready_json_sha256": post_seal["ready_json_sha256"],
                    "verified_files": post_seal["verified_files"],
                    "max_folder_depth_below_outputs": guardrails["max_folder_depth_below_outputs"],
                    "max_full_path_chars": guardrails["max_full_path_chars"],
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0
    except AssertionError as exc:
        print(json.dumps({"status": "SEAL_OR_AUDIT_FAILED", "error": str(exc)}, sort_keys=True))
        return 2
    except KeyboardInterrupt:
        print(json.dumps({"status": "INTERRUPTED", "code": "KEYBOARD_INTERRUPT"}, sort_keys=True))
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
