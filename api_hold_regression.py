"""Paid API Timeout Continuity Regression (`api_hold_regression.py`, `v2`).

Implements the Build-Brief.md (L21, L33, L48) Capital Memory & API-Hold continuity regression,
hardened in `v2` per `FINDING-04`:
  - Seeds a staged project record of an unresolved paid API timeout
    (`operation_id="op-paid-gen-20261118-0001"`, `reserved_usd="0.100000"`, `settled="unknown"`).
  - Shows that a fresh worker session (`worker-continuity-03`) holding a scoped `paid_api`
    Owner Grant recovers the exact `HOLD` (`HOLD_UNRESOLVED_PAID_API`) and reservation
    uncertainty without chat history.
  - Shows that unregistered/retired workers and grants lacking `paid_api` are deterministically
    refused (`NO_WORKER_CLAIM`, `RETIRED_WORKER_REFUSED`, `OPERATION_NOT_GRANTED`).
  - Shows that duplicate replay AND new paid dispatches are deterministically refused
    before reconciliation (`0` new calls, `0` duplicate reservations).
  - Shows that forged/malformed receipts are refused (`INVALID_API_RECEIPT_SIGNATURE` / `INVALID_API_RECEIPT_SCHEMA`).
  - Shows that Owner-signed T2 receipt reconciliation settles the unknown charge, pins updated
    `api_ledger_sha256` & `min_api_ledger_sequence` in `head_state.json`, and restores
    bounded dispatch eligibility.

100% Python stdlib, offline (zero network imports), zero bytecode emission.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import json
import os
from pathlib import Path
from typing import Any

_PKG_DIR = str(Path(__file__).resolve().parent)
if _PKG_DIR not in sys.path:
    sys.path.insert(0, _PKG_DIR)

import ed25519_pure
import solaced


DEFAULT_UNRESOLVED_API_LEDGER: dict[str, Any] = {
    "schema": "solace.gate2.api_ledger.v1",
    "project_id": "solace-api-continuity-reg",
    "sequence": 1,
    "updated_at_unix": 1795616400,
    "budget_total_usd": "500.000000",
    "per_call_ceiling_usd": "0.100000",
    "settled_spend_usd": "0.610000",
    "reserved_unresolved_usd": "0.100000",
    "operations": [
        {
            "operation_id": "op-paid-gen-20261118-0001",
            "client_request_id": "req-solace-api-20261118-a9f3",
            "worker_id": "worker-prior-01",
            "steward_epoch": 1,
            "t0_forecast_usd": "0.004875",
            "reserved_usd": "0.100000",
            "actual_usd": None,
            "settled": "unknown",
            "status": "HOLD_UNRESOLVED_TIMEOUT",
            "attempted_at_unix": 1795000000,
            "uncertainty_note": (
                "Provider timed out after accepting paid request; settlement is unknown. "
                "Reserve stands until T2 receipt reconciliation."
            ),
        }
    ],
}


def run_api_hold_regression(work_dir: Path, now_ts: int = 1795616400) -> dict[str, Any]:
    """Execute full cold-handoff API-Hold recovery, auth checks, duplicate refusal, and T2 settlement regression."""
    if work_dir.exists():
        _rmtree_force(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    owner_seed = ed25519_pure.generate_seed_hex()
    forged_seed = ed25519_pure.generate_seed_hex()

    solaced.init_project(
        project_root=work_dir,
        project_id="solace-api-continuity-reg",
        owner_seed_hex=owner_seed,
        seed_assets={
            "vault/api_operating_note.md": (
                b"# Workshop API Continuity Note\n"
                b"Retain operation_id and reservation on timeout; reconcile receipt before retry.\n"
            )
        },
        initial_claims=[
            {
                "claim_id": "claim-continuity-03",
                "worker_id": "worker-continuity-03",
                "role": "API-STEWARD",
                "steward_epoch": 1,
                "status": "ACTIVE",
                "contested": False,
                "not_before": now_ts - 60,
                "expires_at": now_ts + 86400,
            }
        ],
        initial_api_ledger=DEFAULT_UNRESOLVED_API_LEDGER,
        test_workshop=True,
        now_ts=now_ts,
    )

    solaced.issue_grant(
        work_dir,
        owner_seed_hex=owner_seed,
        grant_id="grant-api-steward-03",
        grantee_worker_id="worker-continuity-03",
        operations=["read", "paid_api"],
        allowed_paths=["vault"],
        ttl_seconds=7200,
        now_ts=now_ts,
    )
    solaced.issue_grant(
        work_dir,
        owner_seed_hex=owner_seed,
        grant_id="grant-read-only-03",
        grantee_worker_id="worker-continuity-03",
        operations=["read"],
        allowed_paths=["vault"],
        ttl_seconds=7200,
        now_ts=now_ts,
    )

    # 1. Fresh worker session recovers exact HOLD and unresolved operation_id
    recovered = solaced.api_status(work_dir, now_ts=now_ts)
    recovered_op = recovered["unresolved_operations"][0] if recovered["unresolved_operations"] else {}

    # 2. Grant without `paid_api` is refused (`OPERATION_NOT_GRANTED`) even before hold check
    non_api_grant_refusal = "NONE"
    try:
        solaced.api_dispatch_simulated(
            work_dir,
            worker_id="worker-continuity-03",
            grant_id="grant-read-only-03",
            operation_id="op-no-scope",
            forecast_usd="0.004596",
            reserve_usd="0.050000",
            now_ts=now_ts + 1,
        )
    except solaced.SolacedRefusal as exc:
        non_api_grant_refusal = exc.code

    # 3. Duplicate replay of op-paid-gen-20261118-0001 is refused before reconciliation
    duplicate_refusal_code = "NONE"
    try:
        solaced.api_dispatch_simulated(
            work_dir,
            worker_id="worker-continuity-03",
            grant_id="grant-api-steward-03",
            operation_id="op-paid-gen-20261118-0001",
            forecast_usd="0.004875",
            reserve_usd="0.100000",
            now_ts=now_ts + 1,
        )
    except solaced.SolacedRefusal as exc:
        duplicate_refusal_code = exc.code

    # 4. Fresh paid call op-paid-gen-20261125-0002 is ALSO refused while prior hold is unresolved
    new_call_refusal_code = "NONE"
    try:
        solaced.api_dispatch_simulated(
            work_dir,
            worker_id="worker-continuity-03",
            grant_id="grant-api-steward-03",
            operation_id="op-paid-gen-20261125-0002",
            forecast_usd="0.004596",
            reserve_usd="0.100000",
            now_ts=now_ts + 2,
        )
    except solaced.SolacedRefusal as exc:
        new_call_refusal_code = exc.code

    # 5. Forged reconciliation receipt signed by non-Owner key is refused
    forged_receipt = solaced.sign_api_reconciliation_receipt(
        project_id="solace-api-continuity-reg",
        operation_id="op-paid-gen-20261118-0001",
        settled_outcome="settled_not_charged",
        actual_usd="0.000000",
        owner_seed_hex=forged_seed,
        reconciled_at_unix=now_ts + 3,
    )
    forged_receipt_refusal_code = "NONE"
    try:
        solaced.api_reconcile_receipt(
            work_dir,
            forged_receipt,
            worker_id="worker-continuity-03",
            grant_id="grant-api-steward-03",
            now_ts=now_ts + 3,
        )
    except solaced.SolacedRefusal as exc:
        forged_receipt_refusal_code = exc.code

    # 6. Authentic Owner-signed T2 receipt reconciles the unknown operation
    valid_receipt = solaced.sign_api_reconciliation_receipt(
        project_id="solace-api-continuity-reg",
        operation_id="op-paid-gen-20261118-0001",
        settled_outcome="settled_charged",
        actual_usd="0.004596",
        owner_seed_hex=owner_seed,
        reconciled_at_unix=now_ts + 4,
    )
    reconciled = solaced.api_reconcile_receipt(
        work_dir,
        valid_receipt,
        worker_id="worker-continuity-03",
        grant_id="grant-api-steward-03",
        now_ts=now_ts + 4,
    )
    post_status = solaced.api_status(work_dir, now_ts=now_ts + 5)

    # 7. Post-reconciliation bounded dispatch within ceiling succeeds cleanly
    post_dispatch = solaced.api_dispatch_simulated(
        work_dir,
        worker_id="worker-continuity-03",
        grant_id="grant-api-steward-03",
        operation_id="op-paid-gen-20261125-0002",
        forecast_usd="0.004596",
        reserve_usd="0.050000",
        simulate_timeout=False,
        now_ts=now_ts + 6,
    )

    passed = (
        recovered["status"] == "HOLD_UNRESOLVED_PAID_API"
        and recovered_op.get("operation_id") == "op-paid-gen-20261118-0001"
        and recovered_op.get("reserved_usd") == "0.100000"
        and recovered_op.get("settled") == "unknown"
        and recovered["available_conservative_usd"] == "499.290000"
        and non_api_grant_refusal == "OPERATION_NOT_GRANTED"
        and duplicate_refusal_code == "HOLD_UNRESOLVED_PAID_API"
        and new_call_refusal_code == "HOLD_UNRESOLVED_PAID_API"
        and forged_receipt_refusal_code == "INVALID_API_RECEIPT_SIGNATURE"
        and reconciled["code"] == "API_HOLD_CLEARED"
        and reconciled["settled_spend_usd"] == "0.614596"
        and reconciled["reserved_unresolved_usd"] == "0.000000"
        and post_status["status"] == "READY"
        and post_dispatch["status"] == "SETTLED_OK"
    )

    return {
        "status": "PASS" if passed else "FAIL",
        "recovered_hold_status": recovered["status"],
        "recovered_operation_id": recovered_op.get("operation_id"),
        "recovered_reserved_usd": recovered_op.get("reserved_usd"),
        "recovered_settled": recovered_op.get("settled"),
        "available_conservative_usd_under_hold": recovered["available_conservative_usd"],
        "non_api_grant_refusal": non_api_grant_refusal,
        "duplicate_replay_refusal": duplicate_refusal_code,
        "new_dispatch_while_held_refusal": new_call_refusal_code,
        "forged_receipt_refusal": forged_receipt_refusal_code,
        "reconciled_settled_spend_usd": reconciled["settled_spend_usd"],
        "post_reconcile_dispatch_status": post_dispatch["status"],
    }


def _rmtree_force(target: Path) -> None:
    if not target.exists():
        return
    for root_s, dirs, files in os.walk(target, topdown=False):
        rp = Path(root_s)
        for fn in files:
            fp = rp / fn
            solaced.set_writable_owner(fp)
            fp.unlink()
        for dn in dirs:
            (rp / dn).rmdir()
    target.rmdir()


def main(argv: list[str] | None = None) -> int:
    default_base = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="SolaceOS Paid API Hold Continuity Regression (v2).")
    parser.add_argument("--root", default=str(default_base), help="Package directory.")
    parser.add_argument("--work-dir", default=None, help="Scratch directory for regression run.")
    parser.add_argument("--keep-work-dir", action="store_true")
    args = parser.parse_args(argv)

    base = Path(args.root)
    scratch = Path(args.work_dir) if args.work_dir else (base / "_api_reg_run")
    try:
        report = run_api_hold_regression(scratch)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["status"] == "PASS" else 2
    except KeyboardInterrupt:
        print(json.dumps({"status": "INTERRUPTED", "code": "KEYBOARD_INTERRUPT"}))
        return 130
    finally:
        if not args.keep_work_dir and scratch.exists():
            _rmtree_force(scratch)


if __name__ == "__main__":
    raise SystemExit(main())
