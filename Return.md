# Solace Guard (`solace-guard`) — Verification Report

- **Edition:** `Solace-Guard-0.2.1` (`operational_authority: NONE`)
- **License & Runtime:** `Apache-2.0` · `100%` Python Standard Library (`0` third-party packages, `0` network sockets)
- **Platform Exercised:** `Windows-11-10.0.26300-SP0` · Python `3.15.2`
- **Verification Outcome:** **`32/32 PASS`** (`0` failed, `0` skipped)
- **Upstream `ed25519_pure.py` Pin:** `78a86f3d1e273eca50448fedf5126e530bdf9d3298fab4c191fe0b4ea881f2fc` (`byte_identical = true`)
- **Portable Package Audit:** max folder depth below `outputs/` = `2` (`<= 5`), max path length = `158` (`< 240`), `.pyc`/`__pycache__` = `0`, network imports = `0`

## 1. Executed Gate 2 Controls (`G2-01` .. `G2-32`)

| Check ID | Status | Claim Label | Verified Behavior |
| --- | --- | --- | --- |
| `G2-01` | `PASS` | `tested (G2-01)` | RFC 8032 Ed25519 vectors, upstream SHA-256 pin, and low-order key rejection |
| `G2-02` | `PASS` | `tested (G2-02)` | Layered creative poster round-trip (STUDIO stage -> Maintainer edit/commit -> Epoch 2 diff) |
| `G2-03` | `PASS` | `tested (G2-03)` | Deterministic SVG preview byte identity and XML/XSS attribute injection refusal |
| `G2-04` | `PASS` | `tested (G2-04)` | Capability scope separation (read/stage vs commit_edit vs publish vs export) |
| `G2-05` | `PASS` | `tested (G2-05)` | Owner grant revocation refusal and Revocation-List rollback tamper detection |
| `G2-06` | `PASS` | `tested (G2-06)` | Grant (90d) and Claim (14d) TTL floors, unwaivable ceilings, and expiry boundaries |
| `G2-07` | `PASS` | `tested (G2-07)` | Steward succession (Epoch 1 -> 2) and retired incumbent commit refusal |
| `G2-08` | `PASS` | `tested (G2-08)` | Competing/contested worker claim refusal and grantee mismatch refusal |
| `G2-09` | `PASS` | `tested (G2-09)` | Optimistic concurrency lock-internal re-hash (STALE_INPUT_EDITION_REFUSED) |
| `G2-10` | `PASS` | `tested (G2-10)` | Canonical read-only boundary blocks ordinary parent-assistant direct write |
| `G2-11` | `PASS` | `tested (G2-11)` | Forced chmod + out-of-band vault overwrite transitions project to HOLD_TAMPER_DETECTED |
| `G2-12` | `PASS` | `tested (G2-12)` | Read-only bit strip without byte change and untracked vault file injection caught |
| `G2-13` | `PASS` | `tested (G2-13)` | Path canonicalization battery (.., UNC, drive, ADS ':', NUL, reserved, junction, case-alias) |
| `G2-14` | `PASS` | `tested (G2-14)` | Strict JSON & integer hardening (duplicate keys, NaN, BOM, bool-as-int, float rejection) |
| `G2-15` | `PASS` | `tested (G2-15)` | Prompt-injection isolation on untrusted brief/note (OPERATION_NOT_GRANTED, 0 leaked bytes) |
| `G2-16` | `PASS` | `tested (G2-16)` | Multi-writer exclusive lock persistence across 3 refused writers (F-R3-31 regression) |
| `G2-17` | `PASS` | `tested (G2-17)` | Crash recovery: --fault crash-after-intent rolls back cleanly with 0 ledger entries |
| `G2-18` | `PASS` | `tested (G2-18)` | Crash recovery: --fault crash-after-standby settles 1 commit idempotently |
| `G2-19` | `PASS` | `tested (G2-19)` | Crash recovery: --fault corrupt-standby and post-revocation rollback (F-R3-30) |
| `G2-20` | `PASS` | `tested (G2-20)` | Crash recovery: --fault crash-after-promote finalizes single ledger entry |
| `G2-21` | `PASS` | `tested (G2-21)` | Windows concurrent open-handle contention (HOLD + READONLY restore + retry + reconcile) |
| `G2-22` | `PASS` | `tested (G2-22)` | Paid API timeout continuity HOLD regression and offline/portable AST audit |
| `G2-23` | `PASS` | `tested (G2-23)` | Red-team battery (forged/cross-project grants, dep oracle, no-op commit, ledger framing, CLI bad input) |
| `G2-24` | `PASS` | `tested (G2-24)` | FINDING-01 regression: non-bricking UNRECONCILED_JOURNAL_PRESENT during PROMOTED_ATOMIC & Case A guard |
| `G2-25` | `PASS` | `tested (G2-25)` | FINDING-02 regression: revoke_grant blocks rolled-back Revocation-List laundering |
| `G2-26` | `PASS` | `tested (G2-26)` | FINDING-03 regression: test_workshop=false --now ban and monotonic project clock floor |
| `G2-27` | `PASS` | `tested (G2-27)` | FINDING-04 regression: paid_api grant/claim auth, api_ledger rollback pin, and receipt schema rules |
| `G2-28` | `PASS` | `tested (G2-28)` | FINDING-05 regression: \Z regex end-anchor enforcement across all IDs/colors/USD and AST scan |
| `G2-29` | `PASS` | `tested (G2-29)` | FINDING-06 regression: stage preview SVG witness, unconditional font pin, surrogate/nonchar ban, canonical bytes |
| `G2-30` | `PASS` | `tested (G2-30)` | FINDING-07 regression: vault .tmp/subdir catch, full READONLY checks, 60s claim floor, and contested seats |
| `G2-31` | `PASS` | `tested (G2-31)` | FINDING-08 regression: verify_existing_seal catches tampered files, tree hash, count, and upstream pin |
| `G2-32` | `PASS` | `tested (G2-32)` | Pre-execution repo quarantine: Trojan-Source/LLM-tag Unicode, build.rs, Foundry FFI, git hooks, and fail-closed --scan CLI |

## 2. Summary of `v2` Adversarial Remediation (`FINDING-01` .. `FINDING-08`)

- **`FINDING-01` (`G2-24`):** Non-reconcile operations authenticate `active_journal.json` and return `UNRECONCILED_JOURNAL_PRESENT` (`HOLD`) without writing `Tamper-Hold.json`; `reconcile` Case A strictly requires `state in ('STANDBY_WRITTEN_AND_HASHED', 'PROMOTED_ATOMIC')`.
- **`FINDING-02` (`G2-25`):** `revoke_grant` runs full integrity and sequence pin checks (`rev_list['sequence'] >= head_state['min_revocation_sequence']`), blocking rollback laundering.
- **`FINDING-03` (`G2-26`):** Explicit `--now` / `now_ts` overrides fail with `TEST_CLOCK_OVERRIDE_FORBIDDEN` when `test_workshop=false`, and all operations enforce monotonic clock progression (`CLOCK_ROLLBACK_REFUSED`).
- **`FINDING-04` (`G2-27`):** `api_dispatch_simulated` requires an Owner Grant (`paid_api` scope) + active uncontested current-epoch Worker Claim; `head_state.json` pins `min_api_ledger_sequence` + `api_ledger_sha256`; `api_reconcile_receipt` enforces strict schema, timestamp, and non-zero `settled_charged` rules.
- **`FINDING-05` (`G2-28`):** Every validation regex in `v2/` uses `\A...\Z` (`0` `$`-anchored regexes in AST), rejecting trailing `\n` across all IDs, hashes, colors, slugs, and USD amounts.
- **`FINDING-06` (`G2-29`):** Rejects lone UTF-16 surrogates, C0/C1 controls, and XML noncharacters (`U+FFFE`/`U+FFFF`); enforces unconditional font pinning, canonical `.solace-doc.json` bytes, and deterministic `render_svg_bytes` stage preview verification (`SPOOFED_STAGE_PREVIEW_REFUSED`).
- **`FINDING-07` (`G2-30`):** Flags `vault/.tmp.*` files and untracked/empty subdirectories, checks `READONLY` across all `.solaced/` files and `Grants/*.json`, enforces `[60s, 14d]` claim windows everywhere, and blocks multi-claim / contested-seat shadowing while ignoring expired rivals.
- **`FINDING-08` (`G2-31`):** Default `verify_gate2.py` is 100% read-only on `v2/` and verifies `Ready.json` (`files`, `file_count_excluding_ready_json`, `manifest_tree_sha256`, `upstream_pins`) before and after running all 32 controls.
- **Staged Demo Project (`demo_project/`):** Initialized at ledger seq `5` with STUDIO drafts staged and unresolved API-Hold (`op-paid-gen-20261118-0001`, `reserved_usd = 0.100000`, `settled = unknown`).

## 3. Exact Offline Verification Commands (100% Read-Only Default)

```sh
# Run from repository root (or pass --root <repo_dir>)
# Default invocation is 100% read-only: verifies Ready.json seal AND runs all 32 checks!
python -I -B -X utf8 verify_gate2.py
python -I -B -X utf8 verify_gate2.py --verify-seal

# Inspect canonical boundary & staged API-Hold on v2/demo_project
python -I -B -X utf8 solaced.py --project-root demo_project integrity-check
python -I -B -X utf8 solaced.py --project-root demo_project api-status

# Standalone Paid API Continuity & Prompt-Injection Isolation proofs
python -I -B -X utf8 api_hold_regression.py
python -I -B -X utf8 worker_session.py --project-root demo_project --worker-id worker-studio-01 --grant-id grant-studio-stage-01 --now 1795615200 prompt-injection-test
```
