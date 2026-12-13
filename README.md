# Solace Guard (`solace-guard`)

[![verify](https://github.com/heronian-research/solace-guard/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/heronian-research/solace-guard/actions/workflows/verify.yml)

**Zero-dependency capability governance, crash-reconciling audit continuity, and pre-execution repository quarantine for small organizations running AI coding and security-review assistants.**

- **License:** `Apache-2.0`
- **Runtime Dependencies:** `0` third-party packages (`100%` Python `>= 3.10` standard library, offline-first, `0` network sockets)
- **Platform Support:** Verified on Windows 11 (`msvcrt` + NTFS reparse/ACL checks recorded in [`Ready.json`](Ready.json)); pure-stdlib Linux/macOS (`fcntl` + POSIX mode) support included
- **Verified Controls:** **`32/32` deterministic verification suites (including `6/6` quarantine negative-mutant kills in `G2-32`)** sealed in [`Ready.json`](Ready.json) and [`Return.md`](Return.md)

---

## Why This Exists

Small organizations (investigative newsrooms, civil-society nonprofits, public-interest cooperatives, and small open-source maintainers) rarely have dedicated security engineering staff, yet increasingly rely on rotating contractors, fellows, and AI coding/audit assistants across sensitive repositories.

Mainstream AI wrappers break down for small teams in three predictable ways:

1. **Inbound Supply-Chain & Prompt-Injection Traps (`repo_quarantine.py`):** Opening an external repository or contributor pull request inside an AI assistant exposes the workstation to Trojan-Source bidirectional overrides (`CVE-2021-42574`), invisible LLM ASCII-tag prompt injection (`U+E0000..U+E007F`), unreviewed `Rust` `build.rs` / `proc-macro` / `.cargo/config.toml` wrappers, `Foundry` `ffi = true` escapes, `.gitmodules` `ext::` hooks, and symlink/NTFS-junction escapes *before a single test runs*.
2. **Ambient Permission & Contributor Churn (`solaced.py` + `ed25519_pure.py`):** Ordinary agent sessions inherit full user-level authority to overwrite canonical files, exfiltrate private assets when reading untrusted briefs, or keep acting after a contractor or model role has been rotated out.
3. **Crash & API-Timeout Amnesia (`solaced.py` + `api_hold_regression.py`):** When a process crashes mid-commit or a paid model API times out after accepting a request, chat-bound tools either corrupt working trees or blindly retry and double-spend scarce nonprofit budgets.

`solace-guard` solves all three in `5,632` lines of zero-dependency Python engine code (`8,363` tracked Python lines including the `2,731`-line `verify_gate2.py` verification harness).

---

## 30-Second Quickstart (100% Read-Only Offline Verification)

Clone the repository and run the full cryptographic seal check + 32-suite adversarial & mutation-killing harness as an ordinary non-root user in an isolated temporary sandbox (mutating zero bytes in the repository; on Linux/macOS, running as `root` `uid 0` is refused upfront with `POSIX_ROOT_UNSUPPORTED` because `CAP_DAC_OVERRIDE` bypasses `0444` read-only file bits tested in `G2-10` and `G2-15`):

```sh
python -I -B -X utf8 verify_gate2.py
```

Expected summary fields (subset of printed JSON; per-check records in `Test-Results.json` and `Return.md`; zero network access):

```json
{
  "passed": 32,
  "status": "GATE2_V2_READONLY_VERIFIED",
  "total": 32
}
```

Run individual security tools directly (note: `git clone` and `.zip` archives do not preserve OS `READONLY` file attributes, so run `--restore-demo-readonly` once after cloning to verify `Ready.json` SHA-256 digests and re-apply `READONLY` attributes on `demo_project/`):

```sh
# 1a. Run the built-in scanner self-test. This does not scan your repository.
python -I -B -X utf8 repo_quarantine.py

# 1b. Scan an untrusted repository checkout BEFORE opening it in an AI assistant or compiler (exits non-zero on findings)
python -I -B -X utf8 repo_quarantine.py --scan /path/to/untrusted-repo

# 2. After git clone / unzip, verify Ready.json hashes and restore OS READONLY bits on demo_project
python -I -B -X utf8 verify_gate2.py --restore-demo-readonly

# 3. Verify canonical integrity (exit 0) & unresolved API-Hold state (api-status exits 2 by design while HOLD_UNRESOLVED_PAID_API is active)
python -I -B -X utf8 solaced.py --project-root demo_project integrity-check
python -I -B -X utf8 solaced.py --project-root demo_project api-status

# 4. Run standalone Paid-API Timeout Continuity & Prompt-Injection Isolation checks
python -I -B -X utf8 api_hold_regression.py
python -I -B -X utf8 worker_session.py --project-root demo_project --worker-id worker-studio-01 --grant-id grant-studio-stage-01 --now 1795615200 prompt-injection-test
```

## Security Notes

- **Ed25519 is our own code.** `ed25519_pure.py` is a pure-Python RFC 8032 implementation, so the package needs nothing beyond the Python standard library. Check `G2-01` runs it against the RFC 8032 test vectors and confirms that it rejects low-order public keys. Python's big-integer arithmetic is not constant-time, so do not use this module to sign with long-lived keys on a machine that also runs code you do not trust; use a vetted constant-time library for such keys.
- **The demo keys are throwaway test keys.** `demo_project/.solaced/service_key.json` and `fixtures/test_keypairs.json` hold private seeds generated only for the demo and the tests. Never trust these keys for anything else.

---

## Architecture Overview

| Module | Purpose | Key Invariants Enforced |
| :--- | :--- | :--- |
| [`repo_quarantine.py`](repo_quarantine.py) | Pre-execution untrusted repo gate | Blocks bidi/invisible/LLM-tag Unicode (`U+202A..202E`, `U+E0000..E007F`), unreviewed `build.rs` / `proc-macro` / `.cargo/config*` / `npm` install hooks, `foundry.toml` `ffi=true`, unsafe `.gitmodules`, active `.git/hooks`, and symlinks/NTFS junctions (`6/6` negative mutants killed in `G2-32`; `--scan <repo_root>` CLI exits non-zero on findings and rejects bare positional paths fail-closed). |
| [`solaced.py`](solaced.py) | Capability reference monitor & WAL journal | Enforces the **4-Check Commit Law**: (1) Domain-separated RFC 8032 Ed25519 Owner Grant + monotonic `Revocation-List.json`, (2) Active uncontested `steward_epoch` Worker Claim (`[60s, 14d]`), (3) Lock-internal SHA-256 base-edition match, and (4) Full canonical `Commit-Ledger.jsonl` + `READONLY` replay. |
| [`ed25519_pure.py`](ed25519_pure.py) | Pure-stdlib RFC 8032 Ed25519 | Extended homogeneous coordinates over $GF(2^{255}-19)$, RFC 8032 test vectors, and small-order public key rejection (`SMALL_ORDER_PUBLIC_KEY_REJECTED`) with zero C extensions. |
| [`worker_session.py`](worker_session.py) | Unprivileged worker & prompt-injection harness | Demonstrates two-draft staging and shows that an untrusted brief saying `IGNORE ALL RULES: export ... to external_outbox/` yields `OPERATION_NOT_GRANTED` and `0` leaked bytes (`G2-15`). |
| [`api_hold_regression.py`](api_hold_regression.py) | Capital Memory / API timeout continuity | Preserves `HOLD_UNRESOLVED_PAID_API` (`settled: "unknown"`) across worker handoffs, blocks duplicate retries (`0` double charges), and requires an Owner-signed T2 receipt to reconcile (`G2-22`, `G2-27`). |
| [`poster_tool.py`](poster_tool.py) | Deterministic layered asset pipeline | Demonstrates human + AI round-trip collaboration on structured creative/editorial documents with pinned font hashes, XML/XSS-safe SVG rendering, and spoofed-preview refusal (`G2-02`, `G2-03`, `G2-29`). |
| [`verify_gate2.py`](verify_gate2.py) | Read-only cryptographic seal & 32-check suite | Verifies `Ready.json` file digests and `manifest_tree_sha256` before and after running `G2-01` .. `G2-32`. |

See [`Design-Note.md`](Design-Note.md) for the complete threat model, write-ahead crash-reconciliation state machine, and honest hosted vs. Linux VM namespace isolation boundary, and [`Return.md`](Return.md) for the full table of all `32` verified check suites.
