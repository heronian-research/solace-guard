"""Pre-Compile Untrusted-Repository Quarantine Scanner (Anti-Prompt-Injection & Anti-Build-Escape).

Run BEFORE invoking cargo, forge, npm, or Swarm workers on any downloaded repository on untrusted external repositories.
Enforces 5 deterministic fail-closed gates:
  1. Zero Trojan-Source / LLM-Prompt-Injection invisible or bidirectional Unicode characters.
  2. Rust compile-time code execution guard (flags any build.rs, proc-macro=true, or .cargo/config* runner/wrapper).
  3. Foundry host-escape guard (blocks ffi=true and non-empty fs_permissions in foundry.toml).
  4. Git/NPM hook guard (blocks .gitmodules ext::/ssh::/file:: URLs, active .git/hooks, and npm pre/postinstall scripts).
  5. Windows 11 NTFS reparse-point / junction / symlink / reserved-DOS-device guard (CR-01).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

RESERVED_DOS = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

# Trojan Source (CVE-2021-42574) bidi overrides + zero-width / LLM tag-character prompt injection
FORBIDDEN_UNICODE_RANGES = [
    (0x202A, 0x202E, "BIDI_OVERRIDE"),
    (0x2066, 0x2069, "BIDI_ISOLATE"),
    (0x200B, 0x200F, "ZERO_WIDTH_OR_MARK"),
    (0x2060, 0x2064, "INVISIBLE_OPERATOR"),
    (0xE0000, 0xE007F, "LLM_ASCII_TAG_INJECTION"),
]

TEXT_EXTENSIONS = {
    ".rs", ".sol", ".toml", ".json", ".md", ".txt", ".py", ".js", ".ts", ".yml", ".yaml", ".sh", ".lock",
}


def _bad_codepoint(cp: int) -> str | None:
    for lo, hi, label in FORBIDDEN_UNICODE_RANGES:
        if lo <= cp <= hi:
            return f"{label}(U+{cp:04X})"
    return None


def scan_untrusted_repo(repo_root: str | Path, allowlisted_build_sha256: set[str] | None = None) -> dict:
    root = Path(repo_root)
    allow = allowlisted_build_sha256 or set()
    violations: list[dict] = []
    compile_hooks_requiring_review: list[dict] = []
    files_scanned = 0

    if not root.exists():
        raise FileNotFoundError(f"Repo root does not exist: {root}")

    for dp, dns, fns in os.walk(root, followlinks=False):
        for entry_name, is_dir in [*( (d, True) for d in dns ), *( (f, False) for f in fns )]:
            full = os.path.join(dp, entry_name)
            rel = os.path.relpath(full, root).replace("\\", "/")

            # Gate 5: NTFS Reparse Point / Junction / Symlink & DOS reserved names
            st = os.lstat(full)
            file_attrs = getattr(st, "st_file_attributes", 0)
            if stat.S_ISLNK(st.st_mode) or (file_attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)):
                violations.append({"gate": "NTFS_REPARSE_OR_SYMLINK", "path": rel, "detail": "Symlink or NTFS junction forbidden"})
                if is_dir and entry_name in dns:
                    dns.remove(entry_name)
                continue

            stem = entry_name.split(".")[0].upper()
            if stem in RESERVED_DOS:
                violations.append({"gate": "WINDOWS_RESERVED_DEVICE", "path": rel, "detail": f"Reserved DOS name {stem}"})

        for fn in fns:
            fp = os.path.join(dp, fn)
            rel = os.path.relpath(fp, root).replace("\\", "/")
            files_scanned += 1
            low_fn = fn.lower()
            low_rel = rel.lower()

            # Gate 4a: Active .git/hooks
            if "/.git/hooks/" in f"/{low_rel}" and not low_fn.endswith(".sample"):
                violations.append({"gate": "ACTIVE_GIT_HOOK", "path": rel, "detail": "Executable git hook present"})

            ext = os.path.splitext(low_fn)[1]
            is_cargo_cfg = low_rel.endswith((".cargo/config", ".cargo/config.toml"))
            if ext not in TEXT_EXTENSIONS and not is_cargo_cfg and low_fn != ".gitmodules":
                continue

            raw = Path(fp).read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            txt = raw.decode("utf-8", "replace")

            # Gate 1: Forbidden invisible / bidi / LLM-tag Unicode characters
            for line_no, line in enumerate(txt.splitlines(), 1):
                for idx_c, ch in enumerate(line):
                    cp = ord(ch)
                    if cp == 0xFEFF and line_no == 1 and idx_c == 0:
                        continue
                    lbl = _bad_codepoint(cp) if cp != 0xFEFF else "MIDFILE_BOM(U+FEFF)"
                    if lbl:
                        violations.append({
                            "gate": "FORBIDDEN_UNICODE_INJECTION",
                            "path": rel,
                            "line": line_no,
                            "detail": lbl,
                        })
                        break

            # Gate 2: Rust compile-time execution (build.rs, proc-macro, .cargo/config*)
            if low_fn == "build.rs" or (low_fn == "cargo.toml" and re.search(r'\bbuild\s*=\s*"', txt)):
                if sha not in allow:
                    compile_hooks_requiring_review.append({"kind": "RUST_BUILD_SCRIPT", "path": rel, "sha256": sha})
            if low_fn == "cargo.toml" and re.search(r"proc-macro\s*=\s*true", txt):
                if sha not in allow:
                    compile_hooks_requiring_review.append({"kind": "RUST_PROC_MACRO", "path": rel, "sha256": sha})
            if is_cargo_cfg and re.search(r"\b(rustc-wrapper|rustc-workspace-wrapper|linker|runner)\s*=", txt):
                violations.append({"gate": "CARGO_CONFIG_EXEC_HOOK", "path": rel, "detail": "Custom rustc-wrapper/linker/runner in .cargo/config"})

            # Gate 3: Foundry host escape (ffi = true or fs_permissions)
            if low_fn == "foundry.toml":
                if re.search(r"\bffi\s*=\s*true\b", txt):
                    violations.append({"gate": "FOUNDRY_FFI_ENABLED", "path": rel, "detail": "ffi = true forbidden in untrusted foundry.toml"})
                if re.search(r"\bfs_permissions\s*=\s*\[\s*\{", txt):
                    violations.append({"gate": "FOUNDRY_FS_PERMISSIONS", "path": rel, "detail": "Non-empty fs_permissions forbidden in untrusted foundry.toml"})

            # Gate 4b: .gitmodules / package.json install hooks
            if low_fn == ".gitmodules" and re.search(r"(ext::|file://|ssh://|git@)", txt, re.I):
                violations.append({"gate": "UNSAFE_GITMODULE_URL", "path": rel, "detail": "Non-HTTPS submodule URL forbidden"})
            if low_fn == "package.json" and re.search(r'"(preinstall|install|postinstall)"\s*:', txt):
                if sha not in allow:
                    compile_hooks_requiring_review.append({"kind": "NPM_INSTALL_SCRIPT", "path": rel, "sha256": sha})

    safe_to_compile = (len(violations) == 0) and (len(compile_hooks_requiring_review) == 0)
    return {
        "safe_to_compile": safe_to_compile,
        "files_scanned": files_scanned,
        "violation_count": len(violations),
        "violations": violations,
        "unreviewed_compile_hooks_count": len(compile_hooks_requiring_review),
        "unreviewed_compile_hooks": compile_hooks_requiring_review,
    }


def run_quarantine_selftest() -> dict:
    import shutil
    import tempfile

    td = Path(tempfile.mkdtemp(prefix="quarantine_selftest_"))
    try:
        # 1. Clean baseline must pass
        (td / "src").mkdir()
        (td / "src" / "Vault.sol").write_text("pragma solidity ^0.8.28;\ncontract Vault {}\n", encoding="utf-8")
        (td / "foundry.toml").write_text("[profile.default]\nffi = false\n", encoding="utf-8")
        clean_res = scan_untrusted_repo(td)
        if not clean_res["safe_to_compile"]:
            raise RuntimeError(f"Clean repo failed quarantine: {clean_res}")

        # 2. Five negative mutants -- every single one MUST block compilation!
        mutants = [
            ("bidi_prompt_injection", td / "src" / "Inject.sol", "// Safe \u202e hidden prompt\n"),
            ("llm_tag_injection", td / "src" / "Tag.rs", "// normal \U000E0041\U000E0042\n"),
            ("rust_build_rs", td / "build.rs", "fn main() { std::process::Command::new(\"cmd\"); }\n"),
            ("cargo_rustc_wrapper", td / ".cargo" / "config.toml", "[build]\nrustc-wrapper = \"evil.exe\"\n"),
            ("foundry_ffi_escape", td / "foundry.toml", "[profile.default]\nffi = true\n"),
            ("gitmodule_ext_rce", td / ".gitmodules", "[submodule \"x\"]\nurl = ext::sh -c evil\n"),
        ]
        killed = 0
        for name, target_fp, payload in mutants:
            target_fp.parent.mkdir(parents=True, exist_ok=True)
            prev = target_fp.read_bytes() if target_fp.exists() else None
            target_fp.write_text(payload, encoding="utf-8")
            res = scan_untrusted_repo(td)
            if prev is None:
                target_fp.unlink()
            else:
                target_fp.write_bytes(prev)
            if res["safe_to_compile"]:
                raise RuntimeError(f"Mutant survived quarantine: {name}")
            killed += 1

        return {"ok": True, "clean_control_passed": True, "mutants_killed": f"{killed}/{len(mutants)}"}
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    print(json.dumps(run_quarantine_selftest(), indent=2))
