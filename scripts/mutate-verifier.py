#!/usr/bin/env python3
"""Check-disabling verifier mutation runner for Audren (patterned after anthropics/crypto-notes/tools/mutate).

Targets verifier refusal checks (`return Err(8xxx)` / `ok_or(8xxx)` / `return Err(ProgramError::Custom(...))`)
outside `#[cfg(test)]`, executes the test suite inside an isolated temporary workspace copy,
classifies every mutant as `killed`, `survived`, `timeout`, or `invalid`, and checks any
surviving mutant against `docs/verifier-mutants-survivors.txt`.

Usage:
  python3 scripts/mutate-verifier.py --list
  python3 scripts/mutate-verifier.py --target stark-core [--max-mutants N] [--timeout-sec 60]
  python3 scripts/mutate-verifier.py --target program [--max-mutants N] [--timeout-sec 180]
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass

ROOT = pathlib.Path(__file__).resolve().parent.parent
SURVIVORS_FILE = ROOT / "docs/verifier-mutants-survivors.txt"

STARK_CORE_FILES = [
    "crates/audren-stark-core/src/field.rs",
    "crates/audren-stark-core/src/sha_backend.rs",
    "crates/audren-stark-core/src/smallwood.rs",
    "crates/audren-stark-core/src/gkr.rs",
    "crates/audren-stark-core/src/wallet.rs",
]

# Functions whose checks `--target program` disables. Selected by name, so that edits elsewhere in a file cannot move
# them out of reach; a name that no longer exists stops the run.
PROGRAM_FUNCTIONS = {
    "program/src/lib.rs": [
        "ix_deposit_masp",
        "ix_register_stealth_dir",
        "ix_init_ciphertext_page",
        "ix_init_compact_memo_page",
        "ix_init_leaf_page",
        "validate_xwing_pk_onchain",
    ],
    "program/src/helpers.rs": [
        "check_imt_shard",
        "claim_nullifier_imt",
        "ix_fold_nullifiers",
        "validate_pool_config_history",
        "append_compact_memo",
        "append_defi_dyn_memo",
        "append_ciphertext_mail",
    ],
}
# `--target program-unit` covers the checks that the program's own unit tests reach.
PROGRAM_UNIT_FUNCTIONS = {"program/src/lib.rs": ["validate_xwing_pk_onchain"]}
FN_RE = re.compile(r"^(?:pub(?:\([a-z]+\))? )?fn (\w+)")

# Patterns matching single-line check-disabling refusal sites in verifier code.
# We replace `if <cond> {` directly before `return Err(...)` with `if false {`
# OR replace inline `if <cond> { return Err(...); }` with `if false { return Err(...); }`.
INLINE_CHECK_RE = re.compile(r"^(\s*)if\s+(.+?)\s*\{\s*return\s+Err\((.+)\);\s*\}(.*)$")
OPEN_IF_RE = re.compile(r"^(\s*)(?:else\s+)?if\s+(.+?)\s*\{\s*$")
RET_ERR_RE = re.compile(r"^\s*return\s+Err\((.+)\);\s*(?://.*)?$")


@dataclass
class Mutant:
    mutant_id: str
    rel_path: str
    line_no: int
    err_expr: str
    orig_line: str
    mutated_line: str


def strip_test_tail(lines: list[str]) -> list[str]:
    out = []
    for line in lines:
        if "#[cfg(test)]" in line:
            break
        out.append(line)
    return out


def discover_mutants(target: str) -> list[Mutant]:
    functions = {"program": PROGRAM_FUNCTIONS, "program-unit": PROGRAM_UNIT_FUNCTIONS}.get(target, {})
    files = STARK_CORE_FILES if target == "stark-core" else list(functions)
    mutants: list[Mutant] = []
    for rel in files:
        path = ROOT / rel
        lines = strip_test_tail(path.read_text(encoding="utf-8").splitlines())
        in_onchain_part = (rel != "crates/audren-stark-core/src/wallet.rs")
        in_prover_mod = False
        current_fn = None
        if rel in functions:
            defined = {m.group(1) for m in map(FN_RE.match, lines) if m}
            missing = [f for f in functions[rel] if f not in defined]
            if missing:
                sys.exit(f"ERROR: {rel} no longer defines {', '.join(missing)}; update the function lists in this script.")
        per_err_counter: dict[str, int] = {}

        for i, line in enumerate(lines):
            stripped = line.strip()
            if rel == "crates/audren-stark-core/src/wallet.rs":
                # Only what the program runs: the nullifier shard and the Card signature check, not their client halves.
                if stripped.startswith(("pub mod imt", "pub mod card_pq")):
                    in_onchain_part = True
                if stripped.startswith(("pub struct ImtLeaf", "pub struct PqSpendingCard")):
                    in_onchain_part = False
                if not in_onchain_part:
                    continue
            if rel == "crates/audren-stark-core/src/gkr.rs":
                if stripped.startswith("pub mod prover"):
                    in_prover_mod = True
                if in_prover_mod:
                    continue
            if rel == "crates/audren-stark-core/src/smallwood.rs":
                if stripped.startswith("pub mod prover"):
                    in_prover_mod = True
                if in_prover_mod:
                    continue
            if rel == "crates/audren-stark-core/src/sha_backend.rs":
                # Scope strictly to verifier PoW refusal sites (lines ~110..160)
                if i + 1 < 105 or i + 1 > 165:
                    continue
            if rel in functions:
                if m_fn := FN_RE.match(line):
                    current_fn = m_fn.group(1)
                if current_fn not in functions[rel]:
                    continue

            m_inline = INLINE_CHECK_RE.match(line)
            if m_inline:
                indent, _cond, err_expr, tail = m_inline.groups()
                if "else" in line.split("if")[0]:
                    continue
                key = f"{rel}:{err_expr.strip()}"
                per_err_counter[key] = per_err_counter.get(key, 0) + 1
                mid = f"{rel} disable {err_expr.strip()} #{per_err_counter[key]}"
                mutated = f"{indent}if false {{ return Err({err_expr}); }}{tail}"
                mutants.append(Mutant(mid, rel, i + 1, err_expr.strip(), line, mutated))
                continue

            m_if = OPEN_IF_RE.match(line)
            if m_if and i + 1 < len(lines):
                m_ret = RET_ERR_RE.match(lines[i + 1])
                if m_ret:
                    err_expr = m_ret.group(1).strip()
                    prefix = "else if" if stripped.startswith("else if") else "if"
                    indent = m_if.group(1)
                    key = f"{rel}:{err_expr}"
                    per_err_counter[key] = per_err_counter.get(key, 0) + 1
                    mid = f"{rel} disable {err_expr} #{per_err_counter[key]}"
                    mutated = f"{indent}{prefix} false {{"
                    mutants.append(Mutant(mid, rel, i + 1, err_expr, line, mutated))
    return mutants


def load_justified_survivors() -> dict[str, str]:
    if not SURVIVORS_FILE.exists():
        return {}
    justified: dict[str, str] = {}
    last_reason = ""
    for raw in SURVIVORS_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            last_reason = line.lstrip("#").strip()
        else:
            justified[line] = last_reason or "justified"
    return justified


def run_mutants(target: str, max_mutants: int | None, timeout_sec: int, test_filter: str | None, match_substr: str | None = None) -> int:
    mutants = discover_mutants(target)
    if match_substr:
        mutants = [m for m in mutants if match_substr in m.mutant_id]
    if not mutants:
        print(f"ERROR: No check-disabling mutants discovered for target={target}", file=sys.stderr)
        return 1
    if max_mutants is not None:
        mutants = mutants[:max_mutants]

    justified = load_justified_survivors()
    print(f"Discovered {len(mutants)} check-disabling verifier mutants for target='{target}'.")

    with tempfile.TemporaryDirectory(prefix="audren-mutate-") as tmp:
        work = pathlib.Path(tmp) / "repo"
        shutil.copytree(
            ROOT,
            work,
            ignore=shutil.ignore_patterns(
                ".git", "target", "node_modules", ".next", "dist", "dist-worker", ".credentials", "apps", "packages"
            ),
        )
        # Share compiled target cache cleanly inside temp dir so mutants compile incrementally!
        target_dir = work / "target"
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(target_dir)

        if target == "stark-core":
            base_cmd = [
                "cargo", "+1.97.1", "test", "-p", "audren-stark-core",
                "--features", "prover,wallet", "--release", "--lib",
            ]
            if test_filter:
                base_cmd.append("--")
                base_cmd.extend(test_filter.split())
        elif target == "program-unit":
            base_cmd = [
                "cargo", "+1.97.1", "test", "--manifest-path", "program/Cargo.toml",
            ]
            if test_filter:
                base_cmd.append("--")
                base_cmd.extend(test_filter.split())
        else:
            base_cmd = [
                "cargo", "+1.97.1", "test", "-p", "audren-client",
                "--release", "--test", "litesvm_e2e",
            ]
            if test_filter:
                base_cmd.append(test_filter)

        # Baseline verification: unchanged copy MUST pass before evaluating mutants
        t0 = time.monotonic()
        if target == "program":
            deploy_dst = work / "target/deploy"
            deploy_dst.mkdir(parents=True, exist_ok=True)
            for mock_so in (ROOT / "target/deploy").glob("audren_mock_*.so"):
                shutil.copy2(mock_so, deploy_dst / mock_so.name)
            b = subprocess.run(
                ["python3", "scripts/build-sbf.py", "--manifest-path", "program/Cargo.toml", "--sbf-out-dir", "target/deploy"],
                cwd=work, env=env, capture_output=True, text=True, timeout=timeout_sec * 2,
            )
            if b.returncode != 0:
                print(b.stdout[-2000:], b.stderr[-2000:], file=sys.stderr)
                return 1
        base = subprocess.run(base_cmd, cwd=work, env=env, capture_output=True, text=True, timeout=timeout_sec * 2)
        base_s = time.monotonic() - t0
        if base.returncode != 0:
            print(f"ERROR: Baseline tests failed before mutation:\n{base.stdout[-2000:]}\n{base.stderr[-2000:]}", file=sys.stderr)
            return 1
        print(f"Baseline passed in {base_s:.2f}s. Running {len(mutants)} mutants (timeout={timeout_sec}s each)...")

        counts = {"killed": 0, "survived": 0, "timeout": 0, "invalid": 0}
        unjustified_survivors: list[str] = []
        justified_hits: list[tuple[str, str]] = []
        t_all = time.monotonic()

        for idx, m in enumerate(mutants, 1):
            fpath = work / m.rel_path
            orig_text = fpath.read_text(encoding="utf-8")
            lines = orig_text.splitlines()
            assert lines[m.line_no - 1] == m.orig_line, f"Line drift at {m.rel_path}:{m.line_no}"
            lines[m.line_no - 1] = m.mutated_line
            fpath.write_text("\n".join(lines) + "\n", encoding="utf-8")
            try:
                if target == "program":
                    b = subprocess.run(
                        ["python3", "scripts/build-sbf.py", "--manifest-path", "program/Cargo.toml", "--sbf-out-dir", "target/deploy"],
                        cwd=work, env=env, capture_output=True, text=True, timeout=timeout_sec,
                    )
                    if b.returncode != 0:
                        counts["invalid"] += 1
                        status = "invalid"
                    else:
                        r = subprocess.run(base_cmd, cwd=work, env=env, capture_output=True, text=True, timeout=timeout_sec)
                        combined = r.stdout + "\n" + r.stderr
                        if r.returncode != 0:
                            if "test result: FAILED" in combined or "failures:" in combined:
                                status = "killed"
                            else:
                                status = "invalid"
                        else:
                            status = "survived"
                        counts[status] += 1
                else:
                    r = subprocess.run(base_cmd, cwd=work, env=env, capture_output=True, text=True, timeout=timeout_sec)
                    combined = r.stdout + "\n" + r.stderr
                    if r.returncode != 0:
                        if "test result: FAILED" in combined or "failures:" in combined:
                            counts["killed"] += 1
                            status = "killed"
                        else:
                            counts["invalid"] += 1
                            status = "invalid"
                    else:
                        counts["survived"] += 1
                        status = "survived"
            except subprocess.TimeoutExpired:
                counts["timeout"] += 1
                status = "timeout"
            finally:
                fpath.write_text(orig_text, encoding="utf-8")

            if status == "survived":
                if m.mutant_id in justified:
                    justified_hits.append((m.mutant_id, justified[m.mutant_id]))
                    tag = f"SURVIVED (justified: {justified[m.mutant_id]})"
                else:
                    unjustified_survivors.append(m.mutant_id)
                    tag = "SURVIVED (UNJUSTIFIED)"
            else:
                tag = status.upper()
            print(f"  [{idx:02d}/{len(mutants):02d}] {tag:<28} {m.mutant_id} (L{m.line_no})")

        elapsed = time.monotonic() - t_all
        print(
            f"\nMutation summary ({target}): {len(mutants)} tested in {elapsed:.1f}s — "
            f"killed={counts['killed']}, invalid={counts['invalid']}, "
            f"timeout={counts['timeout']}, survived={counts['survived']} "
            f"(justified={len(justified_hits)}, unjustified={len(unjustified_survivors)})"
        )
        if unjustified_survivors or counts["timeout"] > 0 or counts["invalid"] > 0:
            if unjustified_survivors:
                print("UNJUSTIFIED SURVIVORS:", file=sys.stderr)
                for s in unjustified_survivors:
                    print(f"  - {s}", file=sys.stderr)
            if counts["timeout"] > 0 or counts["invalid"] > 0:
                print(
                    f"FAIL CLOSED: incomplete mutation run (invalid={counts['invalid']}, timeout={counts['timeout']}).",
                    file=sys.stderr,
                )
            return 1
        return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", choices=["stark-core", "program", "program-unit"], default="stark-core")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--max-mutants", type=int, default=None)
    ap.add_argument("--timeout-sec", type=int, default=90)
    ap.add_argument("--test-filter", type=str, default=None)
    ap.add_argument("--match", dest="match_substr", type=str, default=None)
    args = ap.parse_args()

    if args.list:
        for m in discover_mutants(args.target):
            if not args.match_substr or args.match_substr in m.mutant_id:
                print(f"{m.mutant_id}  ({m.rel_path}:{m.line_no})")
        return 0
    return run_mutants(args.target, args.max_mutants, args.timeout_sec, args.test_filter, args.match_substr)


if __name__ == "__main__":
    raise SystemExit(main())
