#!/usr/bin/env bash
set -euo pipefail

# Audren Repeatable Verifiable Build, Cluster Deploy, Program Metadata & OtterSec Attestation Script.
#
# Usage:
#   ./scripts/upgrade-program.sh build-verifiable [--commit <sha>]
#   ./scripts/upgrade-program.sh continuity
#   ./scripts/upgrade-program.sh devnet [--commit <sha>]
#   ./scripts/upgrade-program.sh mainnet [--commit <sha>]
#   ./scripts/upgrade-program.sh metadata <devnet|mainnet> [--commit <sha>]
#   ./scripts/upgrade-program.sh security <devnet|mainnet> [--commit <sha>]
#   ./scripts/upgrade-program.sh idl <devnet|mainnet> [--commit <sha>]
#   ./scripts/upgrade-program.sh verify <mainnet|devnet> [--commit <sha>] [--wait]
#   ./scripts/upgrade-program.sh check <mainnet|devnet>
#   ./scripts/upgrade-program.sh release [--commit <sha>]
#
# Configuration strictly via environment variables (or optional gitignored AUDREN_ENV_FILE):
#   AUDREN_ENV_FILE            Optional path to a local shell env file
#   MAINNET_RPC_URL            Solana Mainnet RPC URL (default public RPC for read-only `check`)
#   DEVNET_RPC_URL             Solana Devnet RPC URL (default public RPC for read-only `check`)
#   AUDREN_KEYPAIR_PATH        Upgrade authority / deployer fee-payer keypair JSON (required for writes)
#   AUDREN_PROGRAM_ID          Canonical program pubkey (default: AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt)
#   AUDREN_PROGRAM_KEYPAIR_PATH Optional program keypair for brand-new deployments
#   AUDREN_PRIORITY_FEE        Compute-unit price in micro-lamports (default: 100000)
#   AUDREN_RUN_VERIFY=1        Also run verify-from-repo after a devnet deploy (mainnet always does)
#   AUDREN_SUBMIT_REMOTE=1     Also submit devnet builds to verify.osec.io; without it `verify devnet --wait` has nothing to wait for
#   AUDREN_WAIT_VERIFY=0       Do not wait for verify.osec.io after a mainnet deploy (default: 1)
#   AUDREN_VERIFY_POLL_ATTEMPTS Number of 15 s polls of verify.osec.io before giving up (default: 60)
#   AUDREN_BASELINE_V1_0_0_ELF, AUDREN_BASELINE_V1_2_0_ELF
#                              Local copies of those released ELFs for `continuity` (default: downloaded; their hashes are pinned)
#   AUDREN_CONTINUITY_RECEIPT  Path to continuity test receipt JSON (default: program/target/deploy/audren.continuity.json)
#
# NEVER commit operator keypairs, private RPC URLs, or secrets to git!

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -n "${AUDREN_ENV_FILE:-}" && -f "$AUDREN_ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$AUDREN_ENV_FILE"
fi

if [[ -d "$HOME/.cargo/bin" && ":$PATH:" != *":$HOME/.cargo/bin:"* ]]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi

# Pinned build & verification parameters (enforced by `idl/verify-idl.py`).
AGAVE_VERSION="4.3.0"
TOOLS_VERSION="v1.57"
SBF_ARCH="v3"
VERIFY_BASE_IMAGE="solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd"
PROGRAM_METADATA_PKG="@solana-program/program-metadata@0.11.0"
REPO_OWNER_NAME="audren-xyz/audren"
REPO_URL="https://github.com/${REPO_OWNER_NAME}"
PROGRAM_LIB_NAME="audren"
# Released ELFs whose accounts must still work after an upgrade: the first release, and the one that v1.3.0 replaced.
# The next program change starts from v1.3.0: move the second pin (and its test in litesvm_e2e.rs) to it then.
BASELINE_V1_0_0_SHA256="395c541bfcc6556c253b2e90ff8e7535f0597230593d820b617b0e44618b5f99"
BASELINE_V1_2_0_SHA256="1e792b05eb2631929ab161bf1b61c1baa24b13d7a77c0b3e06dfa5e92eea8dd0"
PROGRAM_WORKSPACE_PATH="program"

PROGRAM_ID="${AUDREN_PROGRAM_ID:-AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt}"
KEYPAIR="${AUDREN_KEYPAIR_PATH:-}"
PROGRAM_KP="${AUDREN_PROGRAM_KEYPAIR_PATH:-}"
PRIORITY_FEE="${AUDREN_PRIORITY_FEE:-100000}"

VERIFIABLE_SO_PATH="$ROOT/program/target/deploy/${PROGRAM_LIB_NAME}.so"
VERIFIABLE_META_PATH="$ROOT/program/target/deploy/${PROGRAM_LIB_NAME}.verifiable.json"
CONTINUITY_RECEIPT_PATH="${AUDREN_CONTINUITY_RECEIPT:-$ROOT/program/target/deploy/${PROGRAM_LIB_NAME}.continuity.json}"
LOCAL_SO_PATH="$ROOT/target/deploy/${PROGRAM_LIB_NAME}.so"
IDL_PATH="$ROOT/idl/audren.codama.json"
ANCHOR_IDL_PATH="$ROOT/idl/audren.anchor.json"
SECURITY_PATH="$ROOT/idl/security.json"
WASM_PATH="$ROOT/packages/sdk/wasm/audren_prover.wasm"

_CLEANUP_PATHS=()
cleanup() {
  for p in "${_CLEANUP_PATHS[@]:-}"; do
    [[ -n "$p" && -e "$p" ]] && rm -rf "$p" || true
  done
}
trap cleanup EXIT

usage() {
  cat >&2 <<'EOF'
Usage:
  ./scripts/upgrade-program.sh build-verifiable [--commit <sha>]
  ./scripts/upgrade-program.sh continuity
  ./scripts/upgrade-program.sh devnet [--commit <sha>]
  ./scripts/upgrade-program.sh mainnet [--commit <sha>]
  ./scripts/upgrade-program.sh metadata <devnet|mainnet> [--commit <sha>]
  ./scripts/upgrade-program.sh security <devnet|mainnet> [--commit <sha>]
  ./scripts/upgrade-program.sh idl <devnet|mainnet> [--commit <sha>]
  ./scripts/upgrade-program.sh verify <mainnet|devnet> [--commit <sha>] [--wait]
  ./scripts/upgrade-program.sh check <mainnet|devnet>
  ./scripts/upgrade-program.sh release [--commit <sha>]
EOF
  exit 1
}

resolve_commit() {
  local raw="${1:-HEAD}"
  local full
  if ! full="$(git rev-parse --verify "${raw}^{commit}" 2>/dev/null)"; then
    echo "Error: cannot resolve commit '${raw}'." >&2
    exit 1
  fi
  echo "$full"
}

# An RPC URL often contains an API key, and every user of the machine can read command lines. So the CLIs get it from a
# private config file (`printf` is a shell builtin, so writing it starts no process).
RPC_HOME=""
RPC_CONFIG=""
use_rpc() {
  local rpc_url="$1" signer="$KEYPAIR"
  if [[ -z "$RPC_HOME" ]]; then
    RPC_HOME="$(mktemp -d "${TMPDIR:-/tmp}/audren-rpc-XXXXXX")" # mode 0700
    _CLEANUP_PATHS+=("$RPC_HOME")
    RPC_CONFIG="$RPC_HOME/.config/solana/cli/config.yml"
    mkdir -p "$(dirname "$RPC_CONFIG")"
  fi
  if [[ -z "$signer" ]]; then
    # solana-verify wants a keypair in the config even for reads; an unfunded one does.
    signer="$RPC_HOME/read-only.json"
    [[ -f "$signer" ]] || solana-keygen new --no-bip39-passphrase --silent --force -o "$signer" >/dev/null
  fi
  printf -- '---\njson_rpc_url: "%s"\nwebsocket_url: ""\nkeypair_path: "%s"\naddress_labels: {}\ncommitment: "confirmed"\n' \
    "$rpc_url" "$signer" >"$RPC_CONFIG"
}

# The Program Metadata CLI, which reads the same config file from the home directory.
program_metadata() {
  local cache="${npm_config_cache:-$HOME/.npm}" userconfig="${npm_config_userconfig:-$HOME/.npmrc}"
  HOME="$RPC_HOME" npm_config_cache="$cache" npm_config_userconfig="$userconfig" \
    npx --yes "$PROGRAM_METADATA_PKG" "$@"
}

program_hash() {
  solana-verify --config "$RPC_CONFIG" get-program-hash "$PROGRAM_ID" | tail -n 1 | tr -d '[:space:]'
}

# solana-verify 0.5.2 ignores `--config` for this one command and reads the default config file of the home directory,
# so with the operator's own home it would ask whichever cluster that names.
buffer_hash() {
  HOME="$RPC_HOME" solana-verify get-buffer-hash "$1" | tail -n 1 | tr -d '[:space:]'
}

# Prints what a hash command returns, read again for up to a minute until it is the expected hash: solana-verify reads
# "finalized" state, some 13 s behind the "confirmed" transaction that wrote it. The caller still compares the result.
await_hash() {
  local expected="$1" got="" attempt
  shift
  for attempt in {1..12}; do
    got="$("$@")" || got=""
    [[ "$got" == "$expected" ]] && break
    [[ "$attempt" -lt 12 ]] && sleep 5
  done
  printf '%s' "$got"
}

read_version_at_commit() {
  local commit="$1"
  python3 - "$commit" <<'PY'
import re, subprocess, sys
text = subprocess.check_output(["git", "show", f"{sys.argv[1]}:program/Cargo.toml"], text=True)
m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
if not m:
    sys.exit("Error: could not read version from committed program/Cargo.toml")
print(m.group(1))
PY
}

sha256_file() {
  python3 - "$1" <<'PY'
import hashlib, pathlib, sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
}

read_program_version() {
  python3 - "$ROOT/program/Cargo.toml" <<'PY'
import pathlib, re, sys
m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', pathlib.Path(sys.argv[1]).read_text())
if not m:
    sys.exit("Error: could not read version from program/Cargo.toml")
print(m.group(1))
PY
}

require_solana_verify() {
  if ! command -v solana-verify >/dev/null 2>&1; then
    cat >&2 <<'EOF'
Error: `solana-verify` CLI is not installed.
Install pinned v0.5.2 with:
  cargo install solana-verify --git https://github.com/solana-foundation/solana-verifiable-build --tag v0.5.2 --locked
EOF
    exit 1
  fi
  local sv_ver
  sv_ver="$(solana-verify --version 2>/dev/null | awk '{print $2}' || true)"
  if [[ -n "$sv_ver" && "$sv_ver" != "0.5.2" ]]; then
    echo "Warning: solana-verify version is ${sv_ver} (pinned release version is 0.5.2)." >&2
  fi
}

require_keypair() {
  if [[ -z "$KEYPAIR" || ! -f "$KEYPAIR" ]]; then
    echo "Error: AUDREN_KEYPAIR_PATH must point to a readable upgrade authority keypair JSON." >&2
    exit 1
  fi
}

verify_cluster_genesis() {
  local cluster="$1" rpc_url="$2"
  local expected_genesis=""
  case "$cluster" in
    mainnet) expected_genesis="5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d" ;;
    devnet)  expected_genesis="EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG" ;;
    *) usage ;;
  esac
  local actual_genesis
  actual_genesis="$(AUDREN_CHECK_RPC_URL="$rpc_url" python3 - "$cluster" <<'PY'
import json, os, sys, urllib.request
rpc_url, cluster = os.environ["AUDREN_CHECK_RPC_URL"], sys.argv[1]
req = urllib.request.Request(
    rpc_url,
    data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getGenesisHash", "params": []}).encode(),
    headers={"content-type": "application/json"},
)
with urllib.request.urlopen(req, timeout=20) as r:
    body = json.loads(r.read().decode())
res = body.get("result")
if not isinstance(res, str):
    sys.exit(f"Error: getGenesisHash failed for {cluster}: {body}")
print(res.strip())
PY
)"
  if [[ "$actual_genesis" != "$expected_genesis" ]]; then
    echo "Error: RPC genesis mismatch for $cluster (expected $expected_genesis, got $actual_genesis)." >&2
    exit 1
  fi
}

resolve_rpc() {
  local cluster="$1" allow_public="${2:-0}"
  local url=""
  case "$cluster" in
    mainnet)
      url="${MAINNET_RPC_URL:-}"
      [[ -z "$url" && "$allow_public" == "1" ]] && url="https://api.mainnet-beta.solana.com"
      ;;
    devnet)
      url="${DEVNET_RPC_URL:-}"
      [[ -z "$url" && "$allow_public" == "1" ]] && url="https://api.devnet.solana.com"
      ;;
    *) usage ;;
  esac
  if [[ -z "$url" ]]; then
    local upper
    upper="$(printf '%s' "$cluster" | tr '[:lower:]' '[:upper:]')"
    echo "Error: ${upper}_RPC_URL is required." >&2
    exit 1
  fi
  verify_cluster_genesis "$cluster" "$url" >&2
  echo "$url"
}

build_verifiable() {
  local target_ref="${1:-HEAD}"
  require_solana_verify
  command -v docker >/dev/null 2>&1 || { echo "Error: docker is required for verifiable builds." >&2; exit 1; }
  docker info >/dev/null 2>&1 || { echo "Error: Docker daemon is not running. Start Docker Desktop and retry." >&2; exit 1; }

  local head_commit
  head_commit="$(resolve_commit "$target_ref")"

  if [[ "$head_commit" == "$(git rev-parse HEAD)" ]]; then
    python3 "$ROOT/idl/verify-idl.py" --skip-elf-check
    if [[ -n "$(git status --porcelain -- program crates/audren-core crates/audren-stark-core Cargo.toml)" ]]; then
      echo "Error: uncommitted changes exist in program/, crates/audren-core/, crates/audren-stark-core/, or Cargo.toml." >&2
      echo "Commit cleanly before running build-verifiable so the Docker ELF matches committed HEAD." >&2
      exit 1
    fi
  fi

  local program_tree core_tree stark_core_tree root_cargo_blob version
  program_tree="$(git rev-parse "${head_commit}:program")"
  core_tree="$(git rev-parse "${head_commit}:crates/audren-core")"
  stark_core_tree="$(git rev-parse "${head_commit}:crates/audren-stark-core")"
  root_cargo_blob="$(git rev-parse "${head_commit}:Cargo.toml")"
  version="$(read_version_at_commit "$head_commit")"

  local build_dir
  build_dir="$(mktemp -d "${TMPDIR:-/tmp}/audren-verifiable-build-XXXXXX")"
  _CLEANUP_PATHS+=("$build_dir")
  git clone --quiet --no-hardlinks "$ROOT" "$build_dir"
  git -C "$build_dir" checkout --quiet --detach "$head_commit"

  echo "Building deterministic sBPFv3 ELF from committed ${head_commit:0:12} (Agave ${AGAVE_VERSION}, tools ${TOOLS_VERSION}, arch ${SBF_ARCH})..."
  (
    cd "$build_dir"
    solana-verify build \
      --workspace-path "$PROGRAM_WORKSPACE_PATH" \
      --library-name "$PROGRAM_LIB_NAME" \
      --base-image "$VERIFY_BASE_IMAGE" \
      --arch "$SBF_ARCH" \
      --cargo-build-sbf-args="--tools-version ${TOOLS_VERSION}"
  )

  local built_so="$build_dir/$PROGRAM_WORKSPACE_PATH/target/deploy/${PROGRAM_LIB_NAME}.so"
  if [[ ! -f "$built_so" ]]; then
    echo "Error: deterministic Docker build did not produce $built_so" >&2
    exit 1
  fi

  mkdir -p "$(dirname "$VERIFIABLE_SO_PATH")" "$(dirname "$LOCAL_SO_PATH")"
  cp "$built_so" "$VERIFIABLE_SO_PATH"
  cp "$built_so" "$LOCAL_SO_PATH"

  echo "Validating sBPFv3 ELF header, zero-curve gate, and embedded .security.txt..."
  python3 "$ROOT/scripts/build-sbf.py" --check-elf "$VERIFIABLE_SO_PATH"
  (cd "$build_dir" && python3 "$build_dir/idl/verify-idl.py" --require-elf "$VERIFIABLE_SO_PATH")

  local exec_hash
  exec_hash="$(solana-verify get-executable-hash "$VERIFIABLE_SO_PATH" | tail -n 1 | tr -d '[:space:]')"
  echo "solana-verify executable hash: ${exec_hash}"

  python3 - \
    "$VERIFIABLE_SO_PATH" "$VERIFIABLE_META_PATH" "$head_commit" \
    "$program_tree" "$core_tree" "$stark_core_tree" "$root_cargo_blob" \
    "$version" "$exec_hash" "$AGAVE_VERSION" "$TOOLS_VERSION" "$SBF_ARCH" "$VERIFY_BASE_IMAGE" <<'PY'
import datetime, hashlib, json, pathlib, sys
(
    so_path, meta_path, head_commit, program_tree, core_tree, stark_core_tree,
    root_cargo_blob, version, exec_hash, agave_version, tools_version, sbf_arch, base_image,
) = sys.argv[1:]
elf = pathlib.Path(so_path).read_bytes()
elf_sha256 = hashlib.sha256(elf).hexdigest()
trimmed_sha = hashlib.sha256(elf.rstrip(b"\x00")).hexdigest()
if trimmed_sha != exec_hash:
    sys.exit(f"Error: trimmed ELF SHA-256 ({trimmed_sha}) != solana-verify executable hash ({exec_hash})")
meta = {
    "schema_version": 2,
    "version": version,
    "head_commit": head_commit,
    "program_tree": program_tree,
    "core_tree": core_tree,
    "stark_core_tree": stark_core_tree,
    "root_cargo_toml_blob": root_cargo_blob,
    "elf_sha256": elf_sha256,
    "executable_hash": exec_hash,
    "elf_bytes": len(elf),
    "worktree_clean": True,
    "agave_version": agave_version,
    "tools_version": tools_version,
    "sbf_arch": sbf_arch,
    "base_image": base_image,
    "built_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
pathlib.Path(meta_path).write_text(json.dumps(meta, indent=2) + "\n")
print(
    f"Stamped {meta_path}: v{version}, {len(elf)} B, "
    f"raw_sha256={elf_sha256[:16]}..., exec_hash={exec_hash[:16]}..., head={head_commit[:12]}"
)
PY
}

# Prints the path of a released ELF: the given local copy or a download, refused unless it has the pinned hash.
baseline_elf() {
  local version="$1" sha256="$2" path="$3" dir="$4"
  if [[ -z "$path" ]]; then
    path="$dir/audren-${version}.so"
    curl -fsSL "${REPO_URL}/releases/download/${version}/audren.so" -o "$path" || return 1
  fi
  if [[ "$(sha256_file "$path")" != "$sha256" ]]; then
    echo "Error: $path is not the released ${version} ELF (expected SHA-256 ${sha256})." >&2
    return 1
  fi
  echo "$path"
}

# Runs both LiteSVM suites, complete, against the verifiable ELF. The upgrade tests in the first one start from accounts that
# the released v1.0.0 and v1.2.0 programs created. The receipt that a deploy requires is written here, after both suites have
# passed, and nowhere else.
run_continuity() {
  if [[ ! -f "$VERIFIABLE_SO_PATH" || ! -f "$VERIFIABLE_META_PATH" ]]; then
    echo "Error: no verifiable ELF to test ($VERIFIABLE_SO_PATH). Run ./scripts/upgrade-program.sh build-verifiable first." >&2
    exit 1
  fi
  rm -f "$CONTINUITY_RECEIPT_PATH"
  local tmp_dir v1_0_0 v1_2_0
  tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/audren-baseline-XXXXXX")"
  _CLEANUP_PATHS+=("$tmp_dir")
  v1_0_0="$(baseline_elf v1.0.0 "$BASELINE_V1_0_0_SHA256" "${AUDREN_BASELINE_V1_0_0_ELF:-}" "$tmp_dir")"
  v1_2_0="$(baseline_elf v1.2.0 "$BASELINE_V1_2_0_SHA256" "${AUDREN_BASELINE_V1_2_0_ELF:-}" "$tmp_dir")"

  # The suites also load three mock programs, which are not part of the verifiable build.
  local mock
  for mock in mock-router mock-hook mock-cpi-caller; do
    if [[ ! -f "$ROOT/target/deploy/audren_${mock//-/_}.so" ]]; then
      python3 "$ROOT/scripts/build-sbf.py" --manifest-path "tests/$mock/Cargo.toml" --sbf-out-dir target/deploy
    fi
  done

  export AUDREN_VERIFIABLE_ELF="$VERIFIABLE_SO_PATH" AUDREN_VERIFIABLE_MANIFEST="$VERIFIABLE_META_PATH"
  export AUDREN_BASELINE_V1_0_0_ELF="$v1_0_0" AUDREN_BASELINE_V1_2_0_ELF="$v1_2_0"
  cargo test --locked -p audren-client --release --test litesvm_e2e -- --nocapture
  cargo test --locked -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture

  python3 - "$VERIFIABLE_META_PATH" "$VERIFIABLE_SO_PATH" "$CONTINUITY_RECEIPT_PATH" "$BASELINE_V1_0_0_SHA256,$BASELINE_V1_2_0_SHA256" <<'PY'
import hashlib, json, pathlib, sys
meta_path, so_path, receipt_path, baselines = sys.argv[1:]
meta = json.loads(pathlib.Path(meta_path).read_text(encoding="utf-8"))
elf = pathlib.Path(so_path).read_bytes()
if hashlib.sha256(elf).hexdigest() != meta["elf_sha256"]:
    sys.exit("Error: the verifiable ELF changed while it was being tested. Run continuity again.")
receipt = {k: meta[k] for k in ("head_commit", "elf_bytes", "elf_sha256", "executable_hash")}
receipt["upgrade_baselines_sha256"] = baselines.split(",")
receipt["suites"] = {"litesvm_e2e": "passed", "cross_sdk_litesvm": "passed"}
pathlib.Path(receipt_path).write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
print(f"Both suites passed on {meta['elf_sha256'][:16]}..., including upgrades from v1.0.0 and v1.2.0. Wrote {receipt_path}")
PY
}

verify_verifiable_elf_freshness() {
  local expected_commit="$1" expected_version="$2"
  require_solana_verify
  if [[ ! -f "$VERIFIABLE_SO_PATH" || ! -f "$VERIFIABLE_META_PATH" ]]; then
    echo "Error: deterministic ELF or freshness manifest missing ($VERIFIABLE_META_PATH)." >&2
    echo "Run ./scripts/upgrade-program.sh build-verifiable --commit ${expected_commit} first." >&2
    exit 1
  fi
  if [[ "$expected_commit" == "$(git rev-parse HEAD)" && -n "$(git status --porcelain -- program crates/audren-core crates/audren-stark-core Cargo.toml)" ]]; then
    echo "Error: working tree has uncommitted program/core changes." >&2
    exit 1
  fi
  local exp_prog exp_core exp_stark exp_root actual_exec_hash
  exp_prog="$(git rev-parse "${expected_commit}:program")"
  exp_core="$(git rev-parse "${expected_commit}:crates/audren-core")"
  exp_stark="$(git rev-parse "${expected_commit}:crates/audren-stark-core")"
  exp_root="$(git rev-parse "${expected_commit}:Cargo.toml")"
  actual_exec_hash="$(solana-verify get-executable-hash "$VERIFIABLE_SO_PATH" | tail -n 1 | tr -d '[:space:]')"

  python3 - \
    "$VERIFIABLE_META_PATH" "$VERIFIABLE_SO_PATH" "$expected_commit" \
    "$exp_prog" "$exp_core" "$exp_stark" "$exp_root" "$expected_version" \
    "$actual_exec_hash" "$AGAVE_VERSION" "$TOOLS_VERSION" "$SBF_ARCH" "$VERIFY_BASE_IMAGE" <<'PY'
import hashlib, json, pathlib, sys
(
    meta_path, so_path, exp_commit, exp_prog, exp_core, exp_stark, exp_root,
    exp_ver, actual_exec_hash, exp_agave, exp_tools, exp_arch, exp_img,
) = sys.argv[1:]
meta = json.loads(pathlib.Path(meta_path).read_text())
elf = pathlib.Path(so_path).read_bytes()
actual_sha = hashlib.sha256(elf).hexdigest()
trimmed_sha = hashlib.sha256(elf.rstrip(b"\x00")).hexdigest()
if trimmed_sha != actual_exec_hash:
    sys.exit(f"Error: trimmed ELF SHA-256 ({trimmed_sha}) != recomputed executable hash ({actual_exec_hash})")
checks = [
    ("schema_version", meta.get("schema_version"), 2),
    ("worktree_clean", meta.get("worktree_clean"), True),
    ("elf_sha256", meta.get("elf_sha256"), actual_sha),
    ("executable_hash", meta.get("executable_hash"), actual_exec_hash),
    ("elf_bytes", meta.get("elf_bytes"), len(elf)),
    ("version", meta.get("version"), exp_ver),
    ("head_commit", meta.get("head_commit"), exp_commit),
    ("program_tree", meta.get("program_tree"), exp_prog),
    ("core_tree", meta.get("core_tree"), exp_core),
    ("stark_core_tree", meta.get("stark_core_tree"), exp_stark),
    ("root_cargo_toml_blob", meta.get("root_cargo_toml_blob"), exp_root),
    ("agave_version", meta.get("agave_version"), exp_agave),
    ("tools_version", meta.get("tools_version"), exp_tools),
    ("sbf_arch", meta.get("sbf_arch"), exp_arch),
    ("base_image", meta.get("base_image"), exp_img),
]
for k, got, exp in checks:
    if got != exp:
        sys.exit(f"Error: stale or mismatched verifiable ELF ({k}: got={got!r} != expected={exp!r}). Re-run build-verifiable.")
print(f"Verified fresh Docker ELF: v{exp_ver}, {len(elf)} B, raw_sha256={actual_sha[:16]}..., exec_hash={actual_exec_hash}, commit={exp_commit[:12]}")
PY
}

verify_release_assurance() {
  local commit="$1"
  local actual_sha actual_exec actual_bytes
  actual_sha="$(sha256_file "$VERIFIABLE_SO_PATH")"
  actual_exec="$(solana-verify get-executable-hash "$VERIFIABLE_SO_PATH" | tail -n 1 | tr -d '[:space:]')"
  actual_bytes="$(wc -c < "$VERIFIABLE_SO_PATH" | tr -d '[:space:]')"

  # 1. Require local or CI continuity receipt bound to this exact commit and ELF digests
  if [[ ! -f "$CONTINUITY_RECEIPT_PATH" ]]; then
    echo "Error: missing continuity receipt ($CONTINUITY_RECEIPT_PATH) proving live-state upgrade continuity on this exact verifiable ELF." >&2
    echo "Run ./scripts/upgrade-program.sh continuity first." >&2
    exit 1
  fi
  python3 - "$CONTINUITY_RECEIPT_PATH" "$commit" "$actual_bytes" "$actual_sha" "$actual_exec" "$BASELINE_V1_0_0_SHA256,$BASELINE_V1_2_0_SHA256" <<'PY'
import json, pathlib, sys
receipt_path, commit, exp_bytes, exp_sha, exp_exec, exp_baselines = sys.argv[1:]
d = json.loads(pathlib.Path(receipt_path).read_text(encoding="utf-8"))
for k, exp in [
    ("head_commit", commit),
    ("elf_bytes", int(exp_bytes)),
    ("elf_sha256", exp_sha),
    ("executable_hash", exp_exec),
    ("upgrade_baselines_sha256", exp_baselines.split(",")),
]:
    if d.get(k) != exp:
        sys.exit(f"Error: continuity receipt mismatch for {k}: got={d.get(k)!r} != expected={exp!r}")
for suite in ("litesvm_e2e", "cross_sdk_litesvm"):
    if d.get("suites", {}).get(suite) != "passed":
        sys.exit(f"Error: continuity receipt missing passed suite '{suite}': {d.get('suites')}")
print(f"Verified continuity receipt for {commit[:12]} (litesvm_e2e + cross_sdk_litesvm passed on {exp_sha[:16]}...)")
PY

  # 2. Require green GitHub Actions verifier-assurance.yml and ci.yml runs for this exact commit
  if [[ "${AUDREN_SKIP_CI_GATE:-0}" == "1" ]]; then
    echo "Error: AUDREN_SKIP_CI_GATE is disallowed for coordinated Audren releases." >&2
    exit 1
  fi
  command -v gh >/dev/null 2>&1 || { echo "Error: GitHub CLI (gh) is required to verify CI assurance runs for commit ${commit}." >&2; exit 1; }
  local wf runs_json
  for wf in "ci.yml" "verifier-assurance.yml"; do
    runs_json="$(gh run list -R "$REPO_OWNER_NAME" --workflow "$wf" --commit "$commit" --limit 10 --json databaseId,status,conclusion,headSha 2>/dev/null || echo '[]')"
    python3 - "$wf" "$commit" "$runs_json" <<'PY'
import json, sys
wf, commit, raw = sys.argv[1:]
runs = json.loads(raw)
ok = [r for r in runs if r.get("headSha") == commit and r.get("status") == "completed" and r.get("conclusion") == "success"]
if not ok:
    sys.exit(f"Error: no completed successful GitHub Actions run of {wf} found for commit {commit}.")
print(f"Verified green GitHub Actions {wf} run #{ok[0]['databaseId']} for commit {commit[:12]}.")
PY
  done
}

verify_committed_metadata_files() {
  local commit="$1"
  python3 - "$commit" "$ROOT" "$IDL_PATH" "$ANCHOR_IDL_PATH" "$SECURITY_PATH" "$WASM_PATH" <<'PY'
import hashlib, pathlib, subprocess, sys
commit, root, codama, anchor, security, wasm = sys.argv[1:]
pairs = [
    ("idl/audren.codama.json", codama),
    ("idl/audren.anchor.json", anchor),
    ("idl/security.json", security),
    ("packages/sdk/wasm/audren_prover.wasm", wasm),
]
for rel, local_path in pairs:
    committed = subprocess.check_output(["git", "-C", root, "show", f"{commit}:{rel}"])
    disk = pathlib.Path(local_path).read_bytes()
    if committed != disk:
        sys.exit(
            f"Error: working-tree {rel} ({hashlib.sha256(disk).hexdigest()[:16]}...) != "
            f"committed {commit[:12]}:{rel} ({hashlib.sha256(committed).hexdigest()[:16]}...)."
        )
print(f"Verified working-tree IDLs, security.json, and WASM match committed {commit[:12]} byte-for-byte.")
PY
}

verify_cluster_ready_for_artifact() {
  local cluster="$1" commit="$2"
  local version local_hash chain_hash
  version="$(read_version_at_commit "$commit")"
  verify_verifiable_elf_freshness "$commit" "$version"
  verify_release_assurance "$commit"
  verify_committed_metadata_files "$commit"
  python3 "$ROOT/scripts/build-sbf.py" --check-elf "$VERIFIABLE_SO_PATH" >/dev/null
  python3 "$ROOT/idl/verify-idl.py" --require-elf "$VERIFIABLE_SO_PATH" >/dev/null

  local_hash="$(solana-verify get-executable-hash "$VERIFIABLE_SO_PATH" | tail -n 1 | tr -d '[:space:]')"
  chain_hash="$(program_hash)"
  if [[ "$local_hash" != "$chain_hash" ]]; then
    echo "Error: live $cluster executable hash ($chain_hash) != tested ELF executable hash ($local_hash) for commit ${commit}." >&2
    exit 1
  fi
  echo "Verified live $cluster executable hash ($chain_hash) matches tested commit ${commit:0:12}."
}

verify_metadata_roundtrip() {
  local seed="$1" expected_path="$2"
  local tmp_dir fetched attempt
  tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/audren-meta-XXXXXX")"
  _CLEANUP_PATHS+=("$tmp_dir")
  fetched="${tmp_dir}/${seed}.txt"

  for attempt in 1 2 3 4; do
    if program_metadata fetch "$seed" \
      "$PROGRAM_ID" >"$fetched" 2>"${tmp_dir}/fetch.err" &&
      python3 - "$expected_path" "$fetched" "$seed" <<'PY'
import json, pathlib, sys
expected = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
raw = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
start = raw.find("{")
if start == -1:
    sys.exit(1)
dec = json.JSONDecoder()
actual, _ = dec.raw_decode(raw[start:])
if actual != expected:
    sys.exit(1)
print(f"Verified on-chain Program Metadata `{sys.argv[3]}` round-trip parity.")
PY
    then
      return 0
    fi
    if [[ "$attempt" -lt 4 ]]; then
      sleep 3
    fi
  done
  cat "${tmp_dir}/fetch.err" >&2
  echo "Error: on-chain Program Metadata '$seed' could not be read, or does not match $expected_path (4 attempts)." >&2
  return 1
}

publish_security() {
  local cluster="$1" commit="$2"
  require_keypair
  commit="$(resolve_commit "$commit")"
  verify_cluster_ready_for_artifact "$cluster" "$commit"
  echo "Publishing canonical security metadata ($SECURITY_PATH) for $PROGRAM_ID on $cluster (commit ${commit:0:12})..."
  program_metadata write security \
    "$PROGRAM_ID" \
    "$SECURITY_PATH" \
    --format json \
    --keypair "$KEYPAIR"
  verify_metadata_roundtrip security "$SECURITY_PATH"
}

publish_idl() {
  local cluster="$1" commit="$2"
  require_keypair
  commit="$(resolve_commit "$commit")"
  verify_cluster_ready_for_artifact "$cluster" "$commit"
  local tmp_dir min_idl write_log
  tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/audren-idl-XXXXXX")"
  _CLEANUP_PATHS+=("$tmp_dir")
  min_idl="${tmp_dir}/audren.codama.min.json"
  write_log="${tmp_dir}/write-idl.log"

  python3 - "$IDL_PATH" "$min_idl" <<'PY'
import json, pathlib, sys
obj = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
out = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
pathlib.Path(sys.argv[2]).write_text(out, encoding="utf-8")
print(f"Minified Codama IDL: {len(out)} B")
PY

  echo "Publishing canonical Codama IDL ($IDL_PATH) for $PROGRAM_ID on $cluster..."
  if ! program_metadata write idl \
    "$PROGRAM_ID" \
    "$min_idl" \
    --format json \
    --keypair "$KEYPAIR" >"$write_log" 2>&1; then
    cat "$write_log" >&2
    echo "Direct IDL upload failed; retrying via explicit buffer creation..." >&2
    local buf_out buf_addr
    buf_out="$(program_metadata create-buffer "$min_idl" --format json --keypair "$KEYPAIR" 2>&1)"
    echo "$buf_out"
    buf_addr="$(python3 - "$buf_out" <<'PY'
import re, sys
m = re.search(r"\b([1-9A-HJ-NP-Za-km-z]{32,44})\b", sys.argv[1])
if not m:
    sys.exit("Error: could not parse buffer address from create-buffer output")
print(m.group(1))
PY
)"
    if ! program_metadata write idl \
      "$PROGRAM_ID" \
      --buffer "$buf_addr" \
      --close-buffer \
      --keypair "$KEYPAIR"; then
      program_metadata close-buffer "$buf_addr" --keypair "$KEYPAIR" >/dev/null 2>&1 || true
      exit 1
    fi
  else
    cat "$write_log"
  fi
  verify_metadata_roundtrip idl "$IDL_PATH"
}

verify_onchain_build() {
  local cluster="$1" commit="$2" wait_remote="${3:-0}"
  require_solana_verify
  require_keypair
  commit="$(resolve_commit "$commit")"
  verify_cluster_ready_for_artifact "$cluster" "$commit"

  local uploader
  uploader="$(solana-keygen pubkey "$KEYPAIR")"

  echo "Verifying $PROGRAM_ID on $cluster against ${REPO_URL}@${commit} and writing Otter Verify PDA..."
  solana-verify --config "$RPC_CONFIG" verify-from-repo \
    --keypair "$KEYPAIR" \
    --program-id "$PROGRAM_ID" \
    --commit-hash "$commit" \
    --workspace-path "$PROGRAM_WORKSPACE_PATH" \
    --library-name "$PROGRAM_LIB_NAME" \
    --base-image "$VERIFY_BASE_IMAGE" \
    --arch "$SBF_ARCH" \
    --cargo-build-sbf-args="--tools-version ${TOOLS_VERSION}" \
    --skip-prompt \
    "$REPO_URL"

  if [[ "$cluster" == "mainnet" || "${AUDREN_SUBMIT_REMOTE:-0}" == "1" ]]; then
    echo "Submitting remote verification job to OtterSec (verify.osec.io) for uploader $uploader..."
    local attempt submitted=0
    for attempt in 1 2 3; do
      if solana-verify --config "$RPC_CONFIG" remote submit-job \
        --program-id "$PROGRAM_ID" \
        --uploader "$uploader"; then
        submitted=1
        break
      fi
      echo "Waiting 5s for Otter Verify PDA propagation before retry (${attempt}/3)..." >&2
      sleep 5
    done
    if [[ "$submitted" != "1" ]]; then
      echo "Error: failed to submit remote verification job to verify.osec.io." >&2
      exit 1
    fi
    if [[ "$wait_remote" == "1" ]]; then
      poll_ottersec_verified "$commit"
    fi
  fi
}

poll_ottersec_verified() {
  local commit="$1"
  local expected_exec_hash=""
  if [[ -f "$VERIFIABLE_SO_PATH" ]]; then
    expected_exec_hash="$(solana-verify get-executable-hash "$VERIFIABLE_SO_PATH" | tail -n 1 | tr -d '[:space:]')"
  fi
  local max_polls="${AUDREN_VERIFY_POLL_ATTEMPTS:-60}"
  local poll_attempt status_json
  for ((poll_attempt = 1; poll_attempt <= max_polls; poll_attempt++)); do
    status_json="$(curl -fsS "https://verify.osec.io/status/${PROGRAM_ID}" || echo '{}')"
    if python3 - "$status_json" "$commit" "$expected_exec_hash" <<'PY'
import json, sys
try:
    d = json.loads(sys.argv[1])
except Exception:
    sys.exit(1)
commit, exp_hash = sys.argv[2], sys.argv[3]
ok = (
    isinstance(d, dict)
    and d.get("is_verified") is True
    and (not commit or d.get("commit") == commit)
    and (not exp_hash or (d.get("on_chain_hash") == exp_hash and d.get("executable_hash") == exp_hash))
)
sys.exit(0 if ok else 1)
PY
    then
      echo "OtterSec remote attestation CONFIRMED: $status_json"
      return 0
    fi
    echo "Waiting 15s for verify.osec.io attestation (${poll_attempt}/${max_polls})..." >&2
    sleep 15
  done
  echo "Error: verify.osec.io did not finish attesting commit ${commit} within $((max_polls * 15))s." >&2
  echo "Latest status: ${status_json}" >&2
  return 1
}

deploy_cluster() {
  local cluster="$1" commit="$2"
  require_keypair
  require_solana_verify
  if [[ "${ALLOW_UNVERIFIED_DEPLOY:-0}" == "1" ]]; then
    echo "Error: ALLOW_UNVERIFIED_DEPLOY is disallowed for coordinated Audren releases. Build and verify via build-verifiable." >&2
    exit 1
  fi
  commit="$(resolve_commit "$commit")"
  local rpc_url version so_path
  rpc_url="$(resolve_rpc "$cluster" 0)"
  use_rpc "$rpc_url"
  version="$(read_version_at_commit "$commit")"
  python3 "$ROOT/idl/verify-idl.py" --skip-elf-check

  verify_verifiable_elf_freshness "$commit" "$version"
  verify_release_assurance "$commit"
  verify_committed_metadata_files "$commit"
  so_path="$VERIFIABLE_SO_PATH"

  python3 "$ROOT/scripts/build-sbf.py" --check-elf "$so_path"
  python3 "$ROOT/idl/verify-idl.py" --require-elf "$so_path"

  local elf_bytes current_len extra_bytes
  elf_bytes="$(wc -c < "$so_path" | tr -d '[:space:]')"
  current_len="$(solana --config "$RPC_CONFIG" program show "$PROGRAM_ID" 2>/dev/null | awk '/Data Length:/ {print $3}' || echo "0")"
  if [[ -n "$current_len" && "$current_len" -gt 0 && "$elf_bytes" -gt "$current_len" ]]; then
    extra_bytes=$((elf_bytes - current_len + 16384))
    echo "Extending ProgramData on $cluster by ${extra_bytes} bytes (current ${current_len} B < ELF ${elf_bytes} B)..."
    solana --config "$RPC_CONFIG" program extend "$PROGRAM_ID" "$extra_bytes" \
      --keypair "$KEYPAIR" \
      --payer "$KEYPAIR" \
      --commitment confirmed
  fi

  local prog_arg="$PROGRAM_ID"
  if [[ -n "$PROGRAM_KP" && -f "$PROGRAM_KP" ]]; then
    prog_arg="$PROGRAM_KP"
  fi

  local buf_kp buf_addr
  buf_kp="$(mktemp "${TMPDIR:-/tmp}/audren-buf-XXXXXX")"
  _CLEANUP_PATHS+=("$buf_kp")
  solana-keygen new --no-bip39-passphrase --silent --force -o "$buf_kp" >/dev/null
  buf_addr="$(solana-keygen pubkey "$buf_kp")"

  echo "Step 1/4: Writing sBPFv3 ELF (${elf_bytes} B) to buffer ${buf_addr} on $cluster (priority fee ${PRIORITY_FEE} micro-lamports)..."
  local wb_ok=0 wb_attempt
  for wb_attempt in 1 2; do
    if solana --config "$RPC_CONFIG" program write-buffer "$so_path" \
      --keypair "$KEYPAIR" \
      --buffer "$buf_kp" \
      --buffer-authority "$KEYPAIR" \
      --with-compute-unit-price "$PRIORITY_FEE" \
      --max-sign-attempts 15 \
      --commitment confirmed \
      --use-rpc; then
      wb_ok=1
      break
    fi
    if [[ "$wb_attempt" -lt 2 ]]; then
      echo "write-buffer attempt ${wb_attempt} incomplete; resuming missing chunks in buffer ${buf_addr}..." >&2
      sleep 3
    fi
  done
  if [[ "$wb_ok" != "1" ]]; then
    echo "write-buffer failed; closing buffer ${buf_addr} to reclaim SOL rent..." >&2
    solana --config "$RPC_CONFIG" program close "$buf_addr" --keypair "$KEYPAIR" --authority "$KEYPAIR" --bypass-warning || true
    exit 1
  fi

  local local_hash written_hash
  local_hash="$(solana-verify get-executable-hash "$so_path" | tail -n 1 | tr -d '[:space:]')"
  # A read that fails leaves the hash empty, so that the buffer is closed below and its rent comes back.
  written_hash="$(await_hash "$local_hash" buffer_hash "$buf_addr")"
  if [[ "$written_hash" != "$local_hash" ]]; then
    echo "Error: the buffer's hash is ${written_hash:-unreadable}, and the tested ELF's is $local_hash. Nothing was deployed; closing the buffer..." >&2
    solana --config "$RPC_CONFIG" program close "$buf_addr" --keypair "$KEYPAIR" --authority "$KEYPAIR" --bypass-warning || true
    exit 1
  fi

  echo "Step 2/4: Deploying buffer $buf_addr to $PROGRAM_ID on $cluster..."
  if ! solana --config "$RPC_CONFIG" program deploy \
    --keypair "$KEYPAIR" \
    --buffer "$buf_addr" \
    --program-id "$prog_arg" \
    --upgrade-authority "$KEYPAIR" \
    --with-compute-unit-price "$PRIORITY_FEE" \
    --max-sign-attempts 15 \
    --use-rpc \
    --commitment confirmed; then
    echo "Deploy failed; closing temporary buffer $buf_addr to reclaim SOL rent..." >&2
    solana --config "$RPC_CONFIG" program close "$buf_addr" --keypair "$KEYPAIR" --authority "$KEYPAIR" --bypass-warning || true
    exit 1
  fi

  local chain_hash
  chain_hash="$(await_hash "$local_hash" program_hash)"
  if [[ "$local_hash" != "$chain_hash" ]]; then
    echo "Error: on-chain executable hash ($chain_hash) != local ELF hash ($local_hash)!" >&2
    exit 1
  fi
  echo "Confirmed live $cluster on-chain executable hash: $chain_hash"

  echo "Step 3/4: Publishing & verifying Solana Program Metadata (security + idl) on $cluster..."
  publish_security "$cluster" "$commit"
  publish_idl "$cluster" "$commit"

  if [[ "$cluster" == "mainnet" || "${AUDREN_RUN_VERIFY:-0}" == "1" ]]; then
    echo "Step 4/4: Writing Otter Verify PDA & submitting OtterSec remote attestation..."
    verify_onchain_build "$cluster" "$commit" "${AUDREN_WAIT_VERIFY:-1}"
  else
    echo "Step 4/4: Skipping Mainnet OtterSec remote attestation on $cluster (set AUDREN_RUN_VERIFY=1 to run verify-from-repo)."
  fi
}

check_compliance() {
  local cluster="$1"
  local rpc_url
  rpc_url="$(resolve_rpc "$cluster" 1)"
  use_rpc "$rpc_url"

  echo "=== Audren On-Chain Compliance Check ($cluster · $PROGRAM_ID) ==="
  python3 "$ROOT/idl/verify-idl.py" --skip-elf-check

  echo "1. Checking on-chain ProgramData executable hash..."
  require_solana_verify
  local chain_hash=""
  chain_hash="$(program_hash)"
  echo "   Live $cluster executable hash: $chain_hash"
  python3 - "$chain_hash" "$ROOT/apps/web/lib/protocol.ts" "$cluster" <<'PY'
import pathlib, re, sys
chain_hash, proto_path, cluster = sys.argv[1], sys.argv[2], sys.argv[3]
proto = pathlib.Path(proto_path).read_text(encoding="utf-8")
m_hash = re.search(r'programExecutableHash:\s*"([0-9a-f]{64})"', proto)
if not m_hash:
    sys.exit("Error: programExecutableHash not pinned in apps/web/lib/protocol.ts")
if chain_hash != m_hash.group(1):
    sys.exit(f"Error: Live {cluster} executable hash ({chain_hash}) != pinned protocol.ts ({m_hash.group(1)})")
print(f"   Live {cluster} executable hash matches pinned protocol.ts ({chain_hash})")
PY

  echo "2. Checking on-chain Solana Program Metadata (security + idl)..."
  verify_metadata_roundtrip security "$SECURITY_PATH"
  verify_metadata_roundtrip idl "$IDL_PATH"

  if [[ "$cluster" == "mainnet" ]]; then
    echo "3. Checking OtterSec Verified Build (https://verify.osec.io/status/${PROGRAM_ID})..."
    local status_json
    status_json="$(curl -fsS "https://verify.osec.io/status/${PROGRAM_ID}")"
    python3 - "$status_json" "$chain_hash" "$ROOT/apps/web/lib/protocol.ts" <<'PY'
import json, pathlib, re, sys
d = json.loads(sys.argv[1])
chain_hash = sys.argv[2]
proto = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8")
if d.get("is_verified") is not True:
    sys.exit(f"Error: OtterSec status is NOT verified: {d}")
if chain_hash and d.get("on_chain_hash") != chain_hash:
    sys.exit(f"Error: OtterSec on_chain_hash ({d.get('on_chain_hash')}) != live chain hash ({chain_hash})")
if d.get("on_chain_hash") != d.get("executable_hash"):
    sys.exit(f"Error: OtterSec executable_hash mismatch: {d}")
m_hash = re.search(r'programExecutableHash:\s*"([0-9a-f]{64})"', proto)
m_commit = re.search(r'verifiedCommit:\s*"([0-9a-f]{40})"', proto)
if not (m_hash and m_commit):
    sys.exit("Error: programExecutableHash and verifiedCommit must both be pinned in apps/web/lib/protocol.ts")
if m_hash.group(1) != d.get("on_chain_hash"):
    sys.exit(f"Error: protocol.ts programExecutableHash ({m_hash.group(1)}) != OtterSec ({d.get('on_chain_hash')})")
if m_commit.group(1) != d.get("commit"):
    sys.exit(f"Error: protocol.ts verifiedCommit ({m_commit.group(1)}) != OtterSec ({d.get('commit')})")
print(f"   OtterSec Verified Build OK: hash={d['on_chain_hash']} commit={d['commit']}")
PY
  fi
  echo "ALL COMPLIANCE CHECKS PASSED ($cluster)."
}

publish_github_release() {
  local commit="$1"
  command -v gh >/dev/null 2>&1 || { echo "Error: GitHub CLI (gh) is required." >&2; exit 1; }
  require_solana_verify
  commit="$(resolve_commit "$commit")"

  local version tag exec_hash raw_sha elf_bytes wasm_sha codama_sha anchor_sha security_sha
  version="$(read_version_at_commit "$commit")"
  tag="v${version}"

  verify_verifiable_elf_freshness "$commit" "$version"
  verify_release_assurance "$commit"
  verify_committed_metadata_files "$commit"

  exec_hash="$(solana-verify get-executable-hash "$VERIFIABLE_SO_PATH" | tail -n 1 | tr -d '[:space:]')"
  raw_sha="$(sha256_file "$VERIFIABLE_SO_PATH")"
  elf_bytes="$(wc -c < "$VERIFIABLE_SO_PATH" | tr -d '[:space:]')"
  wasm_sha="$(sha256_file "$WASM_PATH")"
  codama_sha="$(sha256_file "$IDL_PATH")"
  anchor_sha="$(sha256_file "$ANCHOR_IDL_PATH")"
  security_sha="$(sha256_file "$SECURITY_PATH")"

  # Verify OtterSec remote attestation for this exact commit & hashes BEFORE creating any tag or release
  poll_ottersec_verified "$commit"

  local tmp_dir sha_file notes_file
  tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/audren-release-XXXXXX")"
  _CLEANUP_PATHS+=("$tmp_dir")
  sha_file="${tmp_dir}/audren.so.sha256"
  notes_file="${tmp_dir}/release-notes.md"

  cat >"$sha_file" <<EOF
# Audren v${version} Deterministic sBPFv3 Verifiable Build
# Commit: ${commit}
# Base Image: ${VERIFY_BASE_IMAGE}
# solana-verify executable hash: ${exec_hash}
# ELF bytes: ${elf_bytes}
${raw_sha}  audren.so
${wasm_sha}  audren_prover.wasm
${codama_sha}  audren.codama.json
${anchor_sha}  audren.anchor.json
${security_sha}  security.json
EOF

  cat >"$notes_file" <<EOF
# Audren ${tag} — Verifiable Post-Quantum Solana Release

| Artifact | Value |
|---|---|
| **Program ID (Mainnet & Devnet)** | \`${PROGRAM_ID}\` |
| **Verified Commit** | \`${commit}\` |
| **Docker Verifiable ELF (\`audren.so\`)** | \`${elf_bytes} B\` · SHA-256 \`${raw_sha}\` |
| **\`solana-verify\` Executable Hash** | \`${exec_hash}\` |
| **OtterSec Attestation** | [verify.osec.io/status/${PROGRAM_ID}](https://verify.osec.io/status/${PROGRAM_ID}) · [Solana Explorer Verified Build](https://explorer.solana.com/address/${PROGRAM_ID}/verified-build) |
| **Browser/Node WASM Prover** | \`audren_prover.wasm\` · SHA-256 \`${wasm_sha}\` (\`0 B\` proving key) |
| **Codama / Anchor IDLs & Security Metadata** | \`audren.codama.json\` (\`${codama_sha:0:16}…\`), \`audren.anchor.json\` (\`${anchor_sha:0:16}…\`), \`security.json\` (\`${security_sha:0:16}…\`) — published via \`${PROGRAM_METADATA_PKG}\` on Mainnet & Devnet |

## Independent Reproduction

\`\`\`bash
solana-verify verify-from-repo -um \\
  --program-id ${PROGRAM_ID} \\
  --commit-hash ${commit} \\
  --workspace-path ${PROGRAM_WORKSPACE_PATH} \\
  --library-name ${PROGRAM_LIB_NAME} \\
  --base-image ${VERIFY_BASE_IMAGE} \\
  --arch ${SBF_ARCH} \\
  --cargo-build-sbf-args="--tools-version ${TOOLS_VERSION}" \\
  ${REPO_URL}
\`\`\`
EOF

  # Immutable tag check: never force-move an existing local or remote tag!
  if git rev-parse --verify "refs/tags/${tag}" >/dev/null 2>&1; then
    local existing_local
    existing_local="$(git rev-parse "${tag}^{commit}")"
    if [[ "$existing_local" != "$commit" ]]; then
      echo "Error: local tag ${tag} already points to ${existing_local} (refusing to move to ${commit})." >&2
      exit 1
    fi
  else
    git tag "$tag" "$commit"
  fi

  local remote_tag_sha=""
  remote_tag_sha="$(git ls-remote --tags origin "refs/tags/${tag}^{}" "refs/tags/${tag}" | awk 'END {print $1}')"
  if [[ -n "$remote_tag_sha" ]]; then
    if [[ "$remote_tag_sha" != "$commit" ]]; then
      echo "Error: remote tag ${tag} already points to ${remote_tag_sha} (refusing to force-move to ${commit})." >&2
      exit 1
    fi
  else
    git push origin "refs/tags/${tag}"
  fi

  if gh release view "$tag" -R "$REPO_OWNER_NAME" >/dev/null 2>&1; then
    echo "Release ${tag} already exists on ${REPO_OWNER_NAME}; verifying byte-for-byte idempotency..."
    local dl_dir="${tmp_dir}/existing-assets"
    mkdir -p "$dl_dir"
    gh release download "$tag" -R "$REPO_OWNER_NAME" --dir "$dl_dir"
    python3 - "$dl_dir" \
      "$VERIFIABLE_SO_PATH" "$sha_file" "$WASM_PATH" "$IDL_PATH" "$ANCHOR_IDL_PATH" "$SECURITY_PATH" <<'PY'
import hashlib, pathlib, sys
dl_dir = pathlib.Path(sys.argv[1])
expected_files = {
    "audren.so": pathlib.Path(sys.argv[2]),
    "audren.so.sha256": pathlib.Path(sys.argv[3]),
    "audren_prover.wasm": pathlib.Path(sys.argv[4]),
    "audren.codama.json": pathlib.Path(sys.argv[5]),
    "audren.anchor.json": pathlib.Path(sys.argv[6]),
    "security.json": pathlib.Path(sys.argv[7]),
}
actual_names = {p.name for p in dl_dir.iterdir() if p.is_file()}
if actual_names != set(expected_files.keys()):
    sys.exit(f"Error: existing release assets {sorted(actual_names)} != expected {sorted(expected_files.keys())}; refusing to replace release.")
for name, exp_path in expected_files.items():
    got = (dl_dir / name).read_bytes()
    exp = exp_path.read_bytes()
    if got != exp:
        sys.exit(
            f"Error: existing release asset {name} ({hashlib.sha256(got).hexdigest()[:16]}...) != "
            f"candidate ({hashlib.sha256(exp).hexdigest()[:16]}...); refusing to clobber immutable release."
        )
print("Existing GitHub Release matches commit and all 6 assets byte-for-byte (idempotent).")
PY
    return 0
  fi

  gh release create "$tag" -R "$REPO_OWNER_NAME" \
    --target "$commit" \
    --title "Audren ${tag}" \
    --notes-file "$notes_file" \
    "$VERIFIABLE_SO_PATH" \
    "$sha_file" \
    "$WASM_PATH" \
    "$IDL_PATH" \
    "$ANCHOR_IDL_PATH" \
    "$SECURITY_PATH"
  echo "Published immutable GitHub Release ${tag} (${REPO_URL}/releases/tag/${tag})."
}

CMD="${1:-help}"
shift || true

COMMIT_ARG=""
WAIT_FLAG="0"
CLUSTER_ARG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --commit)
      COMMIT_ARG="${2:-}"
      shift 2
      ;;
    --wait)
      WAIT_FLAG="1"
      shift
      ;;
    devnet|mainnet)
      CLUSTER_ARG="$1"
      shift
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage
      ;;
  esac
done

case "$CMD" in
  build-verifiable)
    COMMIT_ARG="$(resolve_commit "${COMMIT_ARG:-HEAD}")"
    build_verifiable "$COMMIT_ARG"
    ;;
  continuity)
    run_continuity
    ;;
  devnet|mainnet)
    COMMIT_ARG="$(resolve_commit "${COMMIT_ARG:-HEAD}")"
    deploy_cluster "$CMD" "$COMMIT_ARG"
    ;;
  metadata)
    [[ -n "$CLUSTER_ARG" ]] || usage
    COMMIT_ARG="$(resolve_commit "${COMMIT_ARG:-HEAD}")"
    RPC_URL="$(resolve_rpc "$CLUSTER_ARG" 0)" # on its own line, so that a failure ends the script
    use_rpc "$RPC_URL"
    publish_security "$CLUSTER_ARG" "$COMMIT_ARG"
    publish_idl "$CLUSTER_ARG" "$COMMIT_ARG"
    ;;
  security)
    [[ -n "$CLUSTER_ARG" ]] || usage
    COMMIT_ARG="$(resolve_commit "${COMMIT_ARG:-HEAD}")"
    RPC_URL="$(resolve_rpc "$CLUSTER_ARG" 0)" # on its own line, so that a failure ends the script
    use_rpc "$RPC_URL"
    publish_security "$CLUSTER_ARG" "$COMMIT_ARG"
    ;;
  idl)
    [[ -n "$CLUSTER_ARG" ]] || usage
    COMMIT_ARG="$(resolve_commit "${COMMIT_ARG:-HEAD}")"
    RPC_URL="$(resolve_rpc "$CLUSTER_ARG" 0)" # on its own line, so that a failure ends the script
    use_rpc "$RPC_URL"
    publish_idl "$CLUSTER_ARG" "$COMMIT_ARG"
    ;;
  verify)
    [[ -n "$CLUSTER_ARG" ]] || usage
    COMMIT_ARG="$(resolve_commit "${COMMIT_ARG:-HEAD}")"
    RPC_URL="$(resolve_rpc "$CLUSTER_ARG" 0)" # on its own line, so that a failure ends the script
    use_rpc "$RPC_URL"
    verify_onchain_build "$CLUSTER_ARG" "$COMMIT_ARG" "$WAIT_FLAG"
    ;;
  check)
    [[ -n "$CLUSTER_ARG" ]] || usage
    check_compliance "$CLUSTER_ARG"
    ;;
  release)
    COMMIT_ARG="$(resolve_commit "${COMMIT_ARG:-HEAD}")"
    publish_github_release "$COMMIT_ARG"
    ;;
  *)
    usage
    ;;
esac
