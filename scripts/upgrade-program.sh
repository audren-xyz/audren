#!/usr/bin/env bash
set -euo pipefail

# Audren release, upgrade, Program Metadata, and Verified Build operator script.
#
# Every program upgrade automatically enforces release compliance:
#   1. Local drift verification (`idl/verify-idl.py`: IDLs, @audren-xyz/sdk, security.json,
#      embedded .security.txt, Cargo.toml versions, and pinned Agave/sBPFv3 toolchain).
#   2. sBPFv3 ELF64 header verification (`scripts/build-sbf.py --check-elf`) and, on Mainnet,
#      ELF-to-HEAD freshness verification against `program/target/deploy/audren.verifiable.json`
#      (`elf_sha256`, `head_commit`, `program_tree`, `core_tree`, `version`, `worktree_clean`).
#   3. Program deployment (auto-extending ProgramData if the new sBPFv3 ELF exceeds current capacity,
#      two-step `write-buffer --use-rpc` + `deploy --buffer --use-rpc` on Mainnet to eliminate
#      UDP/QUIC chunk drops and orphaned buffer leaks), followed by idempotent v2 Pool #0
#      initialization (`InitPool 0x10`, unless `SKIP_INIT_POOL=1`).
#   4. Automatic Solana Program Metadata sync (`security` + `idl`) with round-trip verification.
#   5. On Mainnet: automatic Solana Verified Build attestation (Otter Verify PDA update +
#      remote job submission to `verify.osec.io`), followed by `./scripts/upgrade-program.sh release
#      --commit <sha>` (or `PUBLISH_RELEASE_NOW=1` after readiness checks) to cut the GitHub
#      tag + Release (`v<version>` with verified ELF, SHA-256, `audren_joinsplit.pk`,
#      `audren_joinsplit.upk`, `transcript.json`, IDLs, and `security.json`), requiring a clean pushed
#      commit and deterministic Docker build (`build-verifiable`) unless `ALLOW_UNVERIFIED_DEPLOY=1`.
#      (Binary ELF/proving-key/transcript assets remain frozen at the tagged release commit; IDL and
#      `security.json` metadata assets may be refreshed via `--clobber` without altering the tag.)
#
# Configuration is read strictly from environment variables (or an operator-supplied `AUDREN_ENV_FILE`):
#   AUDREN_ENV_FILE      - Optional path to a local shell env file
#   MAINNET_RPC_URL      - Solana Mainnet RPC URL
#   DEVNET_RPC_URL       - Solana Devnet RPC URL
#   AUDREN_KEYPAIR_PATH  - Upgrade authority / fee payer keypair JSON (required for signing/deploy commands)
#   AUDREN_PROGRAM_ID    - Target program ID (default: AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3)
#   AUDREN_SO_PATH       - Optional explicit path to sBPFv3 `.so` artifact
#
# Usage:
#   ./scripts/upgrade-program.sh build-verifiable
#   ./scripts/upgrade-program.sh prepare-buffer <devnet|mainnet> --authority <MULTISIG_PUBKEY> [--commit <sha>]
#   ./scripts/upgrade-program.sh devnet
#   ./scripts/upgrade-program.sh mainnet [--commit <sha>]
#   ./scripts/upgrade-program.sh metadata <devnet|mainnet>
#   ./scripts/upgrade-program.sh idl <devnet|mainnet>
#   ./scripts/upgrade-program.sh security <devnet|mainnet>
#   ./scripts/upgrade-program.sh verify <mainnet|devnet> [--commit <sha>]
#   ./scripts/upgrade-program.sh release [--commit <sha>]
#   ./scripts/upgrade-program.sh check <devnet|mainnet>

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -n "${AUDREN_ENV_FILE:-}" && -f "$AUDREN_ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$AUDREN_ENV_FILE"
fi

if [[ -d "$HOME/.cargo/bin" && ":$PATH:" != *":$HOME/.cargo/bin:"* ]]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi

# Pinned build & verification parameters (cross-checked by `idl/verify-idl.py`).
AGAVE_VERSION="4.3.0"
TOOLS_VERSION="v1.57"
SBF_ARCH="v3"
VERIFY_BASE_IMAGE="solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd"
PROGRAM_METADATA_PKG="@solana-program/program-metadata@0.11.0"
REPO_OWNER_NAME="audren-xyz/audren"
REPO_URL="https://github.com/${REPO_OWNER_NAME}"
PROGRAM_LIB_NAME="audren"
PROGRAM_WORKSPACE_PATH="program"

PROGRAM_ID="${AUDREN_PROGRAM_ID:-AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3}"
KEYPAIR="${AUDREN_KEYPAIR_PATH:-}"
VERIFIABLE_SO_PATH="$ROOT/program/target/deploy/audren.so"
VERIFIABLE_META_PATH="$ROOT/program/target/deploy/audren.verifiable.json"
LOCAL_SO_PATH="$ROOT/target/deploy/audren.so"
IDL_PATH="$ROOT/idl/audren.codama.json"
SECURITY_PATH="$ROOT/idl/security.json"

usage() {
  cat >&2 <<'EOF'
Usage:
  ./scripts/upgrade-program.sh build-verifiable
  ./scripts/upgrade-program.sh prepare-buffer <devnet|mainnet> --authority <MULTISIG_PUBKEY> [--commit <sha>]
  ./scripts/upgrade-program.sh devnet
  ./scripts/upgrade-program.sh mainnet [--commit <sha>]
  ./scripts/upgrade-program.sh metadata <devnet|mainnet>
  ./scripts/upgrade-program.sh idl <devnet|mainnet>
  ./scripts/upgrade-program.sh security <devnet|mainnet>
  ./scripts/upgrade-program.sh verify <mainnet|devnet> [--commit <sha>]
  ./scripts/upgrade-program.sh release [--commit <sha>] [--receipt <path>]
  ./scripts/upgrade-program.sh check <devnet|mainnet>
EOF
  exit 1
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
  actual_genesis="$(python3 - "$rpc_url" "$cluster" <<'PY'
import json, re, sys, urllib.error, urllib.request
rpc_url, cluster = sys.argv[1], sys.argv[2]
try:
    req = urllib.request.Request(
        rpc_url,
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getGenesisHash", "params": []}).encode(),
        headers={"content-type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        body = json.loads(r.read().decode())
except urllib.error.HTTPError as exc:
    sys.exit(f"Error: getGenesisHash RPC request failed for --cluster {cluster}: HTTP {exc.code}")
except Exception as exc:
    sys.exit(f"Error: getGenesisHash RPC request failed for --cluster {cluster}: {type(exc).__name__}")
res = body.get("result") if isinstance(body, dict) else None
if not isinstance(body, dict) or "error" in body or not isinstance(res, str):
    err_obj = body.get("error") if isinstance(body, dict) else None
    err_code = err_obj.get("code") if isinstance(err_obj, dict) else None
    detail = f"RPC error code {err_code}" if isinstance(err_code, int) else "RPC error or empty result"
    sys.exit(f"Error: getGenesisHash RPC failed for --cluster {cluster}: {detail}")
trimmed = res.strip()
if not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", trimmed):
    sys.exit(f"Error: getGenesisHash returned malformed non-base58 genesis response for --cluster {cluster}")
print(trimmed)
PY
)"
  if [[ "$actual_genesis" != "$expected_genesis" ]]; then
    echo "Error: RPC endpoint genesis hash mismatch for --cluster $cluster! Expected $expected_genesis, got $actual_genesis (check MAINNET_RPC_URL / DEVNET_RPC_URL)." >&2
    exit 1
  fi
}

resolve_rpc() {
  local cluster="$1"
  local url=""
  case "$cluster" in
    devnet)
      [[ -n "${DEVNET_RPC_URL:-}" ]] || { echo "Error: DEVNET_RPC_URL is not set" >&2; exit 1; }
      url="$DEVNET_RPC_URL"
      ;;
    mainnet)
      [[ -n "${MAINNET_RPC_URL:-}" ]] || { echo "Error: MAINNET_RPC_URL is not set" >&2; exit 1; }
      url="$MAINNET_RPC_URL"
      ;;
    *)
      usage
      ;;
  esac
  verify_cluster_genesis "$cluster" "$url" >&2
  echo "$url"
}

require_keypair() {
  [[ -n "$KEYPAIR" && -f "$KEYPAIR" ]] || { echo "Error: AUDREN_KEYPAIR_PATH is required and must point to a readable upgrade authority keypair file" >&2; exit 1; }
}

resolve_solana_cli() {
  local candidate=""
  if [[ -n "${AUDREN_SOLANA_BIN:-}" && -x "$AUDREN_SOLANA_BIN" ]]; then
    echo "$AUDREN_SOLANA_BIN"
    return 0
  fi
  if command -v solana >/dev/null 2>&1; then
    local ver major
    ver="$(solana --version 2>/dev/null | awk '{print $2}' || true)"
    major="${ver%%.*}"
    if [[ "$major" =~ ^[0-9]+$ && "$major" -ge 3 ]]; then
      command -v solana
      return 0
    fi
  fi
  # Fall back to the highest Agave >= 3.x release installed under ~/.local/share/solana/install/releases
  candidate="$(python3 - <<'PY'
import pathlib, re
root = pathlib.Path.home() / ".local/share/solana/install/releases"
best = None
if root.is_dir():
    for entry in root.iterdir():
        m = re.match(r"^(\d+)\.(\d+)\.(\d+)$", entry.name)
        if not m:
            continue
        ver = tuple(int(x) for x in m.groups())
        if ver[0] < 3:
            continue
        bin_path = entry / "solana-release/bin/solana"
        if bin_path.is_file() and (best is None or ver > best[0]):
            best = (ver, str(bin_path))
if best:
    print(best[1])
PY
)"
  if [[ -n "$candidate" && -x "$candidate" ]]; then
    echo "$candidate"
    return 0
  fi
  echo "Error: Agave CLI >= 3.x is required to deploy sBPFv3 programs (active solana is too old). Set AUDREN_SOLANA_BIN or install Agave 4.x." >&2
  exit 1
}

resolve_solana_keygen() {
  local solana_bin sibling
  solana_bin="$(resolve_solana_cli)"
  sibling="$(dirname "$solana_bin")/solana-keygen"
  if [[ -x "$sibling" ]]; then
    echo "$sibling"
    return 0
  fi
  if command -v solana-keygen >/dev/null 2>&1; then
    command -v solana-keygen
    return 0
  fi
  echo "Error: solana-keygen not found alongside $solana_bin or on PATH." >&2
  exit 1
}

_AUDREN_CLEANUP_PATHS=()
cleanup_temp_paths() {
  local p
  for p in "${_AUDREN_CLEANUP_PATHS[@]:-}"; do
    if [[ -n "$p" ]]; then
      rm -rf "$p"
    fi
  done
  return 0
}
trap cleanup_temp_paths EXIT

require_solana_verify() {
  if ! command -v solana-verify >/dev/null 2>&1; then
    cat >&2 <<'EOF'
Error: `solana-verify` CLI is not installed.
Install v0.5.2+ before building or verifying Mainnet releases:
  cargo install solana-verify --git https://github.com/solana-foundation/solana-verifiable-build --tag v0.5.2 --locked
EOF
    exit 1
  fi
}

verify_onchain_metadata() {
  local seed="$1"
  local rpc_url="$2"
  local expected_path="$3"
  local tmp_dir fetched attempt
  tmp_dir="$(mktemp -d "/tmp/audren-meta-XXXXXX")"
  _AUDREN_CLEANUP_PATHS+=("$tmp_dir")
  fetched="${tmp_dir}/${seed}.txt"
  for attempt in 1 2 3 4; do
    if npx --yes "$PROGRAM_METADATA_PKG" fetch "$seed" \
      "$PROGRAM_ID" \
      --rpc "$rpc_url" >"$fetched" 2>/dev/null &&
      python3 - "$expected_path" "$fetched" "$seed" <<'PY'
import json, pathlib, sys

expected_path, fetched_path, seed = sys.argv[1], sys.argv[2], sys.argv[3]
expected = json.loads(pathlib.Path(expected_path).read_text())
raw = pathlib.Path(fetched_path).read_text().strip()
start = raw.find("{")
if start == -1:
    sys.exit(f"Error: on-chain '{seed}' fetch did not return JSON:\n{raw}")
actual = json.loads(raw[start:])
# Codex R27 #3: Type-strict JSON comparison so Python `False == 0` / `True == 1` cannot match.
def json_exact_equal(a, b) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(json_exact_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(json_exact_equal(x, y) for x, y in zip(a, b))
    return a == b
if not json_exact_equal(actual, expected):
    sys.exit(f"Error: on-chain Program Metadata '{seed}' does not match {expected_path}")
print(f"Verified on-chain Program Metadata '{seed}' matches {expected_path} (canonical JSON parity).")
PY
    then
      rm -rf "$tmp_dir"
      return 0
    fi
    if [[ "$attempt" -lt 4 ]]; then
      echo "Waiting 3s for on-chain Program Metadata '${seed}' RPC propagation (attempt ${attempt}/4)..." >&2
      sleep 3
    fi
  done
  rm -rf "$tmp_dir"
  echo "Error: failed to verify on-chain Program Metadata '${seed}' for $PROGRAM_ID after 4 attempts" >&2
  exit 1
}

publish_security() {
  local cluster="$1"
  local rpc_url="$2"
  echo "Publishing canonical security metadata ($SECURITY_PATH) for $PROGRAM_ID on $cluster..."
  npx --yes "$PROGRAM_METADATA_PKG" write security \
    "$PROGRAM_ID" \
    "$SECURITY_PATH" \
    --format json \
    --keypair "$KEYPAIR" \
    --rpc "$rpc_url"
  verify_onchain_metadata security "$rpc_url" "$SECURITY_PATH"
}

list_metadata_buffers() {
  local rpc_url="$1"
  local raw
  if ! raw="$(npx --yes "$PROGRAM_METADATA_PKG" list-buffers \
    --keypair "$KEYPAIR" \
    --rpc "$rpc_url" 2>&1)"; then
    echo "Error: failed to list Program Metadata buffers: $raw" >&2
    return 1
  fi
  python3 -c '
import re, sys
for m in re.findall(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b", sys.stdin.read()):
    print(m)
' <<<"$raw"
}

publish_idl() {
  local cluster="$1"
  local rpc_url="$2"
  local tmp_dir min_idl solana_keygen
  tmp_dir="$(mktemp -d "/tmp/audren-meta-XXXXXX")"
  _AUDREN_CLEANUP_PATHS+=("$tmp_dir")
  min_idl="${tmp_dir}/idl.json"
  python3 -c "import json, pathlib, sys; pathlib.Path(sys.argv[2]).write_text(json.dumps(json.loads(pathlib.Path(sys.argv[1]).read_text()), separators=(',',':')))" "$IDL_PATH" "$min_idl"

  local authority
  solana_keygen="$(resolve_solana_keygen)"
  authority="$("$solana_keygen" pubkey "$KEYPAIR")"
  local before_buffers
  before_buffers="$(list_metadata_buffers "$rpc_url")"

  echo "Publishing canonical Codama IDL ($IDL_PATH) for $PROGRAM_ID on $cluster..."
  local write_log="${tmp_dir}/write-idl.log"
  if ! npx --yes "$PROGRAM_METADATA_PKG" write idl \
    "$PROGRAM_ID" \
    "$min_idl" \
    --format json \
    --keypair "$KEYPAIR" \
    --rpc "$rpc_url" >"$write_log" 2>&1; then
    cat "$write_log" >&2
    echo "Direct multi-tx upload failed; checking for buffer address emitted by this upload..." >&2
    sleep 2
    local after_buffers new_buffer
    after_buffers="$(list_metadata_buffers "$rpc_url")"
    new_buffer="$(python3 - "$authority" "$PROGRAM_ID" "$before_buffers" "$after_buffers" "$write_log" <<'PY'
import pathlib, re, sys
authority = sys.argv[1].strip()
program_id = sys.argv[2].strip()
before = set(sys.argv[3].split()) | {authority, program_id}
after_new = []
for x in sys.argv[4].split():
    if x not in before and x not in after_new:
        after_new.append(x)
log_text = pathlib.Path(sys.argv[5]).read_text(encoding="utf-8", errors="ignore")
emitted = set(re.findall(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b", log_text))
matched = [x for x in after_new if x in emitted]
if len(matched) == 1:
    print(matched[0])
elif len(matched) > 1:
    sys.exit(f"Error: ambiguous IDL buffer recovery ({len(matched)} matching buffers emitted by this upload: {matched}); refusing to overwrite or close.")
PY
)"
    if [[ -z "$new_buffer" ]]; then
      rm -rf "$tmp_dir"
      echo "Error: direct IDL upload failed and no unique buffer created by this upload could be identified (refusing to touch unrelated authority buffers)." >&2
      exit 1
    fi
    echo "Populating uniquely matched buffer $new_buffer created by this upload and finalizing canonical IDL..." >&2
    if ! npx --yes "$PROGRAM_METADATA_PKG" update-buffer \
      "$new_buffer" \
      "$min_idl" \
      --format json \
      --keypair "$KEYPAIR" \
      --rpc "$rpc_url"; then
      npx --yes "$PROGRAM_METADATA_PKG" close-buffer "$new_buffer" --keypair "$KEYPAIR" --rpc "$rpc_url" >/dev/null 2>&1 || true
      rm -rf "$tmp_dir"
      exit 1
    fi
    if ! npx --yes "$PROGRAM_METADATA_PKG" write idl \
      "$PROGRAM_ID" \
      --buffer "$new_buffer" \
      --close-buffer \
      --keypair "$KEYPAIR" \
      --rpc "$rpc_url"; then
      npx --yes "$PROGRAM_METADATA_PKG" close-buffer "$new_buffer" --keypair "$KEYPAIR" --rpc "$rpc_url" >/dev/null 2>&1 || true
      rm -rf "$tmp_dir"
      exit 1
    fi
  else
    cat "$write_log"
  fi
  rm -rf "$tmp_dir"
  verify_onchain_metadata idl "$rpc_url" "$IDL_PATH"
}

sha256_file() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$path" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$path" | awk '{print $1}'
  else
    python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$path"
  fi
}

gh_api_get() {
  local endpoint="$1"
  if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    gh api "$endpoint"
  else
    curl -fsS "https://api.github.com/${endpoint}"
  fi
}

require_commit_ci_green() {
  local commit="$1"
  if [[ "${ALLOW_UNVERIFIED_CI:-0}" == "1" ]]; then
    echo "WARNING: ALLOW_UNVERIFIED_CI=1 bypassed GitHub Actions CI gate for ${commit}." >&2
    return 0
  fi
  echo "Pre-flight: verifying protected-main push GitHub Actions CI run passed (4/4 jobs) on ${REPO_OWNER_NAME}@${commit}..."
  local wf_runs_json
  wf_runs_json="$(gh_api_get "repos/${REPO_OWNER_NAME}/actions/workflows/ci.yml/runs?head_sha=${commit}&branch=main&event=push&per_page=20")" || {
    echo "Error: unable to query GitHub Actions CI runs for ${REPO_OWNER_NAME}@${commit}." >&2
    exit 1
  }
  local run_id
  run_id="$(python3 -c '
import json, sys
data = json.load(sys.stdin)
commit = sys.argv[1]
runs = [
    r for r in data.get("workflow_runs", [])
    if r.get("head_sha") == commit
    and r.get("head_branch") == "main"
    and r.get("event") == "push"
    and r.get("status") == "completed"
    and r.get("conclusion") == "success"
]
if not runs:
    sys.exit(f"Error: no completed/success push-to-main CI workflow run found on {commit}. Push to main and wait for CI to pass.")
runs.sort(key=lambda r: int(r.get("id", 0)), reverse=True)
print(runs[0]["id"])
' "$commit" <<<"$wf_runs_json")"
  local jobs_json
  jobs_json="$(gh_api_get "repos/${REPO_OWNER_NAME}/actions/runs/${run_id}/jobs?per_page=100")" || {
    echo "Error: unable to query GitHub Actions jobs for CI run ${run_id}." >&2
    exit 1
  }
  python3 -c '
import json, sys

data = json.load(sys.stdin)
commit = sys.argv[1]
run_id = sys.argv[2]
required = [
    "Zero-Drift & Docs Verification",
    "Rust Circuits, sBPFv3, SDK, FFI & Kotlin (Android/JVM)",
    "Swift (iOS/macOS) SDK Conformance",
    "TypeScript SDK & Web App Build",
]
by_name = {j.get("name", ""): j for j in data.get("jobs", [])}

problems = []
for name in required:
    r = by_name.get(name)
    if not r:
        problems.append(f"  - {name}: MISSING in CI run {run_id}")
    elif r.get("status") != "completed" or r.get("conclusion") != "success":
        st = r.get("status")
        conc = r.get("conclusion")
        problems.append(f"  - {name}: status={st} conclusion={conc}")

if problems:
    sys.exit(
        f"Error: refusing Mainnet deploy / immutable release tag before push-to-main CI run {run_id} is 4/4 green on {commit}:\n"
        + "\n".join(problems)
        + "\nWait for CI to finish green (set ALLOW_UNVERIFIED_CI=1 only for explicit emergency overrides)."
    )
print(f"Verified push-to-main CI run #{run_id}: all 4 required jobs succeeded on {commit[:12]}.")
' "$commit" "$run_id" <<<"$jobs_json"
}

resolve_verified_commit() {
  local explicit_commit="${1:-}"
  local require_clean_head="${2:-0}"
  local commit="$explicit_commit"
  if [[ "$require_clean_head" == "1" || -z "$commit" ]]; then
    if [[ -n "$(git status --porcelain)" ]]; then
      echo "Error: working tree has uncommitted changes. Commit and push to $REPO_URL before Mainnet deploy/verification." >&2
      exit 1
    fi
    local head_sha
    if ! head_sha="$(git rev-parse HEAD 2>/dev/null)"; then
      echo "Error: repository has no commits yet. Commit and push to $REPO_URL (or pass --commit <sha> to 'verify')." >&2
      exit 1
    fi
    if [[ -z "$commit" ]]; then
      commit="$head_sha"
    elif [[ "$require_clean_head" == "1" && "$commit" != "$head_sha" ]]; then
      echo "Error: --commit ${commit} does not match checked-out HEAD ${head_sha}. Checkout the exact commit being deployed." >&2
      exit 1
    fi
  fi
  local cmp_json
  if ! cmp_json="$(gh_api_get "repos/${REPO_OWNER_NAME}/compare/${commit}...main" 2>/dev/null)"; then
    echo "Error: commit ${commit} is not reachable on ${REPO_URL} main branch. Push it to main before Mainnet deploy/verification." >&2
    exit 1
  fi
  python3 -c '
import json, sys
d = json.load(sys.stdin)
st = d.get("status")
if st not in ("identical", "ahead"):
    sys.exit(f"Error: commit {sys.argv[1]} is NOT an ancestor of origin/main (compare status={st!r}). Push to main first.")
' "$commit" <<<"$cmp_json" || exit 1
  echo "$commit"
}

require_ceremony_frozen_vk() {
  python3 - "$ROOT" <<'PY'
import hashlib, json, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
vk_path = root / "program/src/vk_generated.rs"
tr_path = root / "ceremony/transcript.json"
pk_path = root / "crates/audren-circuits/params/audren_joinsplit.pk"
upk_path = root / "packages/sdk/wasm/audren_joinsplit.upk"

vk_bytes = vk_path.read_bytes()
vk_src = vk_bytes.decode("utf-8")
if not re.search(r'^\s*pub const VK_IS_CEREMONY_FROZEN:\s*bool\s*=\s*true;\s*$', vk_src, re.M):
    sys.exit("Error: program/src/vk_generated.rs does NOT declare VK_IS_CEREMONY_FROZEN = true; refusing disposable dev VK.")
if not tr_path.exists():
    sys.exit("Error: ceremony/transcript.json missing.")
tr = json.loads(tr_path.read_text())
if tr.get("schema") != "audren-ceremony/v2" or tr.get("protocol_version") != 2:
    sys.exit(f"Error: ceremony/transcript.json is not a finalized v2 transcript (schema={tr.get('schema')!r}).")
EXPECTED_R1CS_SHA256 = "9ea788f7ca2770a5a2b462ecc8455f638bf4ec9dd8db05c2eab963888694d2cd"
if tr.get("circuit", {}).get("r1cs_sha256") != EXPECTED_R1CS_SHA256:
    sys.exit(f"Error: ceremony/transcript.json r1cs_sha256 ({tr.get('circuit', {}).get('r1cs_sha256')}) != frozen {EXPECTED_R1CS_SHA256}.")
fa = tr.get("final_artifacts", {})
vk_sha = hashlib.sha256(vk_bytes).hexdigest()
if vk_sha != fa.get("vk_generated_rs_sha256"):
    sys.exit(f"Error: vk_generated.rs SHA-256 ({vk_sha}) != ceremony/transcript.json ({fa.get('vk_generated_rs_sha256')}).")
if not pk_path.exists() or hashlib.sha256(pk_path.read_bytes()).hexdigest() != fa.get("proving_key_sha256"):
    sys.exit("Error: crates/audren-circuits/params/audren_joinsplit.pk does not match ceremony/transcript.json proving_key_sha256.")
if not upk_path.exists() or hashlib.sha256(upk_path.read_bytes()).hexdigest() != fa.get("proving_key_uncompressed_sha256"):
    sys.exit("Error: packages/sdk/wasm/audren_joinsplit.upk does not match ceremony/transcript.json proving_key_uncompressed_sha256.")
PY
}

verify_elf_embeds_frozen_vk() {
  local so_path="$1"
  require_ceremony_frozen_vk
  python3 - "$ROOT/program/src/vk_generated.rs" "$so_path" <<'PY'
import pathlib, re, sys

vk_src = pathlib.Path(sys.argv[1]).read_text()
if not re.search(r'^\s*pub const VK_IS_CEREMONY_FROZEN:\s*bool\s*=\s*true;\s*$', vk_src, re.M):
    sys.exit("Error: vk_generated.rs is not ceremony-frozen.")
elf = pathlib.Path(sys.argv[2]).read_bytes()

# Bind ALL SIX frozen VerifyingKey tables in `program/src/vk_generated.rs`:
# Phase-1 constants (e(-alpha, beta), gamma_g2, ic_0), the Phase-2 contribution-unique delta_g2,
# AND the R1CS-bound 52-peak & 17-direct-input IC tables so an ELF built with any dev key,
# earlier Phase-2 contribution, or modified circuit can NEVER pass.
flat_required = [
    ("VK_GAMMA_G2_UNCOMPRESSED", 192),
    ("VK_DELTA_G2_UNCOMPRESSED", 192),
    ("VK_E_NEG_ALPHA_BETA_GT", 576),
    ("VK_IC_0_UNCOMPRESSED", 96),
]
for name, expected_len in flat_required:
    m = re.search(rf'pub (?:const|static) {name}:\s*\[u8;\s*{expected_len}\]\s*=\s*\[([^\]]+)\];', vk_src, re.S)
    if not m:
        sys.exit(f"Error: could not locate {name} in vk_generated.rs.")
    vals = [int(tok.strip(), 0) for tok in m.group(1).split(',') if tok.strip()]
    if len(vals) != expected_len:
        sys.exit(f"Error: expected {expected_len} bytes in {name}, got {len(vals)}.")
    if bytes(vals) not in elf:
        sys.exit(
            f"Error: selected ELF {sys.argv[2]} does NOT embed the exact frozen ceremony {name} bytes from program/src/vk_generated.rs! Rebuild from frozen ceremony keys."
        )

nested_required = [
    ("VK_IC_PEAKS_UNCOMPRESSED", 52, 96),
    ("VK_IC_DIRECT_UNCOMPRESSED", 17, 96),
]
for name, rows, cols in nested_required:
    m = re.search(
        rf'pub (?:const|static) {name}:\s*\[\[u8;\s*{cols}\];\s*{rows}\]\s*=\s*\[(.*?)\];',
        vk_src,
        re.S,
    )
    if not m:
        sys.exit(f"Error: could not locate {name} in vk_generated.rs.")
    row_matches = re.findall(r'\[([^\[\]]+)\]', m.group(1))
    if len(row_matches) != rows:
        sys.exit(f"Error: expected {rows} rows in {name}, got {len(row_matches)}.")
    flat = bytearray()
    for row_str in row_matches:
        vals = [int(tok.strip(), 0) for tok in row_str.split(',') if tok.strip()]
        if len(vals) != cols:
            sys.exit(f"Error: expected {cols} bytes per row in {name}, got {len(vals)}.")
        flat.extend(vals)
    if bytes(flat) not in elf:
        sys.exit(
            f"Error: selected ELF {sys.argv[2]} does NOT embed the exact frozen ceremony {name} ({rows}x{cols} B) table from program/src/vk_generated.rs! Rebuild from frozen ceremony keys."
        )

# Reject test-vk-rotation test VK tables and any disallowed curve/hash symbols in production ELFs
test_vk_path = pathlib.Path(sys.argv[1]).parent / "vk_rotation_test.rs"
if test_vk_path.is_file():
    test_src = test_vk_path.read_text(encoding="utf-8")
    for tname, tlen in (("VK_E_NEG_ALPHA_BETA_GT", 576), ("VK_IC_0_UNCOMPRESSED", 96)):
        tm = re.search(rf'pub (?:const|static) {tname}:\s*\[u8;\s*{tlen}\]\s*=\s*\[([^\]]+)\];', test_src, re.S)
        if tm:
            tvals = bytes(int(tok.strip(), 0) for tok in tm.group(1).split(',') if tok.strip())
            if tvals in elf:
                sys.exit(f"Error: selected ELF {sys.argv[2]} embeds TEST-ONLY {tname} from vk_rotation_test.rs (--features test-vk-rotation must NEVER be deployed)!")
elf_lower = elf.lower()
for forbidden in (b"test-only vk_id=1", b"ark_bn254", b"alt_bn128", b"sol_poseidon"):
    if forbidden in elf_lower:
        sys.exit(f"Error: selected ELF {sys.argv[2]} contains forbidden symbol `{forbidden.decode()}`!")
PY
}

build_verifiable() {
  require_solana_verify
  require_ceremony_frozen_vk
  command -v docker >/dev/null 2>&1 || { echo "Error: docker is required for verifiable builds" >&2; exit 1; }
  python3 "$ROOT/idl/verify-idl.py" --skip-elf-check

  local head_commit program_tree core_tree root_cargo_blob version worktree_clean
  head_commit="$(git rev-parse HEAD)"
  program_tree="$(git rev-parse HEAD:program)"
  core_tree="$(git rev-parse HEAD:crates/audren-core)"
  root_cargo_blob="$(git rev-parse HEAD:Cargo.toml)"
  version="$(read_program_version)"
  if [[ -z "$(git status --porcelain -- program crates/audren-core Cargo.toml)" ]]; then
    worktree_clean="true"
  else
    echo "Error: working tree has uncommitted changes in program/, crates/audren-core/, or root Cargo.toml." >&2
    echo "Commit cleanly before running build-verifiable so the Docker ELF matches committed HEAD." >&2
    exit 1
  fi

  # Build inside a self-contained immutable checkout of committed HEAD so concurrent edits in
  # the operator working tree can NEVER enter the compiled Docker ELF.
  local build_dir
  build_dir="$(mktemp -d "${TMPDIR:-/tmp}/audren-verifiable-build-XXXXXX")"
  trap 'rm -rf "${build_dir:-}"' RETURN
  git clone --quiet --no-hardlinks "$ROOT" "$build_dir"
  git -C "$build_dir" checkout --quiet --detach "$head_commit"

  local source_sha256
  source_sha256="$(python3 - "$build_dir" <<'PY'
import hashlib, pathlib, sys
root = pathlib.Path(sys.argv[1]).resolve()
h = hashlib.sha256()
files = []
root_cargo = root / "Cargo.toml"
if root_cargo.is_file():
    files.append(root_cargo)
for base in (root / "program", root / "crates" / "audren-core"):
    for name in ("Cargo.toml", "Cargo.lock", "build.rs"):
        p = base / name
        if p.is_file():
            files.append(p)
    src_dir = base / "src"
    if src_dir.is_dir():
        for p in sorted(src_dir.rglob("*.rs")):
            if p.is_file():
                files.append(p)
for p in sorted(set(files)):
    rel = p.relative_to(root).as_posix()
    h.update(rel.encode("utf-8") + b"\x00" + p.read_bytes() + b"\x00")
print(h.hexdigest())
PY
)"

  echo "Building deterministic sBPFv3 binary from immutable HEAD ${head_commit:0:12} (Agave ${AGAVE_VERSION}, tools ${TOOLS_VERSION}, arch ${SBF_ARCH})..."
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
    echo "Error: immutable verifiable build did not produce expected ELF at $built_so" >&2
    exit 1
  fi
  mkdir -p "$(dirname "$VERIFIABLE_SO_PATH")"
  cp "$built_so" "$VERIFIABLE_SO_PATH"

  echo "Validating sBPFv3 ELF header & BLS12-381 artifact gate..."
  python3 "$ROOT/scripts/build-sbf.py" --check-elf "$VERIFIABLE_SO_PATH"
  python3 "$ROOT/idl/verify-idl.py" --skip-elf-check --require-elf "$VERIFIABLE_SO_PATH"
  local exec_hash
  exec_hash="$(solana-verify get-executable-hash "$VERIFIABLE_SO_PATH" | tail -n 1 | tr -d '[:space:]')"
  echo "solana-verify executable hash: ${exec_hash}"

  python3 - "$VERIFIABLE_SO_PATH" "$VERIFIABLE_META_PATH" "$head_commit" "$program_tree" "$core_tree" "$root_cargo_blob" "$source_sha256" "$version" "$exec_hash" "$worktree_clean" "$AGAVE_VERSION" "$TOOLS_VERSION" "$SBF_ARCH" "$VERIFY_BASE_IMAGE" <<'PY'
import datetime, hashlib, json, pathlib, sys

(
    so_path,
    meta_path,
    head_commit,
    program_tree,
    core_tree,
    root_cargo_blob,
    source_sha256,
    version,
    exec_hash,
    worktree_clean,
    agave_version,
    tools_version,
    sbf_arch,
    base_image,
) = sys.argv[1:]

elf = pathlib.Path(so_path).read_bytes()
elf_sha256 = hashlib.sha256(elf).hexdigest()
meta = {
    "version": version,
    "head_commit": head_commit,
    "program_tree": program_tree,
    "core_tree": core_tree,
    "root_cargo_toml_blob": root_cargo_blob,
    "source_sha256": source_sha256,
    "elf_sha256": elf_sha256,
    "executable_hash": exec_hash,
    "elf_bytes": len(elf),
    "worktree_clean": worktree_clean == "true",
    "agave_version": agave_version,
    "tools_version": tools_version,
    "sbf_arch": sbf_arch,
    "base_image": base_image,
    "built_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
pathlib.Path(meta_path).write_text(json.dumps(meta, indent=2) + "\n")
print(
    f"Stamped verifiable build manifest: {meta_path} "
    f"(v{version}, {len(elf)} B, sha256={elf_sha256[:16]}..., head={head_commit[:12]}, source={source_sha256[:16]}..., clean={meta['worktree_clean']})"
)
PY
}

verify_verifiable_elf_freshness() {
  local so_path="$1"
  local expected_commit="$2"
  local expected_version="$3"
  if [[ ! -f "$VERIFIABLE_META_PATH" ]]; then
    echo "Error: verifiable build freshness manifest missing at $VERIFIABLE_META_PATH." >&2
    echo "Refusing to deploy an unattested or potentially stale ELF ($so_path)." >&2
    echo "Rebuild on clean HEAD first: ./scripts/upgrade-program.sh build-verifiable" >&2
    exit 1
  fi
  if [[ -n "$(git status --porcelain -- program crates/audren-core Cargo.toml)" ]]; then
    echo "Error: working tree has uncommitted changes in program/, crates/audren-core/, or root Cargo.toml." >&2
    exit 1
  fi
  local expected_program_tree expected_core_tree expected_root_cargo_blob
  expected_program_tree="$(git rev-parse "${expected_commit}:program")"
  expected_core_tree="$(git rev-parse "${expected_commit}:crates/audren-core")"
  expected_root_cargo_blob="$(git rev-parse "${expected_commit}:Cargo.toml")"
  python3 - "$VERIFIABLE_META_PATH" "$so_path" "$expected_commit" "$expected_program_tree" "$expected_core_tree" "$expected_root_cargo_blob" "$expected_version" <<'PY'
import hashlib, json, pathlib, sys

meta_path, so_path, exp_commit, exp_prog_tree, exp_core_tree, exp_root_cargo_blob, exp_version = sys.argv[1:]
try:
    meta = json.loads(pathlib.Path(meta_path).read_text())
except Exception as exc:
    sys.exit(f"Error: failed to parse {meta_path}: {exc}. Re-run ./scripts/upgrade-program.sh build-verifiable.")

elf = pathlib.Path(so_path).read_bytes()
actual_sha = hashlib.sha256(elf).hexdigest()
actual_bytes = len(elf)

if meta.get("worktree_clean") is not True:
    sys.exit(
        f"Error: {meta_path} indicates the ELF was built from a dirty working tree. "
        "Re-run ./scripts/upgrade-program.sh build-verifiable on clean committed HEAD."
    )
if meta.get("elf_sha256") != actual_sha:
    sys.exit(
        f"Error: stale or tampered ELF at {so_path} ({actual_bytes} B): "
        f"actual sha256={actual_sha} != {meta_path} elf_sha256={meta.get('elf_sha256')}. "
        "Re-run ./scripts/upgrade-program.sh build-verifiable."
    )
if "elf_bytes" in meta and meta.get("elf_bytes") != actual_bytes:
    sys.exit(
        f"Error: ELF size mismatch at {so_path}: actual={actual_bytes} B != {meta_path} elf_bytes={meta.get('elf_bytes')}."
    )
if meta.get("version") != exp_version:
    sys.exit(
        f"Error: stale verifiable ELF version in {meta_path}: {meta.get('version')} != program/Cargo.toml {exp_version}. "
        "Re-run ./scripts/upgrade-program.sh build-verifiable."
    )
if meta.get("head_commit") != exp_commit:
    sys.exit(
        f"Error: stale verifiable ELF in {meta_path}: head_commit={meta.get('head_commit')} != {exp_commit}. "
        "Re-run ./scripts/upgrade-program.sh build-verifiable."
    )
if meta.get("program_tree") != exp_prog_tree:
    sys.exit(
        f"Error: stale verifiable ELF in {meta_path}: program_tree={meta.get('program_tree')} != {exp_commit}:program {exp_prog_tree}. "
        "Re-run ./scripts/upgrade-program.sh build-verifiable."
    )
if meta.get("core_tree") != exp_core_tree:
    sys.exit(
        f"Error: stale verifiable ELF in {meta_path}: core_tree={meta.get('core_tree')} != {exp_commit}:crates/audren-core {exp_core_tree}. "
        "Re-run ./scripts/upgrade-program.sh build-verifiable."
    )
if meta.get("root_cargo_toml_blob") != exp_root_cargo_blob:
    sys.exit(
        f"Error: stale verifiable ELF in {meta_path}: root_cargo_toml_blob={meta.get('root_cargo_toml_blob')} != {exp_commit}:Cargo.toml {exp_root_cargo_blob}. "
        "Re-run ./scripts/upgrade-program.sh build-verifiable."
    )
print(
    f"Verified verifiable ELF freshness ({so_path}: v{exp_version}, {actual_bytes} B, "
    f"sha256={actual_sha[:16]}..., commit={exp_commit[:12]}, program_tree + core_tree + Cargo.toml matched)."
)
PY
}

verify_onchain_build() {
  local cluster="$1"
  local rpc_url="$2"
  local commit="$3"
  require_solana_verify
  require_keypair

  local uploader solana_keygen
  solana_keygen="$(resolve_solana_keygen)"
  uploader="$("$solana_keygen" pubkey "$KEYPAIR")"

  echo "Verifying $PROGRAM_ID on $cluster against ${REPO_URL}@${commit} and uploading Otter Verify PDA..."
  solana-verify verify-from-repo \
    --url "$rpc_url" \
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
    echo "Submitting remote verification job to OtterSec API (uploader: $uploader)..."
    local attempt
    for attempt in 1 2 3; do
      if solana-verify --url "$rpc_url" remote submit-job \
        --program-id "$PROGRAM_ID" \
        --uploader "$uploader"; then
        return 0
      fi
      if [[ "$attempt" -lt 3 ]]; then
        echo "Waiting 5s for Otter Verify PDA RPC propagation before retry (${attempt}/3)..." >&2
        sleep 5
      fi
    done
    echo "Error: failed to submit remote verification job after 3 attempts" >&2
    exit 1
  fi
}

read_program_version() {
  python3 - "$ROOT/program/Cargo.toml" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text()
m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
if not m:
    sys.exit("Error: Could not read version from program/Cargo.toml")
print(m.group(1))
PY
}

publish_github_release() {
  local commit="$1"
  command -v gh >/dev/null 2>&1 || { echo "Error: GitHub CLI (gh) is required to cut a GitHub Release." >&2; exit 1; }
  require_solana_verify
  [[ -f "$VERIFIABLE_SO_PATH" ]] || { echo "Error: verifiable ELF not found at $VERIFIABLE_SO_PATH; run build-verifiable first." >&2; exit 1; }

  local version tag
  version="$(read_program_version)"
  tag="v${version}"

  # Poll OtterSec until remote attestation matches commit & local verifiable ELF hash
  local exec_hash raw_sha elf_bytes status_json poll_attempt max_polls
  exec_hash="$(solana-verify get-executable-hash "$VERIFIABLE_SO_PATH" | tail -n 1 | tr -d '[:space:]')"
  raw_sha="$(sha256_file "$VERIFIABLE_SO_PATH")"
  elf_bytes="$(wc -c < "$VERIFIABLE_SO_PATH" | tr -d '[:space:]')"
  max_polls="${AUDREN_VERIFY_POLL_ATTEMPTS:-60}"
  if [[ ! "$max_polls" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: AUDREN_VERIFY_POLL_ATTEMPTS must be a positive integer >= 1 (got '${max_polls}')." >&2
    exit 1
  fi
  local ottersec_verified=0
  for ((poll_attempt = 1; poll_attempt <= max_polls; poll_attempt++)); do
    status_json="$(curl -fsS "https://verify.osec.io/status/${PROGRAM_ID}" || echo '{}')"
    if python3 - "$status_json" "$commit" "$exec_hash" <<'PY'
import json, sys
try:
    data = json.loads(sys.argv[1])
except Exception:
    sys.exit(1)
commit, exec_hash = sys.argv[2], sys.argv[3]
ok = (
    isinstance(data, dict)
    and data.get("is_verified") is True
    and data.get("commit") == commit
    and data.get("on_chain_hash") == exec_hash
    and data.get("executable_hash") == exec_hash
)
sys.exit(0 if ok else 1)
PY
    then
      echo "OtterSec remote attestation confirmed for commit ${commit} (${exec_hash})."
      ottersec_verified=1
      break
    fi
    if [[ "$poll_attempt" -eq "$max_polls" ]]; then
      echo "Error: verify.osec.io did not finish attesting commit ${commit} (${exec_hash}) within $((max_polls * 15))s." >&2
      echo "Latest response: ${status_json}" >&2
      echo "Once verified, cut the release with: ./scripts/upgrade-program.sh release --commit ${commit}" >&2
      exit 1
    fi
    echo "Waiting 15s for OtterSec remote build attestation (${poll_attempt}/${max_polls})..." >&2
    sleep 15
  done
  if [[ "$ottersec_verified" != "1" ]]; then
    echo "Error: OtterSec remote attestation did not confirm commit ${commit} (${exec_hash})." >&2
    exit 1
  fi

  local tmp_dir sha_file notes_file
  tmp_dir="$(mktemp -d /tmp/audren-release-XXXXXX)"
  _AUDREN_CLEANUP_PATHS+=("$tmp_dir")
  sha_file="${tmp_dir}/audren.so.sha256"
  notes_file="${tmp_dir}/release-notes.md"

  local xc_dir="$ROOT/packages/swift/AudrenFFI.xcframework"
  local xc_zip=""
  local xc_sha_file=""
  local xc_notes=""
  if [[ -n "${AUDREN_XCFRAMEWORK_ZIP:-}" && -f "${AUDREN_XCFRAMEWORK_ZIP}" ]]; then
    xc_zip="${tmp_dir}/AudrenFFI.xcframework.zip"
    cp "${AUDREN_XCFRAMEWORK_ZIP}" "$xc_zip"
  elif [[ -d "$xc_dir" ]]; then
    xc_zip="${tmp_dir}/AudrenFFI.xcframework.zip"
    (cd "$ROOT/packages/swift" && ditto -c -k --sequesterRsrc --keepParent AudrenFFI.xcframework "$xc_zip" 2>/dev/null || zip -qr "$xc_zip" AudrenFFI.xcframework)
  fi
  # Validate XCFramework structure (Info.plist + device & simulator static libs) and ABI against target commit BEFORE pushing an immutable v* tag!
  if [[ -n "$xc_zip" && -f "$xc_zip" ]]; then
    if ! python3 - "$ROOT" "$commit" "$xc_zip" <<'PY'
import plistlib, re, shutil, struct, subprocess, sys, tempfile, zipfile
from pathlib import Path
root, commit, xc_zip = sys.argv[1], sys.argv[2], sys.argv[3]
# Claude R28 #1 / R29 #1 + Codex R28 #2-#4 / R29 #2-#6:
# 100% Python 3.9+ standard-library Mach-O Fat + BSD ar + LC_BUILD_VERSION/LC_VERSION_MIN +
# LC_SYMTAB + machine-code constant verifier (no external lipo/nm/otool/objdump dependency):
# - Exact byte parity for committed audren_ffiFFI.h (struct layouts + all 323 C ABI decls) & module.modulemap
# - Strict Info.plist schema (XFWK, format 1.0/1.1, SupportedArchitectures, no duplicate targets)
# - Exact CPU-architecture inventory per slice even when `lipo` is absent (plus lipo defense-in-depth)
# - Exact Mach-O target platform per .o member (IOS=2 on device, IOSSIMULATOR=7 on simulator)
# - Exact all 323 external defined non-private (n_type==0x0F) UniFFI ABI symbols per architecture
# - Exact all 135 UniFFI API checksums + contract version verified against committed AudrenSDK.swift
def strip_c_directives(hdr):
    return "\n".join(
        line for line in hdr.splitlines()
        if not line.lstrip().startswith("#") and not line.lstrip().startswith("//")
    )
ref_header_bytes = subprocess.check_output(
    ["git", "-C", root, "show", f"{commit}:packages/swift/Sources/AudrenFFI/include/audren_ffiFFI.h"],
)
ref_header = ref_header_bytes.decode("utf-8")
ref_modulemap = subprocess.check_output(
    ["git", "-C", root, "show", f"{commit}:packages/swift/Sources/AudrenFFI/include/module.modulemap"],
)
ref_swift = subprocess.check_output(
    ["git", "-C", root, "show", f"{commit}:packages/swift/Sources/AudrenSDK/AudrenSDK.swift"],
    text=True,
)
clean_ref_header = strip_c_directives(ref_header)
expected_syms = set(re.findall(r"\b((?:uniffi|ffi)_audren_ffi_\w+)\s*\(", clean_ref_header))
swift_used_syms = set(re.findall(r"\b((?:uniffi|ffi)_audren_ffi_\w+)\b", ref_swift))
if not expected_syms:
    sys.exit("Error: expected non-empty UniFFI declaration set in committed audren_ffiFFI.h")
if not swift_used_syms.issubset(expected_syms):
    sys.exit(f"Error: AudrenSDK.swift references symbols absent from audren_ffiFFI.h: {sorted(swift_used_syms - expected_syms)[:5]}")
cv_m = re.search(r"\blet\s+bindings_contract_version\s*=\s*(\d+)", ref_swift)
if not cv_m:
    sys.exit("Error: could not parse bindings_contract_version from committed AudrenSDK.swift")
expected_const_vals = {
    sym: int(val)
    for sym, val in re.findall(r"if\s*\(?\s*(uniffi_audren_ffi_checksum_\w+)\(\)\s*!=\s*(\d+)\s*\)?", ref_swift)
}
expected_const_vals["ffi_audren_ffi_uniffi_contract_version"] = int(cv_m.group(1))
expected_checksum_syms = {s for s in expected_syms if s.startswith("uniffi_audren_ffi_checksum_")}
if set(expected_const_vals.keys()) != (expected_checksum_syms | {"ffi_audren_ffi_uniffi_contract_version"}):
    sys.exit(
        f"Error: AudrenSDK.swift checksum assertions ({len(expected_const_vals)}) do not match audren_ffiFFI.h checksum symbols ({len(expected_checksum_syms) + 1})."
    )
target_const_macho = {"_" + k: k for k in expected_const_vals}

def cpu_name(cputype, cpusubtype):
    sub = cpusubtype & 0x00FFFFFF
    if cputype == 0x0100000C:
        return "arm64e" if sub == 2 else "arm64"
    if cputype == 0x01000007:
        return "x86_64h" if sub == 8 else "x86_64"
    if cputype == 0x00000007:
        return "i386"
    if cputype == 0x0000000C:
        return "armv7s" if sub == 11 else "armv7"
    return f"cpu_{cputype:#x}_{sub:#x}"

def decode_const_return(arch, code):
    if arch in ("arm64", "arm64e"):
        if len(code) < 8:
            return None
        off = 0
        w0 = struct.unpack_from("<I", code, off)[0]
        if w0 == 0xD503245F:  # bti c
            off += 4
            if len(code) < off + 8:
                return None
            w0 = struct.unpack_from("<I", code, off)[0]
        w1 = struct.unpack_from("<I", code, off + 4)[0]
        # MOVZ W0, #imm16 + RET
        if (w0 & 0xFFE0001F) == 0x52800000 and w1 == 0xD65F03C0:
            return (w0 >> 5) & 0xFFFF
        # MOVZ W0, #lo16 + MOVK W0, #hi16, LSL #16 + RET
        if (w0 & 0xFFE0001F) == 0x52800000 and (w1 & 0xFFE0001F) == 0x72A00000 and len(code) >= off + 12:
            if struct.unpack_from("<I", code, off + 8)[0] == 0xD65F03C0:
                return ((w0 >> 5) & 0xFFFF) | (((w1 >> 5) & 0xFFFF) << 16)
        # MOV W0, WZR + RET
        if w0 == 0x2A1F03E0 and w1 == 0xD65F03C0:
            return 0
        return None
    if arch in ("x86_64", "x86_64h"):
        off = 0
        if code[off:off + 4] == b"\xf3\x0f\x1e\xfa":  # endbr64
            off += 4
        has_fp = False
        if code[off:off + 4] == b"\x55\x48\x89\xe5":  # push rbp; mov rbp, rsp
            has_fp = True
            off += 4
        if off + 5 <= len(code) and code[off] == 0xB8:  # mov eax, imm32
            val = struct.unpack_from("<I", code, off + 1)[0]
            off += 5
        elif off + 2 <= len(code) and code[off:off + 2] == b"\x31\xc0":  # xor eax, eax
            val = 0
            off += 2
        else:
            return None
        if has_fp:
            return val if code[off:off + 2] == b"\x5d\xc3" else None
        return val if code[off:off + 1] == b"\xc3" else None
    return None

def inspect_macho_object(buf):
    if len(buf) < 28:
        sys.exit("Error: truncated object member inside XCFramework static library.")
    magic = struct.unpack_from("<I", buf, 0)[0]
    if magic == 0xFEEDFACF:  # 64-bit little-endian Mach-O
        if len(buf) < 32:
            sys.exit("Error: truncated 64-bit Mach-O object header.")
        cputype, cpusubtype, _ft, ncmds, _sizeofcmds = struct.unpack_from("<IIIII", buf, 4)
        off = 32
        is_64 = True
    elif magic == 0xFEEDFACE:  # 32-bit little-endian Mach-O
        cputype, cpusubtype, _ft, ncmds, _sizeofcmds = struct.unpack_from("<IIIII", buf, 4)
        off = 28
        is_64 = False
    else:
        sys.exit(f"Error: non-Mach-O object member (magic={magic:#x}) inside XCFramework static library.")
    arch = cpu_name(cputype, cpusubtype)
    platforms = set()
    sections = []
    symtab = None
    for _ in range(ncmds):
        if off + 8 > len(buf):
            sys.exit("Error: truncated Mach-O load command table.")
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmdsize < 8 or off + cmdsize > len(buf):
            sys.exit("Error: malformed Mach-O load command size.")
        if cmd == 0x32 and cmdsize >= 24:  # LC_BUILD_VERSION
            platforms.add(struct.unpack_from("<I", buf, off + 8)[0])
        elif cmd == 0x25 and cmdsize >= 16:  # LC_VERSION_MIN_IPHONEOS
            platforms.add(7 if arch in ("x86_64", "x86_64h", "i386") else 2)
        elif cmd == 0x24 and cmdsize >= 16:  # LC_VERSION_MIN_MACOSX
            platforms.add(1)
        elif cmd == 0x2F and cmdsize >= 16:  # LC_VERSION_MIN_TVOS
            platforms.add(3)
        elif cmd == 0x30 and cmdsize >= 16:  # LC_VERSION_MIN_WATCHOS
            platforms.add(4)
        elif cmd == 0x19 and is_64 and cmdsize >= 72:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", buf, off + 64)[0]
            soff = off + 72
            for _ in range(nsects):
                if soff + 80 > off + cmdsize:
                    break
                addr, size, foff = struct.unpack_from("<QQI", buf, soff + 32)
                sections.append((addr, size, foff))
                soff += 80
        elif cmd == 0x02 and cmdsize >= 24:  # LC_SYMTAB
            symtab = struct.unpack_from("<IIII", buf, off + 8)
        off += cmdsize
    exported = set()
    consts = {}
    if symtab and is_64:
        symoff, nsyms, stroff, strsize = symtab
        if symoff + nsyms * 16 > len(buf) or stroff + strsize > len(buf):
            sys.exit("Error: truncated Mach-O LC_SYMTAB table.")
        strtab = buf[stroff:stroff + strsize]
        for i in range(nsyms):
            n_strx, n_type, n_sect, _n_desc, n_value = struct.unpack_from("<IBBHQ", buf, symoff + i * 16)
            # Require exact external defined non-private section symbol (`N_SECT | N_EXT`, N_STAB=0, N_PEXT=0)
            if n_type != 0x0F or n_sect == 0 or n_sect > len(sections):
                continue
            end = strtab.find(b"\x00", n_strx)
            if end < 0:
                continue
            raw_sym = strtab[n_strx:end].decode("ascii", errors="ignore")
            if raw_sym.startswith(("_uniffi_audren_ffi_", "_ffi_audren_ffi_")):
                exported.add(raw_sym[1:])
                if raw_sym in target_const_macho:
                    s_addr, s_size, s_foff = sections[n_sect - 1]
                    if n_value < s_addr or n_value >= s_addr + s_size:
                        sys.exit(f"Error: symbol `{raw_sym}` address out of section bounds.")
                    code_off = s_foff + (n_value - s_addr)
                    val = decode_const_return(arch, buf[code_off:code_off + 24])
                    if val is None:
                        sys.exit(
                            f"Error: could not decode constant return for `{raw_sym}` ({arch}, bytes={buf[code_off:code_off + 12].hex()})."
                        )
                    consts[target_const_macho[raw_sym]] = val
    return arch, platforms, exported, consts

def inspect_ar_archive(ar_bytes, expected_plat, lib_label):
    if not ar_bytes.startswith(b"!<arch>\n"):
        sys.exit(f"Error: `{lib_label}` slice is not a valid ar static archive.")
    pos = 8
    obj_archs = set()
    all_exported = set()
    all_consts = {}
    obj_count = 0
    while pos + 60 <= len(ar_bytes):
        hdr = ar_bytes[pos:pos + 60]
        if hdr[58:60] != b"`\n":
            sys.exit(f"Error: `{lib_label}` has malformed ar member header at offset {pos}.")
        name = hdr[0:16].decode("ascii", errors="replace").strip()
        try:
            size = int(hdr[48:58].decode("ascii", errors="replace").strip())
        except ValueError:
            sys.exit(f"Error: `{lib_label}` has invalid ar member size at offset {pos}.")
        if size < 0:
            sys.exit(f"Error: `{lib_label}` has negative ar member size ({size}) at offset {pos}.")
        data_start = pos + 60
        data_end = data_start + size
        if data_end > len(ar_bytes):
            sys.exit(f"Error: `{lib_label}` has truncated ar member `{name}`.")
        member = ar_bytes[data_start:data_end]
        if name.startswith("#1/"):
            try:
                ext_len = int(name[3:])
            except ValueError:
                sys.exit(f"Error: `{lib_label}` has invalid BSD extended member name `{name}`.")
            if ext_len < 0 or ext_len > size:
                sys.exit(f"Error: `{lib_label}` BSD extended name length {ext_len} exceeds member size {size}.")
            mname = member[:ext_len].rstrip(b"\x00").decode("ascii", errors="replace")
            payload = member[ext_len:]
        else:
            mname = name
            payload = member
        pos = data_end + (size & 1)
        # Codex R30 #3: Allow all standard BSD & SysV static archive symbol/string tables
        # (including Apple `libtool -static -toc64` `__.SYMDEF_64` / `__.SYMDEF_64 SORTED` and `/SYM64/`).
        if mname in (
            "__.SYMDEF",
            "__.SYMDEF SORTED",
            "__.SYMDEF_64",
            "__.SYMDEF_64 SORTED",
            "/",
            "/SYM64/",
            "//",
        ):
            continue
        obj_count += 1
        arch, plats, exp_syms, consts = inspect_macho_object(payload)
        obj_archs.add(arch)
        if plats != {expected_plat}:
            sys.exit(
                f"Error: `{lib_label}` ({arch}) object `{mname}` built for Mach-O platform {sorted(plats)!r}, "
                f"expected [{expected_plat}] ({'IOS' if expected_plat == 2 else 'IOSSIMULATOR'})."
            )
        all_exported.update(exp_syms)
        for ck, cv in consts.items():
            if ck in all_consts and all_consts[ck] != cv:
                sys.exit(f"Error: `{lib_label}` ({arch}) has conflicting definitions for `{ck}` ({all_consts[ck]} vs {cv}).")
            all_consts[ck] = cv
    if obj_count == 0 or len(obj_archs) != 1:
        sys.exit(f"Error: `{lib_label}` ar slice must contain >= 1 Mach-O objects of a single arch (found objs={obj_count}, archs={sorted(obj_archs)}).")
    return next(iter(obj_archs)), all_exported, all_consts

def inspect_macho_static_lib(raw, expected_plat, lib_label):
    per_arch = {}
    if len(raw) >= 8 and struct.unpack_from(">I", raw, 0)[0] in (0xCAFEBABE, 0xCAFEBABF):
        magic, nfat = struct.unpack_from(">II", raw, 0)
        is_fat64 = (magic == 0xCAFEBABF)
        entry_sz = 32 if is_fat64 else 20
        if nfat == 0 or 8 + nfat * entry_sz > len(raw):
            sys.exit(f"Error: `{lib_label}` has invalid Mach-O fat header (nfat={nfat}).")
        off = 8
        for _ in range(nfat):
            if is_fat64:
                cputype, cpusubtype, foff, fsize, _align, _res = struct.unpack_from(">IIQQII", raw, off)
            else:
                cputype, cpusubtype, foff, fsize, _align = struct.unpack_from(">IIIII", raw, off)
            off += entry_sz
            if foff + fsize > len(raw):
                sys.exit(f"Error: `{lib_label}` fat slice out of bounds.")
            fat_arch = cpu_name(cputype, cpusubtype)
            if fat_arch in per_arch:
                sys.exit(f"Error: `{lib_label}` contains duplicate fat architecture `{fat_arch}`.")
            obj_arch, exp_syms, consts = inspect_ar_archive(raw[foff:foff + fsize], expected_plat, f"{lib_label}:{fat_arch}")
            if obj_arch != fat_arch:
                sys.exit(f"Error: `{lib_label}` fat header declares `{fat_arch}` but objects are `{obj_arch}`.")
            per_arch[fat_arch] = (exp_syms, consts)
        return per_arch
    obj_arch, exp_syms, consts = inspect_ar_archive(raw, expected_plat, lib_label)
    per_arch[obj_arch] = (exp_syms, consts)
    return per_arch

ARCH_RE = re.compile(r"^[a-z0-9_]+\Z")
with zipfile.ZipFile(xc_zip) as zf:
    names = [n for n in zf.namelist() if not n.startswith("__MACOSX/") and "/._" not in n]
    name_set = set(names)
    plist_members = [n for n in names if n == "Info.plist" or n.endswith("/Info.plist")]
    if len(plist_members) != 1:
        sys.exit(f"Error: AudrenFFI.xcframework.zip must contain exactly one Info.plist (found {plist_members}).")
    plist_member = plist_members[0]
    try:
        plist = plistlib.loads(zf.read(plist_member))
    except Exception as exc:
        sys.exit(f"Error: AudrenFFI.xcframework.zip Info.plist is unreadable or invalid: {exc}")
    if (
        not isinstance(plist, dict)
        or plist.get("CFBundlePackageType") != "XFWK"
        or plist.get("XCFrameworkFormatVersion") not in ("1.0", "1.1")
    ):
        sys.exit(
            f"Error: AudrenFFI.xcframework.zip Info.plist must have CFBundlePackageType='XFWK' "
            f"and XCFrameworkFormatVersion in ('1.0', '1.1') (got {plist.get('CFBundlePackageType')!r} / {plist.get('XCFrameworkFormatVersion')!r})."
        )
    avail = plist.get("AvailableLibraries")
    if not isinstance(avail, list) or len(avail) < 2 or not all(isinstance(entry, dict) for entry in avail):
        sys.exit("Error: AudrenFFI.xcframework.zip Info.plist AvailableLibraries must list >= 2 slices.")
    xc_prefix = plist_member[:-len("Info.plist")]
    has_device = False
    has_sim = False
    seen_ids = set()
    seen_targets = set()
    slice_specs = []
    hdr_members = []
    for entry in avail:
        lib_id = entry.get("LibraryIdentifier")
        lib_rel = entry.get("LibraryPath")
        bin_rel = entry.get("BinaryPath")
        hdr_rel = entry.get("HeadersPath")
        platform = entry.get("SupportedPlatform")
        variant = entry.get("SupportedPlatformVariant")
        archs = entry.get("SupportedArchitectures")
        if not all(isinstance(v, str) and v.strip() for v in (lib_id, lib_rel, hdr_rel, platform)):
            sys.exit(f"Error: AudrenFFI.xcframework.zip Info.plist slice missing required fields: {entry!r}")
        if "/" in lib_id or "\\" in lib_id or lib_id in (".", "..") or lib_id in seen_ids:
            sys.exit(f"Error: AudrenFFI.xcframework.zip Info.plist has invalid or duplicate LibraryIdentifier {lib_id!r}.")
        if ".." in Path(lib_rel).parts or lib_rel.startswith("/") or ".." in Path(hdr_rel).parts or hdr_rel.startswith("/"):
            sys.exit(f"Error: AudrenFFI.xcframework.zip Info.plist slice `{lib_id}` has invalid LibraryPath/HeadersPath.")
        if variant is not None and (not isinstance(variant, str) or not variant.strip()):
            sys.exit(f"Error: AudrenFFI.xcframework.zip Info.plist slice `{lib_id}` has invalid SupportedPlatformVariant: {variant!r}.")
        seen_ids.add(lib_id)
        if bin_rel is not None and (not isinstance(bin_rel, str) or bin_rel != lib_rel):
            sys.exit(f"Error: AudrenFFI.xcframework.zip Info.plist slice `{lib_id}` BinaryPath ({bin_rel!r}) != LibraryPath ({lib_rel!r}).")
        if (
            not isinstance(archs, list)
            or not archs
            or not all(isinstance(a, str) and ARCH_RE.fullmatch(a) is not None for a in archs)
            or len(set(archs)) != len(archs)
        ):
            sys.exit(f"Error: AudrenFFI.xcframework.zip Info.plist slice `{lib_id}` has missing or invalid SupportedArchitectures: {archs!r}")
        # Codex R29 #5: Reject duplicate platform/variant target definitions across distinct LibraryIdentifiers.
        target_key = (platform, variant or "")
        if target_key in seen_targets:
            sys.exit(f"Error: AudrenFFI.xcframework.zip Info.plist declares duplicate target {target_key!r} (slice `{lib_id}`).")
        seen_targets.add(target_key)
        lib_path = f"{xc_prefix}{lib_id}/{lib_rel}"
        if lib_path not in name_set or not lib_path.endswith(".a") or zf.getinfo(lib_path).file_size <= 0:
            sys.exit(f"Error: AudrenFFI.xcframework.zip missing non-empty static library `{lib_path}` referenced by Info.plist.")
        hdr_dir = f"{xc_prefix}{lib_id}/{hdr_rel.rstrip('/')}"
        hdr_path = f"{hdr_dir}/audren_ffiFFI.h"
        mm_path = f"{hdr_dir}/module.modulemap"
        if hdr_path not in name_set or zf.read(hdr_path) != ref_header_bytes:
            sys.exit(
                f"Error: AudrenFFI.xcframework.zip missing or mismatched `{hdr_path}` against commit {commit[:10]} "
                f"(exact C ABI header & RustBuffer layout parity required). Rebuild with `./scripts/build-mobile-sdks.sh ios`."
            )
        if mm_path not in name_set or zf.read(mm_path) != ref_modulemap:
            sys.exit(f"Error: AudrenFFI.xcframework.zip missing or mismatched `{mm_path}` against commit {commit[:10]}.")
        if platform == "ios" and variant is None:
            if "arm64" not in archs:
                sys.exit(f"Error: AudrenFFI.xcframework.zip iOS device slice `{lib_id}` must include 'arm64' (got {archs!r}).")
            expected_macho_plat = 2  # PLATFORM_IOS
            has_device = True
        elif platform == "ios" and variant == "simulator":
            if not {"arm64", "x86_64"}.issubset(set(archs)):
                sys.exit(f"Error: AudrenFFI.xcframework.zip iOS simulator slice `{lib_id}` must include both 'arm64' and 'x86_64' (got {archs!r}).")
            expected_macho_plat = 7  # PLATFORM_IOSSIMULATOR
            has_sim = True
        else:
            sys.exit(f"Error: AudrenFFI.xcframework.zip contains unsupported slice platform/variant ({platform!r}, {variant!r}) in `{lib_id}`.")
        slice_specs.append((lib_id, lib_path, list(archs), expected_macho_plat))
        hdr_members.append(hdr_path)
    if not (has_device and has_sim):
        sys.exit(
            f"Error: AudrenFFI.xcframework.zip Info.plist must declare both iOS device and simulator slices; found {avail!r}"
        )
    lipo_bin = shutil.which("lipo")
    with tempfile.TemporaryDirectory() as td:
        for idx, (lib_id, lib, archs, expected_macho_plat) in enumerate(slice_specs):
            raw_lib = zf.read(lib)
            per_arch = inspect_macho_static_lib(raw_lib, expected_macho_plat, lib)
            if set(per_arch.keys()) != set(archs):
                sys.exit(
                    f"Error: static library `{lib}` architectures ({sorted(per_arch.keys())!r}) do not match Info.plist {archs!r}."
                )
            if lipo_bin:
                out_lib = Path(td) / f"{idx}_{Path(lib).name}"
                out_lib.write_bytes(raw_lib)
                ap = subprocess.run([lipo_bin, "-archs", str(out_lib)], capture_output=True, text=True)
                if ap.returncode != 0 or set(ap.stdout.split()) != set(archs):
                    sys.exit(
                        f"Error: `lipo -archs` on `{lib}` ({ap.stdout.strip()!r}) disagrees with Info.plist {archs!r}."
                    )
            for arch in archs:
                arch_syms, arch_consts = per_arch[arch]
                if not expected_syms.issubset(arch_syms):
                    missing = sorted(expected_syms - arch_syms)
                    sys.exit(
                        f"Error: stale static library `{lib}` ({arch}) missing {len(missing)} UniFFI ABI symbols for commit {commit[:10]} "
                        f"(first missing: {missing[:3]}). Rebuild with `./scripts/build-mobile-sdks.sh ios`."
                    )
                for csym, exp_val in expected_const_vals.items():
                    got_val = arch_consts.get(csym)
                    if got_val != exp_val:
                        sys.exit(
                            f"Error: stale static library `{lib}` ({arch}) UniFFI checksum/version mismatch on `{csym}` "
                            f"(binary returns {got_val!r}, commit {commit[:10]} AudrenSDK.swift requires {exp_val}). "
                            f"Rebuild with `./scripts/build-mobile-sdks.sh ios`."
                        )
print(
    f"Verified AudrenFFI.xcframework ABI ({len(slice_specs)} static libs, {len(hdr_members)} exact headers, "
    f"{len(expected_syms)} symbols & {len(expected_const_vals)} UniFFI checksums per arch match {commit[:10]})"
)
PY
    then
      exit 1
    fi
  fi

  # Ensure annotated git tag points to the exact verified commit and is pushed to origin
  local existing_tag_sha=""
  if git rev-parse -q --verify "refs/tags/${tag}" >/dev/null 2>&1; then
    existing_tag_sha="$(git rev-list -n 1 "$tag")"
    if [[ "$existing_tag_sha" != "$commit" ]]; then
      echo "Error: local tag ${tag} points to ${existing_tag_sha}, not verified commit ${commit}." >&2
      exit 1
    fi
  else
    git tag -a "$tag" "$commit" -m "Audren ${tag}"
  fi
  git push origin "refs/tags/${tag}"

  cat >"$sha_file" <<EOF
${raw_sha}  audren.so
# solana-verify executable hash: ${exec_hash}
# elf_bytes: ${elf_bytes}
# commit: ${commit}
# program_id: ${PROGRAM_ID}
EOF

  local pk_path="$ROOT/crates/audren-circuits/params/audren_joinsplit.pk"
  local upk_path="$ROOT/packages/sdk/wasm/audren_joinsplit.upk"
  local transcript_path="$ROOT/ceremony/transcript.json"
  local pk_sha upk_sha pk_bytes upk_bytes
  pk_sha="$(sha256_file "$pk_path")"
  pk_bytes="$(wc -c < "$pk_path" | tr -d '[:space:]')"
  upk_sha="$(sha256_file "$upk_path")"
  upk_bytes="$(wc -c < "$upk_path" | tr -d '[:space:]')"

  if [[ -n "$xc_zip" && -f "$xc_zip" ]]; then
    local xc_sha xc_bytes
    xc_sha="$(sha256_file "$xc_zip")"
    xc_bytes="$(wc -c < "$xc_zip" | tr -d '[:space:]')"
    xc_sha_file="${tmp_dir}/AudrenFFI.xcframework.zip.sha256"
    printf "%s  AudrenFFI.xcframework.zip\n" "$xc_sha" >"$xc_sha_file"
    xc_notes=$'\n- `AudrenFFI.xcframework.zip` — universal Apple iOS device + simulator XCFramework (`'"${xc_bytes}"$' B`, SwiftPM `binaryTarget` checksum `'"${xc_sha}"$'`)\n- `AudrenFFI.xcframework.zip.sha256` — SHA-256 manifest for `AudrenFFI.xcframework.zip`'
  fi

  cat >"$notes_file" <<EOF
# Audren ${tag}

Deterministic, verifiable Solana \`sBPFv3\` release for **Audren** (\`${PROGRAM_ID}\`).

## On-Chain Trust & Verification

| Surface | Identifier / Link |
| :--- | :--- |
| **Program ID (Mainnet & Devnet)** | \`${PROGRAM_ID}\` |
| **Verified Source Commit** | \`${commit}\` |
| **On-Chain & Executable Hash** | \`${exec_hash}\` |
| **Deployed ELF Size / Raw SHA-256** | \`${elf_bytes} B\` · \`${raw_sha}\` |
| **BLS12-381 Proving Key (Compressed / Uncompressed)** | \`audren_joinsplit.pk\` (\`${pk_bytes} B\`, \`${pk_sha}\`) · \`audren_joinsplit.upk\` (\`${upk_bytes} B\`, \`${upk_sha}\`) |
| **Mainnet Verified Build** | [Solana Explorer Verified Build](https://explorer.solana.com/address/${PROGRAM_ID}/verified-build) · [OtterSec Status](https://verify.osec.io/status/${PROGRAM_ID}) |
| **Canonical Program IDL (Codama 1.8.0)** | \`5QoLwK1C3NpUXjsHEV14RsQE65MaaiT9WxGvoTyxBPsn\` · [Solana Explorer IDL](https://explorer.solana.com/address/${PROGRAM_ID}/idl) |
| **Canonical Security Metadata** | \`GU7K3e7p8zUHoKQuQ1fidi9atxQc3UN1e3Q1Xomzs2Lj\` · [Solana Explorer Security](https://explorer.solana.com/address/${PROGRAM_ID}/security) |
| **Otter Verify PDA (Mainnet)** | \`FUQpuou8R4iDA5iMVTZiCB6X8uMdWdhSXxgo85Viv4Qt\` |

## Reproduce Independently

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

## Attached Artifacts

- \`audren.so\` — deterministic \`sBPFv3\` binary (\`${elf_bytes} B\`, embedded \`.security.txt\`)
- \`audren.so.sha256\` — raw SHA-256 and \`solana-verify\` executable hash manifest
- \`audren_joinsplit.pk\` — compressed BLS12-381 Groth16 ceremony proving key (\`${pk_bytes} B\`, Zcash Powers of Tau \`phase1radix2m15\` + Audren BGM17 Phase-2 ceremony)
- \`audren_joinsplit.upk\` — uncompressed BLS12-381 Groth16 ceremony proving key for instant WASM loading (\`${upk_bytes} B\`)
- \`transcript.json\` — pairing-verifiable BLS12-381 Groth16 ceremony transcript (Schnorr PoKs, G1/G2 deltas, live drand Quicknet & Solana Mainnet finalized beacon)
- \`audren.codama.json\` — canonical Codama v1.8.0 IDL
- \`audren.anchor.json\` — Anchor v0.31+ compatible IDL
- \`security.json\` — canonical Solana Program Metadata security manifest (\`security@audren.xyz\`)${xc_notes}
EOF

  local release_assets=(
    "$VERIFIABLE_SO_PATH"
    "$sha_file"
    "$pk_path"
    "$upk_path"
    "$transcript_path"
    "$IDL_PATH"
    "$ROOT/idl/audren.anchor.json"
    "$SECURITY_PATH"
  )
  if [[ -n "$xc_zip" && -f "$xc_zip" ]]; then
    release_assets+=("$xc_zip" "$xc_sha_file")
  fi

  if gh release view "$tag" --repo "$REPO_OWNER_NAME" >/dev/null 2>&1; then
    # Codex R23 #12: Fetch the existing release metadata once and fail closed on any `gh api`
    # failure or malformed payload instead of falling through with empty target/asset lists.
    local existing_rel_json=""
    if ! existing_rel_json="$(gh api "repos/${REPO_OWNER_NAME}/releases/tags/${tag}")"; then
      echo "Error: failed to fetch existing GitHub Release ${tag} metadata on ${REPO_OWNER_NAME}; refusing to edit or upload assets." >&2
      exit 1
    fi
    local existing_rel_target="" existing_rel_id="" existing_asset_names=""
    # Codex R24 #8 + R25 #7: Use explicit `sys.exit(1)` checks (never `assert`, which Python `-O`
    # / `PYTHONOPTIMIZE` strips) and reject booleans / malformed asset records fail-closed.
    existing_rel_target="$(python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); t=d.get("target_commitish") if isinstance(d,dict) else None; (isinstance(t,str) and t.strip()) or sys.exit(1); print(t.strip())' <<<"$existing_rel_json")" || {
      echo "Error: existing GitHub Release ${tag} metadata missing target_commitish; refusing to edit." >&2
      exit 1
    }
    existing_rel_id="$(python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); i=d.get("id") if isinstance(d,dict) else None; (isinstance(i,int) and not isinstance(i,bool) and i>0) or sys.exit(1); print(i)' <<<"$existing_rel_json")" || {
      echo "Error: existing GitHub Release ${tag} metadata missing numeric id; refusing to edit." >&2
      exit 1
    }
    existing_asset_names="$(python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); a=d.get("assets") if isinstance(d,dict) else None; (isinstance(a,list) and all(isinstance(x,dict) and isinstance(x.get("name"),str) and x["name"].strip() for x in a)) or sys.exit(1); print("\n".join(x["name"] for x in a))' <<<"$existing_rel_json")" || {
      echo "Error: existing GitHub Release ${tag} metadata missing valid assets array; refusing to upload assets." >&2
      exit 1
    }
    if [[ "$existing_rel_target" != "$commit" && "${ALLOW_RELEASE_RETARGET:-0}" != "1" ]]; then
      echo "Error: GitHub Release ${tag} already targets ${existing_rel_target}, refusing to retarget to ${commit}. Cut a new patch version (or set ALLOW_RELEASE_RETARGET=1 explicitly)." >&2
      exit 1
    fi
    echo "Updating existing GitHub Release ${tag} on ${REPO_OWNER_NAME} (same commit ${commit})..."
    if gh release edit --help >/dev/null 2>&1; then
      gh release edit "$tag" \
        --repo "$REPO_OWNER_NAME" \
        --target "$commit" \
        --title "Audren ${tag}" \
        --notes-file "$notes_file"
    else
      local rel_id="$existing_rel_id" patch_json
      patch_json="${tmp_dir}/release-patch.json"
      python3 - "$notes_file" "$tag" "$commit" "$patch_json" <<'PY'
import json, pathlib, sys
notes = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
payload = {"name": f"Audren {sys.argv[2]}", "body": notes, "target_commitish": sys.argv[3]}
pathlib.Path(sys.argv[4]).write_text(json.dumps(payload), encoding="utf-8")
PY
      gh api -X PATCH "repos/${REPO_OWNER_NAME}/releases/${rel_id}" --input "$patch_json" >/dev/null
    fi
    # Codex R22 #9 + R23 #12: Never pass `--clobber` on already-present frozen binary/ceremony assets
    # (`audren.so`, `audren.so.sha256`, `audren_joinsplit.pk`, `audren_joinsplit.upk`,
    # `transcript.json`) when updating an existing Release, because `gh release upload --clobber`
    # deletes an existing asset before uploading its replacement. Upload any missing assets cleanly
    # without `--clobber`, and only `--clobber` the 3 refreshable IDL/security metadata assets.
    local missing_assets=()
    local refresh_meta_assets=()
    local asset_path asset_base
    for asset_path in "${release_assets[@]}"; do
      asset_base="$(basename "$asset_path")"
      if grep -Fxq "$asset_base" <<<"$existing_asset_names"; then
        case "$asset_base" in
          audren.codama.json|audren.anchor.json|security.json)
            refresh_meta_assets+=("$asset_path")
            ;;
          *)
            echo "Preserving existing frozen release asset: ${asset_base}"
            ;;
        esac
      else
        missing_assets+=("$asset_path")
      fi
    done
    if [[ ${#missing_assets[@]} -gt 0 ]]; then
      gh release upload "$tag" \
        --repo "$REPO_OWNER_NAME" \
        "${missing_assets[@]}"
    fi
    if [[ ${#refresh_meta_assets[@]} -gt 0 ]]; then
      gh release upload "$tag" \
        --repo "$REPO_OWNER_NAME" \
        --clobber \
        "${refresh_meta_assets[@]}"
    fi
  else
    echo "Creating GitHub Release ${tag} on ${REPO_OWNER_NAME}..."
    gh release create "$tag" \
      --repo "$REPO_OWNER_NAME" \
      --target "$commit" \
      --title "Audren ${tag}" \
      --notes-file "$notes_file" \
      "${release_assets[@]}"
  fi
}

check_compliance() {
  local cluster="$1"
  local rpc_url="$2"
  echo "1. Checking local IDL, SDK, Relayer, Web protocol.ts, docs, security.json, .security.txt, and toolchain parity..."
  python3 "$ROOT/idl/verify-idl.py"

  echo "2. Checking on-chain Program Metadata (${cluster})..."
  verify_onchain_metadata security "$rpc_url" "$SECURITY_PATH"
  verify_onchain_metadata idl "$rpc_url" "$IDL_PATH"

  echo "2b. Checking live on-chain Pool #0 state, GlobalRootHistory, PoolGuardian & WSOL/USDC VaultGuard PDAs (${cluster})..."
  if [[ ! -f "$ROOT/packages/sdk/dist/index.js" ]]; then
    echo "Error: Local SDK build missing at $ROOT/packages/sdk/dist/index.js — run: pnpm --dir packages/sdk install --frozen-lockfile && pnpm --dir packages/sdk build" >&2
    exit 1
  fi
  if ! (
    cd "$ROOT" && AUDREN_CHECK_CLUSTER="$cluster" AUDREN_CHECK_RPC_URL="$rpc_url" AUDREN_CHECK_PROGRAM_ID="$PROGRAM_ID" node --input-type=module <<'JS'
import {
  DEFAULT_ROOT_EPOCH_INTERVAL,
  MAX_VAULT_GUARD_WINDOW_SLOTS,
  PROTOCOL_VERSION,
  SYSTEM_PROGRAM_ID,
  WSOL_MINT,
  decodeGlobalRootHistory,
  decodePoolGuardian,
  decodePoolState,
  decodeTreeState,
  decodeVaultGuard,
  deriveGuardianPdaSync,
  derivePoolPdaSync,
  deriveRootsPdaSync,
  deriveTreePdaSync,
  deriveVaultGuardPdaSync,
} from './packages/sdk/dist/index.js';

const cluster = process.env.AUDREN_CHECK_CLUSTER;
const rpcUrl = process.env.AUDREN_CHECK_RPC_URL;
const programId = process.env.AUDREN_CHECK_PROGRAM_ID;

async function main() {
const MAINNET_EXPECTED_WINDOW_SLOTS = 216_000n;
const mintChecks =
  cluster === 'mainnet'
    ? [
        { label: 'WSOL', mint: WSOL_MINT, maxOutflow: 500_000_000_000n, maxSingleTx: 100_000_000_000n },
        { label: 'USDC', mint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', maxOutflow: 100_000_000_000n, maxSingleTx: 25_000_000_000n },
        { label: 'USDT', mint: 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', maxOutflow: 100_000_000_000n, maxSingleTx: 25_000_000_000n },
        { label: 'PYUSD', mint: '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo', maxOutflow: 100_000_000_000n, maxSingleTx: 25_000_000_000n },
        { label: 'EURC', mint: 'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr', maxOutflow: 100_000_000_000n, maxSingleTx: 25_000_000_000n },
        { label: 'JitoSOL', mint: 'J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn', maxOutflow: 500_000_000_000n, maxSingleTx: 100_000_000_000n },
        { label: 'JLP', mint: '27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4', maxOutflow: 25_000_000_000n, maxSingleTx: 5_000_000_000n },
      ]
    : [
        { label: 'WSOL', mint: WSOL_MINT, maxOutflow: null, maxSingleTx: null },
        { label: 'USDC', mint: '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU', maxOutflow: null, maxSingleTx: null },
      ];

const poolPda = derivePoolPdaSync(0, programId).address;
const rootsPda = deriveRootsPdaSync(0, programId).address;
const treePda = deriveTreePdaSync(0, programId).address;
const guardianPda = deriveGuardianPdaSync(0, programId).address;
const guardEntries = mintChecks.map((m) => ({
  ...m,
  pda: deriveVaultGuardPdaSync(0, m.mint, programId).address,
}));

const reqAddrs = [poolPda, rootsPda, treePda, guardianPda, ...guardEntries.map((g) => g.pda)];
const res = await fetch(rpcUrl, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'getMultipleAccounts',
    params: [reqAddrs, { encoding: 'base64', commitment: 'confirmed' }],
  }),
});
if (!res.ok) {
  throw new Error(`RPC getMultipleAccounts failed: HTTP ${res.status}`);
}
const payload = await res.json();
if (payload.error) {
  throw new Error(`RPC getMultipleAccounts error: ${JSON.stringify(payload.error)}`);
}
if (!Array.isArray(payload?.result?.value) || payload.result.value.length !== reqAddrs.length) {
  throw new Error(
    `RPC getMultipleAccounts returned unexpected result.value: ${JSON.stringify(payload?.result)}`,
  );
}
const [poolAcc, rootsAcc, treeAcc, guardianAcc, ...guardAccs] = payload.result.value;

const requireOwnedBytes = (acc, label, addr) => {
  if (
    !acc ||
    typeof acc !== 'object' ||
    !Array.isArray(acc.data) ||
    acc.data.length !== 2 ||
    typeof acc.data[0] !== 'string' ||
    acc.data[1] !== 'base64' ||
    acc.data[0].length % 4 !== 0 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(acc.data[0])
  ) {
    throw new Error(`${label} (${addr}) is not initialized or has invalid base64 RPC data on ${cluster}`);
  }
  if (acc.owner !== programId) {
    throw new Error(`${label} (${addr}) owner mismatch: expected ${programId}, got ${acc.owner}`);
  }
  return new Uint8Array(Buffer.from(acc.data[0], 'base64'));
};

const pool = decodePoolState(requireOwnedBytes(poolAcc, 'PoolState(0)', poolPda));
if (pool.version !== PROTOCOL_VERSION || pool.poolId !== 0) {
  throw new Error(`Unexpected PoolState(0) header: version=${pool.version}, poolId=${pool.poolId}`);
}
if (pool.rootEpochInterval !== DEFAULT_ROOT_EPOCH_INTERVAL) {
  throw new Error(
    `Unexpected PoolState(0) config: rootEpochInterval=${pool.rootEpochInterval} (expected ${DEFAULT_ROOT_EPOCH_INTERVAL})`,
  );
}
if (pool.paused > 2) {
  throw new Error(`Unexpected PoolState(0) paused flag: ${pool.paused}`);
}

const roots = decodeGlobalRootHistory(requireOwnedBytes(rootsAcc, 'GlobalRootHistory(0)', rootsPda));
if (
  roots.version !== PROTOCOL_VERSION ||
  roots.poolId !== 0 ||
  roots.vkId !== pool.vkId ||
  roots.epochInterval !== pool.rootEpochInterval
) {
  throw new Error(
    `GlobalRootHistory(0) mismatch: version=${roots.version}, poolId=${roots.poolId}, vkId=${roots.vkId}, epochInterval=${roots.epochInterval}`,
  );
}

const tree = decodeTreeState(requireOwnedBytes(treeAcc, 'TreeState(0)', treePda));
if (tree.version !== PROTOCOL_VERSION || tree.poolId !== 0) {
  throw new Error(`TreeState(0) mismatch: version=${tree.version}, poolId=${tree.poolId}`);
}

const requireGuards = cluster === 'mainnet';
const checkGuardian = () => {
  if (!guardianAcc || !guardianAcc.data?.[0]) {
    if (requireGuards) {
      throw new Error(`PoolGuardian(0) (${guardianPda}) is not initialized on mainnet`);
    }
    console.warn(`  [WARN] PoolGuardian(0) (${guardianPda}) not initialized on ${cluster} (run live-cluster-e2e.mjs --init-guards).`);
    return null;
  }
  const raw = requireOwnedBytes(guardianAcc, 'PoolGuardian(0)', guardianPda);
  let g;
  try {
    g = decodePoolGuardian(raw);
  } catch {
    throw new Error(`PoolGuardian(0) (${guardianPda}) failed magic/layout validation`);
  }
  if (g.poolId !== 0) {
    throw new Error(`PoolGuardian(0) (${guardianPda}) poolId mismatch: ${g.poolId}`);
  }
  if (requireGuards && g.guardian === SYSTEM_PROGRAM_ID) {
    throw new Error(`PoolGuardian(0) (${guardianPda}) guardian is disabled (all-zero) on mainnet`);
  }
  if (g.authorityEpoch !== pool.authorityEpoch) {
    throw new Error(
      `PoolGuardian(0) authorityEpoch (${g.authorityEpoch}) != PoolState.authorityEpoch (${pool.authorityEpoch})`,
    );
  }
  return g;
};

const checkVaultGuard = (acc, entry) => {
  const label = `VaultGuard(${entry.label})`;
  const addr = entry.pda;
  if (!acc || !acc.data?.[0]) {
    if (requireGuards) {
      throw new Error(`${label} (${addr}) is not initialized on mainnet`);
    }
    console.warn(`  [WARN] ${label} (${addr}) not initialized on ${cluster} (run live-cluster-e2e.mjs --init-guards).`);
    return null;
  }
  const raw = requireOwnedBytes(acc, label, addr);
  let vg;
  try {
    vg = decodeVaultGuard(raw);
  } catch {
    throw new Error(`${label} (${addr}) failed magic/layout validation`);
  }
  if (vg.poolId !== 0 || vg.mint !== entry.mint) {
    throw new Error(`${label} (${addr}) failed poolId/mint validation`);
  }
  if (requireGuards && !vg.enabled) {
    throw new Error(`${label} (${addr}) is disabled on mainnet`);
  }
  if (
    vg.enabled &&
    (vg.maxOutflow <= 0n ||
      vg.windowSlots <= 0n ||
      vg.windowSlots > MAX_VAULT_GUARD_WINDOW_SLOTS ||
      vg.maxSingleTx <= 0n ||
      vg.maxSingleTx > vg.maxOutflow)
  ) {
    throw new Error(
      `${label} (${addr}) has invalid caps: maxOutflow=${vg.maxOutflow}, windowSlots=${vg.windowSlots} (max=${MAX_VAULT_GUARD_WINDOW_SLOTS}), maxSingleTx=${vg.maxSingleTx} (must be > 0 and <= maxOutflow)`,
    );
  }
  if (
    requireGuards &&
    (vg.windowSlots !== MAINNET_EXPECTED_WINDOW_SLOTS ||
      vg.maxOutflow !== entry.maxOutflow ||
      vg.maxSingleTx !== entry.maxSingleTx)
  ) {
    throw new Error(
      `${label} (${addr}) Mainnet policy mismatch: window=${vg.windowSlots} (expected ${MAINNET_EXPECTED_WINDOW_SLOTS}), maxOutflow=${vg.maxOutflow} (expected ${entry.maxOutflow}), maxSingleTx=${vg.maxSingleTx} (expected ${entry.maxSingleTx})`,
    );
  }
  return vg;
};

const guardian = checkGuardian();
if (requireGuards && pool.timelockDelaySlots <= 0n) {
  throw new Error(
    `Mainnet PoolState(0) has timelockDelaySlots=0 (expected > 0 for selective governance timelock)`,
  );
}
if (requireGuards && guardian && guardian.guardian === pool.authority) {
  throw new Error(
    `Mainnet PoolGuardian(0) (${guardian.guardian}) must be distinct from PoolState.authority (${pool.authority})`,
  );
}
const guardSummaries = guardEntries.map((entry, idx) => {
  const vg = checkVaultGuard(guardAccs[idx], entry);
  return `${entry.label}=${vg ? `${vg.enabled ? 'on' : 'off'}:${vg.maxOutflow}/${vg.windowSlots} slots` : 'uninitialized'}`;
});

console.log(
  `Verified on-chain v2 Pool #0 (${cluster}): PoolState(vkId=${pool.vkId}, paused=${pool.paused}, timelock=${pool.timelockDelaySlots}, epoch=${pool.authorityEpoch}), ` +
    `TreeState(bundles=${tree.nextBundleIndex}, nfs=${tree.nfCount}), ` +
    `GlobalRootHistory(slots=${roots.slotCount}, epochs=${roots.epochCount}), ` +
    `PoolGuardian(${guardian ? guardian.guardian : 'uninitialized'}), ` +
    `VaultGuard[${guardSummaries.join(', ')}].`,
);
}

main().catch((err) => {
  const msg = (err instanceof Error ? err.message : String(err)).replace(/\S+:\/\/\S+/gi, '[redacted-url]');
  console.error(`Error: ${msg}`);
  process.exit(1);
});
JS
  ); then
    echo "Error: Live on-chain Pool #0 PDA compliance check failed on ${cluster}." >&2
    exit 1
  fi

  if [[ "$cluster" == "mainnet" ]]; then
    local version tag
    version="$(read_program_version)"
    tag="v${version}"

    echo "3. Checking OtterSec Verified Build status & apps/web/lib/protocol.ts parity (https://verify.osec.io/status/${PROGRAM_ID})..."
    local status_json local_exec_hash
    status_json="$(curl -fsS "https://verify.osec.io/status/${PROGRAM_ID}")"
    local_exec_hash=""
    if [[ -f "$VERIFIABLE_SO_PATH" ]] && command -v solana-verify >/dev/null 2>&1; then
      local_exec_hash="$(solana-verify get-executable-hash "$VERIFIABLE_SO_PATH" | tail -n 1 | tr -d '[:space:]')"
    fi
    python3 - "$status_json" "$ROOT/apps/web/lib/protocol.ts" "$tag" "$VERIFIABLE_SO_PATH" "$local_exec_hash" <<'PY'
import hashlib, json, pathlib, re, sys
data = json.loads(sys.argv[1])
proto = pathlib.Path(sys.argv[2]).read_text()
expected_tag = sys.argv[3]
so_path = pathlib.Path(sys.argv[4])
local_exec_hash = sys.argv[5].strip()
print(json.dumps(data, indent=2))
if not isinstance(data, dict) or data.get("is_verified") is not True:
    sys.exit("Compliance check incomplete: Mainnet Verified Build is not yet verified (run build-verifiable + mainnet upgrade).")
exec_hash = re.search(r"\bexecutableHash:\s*'([0-9a-f]{64})'", proto).group(1)
verified_commit = re.search(r"\bverifiedCommit:\s*'([0-9a-f]{40})'", proto).group(1)
deployed_tag_m = re.search(r"\bdeployedReleaseTag:\s*'([^']+)'", proto)
if not deployed_tag_m or deployed_tag_m.group(1) != expected_tag:
    sys.exit(
        f"Drift detected: apps/web/lib/protocol.ts deployedReleaseTag "
        f"({deployed_tag_m.group(1) if deployed_tag_m else None}) != {expected_tag}"
    )
deployed_url_m = re.search(r"\bdeployedReleaseUrl:\s*'([^']+)'", proto)
if not deployed_url_m or not deployed_url_m.group(1).endswith(f"/releases/tag/{expected_tag}"):
    sys.exit(
        f"Drift detected: apps/web/lib/protocol.ts deployedReleaseUrl "
        f"({deployed_url_m.group(1) if deployed_url_m else None}) does not end with /releases/tag/{expected_tag}"
    )
elf_sha_m = re.search(r"\belfSha256:\s*'([0-9a-f]{64})'", proto)
if not elf_sha_m:
    sys.exit("Drift detected: apps/web/lib/protocol.ts missing elfSha256")
elf_sha = elf_sha_m.group(1)
elf_bytes_m = re.search(r"\belfBytes:\s*([0-9_]+)", proto)
if not elf_bytes_m:
    sys.exit("Drift detected: apps/web/lib/protocol.ts missing elfBytes")
proto_elf_bytes = int(elf_bytes_m.group(1).replace("_", ""))

if data.get("on_chain_hash") != exec_hash or data.get("executable_hash") != exec_hash:
    sys.exit(f"Drift detected: apps/web/lib/protocol.ts executableHash ({exec_hash}) != Mainnet verified hash ({data.get('on_chain_hash')})")
if data.get("commit") != verified_commit:
    sys.exit(f"Drift detected: apps/web/lib/protocol.ts verifiedCommit ({verified_commit}) != Mainnet verified commit ({data.get('commit')})")

if so_path.is_file():
    if local_exec_hash and local_exec_hash != data.get("on_chain_hash"):
        sys.exit(
            f"Drift detected: local verifiable ELF {so_path} executable hash ({local_exec_hash}) "
            f"!= live Mainnet on_chain_hash ({data.get('on_chain_hash')}); rebuild with ./scripts/upgrade-program.sh build-verifiable."
        )
    elf_raw = so_path.read_bytes()
    actual_elf_sha = hashlib.sha256(elf_raw).hexdigest()
    if elf_sha != actual_elf_sha:
        sys.exit(
            f"Drift detected: apps/web/lib/protocol.ts elfSha256 ({elf_sha}) != deployed binary SHA-256 ({actual_elf_sha})"
        )
    if proto_elf_bytes != len(elf_raw):
        sys.exit(
            f"Drift detected: apps/web/lib/protocol.ts elfBytes ({proto_elf_bytes}) != deployed binary size ({len(elf_raw)} B)"
        )
    print(f"Verified apps/web/lib/protocol.ts matches live Mainnet verified build ({expected_tag}, commit, executableHash, elfSha256 & {len(elf_raw)} B ELF).")
else:
    print(f"Verified apps/web/lib/protocol.ts matches live Mainnet verified build ({expected_tag}, commit & executableHash; verifying elfSha256 via release manifest in step 4).")
PY

    echo "4. Checking GitHub Release ${tag} (${REPO_URL}/releases/tag/${tag})..."
    local release_json
    release_json="$(gh_api_get "repos/${REPO_OWNER_NAME}/releases/tags/${tag}")"
    python3 - "$release_json" "$status_json" "$ROOT" "$tag" "$REPO_OWNER_NAME" <<'PY'
import hashlib, json, pathlib, re, sys, urllib.request
rel_raw, status_raw, root_str, tag, repo_owner_name = sys.argv[1:]
root = pathlib.Path(root_str)
rel = json.loads(rel_raw)
data = json.loads(status_raw)
if not isinstance(rel, dict) or rel.get("tag_name") != tag:
    sys.exit(f"Error: Release tag mismatch: {rel.get('tag_name') if isinstance(rel, dict) else type(rel).__name__} != {tag}")
if not isinstance(data, dict):
    sys.exit("Error: OtterSec status response is not a JSON object.")
raw_assets = rel.get("assets")
if not isinstance(raw_assets, list) or not all(isinstance(a, dict) and isinstance(a.get("name"), str) for a in raw_assets):
    sys.exit(f"Error: GitHub Release {tag} assets field is malformed.")
assets = {a["name"]: a.get("browser_download_url", "") for a in raw_assets}
required = {
    "audren.so",
    "audren.so.sha256",
    "audren_joinsplit.pk",
    "audren_joinsplit.upk",
    "transcript.json",
    "audren.codama.json",
    "audren.anchor.json",
    "security.json",
}
missing = required - set(assets.keys())
if missing:
    sys.exit(f"GitHub Release {tag} missing required assets: {sorted(missing)}")

def fetch_sha256_and_bytes(url):
    h = hashlib.sha256()
    n = 0
    with urllib.request.urlopen(url, timeout=60) as r:
        while True:
            chunk = r.read(1 << 16)
            if not chunk:
                break
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n

with urllib.request.urlopen(assets["audren.so.sha256"], timeout=30) as r:
    manifest = r.read().decode("utf-8")

proto = (root / "apps/web/lib/protocol.ts").read_text()
proto_elf_sha = re.search(r"\belfSha256:\s*'([0-9a-f]{64})'", proto).group(1)
proto_elf_bytes = int(re.search(r"\belfBytes:\s*([0-9_]+)", proto).group(1).replace("_", ""))

raw_m = re.search(r"(?m)^([0-9a-f]{64})\s+audren\.so\s*$", manifest)
exec_m = re.search(r"(?m)^#\s*solana-verify executable hash:\s*([0-9a-f]{64})\s*$", manifest)
bytes_m = re.search(r"(?m)^#\s*elf_bytes:\s*(\d+)\s*$", manifest)
if not raw_m or not exec_m:
    sys.exit(f"Drift detected: GitHub Release {tag} audren.so.sha256 manifest is malformed:\n{manifest}")
if exec_m.group(1) != data.get("on_chain_hash"):
    sys.exit(f"Drift detected: GitHub Release {tag} executable hash ({exec_m.group(1)}) != live Mainnet on_chain_hash ({data.get('on_chain_hash')})")
if raw_m.group(1) != proto_elf_sha:
    sys.exit(f"Drift detected: apps/web/lib/protocol.ts elfSha256 ({proto_elf_sha}) != GitHub Release {tag} audren.so SHA-256 ({raw_m.group(1)})")
if bytes_m and int(bytes_m.group(1)) != proto_elf_bytes:
    sys.exit(f"Drift detected: apps/web/lib/protocol.ts elfBytes ({proto_elf_bytes}) != GitHub Release {tag} elf_bytes ({bytes_m.group(1)})")

# Stream and hash EVERY downloadable release payload directly against pinned repo digests!
elf_sha, elf_len = fetch_sha256_and_bytes(assets["audren.so"])
if elf_sha != proto_elf_sha or elf_len != proto_elf_bytes:
    sys.exit(f"Drift detected: downloaded Release {tag} audren.so ({elf_sha}, {elf_len} B) != pinned ({proto_elf_sha}, {proto_elf_bytes} B)")

binary_files = {
    "audren_joinsplit.pk": root / "crates/audren-circuits/params/audren_joinsplit.pk",
    "audren_joinsplit.upk": root / "packages/sdk/wasm/audren_joinsplit.upk",
    "transcript.json": root / "ceremony/transcript.json",
}
for name, local_path in binary_files.items():
    expected_sha = hashlib.sha256(local_path.read_bytes()).hexdigest()
    actual_sha, _ = fetch_sha256_and_bytes(assets[name])
    if actual_sha != expected_sha:
        sys.exit(f"Drift detected: downloaded Release {tag} asset {name} ({actual_sha}) != repo {local_path} ({expected_sha})")

metadata_files = {
    "audren.codama.json": "idl/audren.codama.json",
    "audren.anchor.json": "idl/audren.anchor.json",
    "security.json": "idl/security.json",
}
import subprocess
for name, rel_path in metadata_files.items():
    accepted_shas = {hashlib.sha256((root / rel_path).read_bytes()).hexdigest()}
    tag_blob = subprocess.run(
        ["git", "-C", str(root), "show", f"{tag}:{rel_path}"],
        capture_output=True,
        check=False,
    )
    if tag_blob.returncode == 0 and tag_blob.stdout:
        accepted_shas.add(hashlib.sha256(tag_blob.stdout).hexdigest())
    else:
        # Codex R10 #29: Shallow checkouts without local git tags must still accept the exact
        # immutable tagged file from GitHub instead of reporting false metadata drift against HEAD.
        try:
            tag_sha, _ = fetch_sha256_and_bytes(
                f"https://raw.githubusercontent.com/{repo_owner_name}/refs/tags/{tag}/{rel_path}"
            )
            accepted_shas.add(tag_sha)
        except Exception:
            pass
    actual_sha, _ = fetch_sha256_and_bytes(assets[name])
    if actual_sha not in accepted_shas:
        sys.exit(f"Drift detected: downloaded Release {tag} asset {name} ({actual_sha}) != repo HEAD or immutable tag {tag} ({sorted(accepted_shas)})")

print(f"Verified GitHub Release {tag}: stream-hashed all 8 release assets with exact parity ({elf_sha[:16]}..., {elf_len} B).")
PY

    echo "5. Checking GitHub org & repository metadata (${REPO_URL})..."
    local repo_json org_json
    repo_json="$(gh_api_get "repos/${REPO_OWNER_NAME}")"
    org_json="$(gh_api_get "orgs/${REPO_OWNER_NAME%%/*}")"
    python3 - "$repo_json" "$org_json" <<'PY'
import json, sys
repo = json.loads(sys.argv[1])
org = json.loads(sys.argv[2])
if not isinstance(repo, dict) or not isinstance(org, dict):
    sys.exit("Error: GitHub repo/org metadata must be JSON objects.")
if repo.get("homepage") != "https://audren.xyz":
    sys.exit(f"Error: Repo homepage mismatch: {repo.get('homepage')!r}")
if not isinstance(repo.get("description"), str) or not repo["description"].strip():
    sys.exit("Error: Repo description is empty")
lic = repo.get("license")
if not isinstance(lic, dict) or lic.get("spdx_id") != "Apache-2.0":
    sys.exit(f"Error: Repo SPDX license mismatch: {lic!r}")
topics = repo.get("topics")
if not isinstance(topics, list) or len(topics) < 6 or not all(isinstance(t, str) and t.strip() for t in topics):
    sys.exit(f"Error: Repo topics too sparse or malformed: {topics!r}")
if org.get("name") != "Audren":
    sys.exit(f"Error: Org display name mismatch: {org.get('name')!r}")
if org.get("blog") != "https://audren.xyz":
    sys.exit(f"Error: Org blog mismatch: {org.get('blog')!r}")
if not isinstance(org.get("description"), str) or not org["description"].strip():
    sys.exit("Error: Org description is empty")
full_name = repo.get("full_name")
if not isinstance(full_name, str) or not full_name.strip():
    sys.exit(f"Error: Repo full_name missing: {full_name!r}")
print(
    f"Verified GitHub org '{org['name']}' & repo '{full_name}' "
    f"({lic['spdx_id']}, {len(topics)} topics, homepage {repo['homepage']})."
)
PY
  fi
}

verify_mainnet_release_readiness() {
  if [[ "${SKIP_RELEASE_ONCHAIN_CHECK:-0}" == "1" ]]; then
    echo "WARNING: SKIP_RELEASE_ONCHAIN_CHECK=1 bypassed live Mainnet Pool #0 readiness check." >&2
    return 0
  fi
  local receipt_path="${1:-/tmp/audren-live-e2e-mainnet.json}"
  local rpc_url
  rpc_url="$(resolve_rpc mainnet)"
  echo "Pre-flight: verifying live Mainnet v2 Pool #0 + finalized smoke receipts (${receipt_path})..."
  node --input-type=module - "$rpc_url" "$PROGRAM_ID" "$receipt_path" <<'JS'
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
  BUNDLES_PER_PAGE,
  CLASSIC_TOKEN_PROGRAM_ID,
  NF_PAGE_LEN,
  PAUSE_OPEN,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  SHA256_NODE_DOMAIN,
  SHA256_TREE_DEPTH_4ARY,
  SYSTEM_PROGRAM_ID,
  TAG_ARCHIVE_ROOT,
  TAG_DEPOSIT,
  TAG_OPEN_PAGE,
  TAG_TRANSACT,
  WITHDRAW_FLAG_UNWRAP_WSOL,
  WSOL_MINT,
  base58Decode,
  computeTransactBundle,
  decodeBundlePage,
  decodeGlobalRootHistory,
  decodePoolGuardian,
  decodePoolState,
  decodeRootCheckpoint,
  decodeTreeState,
  decodeVaultGuard,
  deriveAssociatedTokenAddressSync,
  deriveBundlePdaSync,
  deriveGuardianPdaSync,
  deriveNullifierPdaSync,
  derivePoolPdaSync,
  deriveRentVaultPdaSync,
  deriveRootCheckpointPdaSync,
  deriveRootsPdaSync,
  deriveTreePdaSync,
  deriveVaultAuthPdaSync,
  deriveVaultGuardPdaSync,
  findProgramAddressSync,
  frFromBeBytesStrict,
  frToBeBytes,
} from './packages/sdk/dist/index.js';
const [rpcUrl, programId, receiptPath] = process.argv.slice(2);
const MAINNET_GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
const EXPECTED_WINDOW_SLOTS = 216_000n;
const MAINNET_VAULT_GUARD_POLICY = [
  { label: 'WSOL', mint: WSOL_MINT, maxOutflow: 500_000_000_000n, maxSingleTx: 100_000_000_000n },
  { label: 'USDC', mint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', maxOutflow: 100_000_000_000n, maxSingleTx: 25_000_000_000n },
  { label: 'USDT', mint: 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', maxOutflow: 100_000_000_000n, maxSingleTx: 25_000_000_000n },
  { label: 'PYUSD', mint: '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo', maxOutflow: 100_000_000_000n, maxSingleTx: 25_000_000_000n },
  { label: 'EURC', mint: 'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr', maxOutflow: 100_000_000_000n, maxSingleTx: 25_000_000_000n },
  { label: 'JitoSOL', mint: 'J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn', maxOutflow: 500_000_000_000n, maxSingleTx: 100_000_000_000n },
  { label: 'JLP', mint: '27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4', maxOutflow: 25_000_000_000n, maxSingleTx: 5_000_000_000n },
];
const eqBytes = (a, b) => a.length === b.length && a.every((v, idx) => v === b[idx]);
const isAllZero = (a) => a.every((v) => v === 0);
const readU32Le = (u8, off) => new DataView(u8.buffer, u8.byteOffset, u8.byteLength).getUint32(off, true);
const readU64Le = (u8, off) => new DataView(u8.buffer, u8.byteOffset, u8.byteLength).getBigUint64(off, true);
const parseRpcJsonLossless = (rawText) =>
  JSON.parse(rawText, (_key, val, ctx) => {
    if (
      typeof val === 'number' &&
      Number.isInteger(val) &&
      !Number.isSafeInteger(val) &&
      ctx?.source &&
      /^-?\d+$/.test(ctx.source)
    ) {
      return BigInt(ctx.source);
    }
    return val;
  });
const toExactBigInt = (v, label) => {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error(`Unsafe non-BigInt integer in RPC ${label}`);
    return BigInt(v);
  }
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return BigInt(v);
  throw new Error(`Invalid integer in RPC ${label}`);
};
const rpc = async (method, params) => {
  const res = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`RPC ${method} HTTP ${res.status}`);
  const body = parseRpcJsonLossless(await res.text());
  if (body.error) {
    const code = typeof body.error?.code === 'number' ? body.error.code : 'unknown';
    throw new Error(`RPC ${method} error (code=${code})`);
  }
  return body.result;
};
const FEATURE_GATE_PROGRAM_ID = 'Feature111111111111111111111111111111111111';
// Canonical Agave v4.5.0 SIMD-0437 rent-reduction feature gates plus SIMD-0438 reset safeguard
// (`agave-feature-set 4.5.0/src/lib.rs`, `solana-runtime-4.5.0/src/bank.rs:6361-6403`).
// `order` breaks same-slot activation ties: Agave `bank.rs` applies tiers sequentially
// (`6333 -> 5080 -> 2575 -> 1322 -> 696 -> 6960` reset), so higher `order` (lower SIMD-0437
// lamports/byte rate, and SIMD-0438 reset `order=5` last) wins.
const SIMD_0437_TIERS = [
  { order: 0, lpb: 6_333n, pubkey: '4a6f7o7iTcA8hRDCrPLkSatnt5Ykxiu36wo5p1Tt12wC' },
  { order: 1, lpb: 5_080n, pubkey: '61BtM7BkDEE8Yq5fskEVAQT9mYA8qCejJWoLe5apqg81' },
  { order: 2, lpb: 2_575n, pubkey: 'rntCigrTppP5JdZz7K8TyN9sMzLdAcXp8SejYpVpX6D' },
  { order: 3, lpb: 1_322n, pubkey: '4FHGMQnBFgEQWE9YVqPQq1gdNUNJGWUC2xkHRgaiQGx6' },
  { order: 4, lpb: 696n, pubkey: '4u5Ax8mtSGzGSQsG1cX8XKpizhocnmUTTdZyuxUfKgME' },
  { order: 5, lpb: 6_960n, pubkey: 'FKHykrPqQnrgc2NEmgRC3TTH62TAW7MkmHNmdcoL5CzM' },
];
const BASELINE_RENT_LPB = 6_960n;
const fetchRentGateSnapshot = async (minContextSlot) => {
  const cfg = { encoding: 'base64', commitment: 'finalized' };
  if (
    typeof minContextSlot === 'bigint' &&
    minContextSlot > 0n &&
    minContextSlot <= BigInt(Number.MAX_SAFE_INTEGER)
  ) {
    cfg.minContextSlot = Number(minContextSlot);
  }
  const res = await rpc('getMultipleAccounts', [
    SIMD_0437_TIERS.map((t) => t.pubkey),
    cfg,
  ]);
  const contextSlot = toExactBigInt(res?.context?.slot ?? 0, 'getMultipleAccounts.context.slot');
  const vals = res?.value;
  // Codex R20 #8: Fail closed on truncated/malformed RPC batches so missing SIMD-0437 feature
  // entries are never silently treated as inactive.
  if (!Array.isArray(vals) || vals.length !== SIMD_0437_TIERS.length) {
    throw new Error(
      `Truncated getMultipleAccounts response for SIMD-0437 feature gates (expected ${SIMD_0437_TIERS.length}, got ${Array.isArray(vals) ? vals.length : 'non-array'})`,
    );
  }
  const active = [];
  for (let i = 0; i < SIMD_0437_TIERS.length; i++) {
    const acc = vals[i];
    if (acc === null) continue;
    if (typeof acc !== 'object') {
      throw new Error(`Malformed getMultipleAccounts entry for SIMD-0437 feature gate #${i}`);
    }
    if (acc.owner === FEATURE_GATE_PROGRAM_ID) {
      // Codex R21 #10 + R22 #8: Fail closed on malformed FeatureGate account tuple/data
      // (must be exact `[base64Str, 'base64']` encoding Solana Feature::size_of() = 9 bytes).
      if (
        !Array.isArray(acc.data) ||
        acc.data.length !== 2 ||
        typeof acc.data[0] !== 'string' ||
        acc.data[1] !== 'base64' ||
        acc.data[0].length % 4 !== 0 ||
        !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(acc.data[0])
      ) {
        throw new Error(`Malformed FeatureGate account data tuple for SIMD-0437 feature gate #${i}`);
      }
      const raw = Uint8Array.from(Buffer.from(acc.data[0], 'base64'));
      if (raw.length !== 9 || (raw[0] !== 0 && raw[0] !== 1)) {
        throw new Error(
          `Malformed FeatureGate account bytes for SIMD-0437 feature gate #${i} (len=${raw.length}, tag=${raw[0] ?? 'missing'})`,
        );
      }
      if (raw[0] === 1) {
        active.push({
          order: SIMD_0437_TIERS[i].order,
          lpb: SIMD_0437_TIERS[i].lpb,
          activatedAt: readU64Le(raw, 1),
        });
      }
    } else if (acc.owner !== '11111111111111111111111111111111') {
      throw new Error(
        `Unexpected owner ${String(acc.owner)} on SIMD-0437 feature gate #${i}`,
      );
    }
  }
  return { contextSlot, active };
};
const evalRentLpbAtSlot = (active, targetSlot) => {
  // Exact Agave v4.5.0 `solana-runtime/src/bank.rs:6361-6403` activation-epoch semantics:
  // the most recently activated gate (`activatedAt <= targetSlot`) wins, breaking same-slot ties
  // by highest `order` (lowest SIMD-0437 lamports/byte rate applied last, then SIMD-0438 reset).
  let winner = null;
  for (const tier of active) {
    if (tier.activatedAt <= targetSlot) {
      if (
        winner === null ||
        tier.activatedAt > winner.activatedAt ||
        (tier.activatedAt === winner.activatedAt && tier.order > winner.order)
      ) {
        winner = tier;
      }
    }
  }
  return winner ? winner.lpb : BASELINE_RENT_LPB;
};
const KNOWN_RENT_FLOORS_0 = new Set([
  128n * BASELINE_RENT_LPB,
  ...SIMD_0437_TIERS.map((t) => 128n * t.lpb),
]);
const isMinContextSlotNotReachedError = (err) => {
  const msg = String(err?.message ?? err ?? '');
  return (
    msg.includes('-32016') ||
    msg.includes('MinContextSlotNotReached') ||
    msg.includes('Minimum context slot has not been reached')
  );
};
const fetchFreshRentGateSnapshotForSlot = async (txSlot) => {
  let snap = null;
  let lastMinContextErr = null;
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      snap = await fetchRentGateSnapshot(txSlot);
      lastMinContextErr = null;
      if (snap.contextSlot >= txSlot) return snap;
    } catch (err) {
      if (!isMinContextSlotNotReachedError(err)) throw err;
      lastMinContextErr = err;
    }
    if (attempt < 3) {
      await new Promise((r) => setTimeout(r, 250));
    }
  }
  if (lastMinContextErr) {
    throw new Error(
      `Stale finalized RPC feature-gate snapshot (minContextSlot=${txSlot} not reached after retries): ${lastMinContextErr.message}`,
    );
  }
  throw new Error(
    `Stale finalized RPC feature-gate snapshot (context.slot=${snap?.contextSlot ?? 0n} < txSlot=${txSlot}); cannot verify historical SIMD-0437/0438 rent floor safely`,
  );
};
const getRentExemptFloor = async (dataLen) => {
  const raw = toExactBigInt(await rpc('getMinimumBalanceForRentExemption', [dataLen]), `rent(${dataLen})`);
  return raw === 0n ? 1n : raw;
};
// Resolve the exact consensus SysvarRent floor for any finalized slot using on-chain Agave v4.5.0
// SIMD-0437/SIMD-0438 Feature11111... activation slots. Enforces `context.slot >= txSlot` and
// re-fetches once if live `rent(0)` disagrees with `context.slot`.
const makeSlotRentFloorResolver = async (txSlot) => {
  let snap = await fetchFreshRentGateSnapshotForSlot(txSlot);
  let liveRent0 = await getRentExemptFloor(0);
  let contextLpb = evalRentLpbAtSlot(snap.active, snap.contextSlot);
  if (liveRent0 !== 128n * contextLpb) {
    // Re-read feature gates once in case a SIMD-0437/0438 gate activated between the two RPC calls.
    snap = await fetchFreshRentGateSnapshotForSlot(txSlot);
    contextLpb = evalRentLpbAtSlot(snap.active, snap.contextSlot);
    liveRent0 = await getRentExemptFloor(0);
  }
  const slotLpb = evalRentLpbAtSlot(snap.active, txSlot);
  const isKnownAgaveRentTier = KNOWN_RENT_FLOORS_0.has(liveRent0);
  // Codex R19 #26: Only apply the Agave v4.5.0 feature-gate formula when `liveRent0` matches the
  // known Agave v4.5.0 tier table (never bypass on `hasLaterActivation` if the live rate is unfamiliar).
  if (liveRent0 === 128n * contextLpb || isKnownAgaveRentTier) {
    // Authoritative Agave v4.5.0 consensus rent formula from finalized feature-gate accounts
    // (immune to subsequent epoch transitions or lagging load-balanced `getMinimumBalanceForRentExemption`).
    return async (dataLen) => {
      const calc = (BigInt(dataLen) + 128n) * slotLpb;
      return calc === 0n ? 1n : calc;
    };
  }
  // Codex R18 #26 + R19 #25: For a zero-rent custom cluster (no active SIMD-0437/0438 gates),
  // return constant `1n`. For an unrecognized rate at `context.slot <= txSlot`, verify the tip
  // slot did not advance during `getRentExemptFloor(0)` and compute deterministically from the
  // pinned `liveRent0 / 128n` rate instead of issuing a second unpinned RPC read.
  if (liveRent0 === 1n && snap.active.length === 0) {
    return async () => 1n;
  }
  if (snap.contextSlot <= txSlot && liveRent0 > 0n && liveRent0 % 128n === 0n) {
    const confirmSnap = await fetchFreshRentGateSnapshotForSlot(txSlot);
    if (confirmSnap.contextSlot <= txSlot) {
      const tipLpb = liveRent0 / 128n;
      return async (dataLen) => {
        const calc = (BigInt(dataLen) + 128n) * tipLpb;
        return calc === 0n ? 1n : calc;
      };
    }
  }
  throw new Error(
    `Unrecognized post-v4.5.0 rent tier liveRent0=${liveRent0} at finalized context.slot=${snap.contextSlot} for txSlot=${txSlot}; cannot safely resolve historical rent floor without updating SIMD_0437_TIERS`,
  );
};
const sha256Node4Ary = (c0, c1, c2, c3) =>
  Uint8Array.from(
    createHash('sha256')
      .update(SHA256_NODE_DOMAIN)
      .update(c0)
      .update(c1)
      .update(c2)
      .update(c3)
      .digest(),
  );
const SHA256_ZERO_4ARY = (() => {
  const zeros = [new Uint8Array(32)];
  for (let lvl = 1; lvl < SHA256_TREE_DEPTH_4ARY; lvl++) {
    const z = zeros[lvl - 1];
    zeros.push(sha256Node4Ary(z, z, z, z));
  }
  return zeros;
})();

async function main() {
  let receipt;
  try {
    receipt = JSON.parse(readFileSync(receiptPath, 'utf8'));
  } catch {
    throw new Error(
      `Missing or unreadable finalized smoke receipt JSON at ${receiptPath}. ` +
        `Run: node scripts/live-cluster-e2e.mjs --cluster mainnet --init-guards --receipt-out ${receiptPath}`,
    );
  }
  if (receipt.cluster !== 'mainnet' || receipt.genesisHash !== MAINNET_GENESIS || receipt.programId !== programId) {
    throw new Error('Smoke receipt cluster/genesisHash/programId does not match Mainnet target.');
  }
  const programDataPda = findProgramAddressSync([base58Decode(programId)], BPF_LOADER_UPGRADEABLE_PROGRAM_ID).address;
  const vaultAuthPda = deriveVaultAuthPdaSync(0, programId).address;
  const rentVaultPda = deriveRentVaultPdaSync(0, programId).address;
  const vaultWsolAta = deriveAssociatedTokenAddressSync(vaultAuthPda, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address;
  const addrs = [
    derivePoolPdaSync(0, programId).address,
    deriveTreePdaSync(0, programId).address,
    deriveGuardianPdaSync(0, programId).address,
    deriveRootsPdaSync(0, programId).address,
    programDataPda,
    receipt.archiveRoot?.checkpointPda ?? derivePoolPdaSync(0, programId).address,
    ...MAINNET_VAULT_GUARD_POLICY.map((p) => deriveVaultGuardPdaSync(0, p.mint, programId).address),
  ];
  const vals = (await rpc('getMultipleAccounts', [addrs, { encoding: 'base64', commitment: 'finalized' }]))?.value;
  if (!Array.isArray(vals) || vals.length !== addrs.length) {
    throw new Error(
      `Truncated getMultipleAccounts response for Mainnet Pool/Guard accounts (expected ${addrs.length}, got ${Array.isArray(vals) ? vals.length : 'non-array'})`,
    );
  }
  const decodeStrictBase64Data = (a, label) => {
    if (
      !a ||
      typeof a !== 'object' ||
      !Array.isArray(a.data) ||
      a.data.length !== 2 ||
      typeof a.data[0] !== 'string' ||
      a.data[1] !== 'base64' ||
      a.data[0].length % 4 !== 0 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(a.data[0])
    ) {
      throw new Error(`${label} missing or malformed base64 account tuple on Mainnet`);
    }
    return Uint8Array.from(Buffer.from(a.data[0], 'base64'));
  };
  const dec = (a, label) => {
    if (!a || a.owner !== programId) throw new Error(`${label} missing on Mainnet`);
    return decodeStrictBase64Data(a, label);
  };
  const ps = decodePoolState(dec(vals[0], 'PoolState(0)'));
  const ts = decodeTreeState(dec(vals[1], 'TreeState(0)'));
  const gd = decodePoolGuardian(dec(vals[2], 'PoolGuardian(0)'));
  const rt = decodeGlobalRootHistory(dec(vals[3], 'GlobalRootHistory(0)'));
  const pdRaw = decodeStrictBase64Data(vals[4], 'ProgramData');
  const deployedSlot = readU64Le(pdRaw, 4);
  if (BigInt(receipt.programDataLastDeployedSlot ?? '0') !== deployedSlot) {
    throw new Error(
      `Smoke receipt programDataLastDeployedSlot (${receipt.programDataLastDeployedSlot}) != live Mainnet ProgramData slot (${deployedSlot}); re-run live-cluster-e2e.mjs on the active deployment.`,
    );
  }
  if (ps.paused !== PAUSE_OPEN) throw new Error(`Mainnet PoolState(0) must be open (paused=0, got ${ps.paused}) before tagging release`);
  if (ps.timelockDelaySlots <= 0n) throw new Error('Mainnet PoolState(0) timelockDelaySlots must be > 0 before release');
  if (gd.guardian === SYSTEM_PROGRAM_ID || gd.guardian === ps.authority || gd.authorityEpoch !== ps.authorityEpoch) {
    throw new Error('Mainnet PoolGuardian(0) is disabled, shares authority, or has stale authorityEpoch');
  }
  for (let i = 0; i < MAINNET_VAULT_GUARD_POLICY.length; i++) {
    const policy = MAINNET_VAULT_GUARD_POLICY[i];
    const vg = decodeVaultGuard(dec(vals[6 + i], `VaultGuard(${policy.label})`));
    if (
      vg.poolId !== 0 ||
      !vg.enabled ||
      vg.mint !== policy.mint ||
      vg.windowSlots !== EXPECTED_WINDOW_SLOTS ||
      vg.maxOutflow !== policy.maxOutflow ||
      vg.maxSingleTx !== policy.maxSingleTx ||
      vg.maxSingleTx <= 0n ||
      vg.maxSingleTx > vg.maxOutflow
    ) {
      throw new Error(
        `Mainnet VaultGuard(${policy.label}) policy mismatch: enabled=${vg.enabled} window=${vg.windowSlots} ` +
          `maxOutflow=${vg.maxOutflow} (expected ${policy.maxOutflow}) maxSingleTx=${vg.maxSingleTx} (expected ${policy.maxSingleTx})`,
      );
    }
  }
  if (ts.nextBundleIndex < 2n || ts.nextKemIndex < 2n || ts.nfCount < 3n) {
    throw new Error(
      `Mainnet TreeState(0) lacks full live smoke activity (bundles=${ts.nextBundleIndex}, kems=${ts.nextKemIndex}, nfs=${ts.nfCount}).`,
    );
  }

  const fetchVerifiedFinalizedTx = async (sig, label) => {
    if (typeof sig !== 'string' || sig.length < 32) {
      throw new Error(`Smoke receipt missing finalized signature for ${label}`);
    }
    const tx = await rpc('getTransaction', [
      sig,
      { encoding: 'json', commitment: 'finalized', maxSupportedTransactionVersion: 1 },
    ]);
    if (!tx || !tx.meta) throw new Error(`${label} (${sig}) not found at finalized commitment on Mainnet`);
    if (tx.meta.err !== null) throw new Error(`${label} (${sig}) failed on-chain: ${JSON.stringify(tx.meta.err)}`);
    const txSlot = BigInt(tx.slot ?? 0);
    if (txSlot < deployedSlot) {
      throw new Error(`${label} (${sig}) slot ${txSlot} predates active deployment slot ${deployedSlot}`);
    }
    const msgKeys = (tx.transaction?.message?.accountKeys ?? []).map((k) => (typeof k === 'string' ? k : k?.pubkey));
    const keys = [
      ...msgKeys,
      ...(tx.meta.loadedAddresses?.writable ?? []),
      ...(tx.meta.loadedAddresses?.readonly ?? []),
    ];
    const audrenIxs = [];
    for (const ix of tx.transaction?.message?.instructions ?? []) {
      const progKey = keys[ix.programIdIndex];
      if (progKey === programId && typeof ix.data === 'string' && ix.data.length > 0) {
        const rawData = base58Decode(ix.data, 8192);
        const ixAccounts = (ix.accounts ?? []).map((idx) => keys[idx]);
        audrenIxs.push({ rawData, ixAccounts });
      }
    }
    if (audrenIxs.length === 0) {
      throw new Error(`${label} (${sig}) executed zero Audren instructions on ${programId}`);
    }
    return { tx, txSlot, keys, audrenIxs };
  };

  const tokAmtAt = (arr, idx) => {
    const row = (arr ?? []).find((t) => t.accountIndex === idx);
    return row?.uiTokenAmount?.amount ? BigInt(row.uiTokenAmount.amount) : 0n;
  };

  // 1. Verify Deposit (0x12) on Pool #0 and extract authoritative on-chain deposit amount
  const dep = await fetchVerifiedFinalizedTx(receipt.deposit?.signature, 'Deposit (0x12)');
  const depIx = dep.audrenIxs.find((ix) => ix.rawData[0] === TAG_DEPOSIT && ix.rawData.length >= 14 && readU32Le(ix.rawData, 1) === 0);
  if (!depIx) throw new Error(`Deposit receipt (${receipt.deposit?.signature}) does not execute TAG_DEPOSIT (0x12) on Pool #0`);
  const onChainDepositAmt = readU64Le(depIx.rawData, 6);
  if (onChainDepositAmt <= 0n) throw new Error('On-chain Deposit amount must be > 0');
  const depVaultIdx = dep.keys.indexOf(vaultWsolAta);
  if (depVaultIdx < 0) throw new Error('Deposit tx missing Pool #0 WSOL vault ATA');
  const depVaultCredit = tokAmtAt(dep.tx.meta.postTokenBalances, depVaultIdx) - tokAmtAt(dep.tx.meta.preTokenBalances, depVaultIdx);
  if (depVaultCredit !== onChainDepositAmt) {
    throw new Error(`Deposit WSOL vault credit mismatch: expected ${onChainDepositAmt}, observed ${depVaultCredit}`);
  }

  // 2. Verify PrivateTransfer (0x14, ASSET_MODE_PRIVATE, outputMask > 0)
  const priv = await fetchVerifiedFinalizedTx(receipt.privateTransfer?.signature, 'PrivateTransfer (0x14)');
  const privIx = priv.audrenIxs.find(
    (ix) =>
      ix.rawData[0] === TAG_TRANSACT &&
      ix.rawData.length >= 412 &&
      readU32Le(ix.rawData, 1) === 0 &&
      ix.rawData[6] > 0 &&
      ix.rawData[7] === ASSET_MODE_PRIVATE,
  );
  if (!privIx) {
    throw new Error(`PrivateTransfer receipt (${receipt.privateTransfer?.signature}) does not execute private TAG_TRANSACT (0x14) with outputs on Pool #0`);
  }
  if (priv.txSlot < dep.txSlot) throw new Error('Smoke receipt PrivateTransfer slot predates Deposit slot');

  // 3. Verify >= 2 DISTINCT finalized full-exit withdrawals summing to onChainDepositAmt + exact recipient credit
  if (!Array.isArray(receipt.withdrawals) || receipt.withdrawals.length < 2) {
    throw new Error('Smoke receipt must contain >= 2 finalized withdrawal receipts (Bob + Alice)');
  }
  const seenWithdrawSigs = new Set();
  const seenWithdrawNfs = new Set();
  let maxWithdrawSlot = 0n;
  let totalWithdrawnOnChain = 0n;
  for (const wd of receipt.withdrawals) {
    if (seenWithdrawSigs.has(wd.signature)) {
      throw new Error(`Duplicate withdrawal signature in smoke receipt: ${wd.signature}`);
    }
    seenWithdrawSigs.add(wd.signature);
    const wdTx = await fetchVerifiedFinalizedTx(wd.signature, wd.label || 'Withdraw (0x14)');
    const wdIx = wdTx.audrenIxs.find(
      (ix) =>
        ix.rawData[0] === TAG_TRANSACT &&
        ix.rawData.length >= 412 &&
        readU32Le(ix.rawData, 1) === 0 &&
        ix.rawData[6] === 0 &&
        ix.rawData[7] === ASSET_MODE_PUBLIC &&
        (ix.rawData[8] & WITHDRAW_FLAG_UNWRAP_WSOL) !== 0,
    );
    if (!wdIx) {
      throw new Error(`${wd.label || 'Withdraw'} (${wd.signature}) does not execute full-exit WSOL-unwrap TAG_TRANSACT (0x14) on Pool #0`);
    }
    const nf0Bytes = wdIx.rawData.subarray(204, 236);
    const nf0Pda = deriveNullifierPdaSync(0, nf0Bytes, programId).address;
    if (seenWithdrawNfs.has(nf0Pda)) {
      throw new Error(`Duplicate spent nullifier PDA across smoke withdrawals: ${nf0Pda}`);
    }
    seenWithdrawNfs.add(nf0Pda);
    const onChainWdAmt = readU64Le(wdIx.rawData, 396);
    if (onChainWdAmt <= 0n) throw new Error(`Withdrawal ${wd.signature} has invalid on-chain publicAmountOut`);
    const ixVaultAta = wdIx.ixAccounts[15];
    const ixRecipient = wdIx.ixAccounts[17];
    if (ixVaultAta !== vaultWsolAta) {
      throw new Error(`Withdrawal ${wd.signature} Transact vaultAta (${ixVaultAta}) != Pool #0 WSOL vault (${vaultWsolAta})`);
    }
    if (typeof wd.recipient !== 'string' || wd.recipient.length < 32 || ixRecipient !== wd.recipient) {
      throw new Error(`Withdrawal ${wd.signature} Transact recipient (${ixRecipient}) != receipt recipient (${wd.recipient})`);
    }
    const vIdx = wdTx.keys.indexOf(vaultWsolAta);
    const recipientIdx = wdTx.keys.indexOf(ixRecipient);
    const nf0Idx = wdTx.keys.indexOf(nf0Pda);
    if (vIdx < 0 || recipientIdx < 0 || nf0Idx < 0) {
      throw new Error(`Withdrawal ${wd.signature} missing vaultWsolAta, recipient, or nf0Pda key`);
    }
    const debit = tokAmtAt(wdTx.tx.meta.preTokenBalances, vIdx) - tokAmtAt(wdTx.tx.meta.postTokenBalances, vIdx);
    if (debit !== onChainWdAmt) {
      throw new Error(`Withdrawal ${wd.signature} WSOL vault debit mismatch: expected ${onChainWdAmt}, observed ${debit}`);
    }
    const preBals = (wdTx.tx.meta.preBalances ?? []).map((v, idx) => toExactBigInt(v, `preBalances[${idx}]`));
    const postBals = (wdTx.tx.meta.postBalances ?? []).map((v, idx) => toExactBigInt(v, `postBalances[${idx}]`));
    if (preBals[vIdx] - postBals[vIdx] !== onChainWdAmt) {
      throw new Error(`Withdrawal ${wd.signature} WSOL vault lamport debit mismatch`);
    }
    // Pin every rent-bearing account individually against the exact consensus SysvarRent floor at
    // `wdTx.txSlot` (derived from on-chain SIMD-0437 Feature11111... activation slots, never from
    // the observed nullifier balance itself). Supports both brand-new and prefunded empty PDAs.
    const rentFloorAtSlot = await makeSlotRentFloorResolver(wdTx.txSlot);
    const expectedNfRent = await rentFloorAtSlot(0);
    const expectedNfDeficit = preBals[nf0Idx] < expectedNfRent ? expectedNfRent - preBals[nf0Idx] : 0n;
    if (postBals[nf0Idx] !== preBals[nf0Idx] + expectedNfDeficit) {
      throw new Error(
        `Withdrawal ${wd.signature} NullifierPDA ${nf0Pda} transition (${preBals[nf0Idx]} -> ${postBals[nf0Idx]}) != expected top-up (+${expectedNfDeficit} to ${preBals[nf0Idx] + expectedNfDeficit})`,
      );
    }
    // OpenPage (0x11) canonical account order: [0]=payer, [1]=pool, [2]=tree, [3]=rent_vault, [4]=page, [5]=system.
    const openPagePdas = Array.from(
      new Set(
        wdTx.audrenIxs
          .filter((ix) => ix.rawData[0] === TAG_OPEN_PAGE)
          .map((ix) => ix.ixAccounts[4])
          .filter((p) => typeof p === 'string'),
      ),
    );
    let createdPagesRentSum = 0n;
    for (const pagePda of openPagePdas) {
      const pIdx = wdTx.keys.indexOf(pagePda);
      if (pIdx < 0) throw new Error(`Withdrawal ${wd.signature} OpenPage PDA ${pagePda} missing from tx keys`);
      const pDelta = postBals[pIdx] - preBals[pIdx];
      if (pDelta === 0n) continue;
      const pageAccRes = await rpc('getAccountInfo', [pagePda, { encoding: 'base64', commitment: 'finalized' }]);
      const pageLen = decodeStrictBase64Data(
        pageAccRes?.value,
        `Withdrawal ${wd.signature} created OpenPage PDA ${pagePda}`,
      ).length;
      const expectedPageRent = await rentFloorAtSlot(pageLen);
      const expectedPageDeficit = preBals[pIdx] < expectedPageRent ? expectedPageRent - preBals[pIdx] : 0n;
      if (postBals[pIdx] !== preBals[pIdx] + expectedPageDeficit) {
        throw new Error(
          `Withdrawal ${wd.signature} OpenPage PDA ${pagePda} transition (${preBals[pIdx]} -> ${postBals[pIdx]}) != expected top-up (+${expectedPageDeficit} to ${preBals[pIdx] + expectedPageDeficit})`,
        );
      }
      createdPagesRentSum += expectedPageDeficit;
    }
    // Canonical RentVault fee bounds matching program/src/custody.rs:982-991 (`NF_PER_PAGE = 600` &
    // target_balance at `wdTx.txSlot`). Because `PoolState.nf_rent_fee` is governance-mutable after
    // `wdTx.txSlot` (`program/src/lib.rs:3185`), bound historical receipts by the immutable protocol
    // cap `livePerNf = ceil(nfPageRent(wdTx.txSlot) / 600)` rather than today's mutable `ps.nfRentFee`.
    const rvIdx = wdTx.keys.indexOf(rentVaultPda);
    const rvPre = rvIdx >= 0 ? preBals[rvIdx] : 0n;
    const rvDelta = rvIdx >= 0 ? postBals[rvIdx] - rvPre : 0n;
    const [minVaultRent, page10kRent, memoPageRent, kemPageRent, nfPageRent] = await Promise.all([
      rentFloorAtSlot(16),
      rentFloorAtSlot(10_240),
      rentFloorAtSlot(9_824),
      rentFloorAtSlot(10_144),
      rentFloorAtSlot(NF_PAGE_LEN),
    ]);
    const rentVaultTarget = minVaultRent + page10kRent * 3n + memoPageRent + kemPageRent + nfPageRent;
    const livePerNf = (nfPageRent + 599n) / 600n;
    const numNfs = isAllZero(wdIx.rawData.subarray(236, 268)) ? 1n : 2n;
    const maxRvDeficitAfterPages =
      rentVaultTarget + createdPagesRentSum > rvPre ? rentVaultTarget + createdPagesRentSum - rvPre : 0n;
    const maxDeterministicNfSlotFee =
      livePerNf * numNfs < maxRvDeficitAfterPages ? livePerNf * numNfs : maxRvDeficitAfterPages;
    if (rvDelta < -createdPagesRentSum || rvDelta > maxDeterministicNfSlotFee) {
      throw new Error(
        `Withdrawal ${wd.signature} RentVault ${rentVaultPda} delta (${rvDelta}) outside legal bounds [${-createdPagesRentSum}, ${maxDeterministicNfSlotFee}]`,
      );
    }
    const accountedKeys = new Set([wdTx.keys[0], ixRecipient, vaultWsolAta, nf0Pda, rentVaultPda, ...openPagePdas]);
    for (let i = 0; i < wdTx.keys.length; i++) {
      if (accountedKeys.has(wdTx.keys[i])) continue;
      const d = postBals[i] - preBals[i];
      if (d !== 0n) {
        throw new Error(`Withdrawal ${wd.signature} sent unexpected lamport delta (${d}) to ${wdTx.keys[i]}`);
      }
    }
    const fee = toExactBigInt(wdTx.tx.meta.fee ?? 0, 'meta.fee');
    const verifiedRentPaidByPayer = expectedNfDeficit + createdPagesRentSum + rvDelta;
    let recipientCredit;
    if (recipientIdx === 0) {
      recipientCredit = postBals[0] - preBals[0] + fee + verifiedRentPaidByPayer;
    } else {
      recipientCredit = postBals[recipientIdx] - preBals[recipientIdx];
      const payerOut = preBals[0] - postBals[0];
      if (payerOut !== fee + verifiedRentPaidByPayer) {
        throw new Error(
          `Withdrawal ${wd.signature} payer outflow (${payerOut}) != fee (${fee}) + verifiedRent (${verifiedRentPaidByPayer})`,
        );
      }
    }
    if (recipientCredit !== onChainWdAmt) {
      throw new Error(
        `Withdrawal ${wd.signature} recipient (${ixRecipient}) credit mismatch: expected ${onChainWdAmt}, observed ${recipientCredit}`,
      );
    }
    if (wdTx.txSlot < priv.txSlot) throw new Error(`Smoke withdrawal ${wd.signature} predates PrivateTransfer`);
    if (wdTx.txSlot > maxWithdrawSlot) maxWithdrawSlot = wdTx.txSlot;
    totalWithdrawnOnChain += onChainWdAmt;
  }
  if (totalWithdrawnOnChain !== onChainDepositAmt) {
    throw new Error(
      `Smoke withdrawal total (${totalWithdrawnOnChain}) does not equal on-chain Deposit amount (${onChainDepositAmt})`,
    );
  }

  // 4. Verify ArchiveRoot (0x19) executed AFTER withdrawals, bound to expectedCpPda, matching ring & rootSlot >= priv.txSlot
  const arch = await fetchVerifiedFinalizedTx(receipt.archiveRoot?.signature, 'ArchiveRoot (0x19)');
  const archIx = arch.audrenIxs.find(
    (ix) => ix.rawData[0] === TAG_ARCHIVE_ROOT && ix.rawData.length === 87 && readU32Le(ix.rawData, 1) === 0,
  );
  if (!archIx) {
    throw new Error(`ArchiveRoot receipt (${receipt.archiveRoot?.signature}) does not execute TAG_ARCHIVE_ROOT (0x19) on Pool #0`);
  }
  if (arch.txSlot < maxWithdrawSlot) {
    throw new Error('Smoke receipt ArchiveRoot slot predates final smoke withdrawal');
  }
  const cp = decodeRootCheckpoint(dec(vals[5], 'RootCheckpoint(AUDQCP01)'));
  if (cp.poolId !== 0 || cp.vkId !== ps.vkId || isAllZero(cp.sha256Root)) {
    throw new Error('Archived RootCheckpoint failed poolId/vkId/sha256Root validation');
  }
  const expectedCpPda = deriveRootCheckpointPdaSync(0, cp.vkId, cp.aGlobal, cp.sha256Root, programId).address;
  if (expectedCpPda !== receipt.archiveRoot?.checkpointPda) {
    throw new Error(`Archived RootCheckpoint PDA mismatch (${expectedCpPda} != ${receipt.archiveRoot?.checkpointPda})`);
  }
  if (archIx.ixAccounts[1] !== deriveRootsPdaSync(0, programId).address) {
    throw new Error(
      `ArchiveRoot instruction (${receipt.archiveRoot?.signature}) roots account (${archIx.ixAccounts[1]}) != Pool #0 GlobalRootHistory`,
    );
  }
  if (archIx.ixAccounts[2] !== expectedCpPda) {
    throw new Error(
      `ArchiveRoot instruction (${receipt.archiveRoot?.signature}) checkpoint account (${archIx.ixAccounts[2]}) != expected RootCheckpoint PDA ${expectedCpPda}`,
    );
  }
  const ixRingKind = archIx.rawData[5];
  const ixAGlobal = archIx.rawData.subarray(7, 55);
  const ixSha256Root = archIx.rawData.subarray(55, 87);
  if (
    (ixRingKind !== ROOT_RING_SLOT && ixRingKind !== ROOT_RING_EPOCH) ||
    !eqBytes(ixAGlobal, cp.aGlobal) ||
    !eqBytes(ixSha256Root, cp.sha256Root)
  ) {
    throw new Error(
      `ArchiveRoot instruction wire fields disagree with finalized RootCheckpoint ${expectedCpPda}`,
    );
  }
  // On-chain ArchiveRoot may resolve a root from the epoch ring fallback and is idempotent if an
  // identical checkpoint PDA already exists (preserving its original archivedSlot >= rootSlot).
  // Slot equality alone (`cp.rootSlot === priv.txSlot`) does NOT prove transaction order when two
  // appends share a slot, so when `cp.rootSlot === priv.txSlot`, cryptographically prove that
  // `cp.sha256Root` commits to `priv`'s exact on-chain bundle leaf via the canonical 4-ary depth-14
  // SHA-256 frontier over finalized BundlePages.
  if (cp.rootSlot < priv.txSlot) {
    throw new Error(`Archived RootCheckpoint rootSlot (${cp.rootSlot}) predates smoke PrivateTransfer slot (${priv.txSlot})`);
  }
  if (cp.rootSlot === priv.txSlot) {
    const privNf0 = privIx.rawData.subarray(204, 236);
    const privCm0 = privIx.rawData.subarray(268, 300);
    const privCm1 = privIx.rawData.subarray(300, 332);
    const privCm2 = privIx.rawData.subarray(332, 364);
    const privBundleCm = frToBeBytes(
      computeTransactBundle(
        frFromBeBytesStrict(privCm0),
        frFromBeBytesStrict(privCm1),
        frFromBeBytesStrict(privCm2),
        frFromBeBytesStrict(privNf0),
      ),
    );
    // Find which BundlePage holds `privBundleCm` (checking both `privIx.ixAccounts[7]` and rollover page if set).
    const candidateBundlePdas = [privIx.ixAccounts[7]];
    const privPageAccs = (
      await rpc('getMultipleAccounts', [candidateBundlePdas, { encoding: 'base64', commitment: 'finalized' }])
    )?.value;
    if (!Array.isArray(privPageAccs) || privPageAccs.length !== candidateBundlePdas.length) {
      throw new Error(`Truncated getMultipleAccounts response for PrivateTransfer BundlePage ${candidateBundlePdas[0]}`);
    }
    const startPage = decodeBundlePage(decodeStrictBase64Data(privPageAccs[0], `PrivateTransfer BundlePage ${candidateBundlePdas[0]}`));
    const totalPagesToScan = Number(startPage.pageSeq) + 2;
    const maxPageSeq = Math.min(totalPagesToScan, Number(ts.nextBundleIndex / BigInt(BUNDLES_PER_PAGE)) + 1);
    const frontier = Array.from({ length: SHA256_TREE_DEPTH_4ARY }, () => [
      new Uint8Array(32),
      new Uint8Array(32),
      new Uint8Array(32),
    ]);
    let bundleIdx = 0n;
    let privBundleIdx = null;
    let cpMatchedAtOrAfterPriv = false;
    for (let baseSeq = 0; baseSeq < maxPageSeq && !cpMatchedAtOrAfterPriv; baseSeq += 100) {
      const endSeq = Math.min(maxPageSeq, baseSeq + 100);
      const batchPdas = [];
      for (let seq = baseSeq; seq < endSeq; seq++) {
        batchPdas.push(deriveBundlePdaSync(0, BigInt(seq), programId).address);
      }
      const batchVals = (
        await rpc('getMultipleAccounts', [batchPdas, { encoding: 'base64', commitment: 'finalized' }])
      )?.value;
      if (!Array.isArray(batchVals) || batchVals.length !== batchPdas.length) {
        throw new Error(
          `Truncated getMultipleAccounts response for BundlePage batch (${baseSeq}..${endSeq}, expected ${batchPdas.length}, got ${Array.isArray(batchVals) ? batchVals.length : 'non-array'})`,
        );
      }
      for (let j = 0; j < batchVals.length && !cpMatchedAtOrAfterPriv; j++) {
        const acc = batchVals[j];
        if (!acc || acc.owner !== programId) break;
        const page = decodeBundlePage(decodeStrictBase64Data(acc, `BundlePage(${baseSeq + j})`));
        for (let k = 0; k < page.bundles.length; k++) {
          const leaf = page.bundles[k];
          if (privBundleIdx === null && eqBytes(leaf, privBundleCm)) {
            privBundleIdx = bundleIdx;
          }
          let cur = leaf;
          let idx = bundleIdx;
          for (let lvl = 0; lvl < SHA256_TREE_DEPTH_4ARY; lvl++) {
            const pos = Number(idx & 3n);
            if (pos < 3) frontier[lvl][pos] = cur;
            const z = SHA256_ZERO_4ARY[lvl];
            const c0 = pos === 0 ? cur : frontier[lvl][0];
            const c1 = pos < 1 ? z : pos === 1 ? cur : frontier[lvl][1];
            const c2 = pos < 2 ? z : pos === 2 ? cur : frontier[lvl][2];
            const c3 = pos === 3 ? cur : z;
            cur = sha256Node4Ary(c0, c1, c2, c3);
            idx >>= 2n;
          }
          if (privBundleIdx !== null && eqBytes(cur, cp.sha256Root)) {
            cpMatchedAtOrAfterPriv = true;
            break;
          }
          bundleIdx += 1n;
        }
      }
    }
    if (privBundleIdx === null || !cpMatchedAtOrAfterPriv) {
      throw new Error(
        `Archived RootCheckpoint (${expectedCpPda}) at same slot ${cp.rootSlot} does not cryptographically commit to smoke PrivateTransfer bundle`,
      );
    }
  }
  if (cp.archivedSlot < cp.rootSlot) {
    throw new Error(`Archived RootCheckpoint archivedSlot (${cp.archivedSlot}) predates rootSlot (${cp.rootSlot})`);
  }
  if (cp.ringKind !== ROOT_RING_SLOT && cp.ringKind !== ROOT_RING_EPOCH) {
    throw new Error(`Archived RootCheckpoint has invalid ringKind (${cp.ringKind})`);
  }
  void rt;
  console.log(
    `Pre-flight release check OK: Mainnet v2 Pool #0 open (deployedSlot=${deployedSlot}, timelock=${ps.timelockDelaySlots}, 5/5 finalized smoke txs verified on-chain incl. ${seenWithdrawSigs.size} distinct WSOL payouts totaling ${totalWithdrawnOnChain} lamports, RootCheckpoint=${expectedCpPda} rootSlot=${cp.rootSlot} archivedSlot=${cp.archivedSlot}, 7/7 exact VaultGuards).`,
  );
}

main().catch((err) => {
  const msg = (err instanceof Error ? err.message : String(err)).replace(/\S+:\/\/\S+/gi, '[redacted-url]');
  console.error(`Error: ${msg}`);
  process.exit(1);
});
JS
}

# Shared ELF selection & source-bound freshness verifier used by BOTH prepare-buffer AND deploy.
# Populates global SO_PATH, EXPECTED_VERSION, and COMMIT_SHA.
select_and_verify_deploy_elf() {
  local cluster="$1"
  local commit_arg="${2:-}"
  EXPECTED_VERSION="$(read_program_version)"
  COMMIT_SHA=""

  if [[ -n "${AUDREN_SO_PATH:-}" ]]; then
    SO_PATH="$AUDREN_SO_PATH"
  elif [[ "$cluster" == "mainnet" ]]; then
    SO_PATH="$VERIFIABLE_SO_PATH"
  else
    local devnet_verifiable_fresh=0
    if [[ -f "$VERIFIABLE_SO_PATH" ]] \
      && git -C "$ROOT" diff --quiet HEAD -- program crates/audren-core Cargo.toml \
      && git -C "$ROOT" diff --cached --quiet HEAD -- program crates/audren-core Cargo.toml \
      && [[ -z "$(git -C "$ROOT" ls-files --others --exclude-standard -- program crates/audren-core)" ]] \
      && ( verify_verifiable_elf_freshness "$VERIFIABLE_SO_PATH" "$(git -C "$ROOT" rev-parse HEAD)" "$EXPECTED_VERSION" ) >/dev/null 2>&1; then
      devnet_verifiable_fresh=1
    fi
    if [[ "$devnet_verifiable_fresh" == "1" ]]; then
      SO_PATH="$VERIFIABLE_SO_PATH"
    elif [[ -f "$LOCAL_SO_PATH" && -f "${LOCAL_SO_PATH%.so}.build.json" ]] \
      && python3 "$ROOT/scripts/build-sbf.py" --manifest-path "$ROOT/program/Cargo.toml" --check "$LOCAL_SO_PATH" >/dev/null 2>&1; then
      SO_PATH="$LOCAL_SO_PATH"
    else
      echo "Error: no fresh source-bound ELF found for devnet (verifiable ELF is missing/stale and local ELF is missing or does not match current program/crates/audren-core/Cargo.toml source)." >&2
      echo "Rebuild via: ./scripts/upgrade-program.sh build-verifiable  (or python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy)" >&2
      exit 1
    fi
  fi

  if [[ ! -f "$SO_PATH" ]]; then
    if [[ "$cluster" == "mainnet" ]]; then
      echo "Error: deterministic verifiable ELF not found at $SO_PATH." >&2
      echo "Run: ./scripts/upgrade-program.sh build-verifiable" >&2
    else
      echo "Error: sBPFv3 ELF not found at $SO_PATH." >&2
      echo "Run: ./scripts/upgrade-program.sh build-verifiable  (or python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy)" >&2
    fi
    exit 1
  fi

  echo "Pre-flight: verifying local IDLs, BLS12-381 artifact gate & selected ELF ($SO_PATH)..."
  python3 "$ROOT/idl/verify-idl.py" --skip-elf-check --require-elf "$SO_PATH"

  echo "Pre-flight: verifying sBPFv3 ELF header, source-bound freshness, frozen VK binding & embedded .security.txt version ($SO_PATH)..."
  if [[ "$cluster" == "mainnet" && "${ALLOW_UNVERIFIED_DEPLOY:-0}" != "1" ]]; then
    if [[ "$SO_PATH" != "$VERIFIABLE_SO_PATH" ]]; then
      echo "Error: Mainnet upgrades require the Docker verifiable ELF at $VERIFIABLE_SO_PATH (set ALLOW_UNVERIFIED_DEPLOY=1 only for emergency overrides)." >&2
      exit 1
    fi
    python3 "$ROOT/scripts/build-sbf.py" --check-elf "$SO_PATH"
    require_solana_verify
    COMMIT_SHA="$(resolve_verified_commit "$commit_arg" 1)"
    require_commit_ci_green "$COMMIT_SHA"
    verify_verifiable_elf_freshness "$SO_PATH" "$COMMIT_SHA" "$EXPECTED_VERSION"
  else
    COMMIT_SHA="$(git -C "$ROOT" rev-parse HEAD)"
    if [[ "$SO_PATH" == "$VERIFIABLE_SO_PATH" && "${ALLOW_UNVERIFIED_DEPLOY:-0}" != "1" ]]; then
      python3 "$ROOT/scripts/build-sbf.py" --check-elf "$SO_PATH"
      verify_verifiable_elf_freshness "$SO_PATH" "$COMMIT_SHA" "$EXPECTED_VERSION"
    elif [[ "${ALLOW_UNVERIFIED_DEPLOY:-0}" != "1" ]]; then
      python3 "$ROOT/scripts/build-sbf.py" --manifest-path "$ROOT/program/Cargo.toml" --check "$SO_PATH"
    else
      python3 "$ROOT/scripts/build-sbf.py" --check-elf "$SO_PATH"
    fi
  fi
  verify_elf_embeds_frozen_vk "$SO_PATH"
  python3 - "$SO_PATH" "$EXPECTED_VERSION" <<'PY'
import pathlib, sys
elf = pathlib.Path(sys.argv[1]).read_bytes()
needle = f"source_release\0v{sys.argv[2]}\0".encode("utf-8")
if needle not in elf:
    sys.exit(f"Error: ELF {sys.argv[1]} does not contain embedded .security.txt source_release v{sys.argv[2]} (rebuild with ./scripts/upgrade-program.sh build-verifiable).")
PY
}

# Shared Mainnet promotion gate enforced by BOTH `prepare-buffer mainnet` AND `mainnet` deploy.
# Requires a clean Devnet rehearsal + finalized Devnet smoke receipt bound to the exact commit,
# source_sha256, programId, Devnet genesisHash, and live Devnet ProgramData lastDeployedSlot.
verify_devnet_rehearsal_gate() {
  local cluster="$1"
  local so_path="$2"
  local commit_sha="$3"
  if [[ "$cluster" != "mainnet" ]]; then
    return 0
  fi
  if [[ "${ALLOW_UNREHEARSED_MAINNET:-0}" == "1" ]]; then
    echo "WARNING: ALLOW_UNREHEARSED_MAINNET=1 — bypassing Devnet rehearsal & live Devnet ProgramData slot promotion gate!" >&2
    return 0
  fi
  local devnet_rehearsal_path="$ROOT/target/deploy/devnet-rehearsal.json"
  local devnet_smoke_path="$ROOT/target/deploy/devnet-e2e-receipt.json"
  local devnet_rpc_url
  devnet_rpc_url="$(resolve_rpc devnet)"
  python3 - "$devnet_rehearsal_path" "$devnet_smoke_path" "$so_path" "$commit_sha" "$PROGRAM_ID" "$VERIFIABLE_META_PATH" "$devnet_rpc_url" <<'PY'
import base64, hashlib, json, pathlib, re, struct, sys, urllib.request
rehearsal_path, smoke_path, so_path, exp_commit, exp_prog, meta_path, devnet_rpc = sys.argv[1:]
DEVNET_GENESIS = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")

def b58encode(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    chars = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(B58_ALPHABET[rem])
    for b in data:
        if b == 0:
            chars.append("1")
        else:
            break
    return "".join(reversed(chars))

def devnet_rpc_call(method: str, params: list):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(devnet_rpc, data=payload, headers={"content-type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        msg = re.sub(r"https?://\S+", "[redacted-url]", str(exc))
        sys.exit(f"Error: live Devnet RPC {method} failed during promotion gate: {msg}")
    if body.get("error"):
        sys.exit(f"Error: live Devnet RPC {method} returned error: {body['error']}")
    return body.get("result")

rp = pathlib.Path(rehearsal_path)
sp = pathlib.Path(smoke_path)
mp = pathlib.Path(meta_path)
if not rp.is_file():
    sys.exit(
        f"Error: Devnet rehearsal manifest missing at {rp}. "
        "Run `./scripts/upgrade-program.sh devnet` and `node scripts/live-cluster-e2e.mjs --cluster devnet --init-guards` first "
        "(or set ALLOW_UNREHEARSED_MAINNET=1 only for an explicit break-glass override)."
    )
if not sp.is_file():
    sys.exit(
        f"Error: Devnet finalized smoke receipt missing at {sp}. "
        "Run `node scripts/live-cluster-e2e.mjs --cluster devnet --init-guards` on the rehearsed Devnet deployment first."
    )
if not mp.is_file():
    sys.exit(
        f"Error: Mainnet verifiable build metadata missing at {mp}. "
        "Rebuild via `./scripts/upgrade-program.sh build-verifiable` first."
    )
if not HEX40.match(exp_commit):
    sys.exit(f"Error: Mainnet target commitSha is invalid or empty: {exp_commit!r}")
rec = json.loads(rp.read_text())
smoke = json.loads(sp.read_text())
meta = json.loads(mp.read_text())
if rec.get("cluster") != "devnet" or smoke.get("cluster") != "devnet":
    sys.exit(f"Error: Devnet rehearsal ({rec.get('cluster')}) / smoke ({smoke.get('cluster')}) must both target cluster 'devnet'.")
if rec.get("genesisHash") != DEVNET_GENESIS or smoke.get("genesisHash") != DEVNET_GENESIS:
    sys.exit("Error: Devnet rehearsal/smoke genesisHash does not match canonical Solana Devnet genesis.")
if rec.get("programId") != exp_prog or smoke.get("programId") != exp_prog:
    sys.exit(f"Error: Devnet rehearsal/smoke programId does not match {exp_prog}.")
if rec.get("commitSha") != exp_commit or smoke.get("commitSha") != exp_commit:
    sys.exit(
        f"Error: Devnet rehearsal ({rec.get('commitSha')}) / smoke ({smoke.get('commitSha')}) commitSha != Mainnet target {exp_commit}. "
        "Re-run Devnet deploy + smoke on this exact commit before Mainnet promotion."
    )
rec_slot = str(rec.get("programDataLastDeployedSlot", ""))
smoke_slot = str(smoke.get("programDataLastDeployedSlot", ""))
if not rec_slot.isdigit() or int(rec_slot) <= 0 or rec_slot != smoke_slot:
    sys.exit(
        f"Error: Devnet rehearsal programDataLastDeployedSlot ({rec_slot!r}) != Devnet smoke slot ({smoke_slot!r}). "
        "Re-run `node scripts/live-cluster-e2e.mjs --cluster devnet --init-guards` against the latest Devnet deployment."
    )
# Query LIVE Devnet RPC genesisHash + finalized ProgramData lastDeployedSlot so superseded receipts cannot promote!
live_genesis = devnet_rpc_call("getGenesisHash", [])
if live_genesis != DEVNET_GENESIS:
    sys.exit(f"Error: configured Devnet RPC returned unexpected genesisHash ({live_genesis!r} != {DEVNET_GENESIS}).")
STRICT_B64 = re.compile(r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\Z")
def decode_strict_b64_account(acc, label: str) -> bytes:
    if not isinstance(acc, dict):
        sys.exit(f"Error: {label} not found at finalized commitment.")
    data = acc.get("data")
    if (
        not isinstance(data, list)
        or len(data) != 2
        or not isinstance(data[0], str)
        or data[1] != "base64"
        or len(data[0]) % 4 != 0
        or STRICT_B64.fullmatch(data[0]) is None
    ):
        sys.exit(f"Error: {label} returned malformed base64 account data tuple.")
    try:
        return base64.b64decode(data[0], validate=True)
    except Exception:
        sys.exit(f"Error: {label} returned invalid base64 account data.")
prog_acc = (devnet_rpc_call("getAccountInfo", [exp_prog, {"encoding": "base64", "commitment": "finalized"}]) or {}).get("value")
prog_raw = decode_strict_b64_account(prog_acc, f"live Devnet program account {exp_prog}")
if len(prog_raw) < 36 or struct.unpack_from("<I", prog_raw, 0)[0] != 2:
    sys.exit(f"Error: live Devnet program account {exp_prog} is not an upgradeable BPF Loader Program.")
pd_addr = b58encode(prog_raw[4:36])
pd_acc = (devnet_rpc_call("getAccountInfo", [pd_addr, {"encoding": "base64", "commitment": "finalized", "dataSlice": {"offset": 0, "length": 45}}]) or {}).get("value")
pd_raw = decode_strict_b64_account(pd_acc, f"live Devnet ProgramData account {pd_addr}")
if len(pd_raw) < 12 or struct.unpack_from("<I", pd_raw, 0)[0] != 3:
    sys.exit(f"Error: live Devnet ProgramData account {pd_addr} has invalid loader state.")
live_devnet_slot = struct.unpack_from("<Q", pd_raw, 4)[0]
if live_devnet_slot != int(rec_slot):
    sys.exit(
        f"Error: live finalized Devnet ProgramData lastDeployedSlot ({live_devnet_slot}) != Devnet rehearsal/smoke slot ({rec_slot}). "
        "Superseded Devnet evidence cannot authorize Mainnet promotion; re-run Devnet deploy + smoke on this commit."
    )
def b58decode(s: str) -> bytes:
    num = 0
    for ch in s:
        idx = B58_ALPHABET.find(ch)
        if idx < 0:
            raise ValueError(f"invalid base58 char {ch!r}")
        num = num * 58 + idx
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    leading = 0
    for ch in s:
        if ch == "1":
            leading += 1
        else:
            break
    return (b"\x00" * leading) + raw

def verify_devnet_finalized_tx(
    sig,
    expected_tag: int,
    label: str,
    expected_asset_mode=None,
    expected_output_mask=None,
    expected_unwrap: bool = False,
):
    if not isinstance(sig, str) or len(sig) < 32:
        sys.exit(f"Error: Devnet smoke receipt missing finalized signature for {label}.")
    tx = devnet_rpc_call("getTransaction", [
        sig,
        {"encoding": "json", "commitment": "finalized", "maxSupportedTransactionVersion": 1},
    ])
    if not tx or not isinstance(tx.get("meta"), dict):
        sys.exit(f"Error: Devnet smoke {label} ({sig}) not found at finalized commitment on Devnet.")
    if "err" not in tx["meta"] or tx["meta"]["err"] is not None:
        sys.exit(
            f"Error: Devnet smoke {label} ({sig}) failed or returned incomplete meta: {tx['meta'].get('err', '<missing err>')}."
        )
    tx_slot = int(tx.get("slot", 0))
    if tx_slot < live_devnet_slot:
        sys.exit(
            f"Error: Devnet smoke {label} ({sig}) slot {tx_slot} predates live Devnet ProgramData slot {live_devnet_slot}."
        )
    msg = tx.get("transaction", {}).get("message", {})
    raw_keys = msg.get("accountKeys", [])
    keys = [k if isinstance(k, str) else k.get("pubkey", "") for k in raw_keys]
    loaded = tx["meta"].get("loadedAddresses") or {}
    keys.extend(loaded.get("writable") or [])
    keys.extend(loaded.get("readonly") or [])
    matched = False
    for ix in msg.get("instructions") or []:
        pidx = ix.get("programIdIndex")
        if not isinstance(pidx, int) or pidx < 0 or pidx >= len(keys):
            continue
        if keys[pidx] != exp_prog:
            continue
        data_b58 = ix.get("data", "")
        if not isinstance(data_b58, str) or not data_b58:
            continue
        raw = b58decode(data_b58)
        if not raw or raw[0] != expected_tag:
            continue
        if len(raw) < 5 or struct.unpack_from("<I", raw, 1)[0] != 0:
            continue
        if expected_asset_mode is not None:
            # Tag 0x14 Transact: [0]=tag, [1..5]=pool_id, [5]=vk_id, [6]=output_mask, [7]=asset_mode, [8]=withdraw_flags
            if len(raw) < 9 or raw[5] != 0 or raw[7] != expected_asset_mode:
                continue
            if expected_output_mask is not None and raw[6] != expected_output_mask:
                continue
            if expected_unwrap and (raw[8] & 0x08) == 0:
                continue
        matched = True
        break
    if not matched:
        sys.exit(
            f"Error: Devnet smoke {label} ({sig}) did not execute expected Audren tag 0x{expected_tag:02x} on Pool #0 ({exp_prog})."
        )

withdrawals = smoke.get("withdrawals")
if not isinstance(withdrawals, list) or len(withdrawals) < 2:
    sys.exit("Error: Devnet smoke receipt is incomplete (requires >= 2 finalized withdrawals).")
verify_devnet_finalized_tx((smoke.get("deposit") or {}).get("signature"), 0x12, "Deposit (0x12)")
verify_devnet_finalized_tx((smoke.get("privateTransfer") or {}).get("signature"), 0x14, "PrivateTransfer (0x14)", expected_asset_mode=0)
seen_wd_sigs = set()
for idx, w in enumerate(withdrawals):
    if not isinstance(w, dict):
        sys.exit(f"Error: Devnet smoke receipt withdrawals[{idx}] is malformed.")
    wd_sig = w.get("signature")
    if not isinstance(wd_sig, str) or not wd_sig:
        sys.exit(f"Error: Devnet smoke receipt withdrawals[{idx}] is missing a signature.")
    if wd_sig in seen_wd_sigs:
        sys.exit(f"Error: Devnet smoke receipt contains duplicate withdrawal signature: {wd_sig}.")
    seen_wd_sigs.add(wd_sig)
    verify_devnet_finalized_tx(
        wd_sig,
        0x14,
        f"Withdrawal[{idx}] (0x14)",
        expected_asset_mode=1,
        expected_output_mask=0,
        expected_unwrap=True,
    )
if len(seen_wd_sigs) < 2:
    sys.exit("Error: Devnet smoke receipt must contain >= 2 distinct finalized withdrawals.")
verify_devnet_finalized_tx((smoke.get("archiveRoot") or {}).get("signature"), 0x19, "ArchiveRoot (0x19)")
meta_src = meta.get("source_sha256")
rec_src = rec.get("sourceSha256")
smoke_src = smoke.get("sourceSha256")
for label, val in (("Mainnet verifiable metadata", meta_src), ("Devnet rehearsal", rec_src), ("Devnet smoke receipt", smoke_src)):
    if not isinstance(val, str) or not HEX64.match(val):
        sys.exit(f"Error: {label} is missing a valid 64-hex source_sha256 ({val!r}).")
if not (meta_src == rec_src == smoke_src):
    sys.exit(
        f"Error: source_sha256 mismatch across Mainnet verifiable ({meta_src}), Devnet rehearsal ({rec_src}), and Devnet smoke ({smoke_src})."
    )
cur_sha = hashlib.sha256(pathlib.Path(so_path).read_bytes()).hexdigest()
if rec.get("elfSha256") == cur_sha:
    print(f"Pre-flight: Mainnet verifiable ELF matches Devnet rehearsal SHA-256 ({cur_sha[:16]}...) + live finalized Devnet slot={live_devnet_slot}.")
else:
    print(
        f"Pre-flight: Devnet rehearsal + finalized smoke verified against live Devnet slot={live_devnet_slot} on commit {exp_commit[:12]} "
        f"(Devnet ELF {str(rec.get('elfSha256',''))[:16]}... -> Mainnet Docker ELF {cur_sha[:16]}..., exact source_sha256={meta_src[:16]}...)."
    )
PY
}

[[ $# -ge 1 ]] || usage

case "$1" in
  build-verifiable)
    [[ $# -eq 1 ]] || usage
    build_verifiable
    exit 0
    ;;
  prepare-buffer)
    [[ $# -ge 4 ]] || usage
    CLUSTER="$2"
    shift 2
    MULTISIG_AUTHORITY=""
    COMMIT_ARG=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --authority)
          [[ $# -ge 2 ]] || usage
          MULTISIG_AUTHORITY="$2"
          shift 2
          ;;
        --commit)
          [[ $# -ge 2 ]] || usage
          COMMIT_ARG="$2"
          shift 2
          ;;
        *)
          usage
          ;;
      esac
    done
    [[ -n "$MULTISIG_AUTHORITY" ]] || usage
    require_ceremony_frozen_vk
    RPC_URL="$(resolve_rpc "$CLUSTER")"
    require_keypair
    select_and_verify_deploy_elf "$CLUSTER" "$COMMIT_ARG"
    verify_devnet_rehearsal_gate "$CLUSTER" "$SO_PATH" "$COMMIT_SHA"
    SOLANA_BIN="$(resolve_solana_cli)"
    SOLANA_KEYGEN_BIN="$(resolve_solana_keygen)"
    PRIORITY_FEE="${SOLANA_PRIORITY_FEE_MICROLAMPORTS:-50000}"
    BUF_KEYPAIR="$(mktemp /tmp/audren-msig-buffer-XXXXXX)"
    "$SOLANA_KEYGEN_BIN" new --no-bip39-passphrase --silent --force -o "$BUF_KEYPAIR" >/dev/null
    BUF_PUBKEY="$("$SOLANA_KEYGEN_BIN" pubkey "$BUF_KEYPAIR")"
    echo "Writing verified sBPFv3 ELF ($SO_PATH) to buffer $BUF_PUBKEY on $CLUSTER..."
    "$SOLANA_BIN" program write-buffer "$SO_PATH" \
      --buffer "$BUF_KEYPAIR" \
      --buffer-authority "$KEYPAIR" \
      --keypair "$KEYPAIR" \
      --use-rpc \
      --commitment confirmed \
      --max-sign-attempts 10 \
      --with-compute-unit-price "$PRIORITY_FEE" \
      --url "$RPC_URL"
    echo "Transferring buffer authority for $BUF_PUBKEY to multisig authority $MULTISIG_AUTHORITY..."
    "$SOLANA_BIN" program set-buffer-authority "$BUF_PUBKEY" \
      --new-buffer-authority "$MULTISIG_AUTHORITY" \
      --keypair "$KEYPAIR" \
      --url "$RPC_URL"
    rm -f "$BUF_KEYPAIR"
    ELF_SHA="$(sha256_file "$SO_PATH")"
    echo "Multisig upgrade buffer ready on $CLUSTER:"
    echo "  Program ID:        $PROGRAM_ID"
    echo "  Buffer Pubkey:     $BUF_PUBKEY"
    echo "  Buffer Authority:  $MULTISIG_AUTHORITY"
    echo "  ELF SHA-256:       $ELF_SHA"
    echo "  Next (multisig handoff):"
    echo "    1. If ProgramData capacity < ELF size, extend ProgramData first: solana program extend $PROGRAM_ID <extra_bytes> --keypair <payer> --payer <payer> --url <rpc>"
    echo "    2. Create & approve the Squads v4 / multisig BPFLoaderUpgradeable::Upgrade proposal targeting buffer $BUF_PUBKEY."
    echo "    3. Ensure Pool #0 (audren_pq1_*), PoolGuardian & all VaultGuards are initialized and configured."
    echo "    4. Run './scripts/upgrade-program.sh metadata $CLUSTER' and './scripts/upgrade-program.sh verify $CLUSTER'."
    exit 0
    ;;
  idl|security|metadata)
    [[ $# -eq 2 ]] || usage
    CLUSTER="$2"
    RPC_URL="$(resolve_rpc "$CLUSTER")"
    require_keypair
    python3 "$ROOT/idl/verify-idl.py"
    if [[ "$1" == "security" || "$1" == "metadata" ]]; then
      publish_security "$CLUSTER" "$RPC_URL"
    fi
    if [[ "$1" == "idl" || "$1" == "metadata" ]]; then
      publish_idl "$CLUSTER" "$RPC_URL"
    fi
    exit 0
    ;;
  verify)
    [[ $# -ge 2 ]] || usage
    CLUSTER="$2"
    shift 2
    COMMIT_ARG=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --commit)
          [[ $# -ge 2 ]] || usage
          COMMIT_ARG="$2"
          shift 2
          ;;
        *)
          usage
          ;;
      esac
    done
    RPC_URL="$(resolve_rpc "$CLUSTER")"
    python3 "$ROOT/idl/verify-idl.py"
    COMMIT_SHA="$(resolve_verified_commit "$COMMIT_ARG")"
    verify_onchain_build "$CLUSTER" "$RPC_URL" "$COMMIT_SHA"
    exit 0
    ;;
  release)
    shift
    COMMIT_ARG=""
    RECEIPT_ARG="$ROOT/target/deploy/mainnet-e2e-receipt.json"
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --commit)
          [[ $# -ge 2 ]] || usage
          COMMIT_ARG="$2"
          shift 2
          ;;
        --receipt)
          [[ $# -ge 2 ]] || usage
          RECEIPT_ARG="$2"
          shift 2
          ;;
        *)
          usage
          ;;
      esac
    done
    python3 "$ROOT/idl/verify-idl.py"
    if [[ -z "$COMMIT_ARG" ]]; then
      COMMIT_ARG="$(curl -fsS "https://verify.osec.io/status/${PROGRAM_ID}" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("commit",""))')"
    fi
    REQUIRE_CLEAN_HEAD=1
    if [[ "${ALLOW_CROSS_COMMIT_RELEASE:-0}" == "1" ]]; then
      REQUIRE_CLEAN_HEAD=0
    fi
    COMMIT_SHA="$(resolve_verified_commit "$COMMIT_ARG" "$REQUIRE_CLEAN_HEAD")"
    require_commit_ci_green "$COMMIT_SHA"
    verify_mainnet_release_readiness "$RECEIPT_ARG"
    publish_github_release "$COMMIT_SHA"
    exit 0
    ;;
  check)
    [[ $# -eq 2 ]] || usage
    CLUSTER="$2"
    RPC_URL="$(resolve_rpc "$CLUSTER")"
    check_compliance "$CLUSTER" "$RPC_URL"
    exit 0
    ;;
  devnet|mainnet)
    CLUSTER="$1"
    shift
    COMMIT_ARG=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --commit)
          [[ $# -ge 2 ]] || usage
          COMMIT_ARG="$2"
          shift 2
          ;;
        *)
          usage
          ;;
      esac
    done
    RPC_URL="$(resolve_rpc "$CLUSTER")"
    require_keypair
    require_ceremony_frozen_vk
    select_and_verify_deploy_elf "$CLUSTER" "$COMMIT_ARG"
    verify_devnet_rehearsal_gate "$CLUSTER" "$SO_PATH" "$COMMIT_SHA"

    if [[ "${SKIP_INIT_POOL:-0}" != "1" ]]; then
      command -v node >/dev/null 2>&1 || {
        echo "Error: node is required for immediate post-deploy v2 Pool #0 InitPool (or set SKIP_INIT_POOL=1)." >&2
        exit 1
      }
      echo "Pre-flight: verifying @audren-xyz/sdk v2 ESM dist & runtime imports for Step [1c] InitPool..."
      if ! (
        cd "$ROOT" && node --input-type=module <<'JS'
import {
  buildInitPoolInstruction,
  decodeGlobalRootHistory,
  derivePoolPdaSync,
  deriveRootsPdaSync,
  CU_LIMIT_INIT_POOL,
  DEFAULT_ROOT_EPOCH_INTERVAL,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  fetchGlobalRootHistory,
  planAutoOpenPages,
  buildAutoOpenPageInstructions,
} from './packages/sdk/dist/index.js';
import {
  AudrenWasmProver,
  dummyInputWitness,
  dummyOutputWitness,
} from './packages/sdk/dist/prover-entry.js';
import { ed25519 } from './packages/sdk/node_modules/@noble/curves/ed25519.js';

if (
  typeof buildInitPoolInstruction !== 'function' ||
  typeof decodeGlobalRootHistory !== 'function' ||
  typeof derivePoolPdaSync !== 'function' ||
  typeof deriveRootsPdaSync !== 'function' ||
  typeof CU_LIMIT_INIT_POOL !== 'number' ||
  typeof DEFAULT_ROOT_EPOCH_INTERVAL !== 'bigint' ||
  typeof ROOT_RING_EPOCH !== 'number' ||
  typeof ROOT_RING_SLOT !== 'number' ||
  typeof fetchGlobalRootHistory !== 'function' ||
  typeof planAutoOpenPages !== 'function' ||
  typeof buildAutoOpenPageInstructions !== 'function' ||
  typeof AudrenWasmProver !== 'function' ||
  typeof dummyInputWitness !== 'function' ||
  typeof dummyOutputWitness !== 'function' ||
  typeof ed25519?.getPublicKey !== 'function'
) {
  throw new Error('Stale or incomplete @audren-xyz/sdk v2 ESM exports for InitPool.');
}
JS
      ); then
        echo "Error: @audren-xyz/sdk ESM dist or runtime dependencies are missing/stale for post-deploy v2 Pool #0 InitPool." >&2
        echo "Run: pnpm --dir packages/sdk build  (or set SKIP_INIT_POOL=1)." >&2
        exit 1
      fi
    fi

    SOLANA_BIN="$(resolve_solana_cli)"
    SOLANA_KEYGEN_BIN="$(resolve_solana_keygen)"
    TOTAL_STEPS=3
    if [[ "$CLUSTER" == "mainnet" ]]; then
      TOTAL_STEPS=4
    fi
    # Snapshot the live on-chain binary before activation and validate BOTH its ELF64
    # loadable structure AND canonical SHA-256 equality with an independent finalized ProgramData RPC read.
    mkdir -p "$ROOT/target/deploy/backups"
    PREUPGRADE_BACKUP_SO="$ROOT/target/deploy/backups/audren-preupgrade-${CLUSTER}-$(date -u +%Y%m%dT%H%M%SZ).so"
    PROGRAM_DATA_PDA="$("$SOLANA_BIN" program show "$PROGRAM_ID" --url "$RPC_URL" --output json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("programdataAddress", ""))' 2>/dev/null || echo "")"
    if ( umask 077 && "$SOLANA_BIN" program dump "$PROGRAM_ID" "$PREUPGRADE_BACKUP_SO" --url "$RPC_URL" >/dev/null 2>&1 ) && \
       python3 - "$PREUPGRADE_BACKUP_SO" "$PROGRAM_DATA_PDA" "$RPC_URL" <<'PY'
import base64, hashlib, json, pathlib, re, struct, sys, urllib.request
elf_path, pd_pda, rpc_url = sys.argv[1:]
b = pathlib.Path(elf_path).read_bytes()
if len(b) < 64 or b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 1:
    sys.exit("invalid ELF64 little-endian header")
e_phoff, = struct.unpack_from("<Q", b, 32)
e_phentsize, e_phnum = struct.unpack_from("<HH", b, 54)
if e_phentsize < 56 or e_phnum == 0 or e_phoff + e_phentsize * e_phnum > len(b):
    sys.exit("invalid ELF64 program header table")
has_load = False
for i in range(e_phnum):
    off = e_phoff + i * e_phentsize
    p_type, _p_flags, p_offset, _vaddr, _paddr, p_filesz = struct.unpack_from("<IIQQQQ", b, off)
    if p_type == 1:  # PT_LOAD
        has_load = True
        if p_offset + p_filesz > len(b):
            sys.exit("truncated PT_LOAD segment in dumped ELF")
if not has_load:
    sys.exit("dumped ELF has zero PT_LOAD segments")
if not pd_pda:
    sys.exit("missing programdataAddress")
req = urllib.request.Request(
    rpc_url,
    data=json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "getAccountInfo",
        "params": [pd_pda, {"encoding": "base64", "commitment": "finalized"}],
    }).encode("utf-8"),
    headers={"content-type": "application/json"},
)
with urllib.request.urlopen(req, timeout=30) as resp:
    body = json.loads(resp.read().decode("utf-8"))
acc = (body.get("result") or {}).get("value") if isinstance(body, dict) and isinstance(body.get("result"), dict) else None
STRICT_B64 = re.compile(r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\Z")
data = acc.get("data") if isinstance(acc, dict) else None
if (
    not isinstance(data, list)
    or len(data) != 2
    or not isinstance(data[0], str)
    or data[1] != "base64"
    or len(data[0]) % 4 != 0
    or STRICT_B64.fullmatch(data[0]) is None
):
    sys.exit("finalized ProgramData account unreadable or malformed base64 tuple")
try:
    pd_raw = base64.b64decode(data[0], validate=True)
except Exception:
    sys.exit("finalized ProgramData invalid base64 payload")
if len(pd_raw) <= 45:
    sys.exit("finalized ProgramData too short")
onchain_exec = pd_raw[45:]
if hashlib.sha256(b.rstrip(b"\x00")).hexdigest() != hashlib.sha256(onchain_exec.rstrip(b"\x00")).hexdigest():
    sys.exit("dumped rollback ELF canonical bytes disagree with finalized on-chain ProgramData")
PY
    then
      echo "  [0] Saved verified pre-upgrade on-chain ELF rollback backup: $PREUPGRADE_BACKUP_SO (sha256=$(sha256_file "$PREUPGRADE_BACKUP_SO"))"
    else
      rm -f "$PREUPGRADE_BACKUP_SO"
      PREUPGRADE_BACKUP_SO=""
      if [[ "$CLUSTER" == "mainnet" && "${ALLOW_MISSING_ROLLBACK_BACKUP:-0}" != "1" ]]; then
        echo "Error: failed to dump a valid pre-upgrade ELF rollback backup of $PROGRAM_ID on Mainnet." >&2
        echo "Refusing to upgrade without a verified rollback binary on disk (check RPC / set ALLOW_MISSING_ROLLBACK_BACKUP=1 only for a fresh program deploy)." >&2
        exit 1
      fi
    fi
    PRIORITY_FEE="${SOLANA_PRIORITY_FEE_MICROLAMPORTS:-50000}"
    USE_TWO_STEP="${SOLANA_DEPLOY_TWO_STEP:-$([[ "$CLUSTER" == "mainnet" ]] && echo 1 || echo 0)}"
    echo "Step 1/${TOTAL_STEPS}: Upgrading $PROGRAM_ID on $CLUSTER (using $SOLANA_BIN, priority fee ${PRIORITY_FEE} micro-lamports, RPC mode)..."
    # Ensure ProgramData account has sufficient space for the new ELF (+ 16 KiB headroom)
    ELF_SIZE="$(wc -c < "$SO_PATH" | tr -d '[:space:]')"
    CURRENT_DATA_LEN="$("$SOLANA_BIN" program show "$PROGRAM_ID" --url "$RPC_URL" --output json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("dataLen", 0))' 2>/dev/null || echo 0)"
    if [[ "$CURRENT_DATA_LEN" =~ ^[0-9]+$ && "$CURRENT_DATA_LEN" -gt 0 && "$ELF_SIZE" -gt "$CURRENT_DATA_LEN" ]]; then
      EXTEND_BYTES=$(( ELF_SIZE - CURRENT_DATA_LEN + 16384 ))
      echo "  [1.0] Extending ProgramData by ${EXTEND_BYTES} B (current=${CURRENT_DATA_LEN} B, new ELF=${ELF_SIZE} B)..."
      "$SOLANA_BIN" program extend "$PROGRAM_ID" "$EXTEND_BYTES" \
        --keypair "$KEYPAIR" \
        --payer "$KEYPAIR" \
        --commitment confirmed \
        --url "$RPC_URL"
      sleep 2
      NEW_DATA_LEN="$("$SOLANA_BIN" program show "$PROGRAM_ID" --url "$RPC_URL" --output json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("dataLen", 0))' 2>/dev/null || echo 0)"
      if [[ ! "$NEW_DATA_LEN" =~ ^[0-9]+$ || "$NEW_DATA_LEN" -lt "$ELF_SIZE" ]]; then
        echo "Error: ProgramData extension verification failed (dataLen=${NEW_DATA_LEN} B < ELF=${ELF_SIZE} B)." >&2
        exit 1
      fi
      echo "  [1.0] Confirmed extended ProgramData capacity: ${NEW_DATA_LEN} B >= ${ELF_SIZE} B."
    fi
    if [[ "$USE_TWO_STEP" == "1" ]]; then
      BUF_KEYPAIR="$(mktemp /tmp/audren-buffer-XXXXXX)"
      "$SOLANA_KEYGEN_BIN" new --no-bip39-passphrase --silent --force -o "$BUF_KEYPAIR" >/dev/null
      BUF_PUBKEY="$("$SOLANA_KEYGEN_BIN" pubkey "$BUF_KEYPAIR")"
      echo "  [1a] Writing sBPFv3 ELF to buffer $BUF_PUBKEY via --use-rpc (--commitment confirmed)..."
      BUF_OK=0
      for attempt in 1 2 3; do
        if "$SOLANA_BIN" program write-buffer "$SO_PATH" \
          --buffer "$BUF_KEYPAIR" \
          --buffer-authority "$KEYPAIR" \
          --keypair "$KEYPAIR" \
          --use-rpc \
          --commitment confirmed \
          --max-sign-attempts 10 \
          --with-compute-unit-price "$PRIORITY_FEE" \
          --url "$RPC_URL"; then
          BUF_OK=1
          break
        fi
        echo "  write-buffer attempt ${attempt} hit transient RPC lag; retrying same buffer in 4s..." >&2
        sleep 4
      done
      RPC_VAR_NAME="MAINNET_RPC_URL"
      if [[ "$CLUSTER" == "devnet" ]]; then
        RPC_VAR_NAME="DEVNET_RPC_URL"
      fi
      if [[ "$BUF_OK" != "1" ]]; then
        echo "Error: write-buffer failed after 3 attempts. Buffer keypair preserved at $BUF_KEYPAIR (pubkey: $BUF_PUBKEY)." >&2
        echo "Reclaim rent via: solana program close \"$BUF_PUBKEY\" --authority \"\$AUDREN_KEYPAIR_PATH\" --keypair \"\$AUDREN_KEYPAIR_PATH\" --url \"\$${RPC_VAR_NAME}\"" >&2
        exit 1
      fi
      sleep 3
      echo "  [1b] Deploying verified buffer $BUF_PUBKEY to $PROGRAM_ID via --use-rpc..."
      if ! "$SOLANA_BIN" program deploy \
        --buffer "$BUF_PUBKEY" \
        --program-id "$PROGRAM_ID" \
        --upgrade-authority "$KEYPAIR" \
        --keypair "$KEYPAIR" \
        --use-rpc \
        --commitment confirmed \
        --max-sign-attempts 10 \
        --with-compute-unit-price "$PRIORITY_FEE" \
        --url "$RPC_URL"; then
        echo "Error: deploy from buffer $BUF_PUBKEY failed. Buffer keypair preserved at $BUF_KEYPAIR." >&2
        echo "Reclaim rent via: solana program close \"$BUF_PUBKEY\" --authority \"\$AUDREN_KEYPAIR_PATH\" --keypair \"\$AUDREN_KEYPAIR_PATH\" --url \"\$${RPC_VAR_NAME}\"" >&2
        exit 1
      fi
      rm -f "$BUF_KEYPAIR"
    else
      "$SOLANA_BIN" program deploy "$SO_PATH" \
        --program-id "$PROGRAM_ID" \
        --upgrade-authority "$KEYPAIR" \
        --keypair "$KEYPAIR" \
        --use-rpc \
        --commitment confirmed \
        --max-sign-attempts 10 \
        --with-compute-unit-price "$PRIORITY_FEE" \
        --url "$RPC_URL"
    fi
    if [[ -n "${PREUPGRADE_BACKUP_SO:-}" && -f "$PREUPGRADE_BACKUP_SO" ]]; then
      echo "  [1b.1] Pre-upgrade rollback ELF preserved at $PREUPGRADE_BACKUP_SO"
    fi

    if [[ "${SKIP_INIT_POOL:-0}" != "1" ]]; then
      echo "  [1c] Immediately ensuring v2 Pool #0 (audren_pq1_*), PoolGuardian, and VaultGuards are initialized on $CLUSTER..."
      INIT_POOL_OK=0
      for attempt in 1 2 3; do
        if AUDREN_KEYPAIR_PATH="$KEYPAIR" \
          AUDREN_PROGRAM_ID="$PROGRAM_ID" \
          MAINNET_RPC_URL="$RPC_URL" \
          DEVNET_RPC_URL="$RPC_URL" \
          node "$ROOT/scripts/live-cluster-e2e.mjs" --cluster "$CLUSTER" --init-only --init-guards; then
          INIT_POOL_OK=1
          break
        fi
        if [[ "$attempt" -lt 3 ]]; then
          echo "  InitPool + guards attempt ${attempt}/3 hit transient RPC propagation lag after deploy; retrying in 2s..." >&2
          sleep 2
        fi
      done
      if [[ "$INIT_POOL_OK" != "1" ]]; then
        echo "Error: automatic post-deploy v2 Pool #0 InitPool + guards bootstrap failed on $CLUSTER after 3 attempts." >&2
        echo "Run immediately: AUDREN_PROGRAM_ID=$PROGRAM_ID node scripts/live-cluster-e2e.mjs --cluster $CLUSTER --init-only --init-guards" >&2
        exit 1
      fi
    else
      echo "  [1c] Skipping automatic v2 Pool #0 InitPool + guards (SKIP_INIT_POOL=1)."
    fi

    echo "Step 2/${TOTAL_STEPS}: Syncing canonical Program Metadata (security + idl) on $CLUSTER..."
    publish_security "$CLUSTER" "$RPC_URL"
    publish_idl "$CLUSTER" "$RPC_URL"

    if [[ "$CLUSTER" == "mainnet" && "${ALLOW_UNVERIFIED_DEPLOY:-0}" != "1" ]]; then
      echo "Step 3/${TOTAL_STEPS}: Updating Verified Build PDA & triggering remote attestation on Mainnet..."
      verify_onchain_build "$CLUSTER" "$RPC_URL" "$COMMIT_SHA"
      if [[ "${PUBLISH_RELEASE_NOW:-0}" == "1" ]]; then
        echo "Step 4/${TOTAL_STEPS}: Running Mainnet smoke suite, verifying readiness & publishing GitHub Release..."
        mkdir -p "$ROOT/target/deploy"
        AUDREN_KEYPAIR_PATH="$KEYPAIR" \
          AUDREN_PROGRAM_ID="$PROGRAM_ID" \
          MAINNET_RPC_URL="$RPC_URL" \
          node "$ROOT/scripts/live-cluster-e2e.mjs" --cluster mainnet --init-guards --receipt-out "$ROOT/target/deploy/mainnet-e2e-receipt.json"
        verify_mainnet_release_readiness "$ROOT/target/deploy/mainnet-e2e-receipt.json"
        publish_github_release "$COMMIT_SHA"
      else
        echo "Step 4/${TOTAL_STEPS}: Deferred GitHub Release publication until Mainnet guards & live smoke pass."
        echo "  Next:"
        echo "    1. Run: node scripts/live-cluster-e2e.mjs --cluster mainnet --init-guards"
        echo "    2. Run: ./scripts/upgrade-program.sh release --commit ${COMMIT_SHA}"
      fi
      echo ""
      echo "Then (Commit 2): update apps/web/lib/protocol.ts, docs/DEPLOYMENTS.md, AGENTS.md, program/AGENTS.md, and apps/web/public/llms*.txt with the v${EXPECTED_VERSION} commit, ELF SHA-256, & live tx signatures,"
      echo "run 'python3 idl/verify-idl.py', deploy apps/web + gateway, run './scripts/upgrade-program.sh check mainnet', and verify 100% green GitHub Actions CI/CD across all 4 repos."
    elif [[ "$CLUSTER" == "mainnet" ]]; then
      echo "WARNING: ALLOW_UNVERIFIED_DEPLOY=1 skipped Verified Build attestation and GitHub Release. Run './scripts/upgrade-program.sh verify mainnet --commit <sha>' and './scripts/upgrade-program.sh release --commit <sha>' to restore compliance." >&2
    else
      if [[ "${ALLOW_UNVERIFIED_DEPLOY:-0}" == "1" || -n "${AUDREN_SO_PATH:-}" ]]; then
        echo "WARNING: Devnet deployed with ALLOW_UNVERIFIED_DEPLOY=1 or custom AUDREN_SO_PATH; NOT writing promotable target/deploy/devnet-rehearsal.json." >&2
        rm -f "$ROOT/target/deploy/devnet-rehearsal.json"
      else
      if [[ "${ALLOW_DIRTY_DEVNET:-0}" != "1" ]]; then
        if ! git -C "$ROOT" diff --quiet HEAD -- program crates/audren-core Cargo.toml \
          || ! git -C "$ROOT" diff --cached --quiet HEAD -- program crates/audren-core Cargo.toml \
          || [[ -n "$(git -C "$ROOT" ls-files --others --exclude-standard -- program crates/audren-core)" ]]; then
          echo "Error: refusing to write promotable Devnet rehearsal receipt from dirty program/crates/audren-core/Cargo.toml (commit first or set ALLOW_DIRTY_DEVNET=1)." >&2
          exit 1
        fi
      fi
      DEVNET_DEPLOYED_SLOT="$("$SOLANA_BIN" program show "$PROGRAM_ID" --url "$RPC_URL" --output json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("lastDeploySlot", 0))' 2>/dev/null || echo 0)"
      if [[ ! "$DEVNET_DEPLOYED_SLOT" =~ ^[0-9]+$ || "$DEVNET_DEPLOYED_SLOT" -le 0 ]]; then
        echo "Error: could not read live Devnet ProgramData lastDeploySlot after deployment." >&2
        exit 1
      fi
      mkdir -p "$ROOT/target/deploy"
      python3 - "$SO_PATH" "$EXPECTED_VERSION" "$COMMIT_SHA" "$PROGRAM_ID" "$DEVNET_DEPLOYED_SLOT" "$ROOT/target/deploy/devnet-rehearsal.json" "$ROOT" <<'PY'
import datetime, hashlib, json, pathlib, sys
so_path, version, commit_sha, program_id, deployed_slot, out_path, root_dir = sys.argv[1:]
root = pathlib.Path(root_dir).resolve()
so = pathlib.Path(so_path)
h = hashlib.sha256()
files = []
if (root / "Cargo.toml").is_file():
    files.append(root / "Cargo.toml")
for base in (root / "program", root / "crates" / "audren-core"):
    for name in ("Cargo.toml", "Cargo.lock", "build.rs"):
        p = base / name
        if p.is_file():
            files.append(p)
    src_dir = base / "src"
    if src_dir.is_dir():
        for p in sorted(src_dir.rglob("*.rs")):
            if p.is_file():
                files.append(p)
for p in sorted(set(files)):
    rel = p.relative_to(root).as_posix()
    h.update(rel.encode("utf-8") + b"\x00" + p.read_bytes() + b"\x00")
rec = {
    "cluster": "devnet",
    "genesisHash": "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
    "programId": program_id,
    "commitSha": commit_sha,
    "programDataLastDeployedSlot": str(deployed_slot),
    "version": version,
    "elfPath": str(so),
    "elfSha256": hashlib.sha256(so.read_bytes()).hexdigest(),
    "sourceSha256": h.hexdigest(),
    "deployedAtUtc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
pathlib.Path(out_path).write_text(json.dumps(rec, indent=2) + "\n")
PY
      echo "Step 3/${TOTAL_STEPS}: Devnet upgrade + Program Metadata sync complete (rehearsal receipt saved to $ROOT/target/deploy/devnet-rehearsal.json at commit ${COMMIT_SHA:0:12} slot=${DEVNET_DEPLOYED_SLOT}; run live-cluster-e2e.mjs --cluster devnet --init-guards before Mainnet)."
      fi
    fi
    exit 0
    ;;
  *)
    usage
    ;;
esac
