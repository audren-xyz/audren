# Audren Release & Artifact Register (`v1.0.0`)

Canonical reproducible Docker build digests, OtterSec `verify.osec.io` remote attestation, on-chain Solana Program Metadata PDAs, and live cluster receipts for **Audren `v1.0.0`** (`PROTOCOL_VERSION = 1`).

## Canonical Program & Artifact Digests

| Artifact | Path / ID | Byte Size | SHA-256 / Detail |
|---|---|---:|---|
| Canonical Program ID | `AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De` | — | Shared across Mainnet & Devnet |
| Docker Verifiable sBPFv3 ELF | `program/target/deploy/audren.so` | `521,240 B` | Raw SHA-256 `ca65d4e21c015a9177b859d5c474004ec4f68592783980c4091eb8cdf23dc072` · **`solana-verify` executable hash `a4c22d59c87d652f9f8257f0e932bda14063df7ae3436317fe284934f91eb9d6`** · verified commit `3681140beaefb771737c60e4e77e5b83b68e2823` · embedded `.security.txt` V1 · `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` (Agave `4.3.0`, tools `v1.57`, `--arch v3`) |
| OtterSec Remote Attestation | `https://verify.osec.io/status/AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De` | — | `is_verified: true` · Job `40948daf-f505-4d72-a025-3fe8a50527b6` · Otter Verify PDA tx `3gYv5rmew8P9YF23XqgqM3riEmMLvgSUXcCPUUcBdQZFopW8wPtggaUAmLLkh7szN56vHYZ457pbWgNfJrRJ7nNp` · [Solana Explorer Verified Build](https://explorer.solana.com/address/AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De/verified-build) |
| On-Chain Program Metadata (`idl`) | `AeLHpaeFFKsomEGS2fJK277iEWsUoJoA765ya9Zs782h` | `53,280 B` (min JSON) | Published & round-trip verified on Mainnet & Devnet via `@solana-program/program-metadata@0.11.0` (`idl/audren.codama.json`) |
| On-Chain Program Metadata (`security`) | `CBwehmeNbMVqhRzV2nALq98RkojehutTusdUWnZQEdQ6` | `838 B` | Published & round-trip verified on Mainnet & Devnet via `@solana-program/program-metadata@0.11.0` (`idl/security.json`) |
| GitHub Release | `https://github.com/audren-xyz/audren/releases/tag/v1.0.0` | — | Tag `v1.0.0` -> `3681140beaefb771737c60e4e77e5b83b68e2823` with `audren.so`, `audren.so.sha256`, `audren_prover.wasm`, `audren.codama.json`, `audren.anchor.json`, `security.json` |
| Browser/Node WASM Prover | `packages/sdk/wasm/audren_prover.wasm` | `420,792 B` | `d53072282e3e94d2d1027bdef8683be7ebb41c15be80b127ee1c19e10962a999` |
| Web WASM Prover Mirror | `apps/web/public/wasm/audren_prover.wasm` | `420,792 B` | `d53072282e3e94d2d1027bdef8683be7ebb41c15be80b127ee1c19e10962a999` |
| Trusted Setup Proving Key | Transparent (`SmallWood+GKR`) | `0 B` | Zero ceremony files |
| Codama IDL (`v1.8.0`) | `idl/audren.codama.json` | Verified by `idl/verify-idl.py` | 22 instructions · 9 accounts · 12 PDA seeds · 25 errors |
| Anchor IDL (`v0.31+`) | `idl/audren.anchor.json` | Verified by `idl/verify-idl.py` | Exact parity with `crates/audren-core/src/lib.rs` |
| Canonical Test Vectors | `spec/test-vectors.json` | `audren-test-vectors/v1` | Verified across Rust, UniFFI, TypeScript, Swift, Kotlin |

### Independent Verification Commands (Anyone Can Run)

#### 1. Independently Reproduce & Verify On-Chain Binary (`solana-verify`)
```bash
solana-verify verify-from-repo -um \
  --program-id AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De \
  --commit-hash 3681140beaefb771737c60e4e77e5b83b68e2823 \
  --workspace-path program \
  --library-name audren \
  --base-image solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd \
  --arch v3 \
  --cargo-build-sbf-args="--tools-version v1.57" \
  https://github.com/audren-xyz/audren
```

#### 2. Verify On-Chain Bytes Directly (`solana program dump`)
Both Mainnet (`-um`, slot `482734744`) and Devnet (`-ud`, slot `534172730`) hold the exact `521,240 B` Docker ELF (`0 B` trailing padding):

```bash
CLUSTER="-um" # or -ud for Devnet
DUMP="$(mktemp)"
trap 'rm -f "$DUMP"' EXIT
solana program dump "$CLUSTER" AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De "$DUMP"
python3 - "$DUMP" << 'PY'
import hashlib, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_bytes()
assert len(raw) >= 521_240
assert hashlib.sha256(raw[:521_240]).hexdigest() == "ca65d4e21c015a9177b859d5c474004ec4f68592783980c4091eb8cdf23dc072"
assert hashlib.sha256(raw.rstrip(b"\x00")).hexdigest() == "a4c22d59c87d652f9f8257f0e932bda14063df7ae3436317fe284934f91eb9d6"
assert all(b == 0 for b in raw[521_240:]), "non-zero trailing bytes found"
print(f"OK: {len(raw)} B dump verified (521,240 B Docker ELF + {len(raw) - 521_240} zero-pad bytes)")
PY
```

#### 3. Fetch On-Chain Solana Program Metadata (`idl` & `security`)
```bash
npx --yes @solana-program/program-metadata@0.11.0 fetch security AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De --rpc https://api.mainnet-beta.solana.com
npx --yes @solana-program/program-metadata@0.11.0 fetch idl AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De --rpc https://api.mainnet-beta.solana.com
./scripts/upgrade-program.sh check mainnet
./scripts/upgrade-program.sh check devnet
```

## SDK & Package Distribution

- **TypeScript SDK:** `@audren-xyz/sdk@1.12.0` (`.`, `/prover`, `/idl`, `/worker`) — optional npm registry & monorepo source
- **Rust Workspace Crates:** `audren-core`, `audren-stark-core`, `audren-prover`, `audren-cpi`, `audren-client`, `audren-ffi` — git workspace / Cargo git dependency (`github.com/audren-xyz/audren`)
- **Swift SDK:** `AudrenSDK` (`packages/swift/`, UniFFI bridge over `audren-ffi`)
- **Kotlin SDK:** `xyz.audren.sdk` (`packages/kotlin/`, UniFFI bridge over `audren-ffi`)
- **Standalone Gateway:** `@audren-xyz/gateway-core@1.5.0`, `@audren-xyz/gateway-conformance@1.2.5` (`audren-gateway/v1`, `github.com/audren-xyz/gateway`)

## Live Solana Mainnet Deployment & Verified Receipts

- **Program ID:** `AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De` (slot `482734744`, ProgramData `5WUt7FmjohiAXLtX1RvBnn3huKmabbHFZA1MdoZSunZE`)
- **Pool `#0` PDA:** `ETJYyxHDQyVCd36p5XY2BNmVmYhXjivEPjAFSrY47W3a`
- **Mainnet Gateway:** `https://gateway.audren.xyz` (`audren-gateway/v1`, `operator-signed`, `7/7` conformance)
- **Web App & Live Sandbox:** `https://audren.xyz`

| Mainnet Flow | Verified Signature | Evidence |
|---|---|---|
| Deterministic Docker Verifiable Upgrade (`521,240 B`, `.security.txt`) | `44uynSnsQg61gyN1xW3XmTJ8htoSYehbqaPo9NaeSRewWbQP8agVSM3GqfN2ch16xwonou49ZqKjkoydKpYYU6zY` | Slot `482734744` · exec hash `a4c22d59...` · OtterSec `is_verified: true` |
| Otter Verify On-Chain PDA Attestation | `3gYv5rmew8P9YF23XqgqM3riEmMLvgSUXcCPUUcBdQZFopW8wPtggaUAmLLkh7szN56vHYZ457pbWgNfJrRJ7nNp` | Commit `3681140beaef` · Job `40948daf-f505-4d72-a025-3fe8a50527b6` |
| Initial Program Deploy & `0x01 InitPool` (Pool `#0`) | `2joGRgEvbEbARPKiyDktPwMaXqyeYKsdPRNF7aNBhrE5cBPENLZ1MxFzXgnGy9BXyqD7LU9wBAoPmymct7JcxABP` · `22LvZg2KJgaVQCdGCxCvPaR72cgzJifzZTEFhBujtCYgeSGDkMCDRZY8EEkr8QnQknBRRrfHGWD6ju4pM3eZS4zb` | Slots `481823051` / `481823114` |
| `0x02 Deposit` (1-TX Native SOL) | `5ZRd4MZiKjfE5ijsPwx5wgTKi6NiowD1yaXZ27fGidwKhh5RRwehYYVKyJ2A7GwpVcNmjDMUX3CAa9pvdHizK57W` | `0.03 SOL` shielded |
| Gateway-Relayed `0x09 Transact` | `5J57GstKAXXKMs8ZPDRCMWAXtRxbjEPYhVq5bEDRxbG9M9EhReagoQFUQjKx9iLvwoeX5493T496ewHBh3BK4SYg` | 10 txs via `gateway.audren.xyz` |
| Live Jupiter Swap `SOL -> USDC` (`0x0A ExecViaEscrow`) | `2AWpa6oCxATF8p6TTowJYWXpgq3wHVPuBv7Z2hYAGt9p5RW1Yw31qHEda1SWQUBpSBLnBV9ZGGAMuW2AFbpNyYSH` | `0.014749496 SOL` -> `0.831324 USDC` shielded & `gMA`-recovered |
| `0x12 InitCard` (Spending Card) | `3BthznWQrnHL3XFqinZRm9V7zJYY48GHv2VSkZSyu5yKMLxWQ2xZ2xbqx8ugMrrui53VHkmNJNxdPjqeyaSvnH7w` | 4-seed PDA `Cy3bRCHz4AunVKZqSEWyy8Gvr3Cgy6RbavZNWhWa3oBx` |
| Gateway-Relayed `0x13 CardPay` (1-TX `LMS_H10`) | `5QQTE7W98eNpCpJX9mCrWc8sGMCykqwsiEehFLS3TVmxZZcThyCwNwBYTm3e7qo8nASmkcxU9ojctYaJRYKRde8c` | `0.001 SOL` 1-TX tap |
| `0x15 CardSweepClose` (Tombstone + Vault Return) | `4qRpg7jF6mbFCqVucAtA3npyB3XiGP8mSzAX826UWFBCFXWSttZPcSQSeT9gKLK9Kj8wFSjiKnhFGpUT8VAnxDkL` | `0.003 SOL` swept back into Vault |
| Gateway-Sponsored `0x0B Exit` (Atomic WSOL Unwrap) | `5dqgqJDg7saziaCMPiNtSGBtGC6XLr6T4FnoRP5GXtyLaWi882uYqHm3DFEUTjTgN7orJaDqUGCTBewykNxyR5ce` | Clean 0-SOL destination received `0.014507322 SOL` |

## Live Solana Devnet Deployment & Verified Receipts

- **Program ID:** `AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De` (slot `534172730`)
- **Pool `#0` PDA:** `ETJYyxHDQyVCd36p5XY2BNmVmYhXjivEPjAFSrY47W3a`
- **Devnet Gateway:** `https://devnet-gateway.audren.xyz` (`audren-gateway/v1`, `operator-signed`, `7/7` conformance)

| Devnet Flow | Verified Signature | Evidence |
|---|---|---|
| Deterministic Docker Verifiable Upgrade (`521,240 B`, `.security.txt`) | `47VHMnK5UK2YZsz5JQ7oK6qNs3YBgGrXJJdURzEQhkEcFwGrUwcnnaST8vSWkgHA7jzqguPYNZjxMhHmyE4ZfWT5` | Slot `534172730` · exec hash `a4c22d59...` + `idl`/`security` PDAs verified |
| `0x02 Deposit` (0.05 SOL) | `4B979zpyGBLkz3cBt3vMhZUMBq547vvL3foiU9xBWh6CxJPNionfKv3GmHG9mUbm1oadL1YupW81gBZCB1FbXhpj` | 1-TX native SOL |
| Gateway-Relayed `0x09 Transact` | `3B9eDErohjBuQBaYZLVDhpXCF7P5caNKqCTANVhSxFH6TMjjjW8yeEk2M5Pcj3gTLE8sBg5q72JRyWsKeggYuTCv` | 10 txs via `devnet-gateway.audren.xyz` |
| Direct `0x09 Transact` + X-Wing KEM to Bob | `4TBp5wT49YAASJpu12oTzn3bh69gDSpboVJG7nNg8doPM619MxXFnosxFyipp2qHTWCMSbptPY5nrzk6j3ni218Y` | Bob cold-recovered `0.012374748 SOL` via `gMA` |
| `0x13 CardPay` + `0x15 CardSweepClose` | `3HUhHtGTvtu2Bn3yyvHxvJA5LYBSUPJa9o95uGPbhf5LoDDwC8YKqsJStXYSJrHoHnuWKCy4PLmmevzeJqjniRCt` · `4EbxRvUGGJ1WahWEJZNKw1XVwvL7ER6RjmKT64uhwhddJ8EVRbmXZ2A9BsCkSeT8W82HwhqDy3BuQh3Cki5RGJt3` | 1-TX LMS tap + sweep & tombstone |
| Gateway-Sponsored `0x0B Exit` | `wBTv4LRe9X1yahHtwfEkAKqu5hzLwn2SEspysJRUdDSBZtdAtnS3qSGqZJDKRyyrfje2xBWWAY7YHvsei7vjdWA` | Clean 0-SOL destination received `0.024507322 SOL` |
