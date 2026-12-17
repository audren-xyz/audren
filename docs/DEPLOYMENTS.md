# Audren Release & Artifact Register (`v1.0.0`)

Canonical reproducible build digests and live cluster addresses for **Audren `v1.0.0`** (`PROTOCOL_VERSION = 1`).

## Canonical Program & Artifact Digests

| Artifact | Path / ID | Byte Size | SHA-256 / Detail |
|---|---|---:|---|
| Canonical Program ID | `AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De` | — | Shared across Mainnet & Devnet |
| On-chain sBPFv3 Program | `target/deploy/audren.so` | `520,840 B` | `0ba9079a8dcfe36e95d8f56f898c3f9ee22acbb5ef28721a2720bf7db693fe70` (canonical Agave `4.3.0` / platform-tools `v1.57` binary deployed on Mainnet & Devnet; `cargo-build-sbf` embeds build-path metadata, so rebuild SHA-256 matches on identical checkout paths; see on-chain `solana program dump` verification below) |
| Browser/Node WASM Prover | `packages/sdk/wasm/audren_prover.wasm` | `420,792 B` | `d53072282e3e94d2d1027bdef8683be7ebb41c15be80b127ee1c19e10962a999` |
| Web WASM Prover Mirror | `apps/web/public/wasm/audren_prover.wasm` | `420,792 B` | `d53072282e3e94d2d1027bdef8683be7ebb41c15be80b127ee1c19e10962a999` |
| Trusted Setup Proving Key | Transparent (`SmallWood+GKR`) | `0 B` | Zero ceremony files |
| Codama IDL (`v1.8.0`) | `idl/audren.codama.json` | Verified by `idl/verify-idl.py` | 22 instructions · 9 accounts · 12 PDA seeds · 25 errors |
| Anchor IDL (`v0.31+`) | `idl/audren.anchor.json` | Verified by `idl/verify-idl.py` | Exact parity with `crates/audren-core/src/lib.rs` |
| Canonical Test Vectors | `spec/test-vectors.json` | `audren-test-vectors/v1` | Verified across Rust, UniFFI, TypeScript, Swift, Kotlin |

### Verifying Deployed On-Chain Program Bytes

`solana program dump` writes the entire allocated `ProgramData` byte buffer, including trailing zero padding on accounts allocated larger than the ELF:

- **Devnet (`-ud`):** `520,840 B` raw dump (`0 B` padding) — full SHA-256 matches `0ba9079a8dcfe36e95d8f56f898c3f9ee22acbb5ef28721a2720bf7db693fe70` directly.
- **Mainnet (`-um`):** `560,000 B` raw dump (`2ca861569031809c0afad0de4ef1ca53cbdb6c878ee30176bb4dd81968491cf4`), containing the exact `520,840 B` canonical ELF (`0ba9079a8dcfe36e95d8f56f898c3f9ee22acbb5ef28721a2720bf7db693fe70`) followed by `39,160` trailing `0x00` padding bytes.

Verify either cluster (`-um` for Mainnet, `-ud` for Devnet) by hashing the first `520,840` bytes and asserting every remaining byte is `0x00`:

```bash
CLUSTER="-um" # use -ud for Devnet
DUMP="$(mktemp)"
trap 'rm -f "$DUMP"' EXIT
solana program dump "$CLUSTER" AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De "$DUMP"
python3 - "$DUMP" << 'PY'
import hashlib, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_bytes()
assert len(raw) >= 520_840
assert hashlib.sha256(raw[:520_840]).hexdigest() == "0ba9079a8dcfe36e95d8f56f898c3f9ee22acbb5ef28721a2720bf7db693fe70"
assert all(b == 0 for b in raw[520_840:]), "non-zero trailing bytes found"
print(f"OK: {len(raw)} B dump verified (520,840 B canonical ELF + {len(raw) - 520_840} zero-pad bytes)")
PY
```

## SDK & Package Distribution

- **TypeScript SDK:** `@audren-xyz/sdk@1.11.0` (`.`, `/prover`, `/idl`, `/worker`) — optional npm registry & monorepo source
- **Rust Workspace Crates:** `audren-core`, `audren-stark-core`, `audren-prover`, `audren-cpi`, `audren-client`, `audren-ffi` — git workspace / Cargo git dependency (`github.com/audren-xyz/audren`)
- **Swift SDK:** `AudrenSDK` (`packages/swift/`, UniFFI bridge over `audren-ffi`)
- **Kotlin SDK:** `xyz.audren.sdk` (`packages/kotlin/`, UniFFI bridge over `audren-ffi`)
- **Standalone Gateway:** `@audren-xyz/gateway-core@1.5.0`, `@audren-xyz/gateway-conformance@1.2.5` (`audren-gateway/v1`, `github.com/audren-xyz/gateway`)

## Live Solana Mainnet Deployment & Verified Receipts

- **Program ID:** `AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De` (slot `481823051`, ProgramData `5WUt7FmjohiAXLtX1RvBnn3huKmabbHFZA1MdoZSunZE`)
- **Pool `#0` PDA:** `ETJYyxHDQyVCd36p5XY2BNmVmYhXjivEPjAFSrY47W3a`
- **Mainnet Gateway:** `https://gateway.audren.xyz` (`audren-gateway/v1`, `operator-signed`, `7/7` conformance)
- **Web App & Live Sandbox:** `https://audren.xyz`

| Mainnet Flow | Verified Signature | Evidence |
|---|---|---|
| Program Deploy (`520,840 B`) | `2joGRgEvbEbARPKiyDktPwMaXqyeYKsdPRNF7aNBhrE5cBPENLZ1MxFzXgnGy9BXyqD7LU9wBAoPmymct7JcxABP` | Slot `481823051` |
| `0x01 InitPool` (Pool `#0`) | `22LvZg2KJgaVQCdGCxCvPaR72cgzJifzZTEFhBujtCYgeSGDkMCDRZY8EEkr8QnQknBRRrfHGWD6ju4pM3eZS4zb` | Slot `481823114` |
| `0x02 Deposit` (1-TX Native SOL) | `5ZRd4MZiKjfE5ijsPwx5wgTKi6NiowD1yaXZ27fGidwKhh5RRwehYYVKyJ2A7GwpVcNmjDMUX3CAa9pvdHizK57W` | `0.03 SOL` shielded |
| Gateway-Relayed `0x09 Transact` | `5J57GstKAXXKMs8ZPDRCMWAXtRxbjEPYhVq5bEDRxbG9M9EhReagoQFUQjKx9iLvwoeX5493T496ewHBh3BK4SYg` | 10 txs via `gateway.audren.xyz` |
| Live Jupiter Swap `SOL -> USDC` (`0x0A ExecViaEscrow`) | `2AWpa6oCxATF8p6TTowJYWXpgq3wHVPuBv7Z2hYAGt9p5RW1Yw31qHEda1SWQUBpSBLnBV9ZGGAMuW2AFbpNyYSH` | `0.014749496 SOL` -> `0.831324 USDC` shielded & `gMA`-recovered |
| `0x12 InitCard` (Spending Card) | `3BthznWQrnHL3XFqinZRm9V7zJYY48GHv2VSkZSyu5yKMLxWQ2xZ2xbqx8ugMrrui53VHkmNJNxdPjqeyaSvnH7w` | 4-seed PDA `Cy3bRCHz4AunVKZqSEWyy8Gvr3Cgy6RbavZNWhWa3oBx` |
| Gateway-Relayed `0x13 CardPay` (1-TX `LMS_H10`) | `5QQTE7W98eNpCpJX9mCrWc8sGMCykqwsiEehFLS3TVmxZZcThyCwNwBYTm3e7qo8nASmkcxU9ojctYaJRYKRde8c` | `0.001 SOL` 1-TX tap |
| `0x15 CardSweepClose` (Tombstone + Vault Return) | `4qRpg7jF6mbFCqVucAtA3npyB3XiGP8mSzAX826UWFBCFXWSttZPcSQSeT9gKLK9Kj8wFSjiKnhFGpUT8VAnxDkL` | `0.003 SOL` swept back into Vault |
| Gateway-Sponsored `0x0B Exit` (Atomic WSOL Unwrap) | `5dqgqJDg7saziaCMPiNtSGBtGC6XLr6T4FnoRP5GXtyLaWi882uYqHm3DFEUTjTgN7orJaDqUGCTBewykNxyR5ce` | Clean 0-SOL destination received `0.014507322 SOL` |

## Live Solana Devnet Deployment & Verified Receipts

- **Program ID:** `AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De`
- **Pool `#0` PDA:** `ETJYyxHDQyVCd36p5XY2BNmVmYhXjivEPjAFSrY47W3a`
- **Devnet Gateway:** `https://devnet-gateway.audren.xyz` (`audren-gateway/v1`, `operator-signed`, `7/7` conformance)

| Devnet Flow | Verified Signature | Evidence |
|---|---|---|
| Hardened Program Upgrade (`520,840 B`) | `2GmVgBcCdzkhrH1pii1GgcYtCPXbgpeWeKyPRrB7RYySudx5Yd9FdoLFjXXf2bt42w5uVxuLpbtJfuUKhkAmNTTK` | `0ba9079a...` |
| `0x02 Deposit` (0.05 SOL) | `4B979zpyGBLkz3cBt3vMhZUMBq547vvL3foiU9xBWh6CxJPNionfKv3GmHG9mUbm1oadL1YupW81gBZCB1FbXhpj` | 1-TX native SOL |
| Gateway-Relayed `0x09 Transact` | `3B9eDErohjBuQBaYZLVDhpXCF7P5caNKqCTANVhSxFH6TMjjjW8yeEk2M5Pcj3gTLE8sBg5q72JRyWsKeggYuTCv` | 10 txs via `devnet-gateway.audren.xyz` |
| Direct `0x09 Transact` + X-Wing KEM to Bob | `4TBp5wT49YAASJpu12oTzn3bh69gDSpboVJG7nNg8doPM619MxXFnosxFyipp2qHTWCMSbptPY5nrzk6j3ni218Y` | Bob cold-recovered `0.012374748 SOL` via `gMA` |
| `0x13 CardPay` + `0x15 CardSweepClose` | `3HUhHtGTvtu2Bn3yyvHxvJA5LYBSUPJa9o95uGPbhf5LoDDwC8YKqsJStXYSJrHoHnuWKCy4PLmmevzeJqjniRCt` · `4EbxRvUGGJ1WahWEJZNKw1XVwvL7ER6RjmKT64uhwhddJ8EVRbmXZ2A9BsCkSeT8W82HwhqDy3BuQh3Cki5RGJt3` | 1-TX LMS tap + sweep & tombstone |
| Gateway-Sponsored `0x0B Exit` | `wBTv4LRe9X1yahHtwfEkAKqu5hzLwn2SEspysJRUdDSBZtdAtnS3qSGqZJDKRyyrfje2xBWWAY7YHvsei7vjdWA` | Clean 0-SOL destination received `0.024507322 SOL` |
