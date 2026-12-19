# Canonical Cluster Deployments & Release Register

## 1. Program & Epoch 0 Canonical Addresses (Mainnet & Devnet)

| Resource | Address |
|---|---|
| **Audren Program ID** | `AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De` |
| **ProgramData PDA** | `5WUt7FmjohiAXLtX1RvBnn3huKmabbHFZA1MdoZSunZE` |
| **Epoch 0 `PoolConfig` (`AUDRCFG1`)** | `FX3LH2bRXi7f33fzs4feWbq7N1r8F6FeYu8eowFbeGHM` |
| **Epoch 0 `MaspPool` (`AUDRMSP1`)** | `CH7EJdXX9hrBkBqCBHFsaswQinEutTQeToddgZdgjNYi` |
| **Epoch 0 `RootHistory` (`AUDRHST1`)** | `KCkt7uAmu9rVzDKX8fjLxLnY2tkEjsRifvys3rQaUEf` |
| **Epoch 0 `LeafPage #0` (`AUDRLFP1`)** | `6LSxrwiwzLAPFjiGDjFnkJgZdpR5CRn35fksTSK5TUoy` |
| **Epoch 0 `NullifierPage #0` (`AUDRNFP1`)** | `8A89Wx4e8dAbBrvn8jBbvRNQPsj7p7QnNPYZfVQJsoYE` |
| **Epoch 0 `CompactMemoPage #0` (`AUDRMEM1`)** | `CJrSbAhcMpTzPbEpQYxQ14qEkoAmMqEZLtSWmv1DFEsx` |
| **Epoch 0 `CiphertextPage #0` (`AUDRCTP1`)** | `5f1ZkGXVLY8L3pjBsLJemaw99aw7FYbxZSUFRsAjrGBw` |

## 2. Published Packages & Artifacts

| Artifact | Version / Size | Verification |
|---|---|---|
| `@audren-xyz/sdk` | `1.14.1` | Published on npm (`latest`) |
| `@audren-xyz/gateway-core` | `1.6.0` | Published on npm (`latest`) |
| `@audren-xyz/gateway-conformance` | `1.3.0` | Published on npm (`latest`) |
| `audren_prover.wasm` | `632,236 B` (`0 B` proving key) | SHA-256 `8b640d4c41634dfb6a87e5cd03db518af62955ddde538ea8fcf4b369cabe427c` |
| `audren.so` (sBPFv3 ELF) | `557,200 B` (verifiable Docker build stamped on Commit 2) | Pinned `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` |

## 3. Public Endpoints

| Service | URL |
|---|---|
| **Web App, Wallet Vault, Permissions & Sandbox** | `https://audren.xyz` |
| **Mainnet Reference Gateway (`audren-gateway/v1`)** | `https://gateway.audren.xyz` |
| **Devnet Reference Gateway (`audren-gateway/v1`)** | `https://devnet-gateway.audren.xyz` |
| **OtterSec Verified Build Attestation** | `https://verify.osec.io/status/AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De` |
