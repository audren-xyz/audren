# AudrenSDK for Kotlin (`xyz.audren.sdk`, Android / JVM 21)

Optional native Kotlin SDK for **Audren** (`v1.0.0`, `PROTOCOL_VERSION = 1`), generated via UniFFI `0.32.2` over `audren-ffi`. Provides private Vault wallets, ledger recovery from caller-supplied Solana RPC account pages & nullifiers, encrypted Contact Channels, Everyday Spending Cards, and native local spend proofs.

```bash
cargo +1.97.1 build -p audren-ffi --release
(cd packages/kotlin && gradle test)
```
