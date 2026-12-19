# AudrenSDK for Swift (iOS 15+ / macOS 13+)

Optional native Swift SDK for **Audren** (`v1.0.0`, `PROTOCOL_VERSION = 1`), generated via UniFFI `0.32.2` over `audren-ffi`. Provides private Vault wallets, direct Solana RPC recovery, encrypted Contact Channels, Everyday Spending Cards, and local browser/native spend proofs.

```bash
cargo +1.97.1 build -p audren-ffi --release
(cd packages/swift && swift test)
```
