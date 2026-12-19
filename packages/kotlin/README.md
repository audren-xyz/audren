# AudrenSDK for Kotlin (`xyz.audren.sdk`, Android / JVM 21)

Native Kotlin bindings generated via UniFFI `0.32.2` over `audren-ffi` (`v1.0.0`, `PROTOCOL_VERSION = 1`) — zero elliptic-curve spend proofs (100% Perfect-ZK `SmallWood+GKR` over `Poseidon2-KoalaBear-t32`, `0 B` proving key), `889M`-note/epoch `O(1)` MASP forest, pure `gMA` zero-indexer sync, hybrid PQ X-Wing + 24-bit view-tag Contact Channels, and 1-TX 1,024-tap tweaked-SHA-256 WOTS+ Spending Cards.

```bash
cargo +1.97.1 build -p audren-ffi --release
(cd packages/kotlin && gradle test)
```
