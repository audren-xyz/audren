# `scripts/` — Build, Upgrade, Live E2E & Mobile Packaging Scripts

Operational automation scripts for Audren (`v2.0.0`, `PROTOCOL_VERSION = 2`):

- **`scripts/build-sbf.py`** — Deterministic sBPFv3 builder (`Agave 4.3.0`, `platform-tools v1.57`, `--arch v3`) that enforces zero 4 KiB stack-frame overflow compiler diagnostics during builds, provides `--check-elf` sBPFv3 ELF header/size/SHA-256 verification, and supports `--offline` emergency mode.
- **`scripts/upgrade-program.sh`** — End-to-end verifiable build, automatic `solana program extend`, two-step RPC buffer deploy (with hardware multisig buffer handoff support), idempotent `InitPool 0x10` (delegating to `live-cluster-e2e.mjs --init-only`), Solana Program Metadata (`security` & `idl`) publish + round-trip check, OtterSec `solana-verify` remote attestation, immutable `v*` tag & GitHub Release publisher (attaching `audren.so`, `.sha256`, `audren_joinsplit.pk`, `audren_joinsplit.upk`, `transcript.json`, IDLs, and `security.json`), and live compliance audit (`check`).
- **`scripts/live-cluster-e2e.mjs`** — Live Devnet/Mainnet Audren cluster initializer (`--init-only`, `--init-guards`), smoke receipt runner (Native SOL Deposit + X-Wing, Private Transfer, Full-Exit WSOL Unwrap, `ArchiveRoot`), and `PoolGuardian` / `VaultGuard` bootstrapper.
- **`scripts/build-mobile-sdks.sh`** — Regenerates UniFFI Swift & Kotlin bindings with `<REDACTED>` overrides (`bindings`) and builds Android `jniLibs` (`android`) or iOS `AudrenFFI.xcframework` (`ios`).

All cluster credentials (`MAINNET_RPC_URL`, `DEVNET_RPC_URL`, `AUDREN_KEYPAIR_PATH`, optional `AUDREN_ENV_FILE`) stay strictly outside git.
