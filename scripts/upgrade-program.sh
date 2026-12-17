#!/usr/bin/env bash
set -euo pipefail

# Audren Verifiable Build & Cluster Deploy / Upgrade Script.
# Supply credentials strictly via environment variables:
#   DEVNET_RPC_URL / MAINNET_RPC_URL
#   AUDREN_KEYPAIR_PATH            (upgrade authority / deployer fee-payer)
#   AUDREN_PROGRAM_KEYPAIR_PATH    (program keypair for initial deploy; optional on upgrades)
#   AUDREN_PROGRAM_ID              (canonical program pubkey; defaults to AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De)
# NEVER commit operator keypairs or private RPC endpoints to git!

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

CMD="${1:-help}"
PROGRAM_ID="${AUDREN_PROGRAM_ID:-AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De}"
PROGRAM_KP="${AUDREN_PROGRAM_KEYPAIR_PATH:-}"

case "$CMD" in
  build-verifiable)
    python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
    python3 idl/verify-idl.py
    shasum -a 256 target/deploy/audren.so
    ;;
  devnet|mainnet)
    RPC_URL="${DEVNET_RPC_URL:-}"
    if [[ "$CMD" == "mainnet" ]]; then
      RPC_URL="${MAINNET_RPC_URL:-}"
    fi
    if [[ -z "$RPC_URL" || -z "${AUDREN_KEYPAIR_PATH:-}" ]]; then
      CMD_UPPER="$(printf '%s' "$CMD" | tr '[:lower:]' '[:upper:]')"
      echo "ERROR: Set ${CMD_UPPER}_RPC_URL and AUDREN_KEYPAIR_PATH." >&2
      exit 1
    fi
    python3 idl/verify-idl.py
    if [[ ! -f target/deploy/audren.so ]]; then
      python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
    fi
    PROG_ARG="$PROGRAM_ID"
    if [[ -n "$PROGRAM_KP" && -f "$PROGRAM_KP" ]]; then
      PROG_ARG="$PROGRAM_KP"
    fi
    echo "Deploying target/deploy/audren.so to $CMD (program: $PROGRAM_ID)..."
    solana program deploy target/deploy/audren.so \
      --url "$RPC_URL" \
      --keypair "$AUDREN_KEYPAIR_PATH" \
      --program-id "$PROG_ARG" \
      --upgrade-authority "$AUDREN_KEYPAIR_PATH" \
      --with-compute-unit-price 5000 \
      --commitment confirmed
    ;;
  *)
    echo "Usage: $0 {build-verifiable|devnet|mainnet}"
    exit 0
    ;;
esac
