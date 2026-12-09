/**
 * Idempotent bootstrap script for self-hosted Audren Relay wallets (Mainnet + Devnet).
 *
 * 1. Generates dedicated Ed25519 keypairs (if not already present) under `AUDREN_KEYS_DIR`
 *    (default: `~/.config/audren-relay`, mode 0600, strictly outside git):
 *      - `mainnet-payer.json`
 *      - `devnet-payer.json`
 * 2. Funds Mainnet Relayer to >= 0.10 SOL from `AUDREN_KEYPAIR_PATH`
 *    and idempotently pre-opens its WSOL + USDC ATAs so common pairs collect fees at 0 ATA rent
 *    (while `audren-relay` dynamically handles ANY SPL / Token-2022 mint).
 * 3. Funds Devnet Relayer to >= 0.25 SOL on Devnet if `DEVNET_RPC_URL` is set.
 *
 * Usage:
 *   MAINNET_RPC_URL="https://your-mainnet-rpc" \
 *   AUDREN_KEYPAIR_PATH="$HOME/.config/solana/id.json" \
 *   npx tsx scripts/bootstrap-relayer.ts
 *
 * NEVER prints secret key bytes to stdout/stderr.
 */

import { ed25519 } from '@noble/curves/ed25519.js'
import { randomBytes } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import path, { dirname } from 'node:path'
import {
  CLASSIC_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  USDC_MAINNET_MINT_STR,
  WSOL_MINT,
  base58Decode,
  base58Encode,
  buildAndSignV1Transaction,
  buildCreateAtaIdempotentIx,
  bytesEqual,
  concatBytes,
  deriveAta,
  toBase64,
  u32le,
  u64le,
} from '../src/solana/codec'
import { fetchBalance, fetchMultipleAccounts, rpcCall, waitForConfirmation } from '../src/solana/rpc'
import type { SolanaInstruction } from '../src/types'

const MAINNET_GENESIS_HASH = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d'
const DEVNET_GENESIS_HASH = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG'
const KEYS_DIR = process.env.AUDREN_KEYS_DIR ?? path.join(homedir(), '.config', 'audren-relay')

function requireEnv(name: string): string {
  const val = process.env[name]?.trim()
  if (!val) throw new Error(`Missing required environment variable: ${name}`)
  return val
}

const MAINNET_RPC = requireEnv('MAINNET_RPC_URL')
const DEVNET_RPC = process.env.DEVNET_RPC_URL?.trim() || null
const FUNDER_PATH = process.env.AUDREN_KEYPAIR_PATH ?? path.join(homedir(), '.config', 'solana', 'id.json')
const MAINNET_KEY_PATH = path.join(KEYS_DIR, 'mainnet-payer.json')
const DEVNET_KEY_PATH = path.join(KEYS_DIR, 'devnet-payer.json')

async function verifyRpcGenesisHash(
  rpcUrl: string,
  expectedGenesis: string,
  envLabel: string,
): Promise<void> {
  const actual = await rpcCall<string>(rpcUrl, 'getGenesisHash', [])
  if (typeof actual !== 'string' || actual.trim() !== expectedGenesis) {
    throw new Error(
      `${envLabel} genesis hash mismatch: expected ${expectedGenesis}, got ${String(actual)}`,
    )
  }
}

function parseValidatedKeypairJson(
  rawText: string,
  label: string,
): { secret32: Uint8Array; pubkey: Uint8Array; pubkeyB58: string } {
  let parsed: unknown
  try {
    parsed = JSON.parse(rawText)
  } catch {
    throw new Error(`Invalid keypair JSON (${label})`)
  }
  if (
    !Array.isArray(parsed) ||
    (parsed.length !== 32 && parsed.length !== 64) ||
    !parsed.every((v) => typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= 255)
  ) {
    throw new Error(`Invalid keypair encoding (${label}): expected 32 or 64 byte JSON array`)
  }
  const raw = Uint8Array.from(parsed)
  const secret32 = raw.subarray(0, 32)
  if (secret32.every((b) => b === 0)) {
    throw new Error(`Invalid keypair (${label}): all-zero secret seed`)
  }
  const pubkey = ed25519.getPublicKey(secret32)
  if (raw.length === 64 && !bytesEqual(pubkey, raw.subarray(32, 64))) {
    throw new Error(`Corrupted keypair (${label}): stored public key does not match seed`)
  }
  return { secret32, pubkey, pubkeyB58: base58Encode(pubkey) }
}

function readExistingKeypair(
  keyPath: string,
  label: string,
): {
  secret32: Uint8Array
  pubkey: Uint8Array
  pubkeyB58: string
  created: false
} {
  let rawText: string
  try {
    rawText = readFileSync(keyPath, 'utf8')
  } catch {
    throw new Error(`Failed to read keypair file (${label})`)
  }
  const parsed = parseValidatedKeypairJson(rawText, label)
  return { ...parsed, created: false }
}

function loadOrCreateKeypair(
  keyPath: string,
  label: string,
): {
  secret32: Uint8Array
  pubkey: Uint8Array
  pubkeyB58: string
  created: boolean
} {
  if (existsSync(keyPath)) {
    return readExistingKeypair(keyPath, label)
  }
  try {
    mkdirSync(dirname(keyPath), { recursive: true, mode: 0o700 })
  } catch {
    throw new Error(`Failed to prepare directory for keypair file (${label})`)
  }
  const secret32 = new Uint8Array(randomBytes(32))
  const pubkey = ed25519.getPublicKey(secret32)
  const full64 = concatBytes(secret32, pubkey)
  try {
    // Atomic exclusive creation prevents concurrent bootstrap runs from overwriting and losing a funded key.
    writeFileSync(keyPath, JSON.stringify(Array.from(full64)), { flag: 'wx', mode: 0o600 })
    chmodSync(keyPath, 0o600)
    return { secret32, pubkey, pubkeyB58: base58Encode(pubkey), created: true }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'EEXIST') {
      return readExistingKeypair(keyPath, label)
    }
    throw new Error(`Failed to create keypair file (${label})`)
  }
}

function buildSystemTransferIx(from: Uint8Array, to: Uint8Array, lamports: bigint): SolanaInstruction {
  return {
    programId: SYSTEM_PROGRAM_ID,
    accounts: [
      { pubkey: from, isSigner: true, isWritable: true },
      { pubkey: to, isSigner: false, isWritable: true },
    ],
    data: concatBytes(u32le(2), u64le(lamports)),
  }
}

async function main() {
  const funder = readExistingKeypair(FUNDER_PATH, 'AUDREN_KEYPAIR_PATH')
  const funderSecret32 = funder.secret32
  const funderPubkey = funder.pubkey
  const funderB58 = funder.pubkeyB58

  const mainnetRelayer = loadOrCreateKeypair(MAINNET_KEY_PATH, 'mainnet-payer')
  const devnetRelayer = loadOrCreateKeypair(DEVNET_KEY_PATH, 'devnet-payer')

  await verifyRpcGenesisHash(MAINNET_RPC, MAINNET_GENESIS_HASH, 'MAINNET_RPC_URL')
  if (DEVNET_RPC) {
    await verifyRpcGenesisHash(DEVNET_RPC, DEVNET_GENESIS_HASH, 'DEVNET_RPC_URL')
  }

  console.log('Funder pubkey:         ', funderB58)
  console.log('Mainnet Relayer pubkey:', mainnetRelayer.pubkeyB58, mainnetRelayer.created ? '(NEW)' : '(existing)')
  console.log('Devnet Relayer pubkey: ', devnetRelayer.pubkeyB58, devnetRelayer.created ? '(NEW)' : '(existing)')

  // 1. Mainnet funding + pre-opening WSOL & USDC ATAs on Mainnet Relayer
  const targetMainnetLamports = 100_000_000n // 0.10 SOL
  const usdcMint = base58Decode(USDC_MAINNET_MINT_STR)
  const wsolAta = deriveAta(mainnetRelayer.pubkey, CLASSIC_TOKEN_PROGRAM_ID, WSOL_MINT)
  const usdcAta = deriveAta(mainnetRelayer.pubkey, CLASSIC_TOKEN_PROGRAM_ID, usdcMint)

  const [curMainnetBal, ataInfos] = await Promise.all([
    fetchBalance(MAINNET_RPC, mainnetRelayer.pubkeyB58),
    fetchMultipleAccounts(MAINNET_RPC, [base58Encode(wsolAta), base58Encode(usdcAta)], {
      dataSlice: { offset: 0, length: 109 },
    }),
  ])

  const SYSTEM_PROGRAM_B58 = '11111111111111111111111111111111'
  const validateClassicAta = (
    info: { owner: string; bytes: Uint8Array } | null | undefined,
    expectedMint: Uint8Array,
    expectedOwner: Uint8Array,
    label: string,
  ): boolean => {
    if (!info) return false
    // A 1-lamport dust pre-fund on an uncreated ATA leaves it System-owned with 0 bytes;
    // CreateAssociatedTokenAccountIdempotent safely initializes it into a valid SPL token account.
    if (info.owner === SYSTEM_PROGRAM_B58 && info.bytes.length === 0) {
      return false
    }
    if (info.owner !== base58Encode(CLASSIC_TOKEN_PROGRAM_ID) || info.bytes.length < 109) {
      throw new Error(`Existing ${label} ATA has unexpected owner or layout`)
    }
    const mintSlice = info.bytes.subarray(0, 32)
    const ownerSlice = info.bytes.subarray(32, 64)
    for (let i = 0; i < 32; i++) {
      if (mintSlice[i] !== expectedMint[i] || ownerSlice[i] !== expectedOwner[i]) {
        throw new Error(`Existing ${label} ATA mint or authority mismatch`)
      }
    }
    const accountState = info.bytes[108]
    if (accountState !== 1) {
      throw new Error(
        `Existing ${label} ATA is not in Initialized usable state (state=${accountState}; 2=Frozen)`,
      )
    }
    return true
  }

  const ixs: SolanaInstruction[] = []
  if (BigInt(curMainnetBal) < targetMainnetLamports) {
    const topUp = targetMainnetLamports - BigInt(curMainnetBal)
    ixs.push(buildSystemTransferIx(funderPubkey, mainnetRelayer.pubkey, topUp))
    console.log(`Topping up Mainnet Relayer by ${(Number(topUp) / 1e9).toFixed(4)} SOL…`)
  }
  if (!validateClassicAta(ataInfos[0], WSOL_MINT, mainnetRelayer.pubkey, 'WSOL')) {
    ixs.push(
      buildCreateAtaIdempotentIx({
        payer: funderPubkey,
        ata: wsolAta,
        owner: mainnetRelayer.pubkey,
        mint: WSOL_MINT,
        tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
      }),
    )
    console.log('Pre-creating Mainnet Relayer WSOL fee ATA:', base58Encode(wsolAta))
  }
  if (!validateClassicAta(ataInfos[1], usdcMint, mainnetRelayer.pubkey, 'USDC')) {
    ixs.push(
      buildCreateAtaIdempotentIx({
        payer: funderPubkey,
        ata: usdcAta,
        owner: mainnetRelayer.pubkey,
        mint: usdcMint,
        tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
      }),
    )
    console.log('Pre-creating Mainnet Relayer USDC fee ATA:', base58Encode(usdcAta))
  }

  if (ixs.length > 0) {
    const bh = await rpcCall<{ value: { blockhash: string } }>(MAINNET_RPC, 'getLatestBlockhash', [
      { commitment: 'confirmed' },
    ])
    const signed = buildAndSignV1Transaction(funderSecret32, bh.value.blockhash, ixs, {
      computeUnitLimit: 120_000,
      priorityFeeLamports: 10_000n,
    })
    const localSig = signed.signatureB58
    console.log(`Broadcasting Mainnet bootstrap tx: localSig=${localSig}`)
    let rpcSig: string
    try {
      rpcSig = await rpcCall<string>(MAINNET_RPC, 'sendTransaction', [
        toBase64(signed.wireBytes),
        { encoding: 'base64', preflightCommitment: 'confirmed', maxRetries: 3 },
      ])
    } catch (sendErr) {
      const msg = sendErr instanceof Error ? sendErr.message : String(sendErr)
      throw new Error(
        `Mainnet bootstrap sendTransaction error for locally signed tx ${localSig} (inspect ${localSig} on-chain before retrying): ${msg}`,
      )
    }
    if (rpcSig !== localSig) {
      throw new Error(
        `Mainnet bootstrap RPC returned mismatched signature (${String(rpcSig)}) for locally signed tx ${localSig}; check ${localSig} on-chain before retrying`,
      )
    }
    const { slot } = await waitForConfirmation(MAINNET_RPC, localSig)
    console.log(`Mainnet bootstrap confirmed at slot ${slot}: https://solscan.io/tx/${localSig}`)
  } else {
    console.log('Mainnet Relayer already funded & USDC/WSOL ATAs already open.')
  }

  const finalMainnetBal = await fetchBalance(MAINNET_RPC, mainnetRelayer.pubkeyB58)
  console.log(`Mainnet Relayer final balance: ${(finalMainnetBal / 1e9).toFixed(6)} SOL`)

  // 2. Devnet funding (if DEVNET_RPC_URL is configured & funder has devnet SOL)
  if (DEVNET_RPC) {
    const devnetRpc = DEVNET_RPC
    const [curDevBal, funderDevBal] = await Promise.all([
      fetchBalance(devnetRpc, devnetRelayer.pubkeyB58),
      fetchBalance(devnetRpc, funderB58),
    ])
    const targetDevLamports = 250_000_000n // 0.25 SOL
    const devShortfall =
      BigInt(curDevBal) < targetDevLamports ? targetDevLamports - BigInt(curDevBal) : 0n
    if (devShortfall > 0n && BigInt(funderDevBal) > devShortfall + 50_000_000n) {
      const topUp = devShortfall
      const bh = await rpcCall<{ value: { blockhash: string } }>(devnetRpc, 'getLatestBlockhash', [
        { commitment: 'confirmed' },
      ])
      const signed = buildAndSignV1Transaction(
        funderSecret32,
        bh.value.blockhash,
        [buildSystemTransferIx(funderPubkey, devnetRelayer.pubkey, topUp)],
        { computeUnitLimit: 50_000, priorityFeeLamports: 5_000n },
      )
      const localDevSig = signed.signatureB58
      console.log(`Broadcasting Devnet bootstrap tx: localSig=${localDevSig}`)
      let rpcDevSig: string
      try {
        rpcDevSig = await rpcCall<string>(devnetRpc, 'sendTransaction', [
          toBase64(signed.wireBytes),
          { encoding: 'base64', preflightCommitment: 'confirmed', maxRetries: 3 },
        ])
      } catch (sendErr) {
        const msg = sendErr instanceof Error ? sendErr.message : String(sendErr)
        throw new Error(
          `Devnet bootstrap sendTransaction error for locally signed tx ${localDevSig} (inspect ${localDevSig} on-chain before retrying): ${msg}`,
        )
      }
      if (rpcDevSig !== localDevSig) {
        throw new Error(
          `Devnet bootstrap RPC returned mismatched signature (${String(rpcDevSig)}) for locally signed tx ${localDevSig}; check ${localDevSig} on-chain before retrying`,
        )
      }
      const { slot } = await waitForConfirmation(devnetRpc, localDevSig)
      console.log(`Devnet bootstrap confirmed at slot ${slot}: https://solscan.io/tx/${localDevSig}?cluster=devnet`)
    } else if (devShortfall > 0n) {
      console.warn(
        `Devnet Relayer balance ${(curDevBal / 1e9).toFixed(4)} SOL is below target ${(Number(targetDevLamports) / 1e9).toFixed(4)} SOL (funder devnet ${(funderDevBal / 1e9).toFixed(4)} SOL insufficient for ${(Number(devShortfall) / 1e9).toFixed(4)} SOL top-up + 0.05 SOL reserve)`,
      )
    } else {
      console.log(
        `Devnet Relayer balance: ${(curDevBal / 1e9).toFixed(4)} SOL (funder devnet: ${(funderDevBal / 1e9).toFixed(4)} SOL)`,
      )
    }
  }
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
