/**
 * Empirical Mock-Phantom / Solflare / Backpack Transaction Integrity & Mode 3 Chaos Test Harness.
 *
 * Verifies against real compiled `@solana/kit` v0 messages + real `MODE3_OFFLINE_SAMPLES` Groth16 proofs:
 * 1. Phantom CU tightening (`75_000 -> 59_368`) passes integrity check.
 * 2. Phantom / Blowfish Lighthouse guard injection + ALT-to-static account promotion passes when
 *    `lookupTables` are passed (P0-2 regression).
 * 3. Wallet recent blockhash refresh passes (P1-5 regression).
 * 4. Malicious instruction data edit, account swap, or rogue transfer instruction HARD-ABORTS.
 * 5. Plain-object `{ code: 4001 }` rejection & Ledger `signMessage` errors normalize cleanly (no `[object Object]`).
 * 6. All 5 real Groth16 `MODE3_OFFLINE_SAMPLES` verify cryptographically, reject 1-bit tamper, and reject expired.
 */

import assert from 'node:assert/strict'
import { ed25519 } from '@noble/curves/ed25519.js'
import {
  AUDREN_PROGRAM_ID,
  AudrenBalanceProofError,
  WSOL_MINT,
  base58Decode,
  base58Encode,
  concatBytes,
  decodeAudrenProgramError,
  decodeBalanceProofHeader,
  u32le,
  u64le,
  verifyThresholdBalanceProofCrypto,
  type SolanaInstruction,
} from '../lib/audren-crypto'
import { MODE3_OFFLINE_SAMPLES } from '../lib/mode3-samples'
import { AUDREN } from '../lib/protocol'
import {
  compileKitV0Transaction,
  normalizeWalletError,
  verifySignedTransactionMessageIntegrity,
} from '../lib/solana-wallet'

const COMPUTE_BUDGET = base58Decode('ComputeBudget111111111111111111111111111111')
const LIGHTHOUSE = base58Decode('L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95')
const SYSTEM_PROG = base58Decode('11111111111111111111111111111111')
const TOKEN_PROG = base58Decode('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA')
const AUDREN_PROG = base58Decode(AUDREN_PROGRAM_ID)

function extractMsg(wire: Uint8Array): Uint8Array {
  // 1-signer transaction: 1 byte compact-u16 (0x01) + 64 bytes signature
  return wire.subarray(65)
}

const seed = new Uint8Array(32).fill(0x42)
const feePayerBytes = ed25519.getPublicKey(seed)
const feePayer = base58Encode(feePayerBytes)
const blockhash1 = base58Encode(new Uint8Array(32).fill(0x11))
const blockhash2 = base58Encode(new Uint8Array(32).fill(0x22))
const mockRouterAlt = base58Encode(new Uint8Array(32).fill(0x77))
const altMap: Record<string, string[]> = {
  [mockRouterAlt]: [
    AUDREN.pool0Pda,
    WSOL_MINT,
    '11111111111111111111111111111111',
    'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
  ],
}

const coreAudrenIx: SolanaInstruction = {
  programId: AUDREN_PROG,
  accounts: [
    { pubkey: feePayerBytes, isSigner: true, isWritable: true },
    { pubkey: base58Decode(AUDREN.pool0Pda), isSigner: false, isWritable: true },
    { pubkey: base58Decode(WSOL_MINT), isSigner: false, isWritable: false },
    { pubkey: SYSTEM_PROG, isSigner: false, isWritable: false },
    { pubkey: TOKEN_PROG, isSigner: false, isWritable: false },
  ],
  data: new Uint8Array([3, 1, 2, 3, 4, 5, 6, 7]),
}

// Expected tx: ALT-compressed with 75_000 CU limit + 10_000 priority fee
const expectedWire = compileKitV0Transaction({
  feePayer,
  recentBlockhash: blockhash1,
  lastValidBlockHeight: 100n,
  instructions: [coreAudrenIx],
  computeUnitLimit: 75_000,
  priorityMicroLamportsPerCu: 10_000n,
  lookupTables: altMap,
})
const expectedMsg = extractMsg(expectedWire)

// 1. Phantom tightens CU limit (75_000 -> 59_368), injects Blowfish Lighthouse read-only guard
//    (opcode 2 = AssertAccountData) referencing SystemProgram & feePayer, promotes ALT accounts to
//    static (no ALT compression), AND refreshes blockhash!
const lighthouseIx: SolanaInstruction = {
  programId: LIGHTHOUSE,
  accounts: [
    { pubkey: feePayerBytes, isSigner: false, isWritable: false },
    { pubkey: SYSTEM_PROG, isSigner: false, isWritable: false },
  ],
  data: new Uint8Array([2, 2, 3, 4, 5, 6, 7, 8]),
}
const phantomMutatedWire = compileKitV0Transaction({
  feePayer,
  recentBlockhash: blockhash2,
  lastValidBlockHeight: 120n,
  instructions: [
    {
      programId: COMPUTE_BUDGET,
      accounts: [],
      data: concatBytes(new Uint8Array([2]), u32le(59_368)),
    },
    {
      programId: COMPUTE_BUDGET,
      accounts: [],
      data: concatBytes(new Uint8Array([3]), u64le(50_000n)),
    },
    coreAudrenIx,
    lighthouseIx,
  ],
  // Intentionally omit lookupTables so every ALT account is promoted to staticAccounts!
})
const phantomRes = verifySignedTransactionMessageIntegrity(
  expectedMsg,
  extractMsg(phantomMutatedWire),
  feePayer,
  altMap,
)
assert.equal(phantomRes.ok, true, `Phantom CU+Lighthouse+ALT+blockhash mutation must pass: ${JSON.stringify(phantomRes)}`)

// 1b. Omitting lookupTables when ALT accounts were promoted to static MUST fail closed!
const missingAltRes = verifySignedTransactionMessageIntegrity(
  expectedMsg,
  extractMsg(phantomMutatedWire),
  feePayer,
)
assert.equal(missingAltRes.ok, false, 'ALT-to-static promotion without lookupTables MUST fail closed')

// 2. Malicious wallet alters instruction data -> MUST ABORT!
const tamperedDataIx: SolanaInstruction = {
  ...coreAudrenIx,
  data: new Uint8Array([3, 1, 2, 3, 4, 5, 6, 9]),
}
const tamperedDataWire = compileKitV0Transaction({
  feePayer,
  recentBlockhash: blockhash1,
  lastValidBlockHeight: 100n,
  instructions: [tamperedDataIx],
  computeUnitLimit: 75_000,
  lookupTables: altMap,
})
const tamperedDataRes = verifySignedTransactionMessageIntegrity(
  expectedMsg,
  extractMsg(tamperedDataWire),
  feePayer,
  altMap,
)
assert.equal(tamperedDataRes.ok, false, 'Altered instruction data MUST abort')

// 3. Malicious wallet appends rogue SystemProgram SOL drain instruction -> MUST ABORT!
const rogueTransferIx: SolanaInstruction = {
  programId: SYSTEM_PROG,
  accounts: [
    { pubkey: feePayerBytes, isSigner: true, isWritable: true },
    { pubkey: base58Decode('Gt8hMsfF5A3UepD52wifodYfxgYdSnDpmLvaA6f9aUXr'), isSigner: false, isWritable: true },
  ],
  data: new Uint8Array([2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]),
}
const rogueWire = compileKitV0Transaction({
  feePayer,
  recentBlockhash: blockhash1,
  lastValidBlockHeight: 100n,
  instructions: [coreAudrenIx, rogueTransferIx],
  computeUnitLimit: 75_000,
  lookupTables: altMap,
})
const rogueRes = verifySignedTransactionMessageIntegrity(
  expectedMsg,
  extractMsg(rogueWire),
  feePayer,
  altMap,
)
assert.equal(rogueRes.ok, false, 'Rogue extra SystemProgram transfer MUST abort')

// 3b. Priority-fee drain attack (300k CU * 50_000_000 microLamports/CU = 0.015 SOL > 0.005 SOL cap) MUST ABORT!
const feeDrainWire = compileKitV0Transaction({
  feePayer,
  recentBlockhash: blockhash1,
  lastValidBlockHeight: 100n,
  instructions: [
    {
      programId: COMPUTE_BUDGET,
      accounts: [],
      data: concatBytes(new Uint8Array([2]), u32le(300_000)),
    },
    {
      programId: COMPUTE_BUDGET,
      accounts: [],
      data: concatBytes(new Uint8Array([3]), u64le(50_000_000n)),
    },
    coreAudrenIx,
  ],
  lookupTables: altMap,
})
assert.equal(
  verifySignedTransactionMessageIntegrity(expectedMsg, extractMsg(feeDrainWire), feePayer, altMap).ok,
  false,
  'Priority-fee drain (> 0.005 SOL) MUST abort',
)

// 3c. Duplicate ComputeBudget opcodes MUST ABORT!
const dupCbWire = compileKitV0Transaction({
  feePayer,
  recentBlockhash: blockhash1,
  lastValidBlockHeight: 100n,
  instructions: [
    { programId: COMPUTE_BUDGET, accounts: [], data: concatBytes(new Uint8Array([2]), u32le(75_000)) },
    { programId: COMPUTE_BUDGET, accounts: [], data: concatBytes(new Uint8Array([2]), u32le(80_000)) },
    coreAudrenIx,
  ],
  lookupTables: altMap,
})
assert.equal(
  verifySignedTransactionMessageIntegrity(expectedMsg, extractMsg(dupCbWire), feePayer, altMap).ok,
  false,
  'Duplicate ComputeBudget opcodes MUST abort',
)

// 3d. Stateful Lighthouse MemoryWrite (opcode 0) & MemoryClose (opcode 1) rent-lock MUST ABORT!
for (const badOp of [0, 1]) {
  const statefulLhWire = compileKitV0Transaction({
    feePayer,
    recentBlockhash: blockhash1,
    lastValidBlockHeight: 100n,
    instructions: [
      coreAudrenIx,
      {
        programId: LIGHTHOUSE,
        accounts: [{ pubkey: feePayerBytes, isSigner: false, isWritable: false }],
        data: new Uint8Array([badOp, 1, 2, 3]),
      },
    ],
    computeUnitLimit: 75_000,
    lookupTables: altMap,
  })
  assert.equal(
    verifySignedTransactionMessageIntegrity(expectedMsg, extractMsg(statefulLhWire), feePayer, altMap).ok,
    false,
    `Lighthouse stateful opcode ${badOp} MUST abort`,
  )
}

// 3e. Lighthouse guard marking a brand-new account writable MUST ABORT!
const rogueWritableLhWire = compileKitV0Transaction({
  feePayer,
  recentBlockhash: blockhash1,
  lastValidBlockHeight: 100n,
  instructions: [
    coreAudrenIx,
    {
      programId: LIGHTHOUSE,
      accounts: [
        { pubkey: base58Decode('Gt8hMsfF5A3UepD52wifodYfxgYdSnDpmLvaA6f9aUXr'), isSigner: false, isWritable: true },
      ],
      data: new Uint8Array([2, 1, 2, 3]),
    },
  ],
  computeUnitLimit: 75_000,
  lookupTables: altMap,
})
assert.equal(
  verifySignedTransactionMessageIntegrity(expectedMsg, extractMsg(rogueWritableLhWire), feePayer, altMap).ok,
  false,
  'Lighthouse marking an unexpected account writable MUST abort',
)

// 3f. Read-only -> writable escalation on a core instruction account MUST ABORT!
const escalatedCoreIx: SolanaInstruction = {
  ...coreAudrenIx,
  accounts: coreAudrenIx.accounts.map((a, idx) => (idx === 2 ? { ...a, isWritable: true } : a)),
}
const escalatedWire = compileKitV0Transaction({
  feePayer,
  recentBlockhash: blockhash1,
  lastValidBlockHeight: 100n,
  instructions: [escalatedCoreIx],
  computeUnitLimit: 75_000,
  lookupTables: altMap,
})
assert.equal(
  verifySignedTransactionMessageIntegrity(expectedMsg, extractMsg(escalatedWire), feePayer, altMap).ok,
  false,
  'Read-only -> writable escalation on core account MUST abort',
)

// 3g. Extra signer injected by wallet MUST ABORT!
const extraSignerKey = base58Decode('Gt8hMsfF5A3UepD52wifodYfxgYdSnDpmLvaA6f9aUXr')
const extraSignerWire = compileKitV0Transaction({
  feePayer,
  recentBlockhash: blockhash1,
  lastValidBlockHeight: 100n,
  instructions: [
    {
      ...coreAudrenIx,
      accounts: [
        ...coreAudrenIx.accounts.slice(0, 4),
        { pubkey: extraSignerKey, isSigner: true, isWritable: false },
      ],
    },
  ],
  computeUnitLimit: 75_000,
  lookupTables: altMap,
})
assert.equal(
  verifySignedTransactionMessageIntegrity(expectedMsg, extractMsg(extraSignerWire), feePayer, altMap).ok,
  false,
  'Extra signer added by wallet MUST abort',
)

// 3h. Unknown Address Lookup Table injected by wallet MUST ABORT!
const fakeAltAddr = 'Gt8hMsfF5A3UepD52wifodYfxgYdSnDpmLvaA6f9aUXr'
const fakeAltMap: Record<string, string[]> = {
  ...altMap,
  [fakeAltAddr]: [WSOL_MINT],
}
const unknownAltWire = compileKitV0Transaction({
  feePayer,
  recentBlockhash: blockhash1,
  lastValidBlockHeight: 100n,
  instructions: [coreAudrenIx],
  computeUnitLimit: 75_000,
  lookupTables: { [fakeAltAddr]: [WSOL_MINT] },
})
assert.equal(
  verifySignedTransactionMessageIntegrity(expectedMsg, extractMsg(unknownAltWire), feePayer, fakeAltMap).ok,
  false,
  'Unknown Address Lookup Table injected by wallet MUST abort',
)

// 3i. Core instruction reordering MUST ABORT!
const secondCoreIx: SolanaInstruction = {
  programId: AUDREN_PROG,
  accounts: coreAudrenIx.accounts,
  data: new Uint8Array([2, 9, 8, 7]),
}
const twoIxExpected = extractMsg(
  compileKitV0Transaction({
    feePayer,
    recentBlockhash: blockhash1,
    lastValidBlockHeight: 100n,
    instructions: [secondCoreIx, coreAudrenIx],
    computeUnitLimit: 120_000,
    lookupTables: altMap,
  }),
)
const twoIxReordered = extractMsg(
  compileKitV0Transaction({
    feePayer,
    recentBlockhash: blockhash1,
    lastValidBlockHeight: 100n,
    instructions: [coreAudrenIx, secondCoreIx],
    computeUnitLimit: 120_000,
    lookupTables: altMap,
  }),
)
assert.equal(
  verifySignedTransactionMessageIntegrity(twoIxExpected, twoIxReordered, feePayer, altMap).ok,
  false,
  'Reordering core instructions MUST abort',
)

// 4. Plain-object wallet rejection & Ledger signMessage errors normalize cleanly (ZERO [object Object])
const rejectErr = normalizeWalletError({ code: 4001, message: 'User rejected the request.' }, 'Phantom')
assert.match(rejectErr.message, /Approval cancelled in Phantom/i)
assert.ok(!rejectErr.message.includes('[object Object]'))

const ledgerErr = normalizeWalletError(new Error('Ledger does not support solana:signMessage'), 'Solflare', 'signMessage')
assert.match(ledgerErr.message, /Create local vault/i)

const ledgerTxErr = normalizeWalletError(new Error('Ledger device: Blind signing must be enabled'), 'Phantom', 'signTransaction')
assert.match(ledgerTxErr.message, /Blind Signing/i)
assert.ok(!/Create local vault/i.test(ledgerTxErr.message))

const slipDecoded = decodeAudrenProgramError('Transaction simulation failed: Error processing Instruction 2: custom program error: 0x177e')
assert.equal(slipDecoded?.name, 'SlippageExceeded')

// 5. All 5 real Groth16 MODE3_OFFLINE_SAMPLES (including multi-asset portfolio bundle) verify + reject tamper/expiry!
assert.equal(MODE3_OFFLINE_SAMPLES.length, 5)
for (const sample of MODE3_OFFLINE_SAMPLES) {
  const headers: string[] = sample.header.trim().startsWith('[')
    ? (JSON.parse(sample.header) as string[])
    : [sample.header]
  assert.ok(headers.length >= 1, `Sample ${sample.id} must have >= 1 header`)
  for (const hdr of headers) {
    const proof = decodeBalanceProofHeader(hdr)
    if (sample.id === 'expired') {
      assert.throws(
        () =>
          verifyThresholdBalanceProofCrypto(proof, {
            mint: proof.mint,
            minThreshold: BigInt(proof.minThreshold),
            verifierDomain: proof.verifierDomain,
            challenge: proof.challengeHex,
            nowUnix: Math.floor(Date.now() / 1000),
          }),
        (err) => err instanceof AudrenBalanceProofError && err.code === 'EXPIRED',
        'Expired sample MUST fail wall-clock expiry',
      )
      // Underlying Groth16 math itself is still genuine when checked prior to expiry!
      verifyThresholdBalanceProofCrypto(proof, {
        mint: proof.mint,
        minThreshold: BigInt(proof.minThreshold),
        verifierDomain: proof.verifierDomain,
        challenge: proof.challengeHex,
        nowUnix: 1,
      })
    } else {
      const ok = verifyThresholdBalanceProofCrypto(proof, {
        mint: proof.mint,
        minThreshold: BigInt(proof.minThreshold),
        verifierDomain: proof.verifierDomain,
        challenge: proof.challengeHex,
        nowUnix: Math.floor(Date.now() / 1000),
      })
      assert.equal(ok.subProofCount, 1)

      // 1-bit tamper MUST fail Groth16 pairing!
      const hex = proof.proofs[0]!.proofHex
      const flipped = (hex[0] === '0' ? '1' : '0') + hex.slice(1)
      const tamperedProof = {
        ...proof,
        proofs: [{ ...proof.proofs[0]!, proofHex: flipped }],
      }
      assert.throws(
        () =>
          verifyThresholdBalanceProofCrypto(tamperedProof, {
            mint: proof.mint,
            minThreshold: BigInt(proof.minThreshold),
            verifierDomain: proof.verifierDomain,
            challenge: proof.challengeHex,
            nowUnix: 1,
          }),
        /pairing|invalid|proof/i,
        `1-bit tampered sample ${sample.id} MUST fail pairing`,
      )
    }
  }
}

console.log('Mock-Phantom CU/Lighthouse/ALT/blockhash integrity + wallet error normalization + 5 real Groth16 Mode 3 samples PASSED!')
