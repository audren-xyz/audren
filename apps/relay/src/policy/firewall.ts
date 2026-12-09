import type { FullViewingKey } from '@audren-xyz/sdk'
import { DEFAULT_SELF_PAY_FEE_MINTS, type PreIxRule } from '../env'
import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_PROGRAM_ID,
  AUDREN_PROGRAM_ID_STR,
  ELGAMAL_REGISTRY_ID,
  ELGAMAL_REGISTRY_ID_STR,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  TAG_REGISTER_KEM_KEY,
  TAG_TRANSACT,
  VK_ID_DEFAULT,
  deriveGuardianPda,
  derivePoolPda,
  deriveRootsPda,
  deriveVaultAuthPda,
  deriveVaultGuardPda,
  extractNullifierPdas,
  parseExecEscrowMeta,
  parseTransactMeta,
  verifyShieldedCm2RelayerFee,
  type ParsedExecEscrowMeta,
  type ParsedPageAccounts,
  type ParsedTransactMeta,
} from '../solana/audren'
import {
  ASSOCIATED_TOKEN_PROGRAM_ID_STR,
  CLASSIC_TOKEN_PROGRAM_ID,
  CLASSIC_TOKEN_PROGRAM_ID_STR,
  SYSTEM_PROGRAM_ID,
  SYSTEM_PROGRAM_ID_STR,
  TOKEN_2022_PROGRAM_ID_STR,
  WSOL_MINT,
  base58Decode,
  base58Encode,
  bytesEqual,
  deriveAta,
  fromBase64,
  isValidBase58PubkeyLen,
} from '../solana/codec'
import type {
  AudrenOpKind,
  RelayInstructionPayload,
  RelaySubmitRequest,
  SolanaAccountMeta,
  SolanaInstruction,
} from '../types'

export class FirewallError extends Error {
  readonly status: number
  constructor(message: string, status = 400) {
    super(message)
    this.name = 'FirewallError'
    this.status = status
  }
}

export type SetupAtaRole =
  | 'vault_or_escrow'
  | 'intermediate_escrow'
  | 'withdraw_recipient'
  | 'relayer_fee'

export interface ValidatedSetupAta {
  owner: Uint8Array
  mint: Uint8Array
  tokenProgram: Uint8Array
  ata: Uint8Array
  role: SetupAtaRole
}

export interface ShieldedCm2Fee {
  mint: string
  amount: bigint
}

export interface ValidatedAudrenInstruction {
  opKind: AudrenOpKind
  tag: number
  ixData: Uint8Array
  decodedAccounts: SolanaAccountMeta[]
  nullifiers: string[]
  poolId: number
  outLaneId: number
  outputCount: number
  /** Mandatory outputs unconditionally emitted on-chain (excludes conditional `REFUND_LEFTOVER` note). */
  minOutputCount: number
  kemCount: number
  pages: ParsedPageAccounts
  transactMeta: ParsedTransactMeta | null
  execMeta: ParsedExecEscrowMeta | null
  shieldedCm2Fee: ShieldedCm2Fee | null
}

export interface FirewallOptions {
  /** Full configured relayer fee-payer pool for this cluster (accepts any member for feeRecipient / setupAtas). */
  relayerPoolPubkeys?: readonly Uint8Array[]
  /** Vetted liquid fee-mint allowlist (defaults to `DEFAULT_SELF_PAY_FEE_MINTS`). */
  selfPayFeeMints?: ReadonlySet<string>
  /** Optional stricter per-instruction discriminator + max-length rules for `preInstructions` (`null` = unset; `[]` = deny all). */
  allowedPreIxRules?: readonly PreIxRule[] | null
  /** Defer expensive X-Wing + ChaCha20 + Poseidon2 `cm2` verification until after `guard.begin()`. */
  deferCm2Verification?: boolean
  /** Defer `vk_id` validation to live on-chain `PoolState.vkId` check (supports in-place `RotateVk`). */
  deferVkIdCheck?: boolean
}

export interface FirewallVerdict {
  /** True when submitted via `body.instructions` (1..=4 private `Transact` merge batch). */
  isBatch: boolean
  /** All validated Audren instructions (length 1 for single-ix, length 1..=4 for batch). */
  audrenInstructions: ValidatedAudrenInstruction[]
  opKind: AudrenOpKind
  tag: number
  ixData: Uint8Array
  decodedAccounts: SolanaAccountMeta[]
  /** All unique nullifier PDAs across every instruction in the submission. */
  nullifiers: string[]
  poolId: number
  outLaneId: number
  pages: ParsedPageAccounts
  setupAtas: ValidatedSetupAta[]
  preInstructions: SolanaInstruction[]
  transactMeta: ParsedTransactMeta | null
  execMeta: ParsedExecEscrowMeta | null
  /** Mode 1 (Private Transfer): first verified shielded `cm2` fee note (for single-ix callers). */
  shieldedCm2Fee: ShieldedCm2Fee | null
  /** Mode 1 (Single or Batch Private Transfer): all verified shielded `cm2` fee notes across the submission. */
  shieldedCm2Fees: ShieldedCm2Fee[]
  /** Mode 2/3 protocol-enforced SPL/Token-2022 fee ATA watched during `simulateV1Transaction`. */
  watchedRelayerFeeAta: string | null
  watchedRelayerFeeMint: string | null
  /** Mode 2 `WITHDRAW_FLAG_UNWRAP_WSOL` native SOL lamports paid directly to a configured relayer pool pubkey. */
  nativeSolFeeToRelayer: bigint
  /** Exact configured relayer pool pubkey receiving `nativeSolFeeToRelayer` (may differ from tx fee-payer in multi-payer pools). */
  nativeSolFeeRecipient: string | null
}

export const MAX_BATCH_INSTRUCTIONS = 2
export const MAX_BATCH_OUTPUTS_PER_IX = 2
const MAX_INTERMEDIATE_ESCROW_SETUP_ATAS = 2
const MAX_PRE_INSTRUCTIONS = 2
const MAX_SETUP_ATAS = 5
const MAX_PRE_IX_DATA_BYTES = 512
const MAX_PRE_IX_DATA_B64_CHARS = 700
const MAX_PRE_IX_ACCOUNTS = 24
const DEFAULT_SELF_PAY_MINT_SET: ReadonlySet<string> = new Set(DEFAULT_SELF_PAY_FEE_MINTS)
const FORBIDDEN_CPI_TARGET_PROGRAMS = new Set([
  AUDREN_PROGRAM_ID_STR,
  SYSTEM_PROGRAM_ID_STR,
  CLASSIC_TOKEN_PROGRAM_ID_STR,
  TOKEN_2022_PROGRAM_ID_STR,
  ASSOCIATED_TOKEN_PROGRAM_ID_STR,
  ELGAMAL_REGISTRY_ID_STR,
])

/**
 * Cryptographically verify Mode 1 shielded `cm2` relayer fee notes (`X-Wing + ChaCha20-Poly1305 + Poseidon2`)
 * for all private `Transact` instructions in a `FirewallVerdict`. Invoked AFTER `guard.begin()`
 * in the HTTP submit path so rate-limited / duplicate-nullifier spam cannot trigger crypto DoS.
 */
export function resolveShieldedCm2Fees(
  verdict: FirewallVerdict,
  relayerFvk: FullViewingKey | null,
): void {
  const fees: ShieldedCm2Fee[] = []
  for (const ix of verdict.audrenInstructions) {
    if (ix.transactMeta && ix.transactMeta.assetMode === ASSET_MODE_PRIVATE && relayerFvk) {
      ix.shieldedCm2Fee = verifyShieldedCm2RelayerFee(relayerFvk, ix.transactMeta)
      if (ix.shieldedCm2Fee) fees.push(ix.shieldedCm2Fee)
    } else {
      ix.shieldedCm2Fee = null
    }
  }
  verdict.shieldedCm2Fees = fees
  verdict.shieldedCm2Fee = fees[0] ?? null
}

function validateSingleAudrenPayload(
  payload: RelayInstructionPayload,
  relayerPubkey: Uint8Array,
  relayerB58: string,
  pool0Pda: Uint8Array,
  roots0Pda: Uint8Array,
  relayerFvk: FullViewingKey | null,
  requirePrivateTransact: boolean,
  maxOutputCount: number,
  labelPrefix = '',
  deferVkIdCheck = false,
): ValidatedAudrenInstruction {
  if (
    !payload ||
    typeof payload.instructionDataB64 !== 'string' ||
    payload.instructionDataB64.length === 0 ||
    payload.instructionDataB64.length > 5_400
  ) {
    throw new FirewallError(`${labelPrefix}Invalid or missing instructionDataB64`, 400)
  }
  if (!Array.isArray(payload.accounts) || payload.accounts.length < 13 || payload.accounts.length > 96) {
    throw new FirewallError(
      `${labelPrefix}Invalid Audren account count (${payload.accounts?.length ?? 0})`,
      400,
    )
  }

  let ixData: Uint8Array
  try {
    ixData = fromBase64(payload.instructionDataB64)
  } catch {
    throw new FirewallError(`${labelPrefix}instructionDataB64 must be valid base64`, 400)
  }
  if (ixData.length === 0) {
    throw new FirewallError(`${labelPrefix}Audren instruction payload is empty`, 400)
  }

  const tag = ixData[0]!
  if (tag === TAG_DEPOSIT) {
    throw new FirewallError(
      `${labelPrefix}Deposits (Deposit 0x12) are naturally public and are not sponsored by the relay. Sign deposits directly with your wallet.`,
      400,
    )
  }
  if (tag === TAG_REGISTER_KEM_KEY) {
    throw new FirewallError(
      `${labelPrefix}RegisterKemKey (0x13) is not permitted on this relay. Allowed: Transact (0x14), ExecViaEscrow (0x15).`,
      400,
    )
  }
  if (requirePrivateTransact) {
    if (tag !== TAG_TRANSACT) {
      throw new FirewallError(
        `${labelPrefix}Multi-instruction batches permit ONLY private Transact (0x14) instructions; got tag ${tag}.`,
        400,
      )
    }
  } else if (tag !== TAG_TRANSACT && tag !== TAG_EXEC_VIA_ESCROW) {
    throw new FirewallError(
      `${labelPrefix}Audren instruction tag ${tag} is not permitted on this relay. Allowed: Transact (0x14), ExecViaEscrow (0x15).`,
      400,
    )
  }
  if (ixData.length < 412) {
    throw new FirewallError(`${labelPrefix}Audren instruction payload too short`, 400)
  }

  const decodedAccounts: SolanaAccountMeta[] = payload.accounts.map((a, idx) => {
    if (!a || typeof a.pubkey !== 'string') {
      throw new FirewallError(`${labelPrefix}Missing pubkey at accounts[${idx}]`, 400)
    }
    if (!isValidBase58PubkeyLen(a.pubkey)) {
      throw new FirewallError(`${labelPrefix}Invalid base58 pubkey at accounts[${idx}]`, 400)
    }
    let pubkey: Uint8Array
    try {
      pubkey = base58Decode(a.pubkey, 44)
    } catch {
      throw new FirewallError(`${labelPrefix}Invalid base58 pubkey at accounts[${idx}]`, 400)
    }
    if (pubkey.length !== 32) {
      throw new FirewallError(`${labelPrefix}Account #${idx} is not a 32-byte Solana pubkey`, 400)
    }
    if (idx === 0) {
      if (!bytesEqual(pubkey, relayerPubkey) || !a.isSigner || !a.isWritable) {
        throw new FirewallError(
          `${labelPrefix}accounts[0] must be relayer ${relayerB58} (writable signer); got ${a.pubkey}`,
          400,
        )
      }
    } else if (a.isSigner) {
      throw new FirewallError(
        `${labelPrefix}Unexpected extra signer at accounts[${idx}] (${a.pubkey}). Relay transactions must have ONLY the relayer as signer.`,
        400,
      )
    }
    return { pubkey, isSigner: Boolean(a.isSigner), isWritable: Boolean(a.isWritable) }
  })

  if (!bytesEqual(decodedAccounts[1]!.pubkey, pool0Pda)) {
    throw new FirewallError(
      `${labelPrefix}accounts[1] must be canonical Audren Pool #0 (${base58Encode(pool0Pda)})`,
      400,
    )
  }
  if (!bytesEqual(decodedAccounts[2]!.pubkey, roots0Pda)) {
    throw new FirewallError(
      `${labelPrefix}accounts[2] must be canonical Audren Pool #0 GlobalRootHistory (${base58Encode(roots0Pda)})`,
      400,
    )
  }

  const nullifiers = extractNullifierPdas(tag, decodedAccounts)
  if (nullifiers.length === 0) {
    throw new FirewallError(`${labelPrefix}Could not extract nullifier PDA from Audren accounts`, 400)
  }
  if (nullifiers.length === 2 && nullifiers[0] === nullifiers[1]) {
    throw new FirewallError(`${labelPrefix}Duplicate nullifier PDA within instruction`, 400)
  }

  const transactMeta = tag === TAG_TRANSACT ? parseTransactMeta(ixData, decodedAccounts) : null
  if (tag === TAG_TRANSACT && !transactMeta) {
    throw new FirewallError(`${labelPrefix}Malformed Transact (0x14) instruction or accounts`, 400)
  }
  if (transactMeta) {
    if (transactMeta.poolId !== 0) {
      throw new FirewallError(`${labelPrefix}Only canonical Pool #0 is permitted on this relay`, 400)
    }
    if (!deferVkIdCheck && transactMeta.vkId !== VK_ID_DEFAULT) {
      throw new FirewallError(
        `${labelPrefix}Unsupported vk_id ${transactMeta.vkId} in Transact (expected ${VK_ID_DEFAULT})`,
        400,
      )
    }
    if (transactMeta.outputMask === 0) {
      if (decodedAccounts[2]!.isWritable) {
        throw new FirewallError(
          `${labelPrefix}Transact full exit (outputMask === 0) must mark accounts[2] (GlobalRootHistory) read-only (isWritable: false)`,
          400,
        )
      }
    } else if (!decodedAccounts[2]!.isWritable) {
      throw new FirewallError(
        `${labelPrefix}Transact with outputs (outputMask !== 0) must mark accounts[2] (GlobalRootHistory) writable (isWritable: true)`,
        400,
      )
    }
    for (let i = 0; i < decodedAccounts.length; i++) {
      if (i !== 2 && bytesEqual(decodedAccounts[i]!.pubkey, roots0Pda)) {
        throw new FirewallError(
          `${labelPrefix}Transact cannot reference GlobalRootHistory (audren_roots) outside accounts[2] (found at accounts[${i}])`,
          400,
        )
      }
    }
    if (transactMeta.unwrapWsol && transactMeta.recipientAccount === relayerB58) {
      throw new FirewallError(
        `${labelPrefix}Transact unwrapWsol recipient cannot equal relayer fee payer`,
        400,
      )
    }
    if (
      transactMeta.hasTrailingHookAccounts &&
      !(
        transactMeta.assetMode === ASSET_MODE_PUBLIC &&
        !transactMeta.unwrapWsol &&
        transactMeta.tokenProgram === TOKEN_2022_PROGRAM_ID_STR
      )
    ) {
      throw new FirewallError(
        `${labelPrefix}Transact trailing accounts are only permitted for Token-2022 public withdrawals`,
        400,
      )
    }
    if (transactMeta.hasTrailingHookAccounts) {
      const vaultAuth0Pda = deriveVaultAuthPda(0).address
      const guardian0Pda = deriveGuardianPda(0).address
      const forbiddenHookAccounts: Uint8Array[] = [
        AUDREN_PROGRAM_ID,
        ELGAMAL_REGISTRY_ID,
        pool0Pda,
        roots0Pda,
        vaultAuth0Pda,
        guardian0Pda,
      ]
      if (transactMeta.vaultAta) {
        forbiddenHookAccounts.push(base58Decode(transactMeta.vaultAta))
      }
      if (transactMeta.relayerFee > 0n && transactMeta.feeRecipient) {
        forbiddenHookAccounts.push(base58Decode(transactMeta.feeRecipient))
      }
      if (transactMeta.vaultGuard) {
        forbiddenHookAccounts.push(base58Decode(transactMeta.vaultGuard))
      }
      if (transactMeta.kemPage) forbiddenHookAccounts.push(base58Decode(transactMeta.kemPage))
      if (transactMeta.nextBundle) forbiddenHookAccounts.push(base58Decode(transactMeta.nextBundle))
      if (transactMeta.nextSibling) forbiddenHookAccounts.push(base58Decode(transactMeta.nextSibling))
      if (transactMeta.nextMemo) forbiddenHookAccounts.push(base58Decode(transactMeta.nextMemo))
      if (transactMeta.nextKem) forbiddenHookAccounts.push(base58Decode(transactMeta.nextKem))
      if (transactMeta.nextNf) forbiddenHookAccounts.push(base58Decode(transactMeta.nextNf))
      for (let k = 3; k <= 11; k++) {
        const corePk = decodedAccounts[k]?.pubkey
        if (!corePk) continue
        if (k === 4 && bytesEqual(corePk, SYSTEM_PROGRAM_ID)) continue
        forbiddenHookAccounts.push(corePk)
      }
      for (let i = transactMeta.trailingHookAccountsStartIdx; i < decodedAccounts.length; i++) {
        const pk = decodedAccounts[i]!.pubkey
        if (forbiddenHookAccounts.some((fk) => bytesEqual(pk, fk))) {
          throw new FirewallError(
            `${labelPrefix}Transact trailing hook accounts (accounts[${i}]) cannot reference Audren custody or forbidden program accounts`,
            400,
          )
        }
      }
    }
    if (requirePrivateTransact && transactMeta.assetMode !== ASSET_MODE_PRIVATE) {
      throw new FirewallError(
        `${labelPrefix}Multi-instruction batches permit ONLY private Transact (ASSET_MODE_PRIVATE) instructions; public outflows cannot be mixed into a batch.`,
        400,
      )
    }
    if (transactMeta.outputCount > maxOutputCount) {
      throw new FirewallError(
        `${labelPrefix}Multi-instruction merge batches allow at most ${maxOutputCount} outputs per instruction (got ${transactMeta.outputCount})`,
        400,
      )
    }
  }

  const execMeta = tag === TAG_EXEC_VIA_ESCROW ? parseExecEscrowMeta(ixData, decodedAccounts) : null
  if (tag === TAG_EXEC_VIA_ESCROW && !execMeta) {
    throw new FirewallError(
      `${labelPrefix}Malformed ExecViaEscrow (0x15) instruction or accounts`,
      400,
    )
  }
  if (execMeta) {
    if (execMeta.poolId !== 0) {
      throw new FirewallError(`${labelPrefix}Only canonical Pool #0 is permitted on this relay`, 400)
    }
    if (!deferVkIdCheck && execMeta.vkId !== VK_ID_DEFAULT) {
      throw new FirewallError(
        `${labelPrefix}Unsupported vk_id ${execMeta.vkId} in ExecViaEscrow (expected ${VK_ID_DEFAULT})`,
        400,
      )
    }
    if (execMeta.needsRootWrite) {
      if (!decodedAccounts[2]!.isWritable) {
        throw new FirewallError(
          `${labelPrefix}ExecViaEscrow must mark accounts[2] (GlobalRootHistory) writable (isWritable: true)`,
          400,
        )
      }
    } else if (decodedAccounts[2]!.isWritable) {
      throw new FirewallError(
        `${labelPrefix}ExecViaEscrow with ZERO_OUTPUT, no change, and no refund must mark accounts[2] (GlobalRootHistory) read-only (isWritable: false)`,
        400,
      )
    }
    if (FORBIDDEN_CPI_TARGET_PROGRAMS.has(execMeta.targetProgramId)) {
      throw new FirewallError(
        `${labelPrefix}ExecViaEscrow target router program ${execMeta.targetProgramId} is forbidden`,
        400,
      )
    }
    const vaultAuth0Pda = deriveVaultAuthPda(0).address
    const guardian0Pda = deriveGuardianPda(0).address
    const vaultGuardInBytes = base58Decode(execMeta.vaultGuardIn)
    const vaultGuardOutBytes = deriveVaultGuardPda(0, base58Decode(execMeta.mintOut)).address
    const vaultInBytes = base58Decode(execMeta.vaultIn)
    const vaultOutBytes = base58Decode(execMeta.vaultOut)
    const forbiddenRouterAccounts: Uint8Array[] = [
      AUDREN_PROGRAM_ID,
      ELGAMAL_REGISTRY_ID,
      pool0Pda,
      guardian0Pda,
      vaultGuardInBytes,
      vaultGuardOutBytes,
      vaultAuth0Pda,
      vaultInBytes,
      vaultOutBytes,
    ]
    if (execMeta.nativeSolIn) {
      forbiddenRouterAccounts.push(base58Decode(execMeta.escrowIn))
    }
    if (execMeta.relayerFee > 0n && execMeta.feeRecipient) {
      forbiddenRouterAccounts.push(base58Decode(execMeta.feeRecipient))
    }
    if (execMeta.kemPage) forbiddenRouterAccounts.push(base58Decode(execMeta.kemPage))
    if (execMeta.nextBundle) forbiddenRouterAccounts.push(base58Decode(execMeta.nextBundle))
    if (execMeta.nextSibling) forbiddenRouterAccounts.push(base58Decode(execMeta.nextSibling))
    if (execMeta.nextMemo) forbiddenRouterAccounts.push(base58Decode(execMeta.nextMemo))
    if (execMeta.nextKem) forbiddenRouterAccounts.push(base58Decode(execMeta.nextKem))
    if (execMeta.nextNf) forbiddenRouterAccounts.push(base58Decode(execMeta.nextNf))
    for (let k = 3; k <= 11; k++) {
      const corePk = decodedAccounts[k]!.pubkey
      // Skip SYSTEM_PROGRAM_ID placeholder at accounts[4] in economy 1-input mode.
      if (k === 4 && bytesEqual(corePk, SYSTEM_PROGRAM_ID)) continue
      forbiddenRouterAccounts.push(corePk)
    }
    for (let i = 0; i < decodedAccounts.length; i++) {
      const pk = decodedAccounts[i]!.pubkey
      if (i !== 2 && bytesEqual(pk, roots0Pda)) {
        const location =
          i >= execMeta.routerAccountsStartIdx && i < execMeta.routerAccountsEndIdx
            ? `router_accounts (accounts[${i}])`
            : `accounts[${i}]`
        throw new FirewallError(
          `${labelPrefix}ExecViaEscrow cannot reference GlobalRootHistory (audren_roots) outside accounts[2] (found at ${location})`,
          400,
        )
      }
      if (i >= execMeta.routerAccountsStartIdx) {
        if (forbiddenRouterAccounts.some((fk) => bytesEqual(pk, fk))) {
          throw new FirewallError(
            `${labelPrefix}ExecViaEscrow trailing accounts (accounts[${i}]) cannot reference Audren custody or forbidden program accounts`,
            400,
          )
        }
      }
    }
  }

  const opKind: AudrenOpKind = execMeta ? 'exec_escrow' : transactMeta!.opKind
  const poolId = execMeta ? execMeta.poolId : transactMeta!.poolId
  const outLaneId = execMeta ? execMeta.outLaneId : transactMeta!.outLaneId
  const outputCount = execMeta ? execMeta.outputCount : transactMeta!.outputCount
  const minOutputCount = execMeta ? execMeta.minOutputCount : transactMeta!.outputCount
  const kemCount = execMeta ? execMeta.kemCount : transactMeta!.kemCount
  const pageSrc = execMeta ?? transactMeta!
  const pages: ParsedPageAccounts = {
    bundlePage: pageSrc.bundlePage,
    siblingPage: pageSrc.siblingPage,
    subrootPage: pageSrc.subrootPage,
    memoPage: pageSrc.memoPage,
    nfPage: pageSrc.nfPage,
    kemPage: pageSrc.kemPage,
    nextBundle: pageSrc.nextBundle,
    nextSibling: pageSrc.nextSibling,
    nextMemo: pageSrc.nextMemo,
    nextKem: pageSrc.nextKem,
    nextNf: pageSrc.nextNf,
  }

  let shieldedCm2Fee: ShieldedCm2Fee | null = null
  if (transactMeta && transactMeta.assetMode === ASSET_MODE_PRIVATE && relayerFvk) {
    shieldedCm2Fee = verifyShieldedCm2RelayerFee(relayerFvk, transactMeta)
  }

  return {
    opKind,
    tag,
    ixData,
    decodedAccounts,
    nullifiers,
    poolId,
    outLaneId,
    outputCount,
    minOutputCount,
    kemCount,
    pages,
    transactMeta,
    execMeta,
    shieldedCm2Fee,
  }
}

/**
 * Strict Zero-Trust Audren v1 Instruction Firewall.
 *
 * Guarantees the relayer fee-payer keypair can ONLY ever sign:
 *   - Audren Tag 5 (`Transact` — private transfer or public SPL/Token-2022/WSOL-unwrap withdraw,
 *     enforcing `vk_id === 0` and canonical ATAs), OR
 *   - Multi-instruction batch of 1..=4 private `Transact` (`ASSET_MODE_PRIVATE`, `vk_id === 0`)
 *     merges packed atomically into one Solana Transaction v1 (`0x81`, <= 4,096 B), OR
 *   - Audren Tag 6 (`ExecViaEscrow` — SPL/Token-2022 atomic DeFi CPI with optional
 *     `EXEC_FLAG_FEE_ON_OUTPUT`, `vk_id === 0`, and canonical vault/escrow ATAs) on canonical Pool #0
 *     (`audren_pool`), plus strictly allowlisted zero-signer `preInstructions` immediately before Tag 6.
 *   - Explicitly rejects Tag 3 (`Deposit`) — deposits are public and signed directly by the depositor.
 *   - Enforces `accounts[0] === relayerPubkey` (writable signer) and ZERO other signers.
 *   - Verifies all 3 relayer fee channels:
 *       1. Mode 1 Private Transfer (single or batch): shielded `cm2` fee note(s) verified via read-only `FullViewingKey`
 *       2. Mode 2 Public Withdraw: `WITHDRAW_FLAG_UNWRAP_WSOL` -> `relayerPubkey`, or SPL/T22 -> canonical relayer ATA
 *       3. Mode 3 `ExecViaEscrow`: input-leg or `EXEC_FLAG_FEE_ON_OUTPUT` output-leg SPL/T22 fee -> canonical relayer ATA
 */
export function validateRelaySubmission(
  body: RelaySubmitRequest,
  relayerPubkey: Uint8Array,
  allowedPreIxPrograms: Set<string>,
  relayerFvk: FullViewingKey | null = null,
  options?: FirewallOptions,
): FirewallVerdict {
  if (!body || typeof body !== 'object') {
    throw new FirewallError('Invalid JSON request body', 400)
  }

  const relayerB58 = base58Encode(relayerPubkey)
  const poolPubkeys: Uint8Array[] = []
  const poolB58Set = new Set<string>()
  const addPoolPubkey = (pk: Uint8Array) => {
    const b58 = base58Encode(pk)
    if (!poolB58Set.has(b58)) {
      poolB58Set.add(b58)
      poolPubkeys.push(pk)
    }
  }
  addPoolPubkey(relayerPubkey)
  for (const pk of options?.relayerPoolPubkeys ?? []) {
    addPoolPubkey(pk)
  }

  const selfPayFeeMints = options?.selfPayFeeMints ?? DEFAULT_SELF_PAY_MINT_SET
  const activeFvk = options?.deferCm2Verification ? null : relayerFvk
  const deferVkIdCheck = Boolean(options?.deferVkIdCheck)

  const pool0Pda = derivePoolPda(0).address
  const roots0Pda = deriveRootsPda(0).address
  const guardian0Pda = deriveGuardianPda(0).address
  const vaultAuthPda = deriveVaultAuthPda(0).address
  const vaultAuthB58 = base58Encode(vaultAuthPda)
  const relayerPoolWsolAtas = poolPubkeys.map((pk) =>
    deriveAta(pk, CLASSIC_TOKEN_PROGRAM_ID, WSOL_MINT),
  )

  // Multi-instruction private `Transact` merge batch path (`body.instructions`: 1..=4 entries)
  if (body.instructions !== undefined) {
    if (body.instructionDataB64 !== undefined || body.accounts !== undefined) {
      throw new FirewallError(
        'Cannot combine batched instructions with top-level instructionDataB64/accounts',
        400,
      )
    }
    if (!Array.isArray(body.instructions) || body.instructions.length === 0) {
      throw new FirewallError(`instructions batch must contain 1 to ${MAX_BATCH_INSTRUCTIONS} private Transact instructions`, 400)
    }
    if (body.instructions.length > MAX_BATCH_INSTRUCTIONS) {
      throw new FirewallError(
        `instructions batch supports at most ${MAX_BATCH_INSTRUCTIONS} private Transact instructions (got ${body.instructions.length})`,
        400,
      )
    }
    if (Array.isArray(body.preInstructions) && body.preInstructions.length > 0) {
      throw new FirewallError(
        'preInstructions are only permitted immediately before a single ExecViaEscrow (Tag 0x15)',
        400,
      )
    }
    if (Array.isArray(body.setupAtas) && body.setupAtas.length > 0) {
      throw new FirewallError(
        'setupAtas are not permitted for private Transact batches',
        400,
      )
    }

    const audrenInstructions: ValidatedAudrenInstruction[] = []
    const allNullifiers: string[] = []
    const seenNullifiers = new Set<string>()
    const shieldedCm2Fees: ShieldedCm2Fee[] = []
    const maxOutputsForBatch = body.instructions.length > 1 ? MAX_BATCH_OUTPUTS_PER_IX : 3

    for (let i = 0; i < body.instructions.length; i++) {
      const validated = validateSingleAudrenPayload(
        body.instructions[i]!,
        relayerPubkey,
        relayerB58,
        pool0Pda,
        roots0Pda,
        activeFvk,
        true,
        maxOutputsForBatch,
        `instructions[${i}]: `,
        deferVkIdCheck,
      )
      for (const nf of validated.nullifiers) {
        if (seenNullifiers.has(nf)) {
          throw new FirewallError(
            `Duplicate nullifier PDA (${nf}) across multi-instruction batch at instructions[${i}]`,
            400,
          )
        }
        seenNullifiers.add(nf)
        allNullifiers.push(nf)
      }
      if (validated.shieldedCm2Fee) {
        shieldedCm2Fees.push(validated.shieldedCm2Fee)
      }
      audrenInstructions.push(validated)
    }

    const first = audrenInstructions[0]!
    return {
      isBatch: true,
      audrenInstructions,
      opKind: 'transfer',
      tag: TAG_TRANSACT,
      ixData: first.ixData,
      decodedAccounts: first.decodedAccounts,
      nullifiers: allNullifiers,
      poolId: first.poolId,
      outLaneId: first.outLaneId,
      pages: first.pages,
      setupAtas: [],
      preInstructions: [],
      transactMeta: first.transactMeta,
      execMeta: null,
      shieldedCm2Fee: shieldedCm2Fees[0] ?? null,
      shieldedCm2Fees,
      watchedRelayerFeeAta: null,
      watchedRelayerFeeMint: null,
      nativeSolFeeToRelayer: 0n,
      nativeSolFeeRecipient: null,
    }
  }

  // Single-instruction path (`instructionDataB64` + `accounts`)
  const single = validateSingleAudrenPayload(
    {
      instructionDataB64: body.instructionDataB64 as string,
      accounts: body.accounts as RelayInstructionPayload['accounts'],
    },
    relayerPubkey,
    relayerB58,
    pool0Pda,
    roots0Pda,
    activeFvk,
    false,
    3,
    '',
    deferVkIdCheck,
  )

  const { tag, transactMeta, execMeta } = single

  // Validate strictly allowlisted zero-signer DeFi refresh cranks (`preInstructions`, Tag 6 only).
  const FORBIDDEN_PRE_IX_PROGRAMS = FORBIDDEN_CPI_TARGET_PROGRAMS
  const execVaultInBytes = execMeta ? base58Decode(execMeta.vaultIn) : null
  const execVaultOutBytes = execMeta ? base58Decode(execMeta.vaultOut) : null
  const execVaultGuardInBytes = execMeta ? base58Decode(execMeta.vaultGuardIn) : null
  const execVaultGuardOutBytes = execMeta
    ? deriveVaultGuardPda(0, base58Decode(execMeta.mintOut)).address
    : null
  const withdrawVaultGuardBytes = transactMeta?.vaultGuard
    ? base58Decode(transactMeta.vaultGuard)
    : null
  const relayerPoolExecInAtas = execMeta
    ? poolPubkeys.map((pk) =>
        deriveAta(pk, base58Decode(execMeta.tokenProgIn), base58Decode(execMeta.mintIn)),
      )
    : []
  const relayerPoolExecOutAtas = execMeta
    ? poolPubkeys.map((pk) =>
        deriveAta(pk, base58Decode(execMeta.tokenProgOut), base58Decode(execMeta.mintOut)),
      )
    : []

  // Defense-in-depth relayer payer / fee-pool isolation across router_accounts & trailingHookAccounts
  if (execMeta) {
    for (let i = execMeta.routerAccountsStartIdx; i < single.decodedAccounts.length; i++) {
      const pk = single.decodedAccounts[i]!.pubkey
      if (
        poolPubkeys.some((p) => bytesEqual(pk, p)) ||
        relayerPoolWsolAtas.some((ata) => bytesEqual(pk, ata)) ||
        relayerPoolExecInAtas.some((ata) => bytesEqual(pk, ata)) ||
        relayerPoolExecOutAtas.some((ata) => bytesEqual(pk, ata))
      ) {
        throw new FirewallError(
          `ExecViaEscrow trailing accounts (accounts[${i}]) cannot reference relayer fee payer or fee ATAs`,
          400,
        )
      }
    }
  } else if (transactMeta?.hasTrailingHookAccounts) {
    const relayerPoolWithdrawAtas =
      transactMeta.mint && transactMeta.tokenProgram
        ? poolPubkeys.map((pk) =>
            deriveAta(
              pk,
              base58Decode(transactMeta.tokenProgram!),
              base58Decode(transactMeta.mint!),
            ),
          )
        : []
    for (let i = transactMeta.trailingHookAccountsStartIdx; i < single.decodedAccounts.length; i++) {
      const pk = single.decodedAccounts[i]!.pubkey
      if (bytesEqual(pk, ELGAMAL_REGISTRY_ID)) {
        throw new FirewallError(
          `Transact trailing hook accounts (accounts[${i}]) cannot reference ElGamal Registry Program`,
          400,
        )
      }
      if (
        poolPubkeys.some((p) => bytesEqual(pk, p)) ||
        relayerPoolWsolAtas.some((ata) => bytesEqual(pk, ata)) ||
        relayerPoolWithdrawAtas.some((ata) => bytesEqual(pk, ata))
      ) {
        throw new FirewallError(
          `Transact trailing hook accounts (accounts[${i}]) cannot reference relayer fee payer or fee ATAs`,
          400,
        )
      }
    }
  }

  const preInstructions: SolanaInstruction[] = []
  if (Array.isArray(body.preInstructions) && body.preInstructions.length > 0) {
    if (tag !== TAG_EXEC_VIA_ESCROW) {
      throw new FirewallError(
        'preInstructions are only permitted immediately before ExecViaEscrow (Tag 0x15)',
        400,
      )
    }
    if (body.preInstructions.length > MAX_PRE_INSTRUCTIONS) {
      throw new FirewallError(`At most ${MAX_PRE_INSTRUCTIONS} preInstructions are permitted`, 400)
    }
    const preForbiddenProtocolPdas: Uint8Array[] = [
      ELGAMAL_REGISTRY_ID,
      AUDREN_PROGRAM_ID,
      pool0Pda,
      roots0Pda,
      vaultAuthPda,
      guardian0Pda,
      ...(execVaultInBytes !== null ? [execVaultInBytes] : []),
      ...(execVaultOutBytes !== null ? [execVaultOutBytes] : []),
      ...(execVaultGuardInBytes !== null ? [execVaultGuardInBytes] : []),
      ...(execVaultGuardOutBytes !== null ? [execVaultGuardOutBytes] : []),
      ...(execMeta?.kemPage ? [base58Decode(execMeta.kemPage)] : []),
      ...(execMeta?.nextBundle ? [base58Decode(execMeta.nextBundle)] : []),
      ...(execMeta?.nextSibling ? [base58Decode(execMeta.nextSibling)] : []),
      ...(execMeta?.nextMemo ? [base58Decode(execMeta.nextMemo)] : []),
      ...(execMeta?.nextKem ? [base58Decode(execMeta.nextKem)] : []),
      ...(execMeta?.nextNf ? [base58Decode(execMeta.nextNf)] : []),
      ...(execMeta?.nativeSolIn ? [base58Decode(execMeta.escrowIn)] : []),
      ...(execMeta && execMeta.relayerFee > 0n && execMeta.feeRecipient
        ? [base58Decode(execMeta.feeRecipient)]
        : []),
    ]
    for (let k = 3; k <= 11 && k < single.decodedAccounts.length; k++) {
      const corePk = single.decodedAccounts[k]!.pubkey
      if (k === 4 && bytesEqual(corePk, SYSTEM_PROGRAM_ID)) continue
      preForbiddenProtocolPdas.push(corePk)
    }
    for (let i = 0; i < body.preInstructions.length; i++) {
      const pre = body.preInstructions[i]
      if (!pre || typeof pre.programId !== 'string' || typeof pre.data !== 'string' || !Array.isArray(pre.accounts)) {
        throw new FirewallError(`Malformed preInstructions[${i}]`, 400)
      }
      if (FORBIDDEN_PRE_IX_PROGRAMS.has(pre.programId) || !allowedPreIxPrograms.has(pre.programId)) {
        throw new FirewallError(
          `preInstructions[${i}] program ${pre.programId} is not in the relay crank allowlist`,
          400,
        )
      }
      if (!isValidBase58PubkeyLen(pre.programId)) {
        throw new FirewallError(`Invalid encoding in preInstructions[${i}]`, 400)
      }
      if (pre.data.length === 0 || pre.data.length > MAX_PRE_IX_DATA_B64_CHARS) {
        throw new FirewallError(`Invalid programId or data length in preInstructions[${i}]`, 400)
      }
      let progBytes: Uint8Array
      let dataBytes: Uint8Array
      try {
        progBytes = base58Decode(pre.programId, 44)
        dataBytes = fromBase64(pre.data)
      } catch {
        throw new FirewallError(`Invalid encoding in preInstructions[${i}]`, 400)
      }
      if (progBytes.length !== 32 || dataBytes.length === 0 || dataBytes.length > MAX_PRE_IX_DATA_BYTES) {
        throw new FirewallError(`Invalid programId or data length in preInstructions[${i}]`, 400)
      }
      if (options?.allowedPreIxRules !== undefined && options.allowedPreIxRules !== null) {
        const matchedRule = options.allowedPreIxRules.some((rule) => {
          if (rule.programId !== pre.programId) return false
          if (dataBytes.length > rule.maxDataLen || dataBytes.length < rule.discriminatorBytes.length) {
            return false
          }
          for (let k = 0; k < rule.discriminatorBytes.length; k++) {
            if (dataBytes[k] !== rule.discriminatorBytes[k]) return false
          }
          return true
        })
        if (!matchedRule) {
          throw new FirewallError(
            `preInstructions[${i}] does not match any ALLOWED_PRE_IX_RULES_JSON discriminator rule for ${pre.programId}`,
            400,
          )
        }
      }
      if (pre.accounts.length > MAX_PRE_IX_ACCOUNTS) {
        throw new FirewallError(`Too many accounts in preInstructions[${i}]`, 400)
      }
      const preAccounts: SolanaAccountMeta[] = pre.accounts.map((acc, j) => {
        if (!acc || typeof acc.pubkey !== 'string') {
          throw new FirewallError(`Missing pubkey at preInstructions[${i}].accounts[${j}]`, 400)
        }
        if (!isValidBase58PubkeyLen(acc.pubkey)) {
          throw new FirewallError(`Invalid pubkey at preInstructions[${i}].accounts[${j}]`, 400)
        }
        let pk: Uint8Array
        try {
          pk = base58Decode(acc.pubkey, 44)
        } catch {
          throw new FirewallError(`Invalid pubkey at preInstructions[${i}].accounts[${j}]`, 400)
        }
        if (pk.length !== 32) {
          throw new FirewallError(`Invalid pubkey length at preInstructions[${i}].accounts[${j}]`, 400)
        }
        if (acc.isSigner) {
          throw new FirewallError(
            `preInstructions[${i}].accounts[${j}] must NOT require a signer`,
            400,
          )
        }
        if (
          poolPubkeys.some((p) => bytesEqual(pk, p)) ||
          preForbiddenProtocolPdas.some((p) => bytesEqual(pk, p)) ||
          relayerPoolWsolAtas.some((ata) => bytesEqual(pk, ata)) ||
          relayerPoolExecInAtas.some((ata) => bytesEqual(pk, ata)) ||
          relayerPoolExecOutAtas.some((ata) => bytesEqual(pk, ata))
        ) {
          throw new FirewallError(
            `preInstructions[${i}] cannot reference relayer, ElGamal Registry, Audren custody, GlobalRootHistory, fee, or Audren PDAs`,
            400,
          )
        }
        return { pubkey: pk, isSigner: false, isWritable: Boolean(acc.isWritable) }
      })
      preInstructions.push({ programId: progBytes, accounts: preAccounts, data: dataBytes })
    }
  }

  // Validate setupAtas strictly bound to active ExecViaEscrow or SPL/T22 Transact Withdraw accounts
  const setupAtas: ValidatedSetupAta[] = []
  const seenSetupAtas = new Set<string>()
  if (Array.isArray(body.setupAtas) && body.setupAtas.length > 0) {
    if (body.setupAtas.length > MAX_SETUP_ATAS) {
      throw new FirewallError(`setupAtas supports at most ${MAX_SETUP_ATAS} entries`, 400)
    }
    const isTokenWithdraw =
      transactMeta !== null &&
      transactMeta.assetMode === ASSET_MODE_PUBLIC &&
      !transactMeta.unwrapWsol
    const writableExecRouterPubkeys = new Set<string>()
    if (execMeta) {
      for (let i = execMeta.routerAccountsStartIdx; i < execMeta.routerAccountsEndIdx; i++) {
        const acc = single.decodedAccounts[i]!
        if (acc.isWritable) {
          writableExecRouterPubkeys.add(base58Encode(acc.pubkey))
        }
      }
    }
    let intermediateEscrowAtaCount = 0

    for (const req of body.setupAtas) {
      if (
        !req ||
        (req.tokenProgram !== CLASSIC_TOKEN_PROGRAM_ID_STR &&
          req.tokenProgram !== TOKEN_2022_PROGRAM_ID_STR)
      ) {
        throw new FirewallError('Unsupported tokenProgram in setupAtas', 400)
      }
      if (!isValidBase58PubkeyLen(req.owner) || !isValidBase58PubkeyLen(req.mint)) {
        throw new FirewallError('Invalid base58 pubkey in setupAtas', 400)
      }
      let ownerBytes: Uint8Array
      let mintBytes: Uint8Array
      let tpBytes: Uint8Array
      try {
        ownerBytes = base58Decode(req.owner, 44)
        mintBytes = base58Decode(req.mint, 44)
        tpBytes = base58Decode(req.tokenProgram, 44)
      } catch {
        throw new FirewallError('Invalid base58 pubkey in setupAtas', 400)
      }
      if (ownerBytes.length !== 32 || mintBytes.length !== 32 || tpBytes.length !== 32) {
        throw new FirewallError('Invalid pubkey length in setupAtas', 400)
      }

      const ata = deriveAta(ownerBytes, tpBytes, mintBytes)
      const ataB58 = base58Encode(ata)
      if (
        bytesEqual(ownerBytes, roots0Pda) ||
        bytesEqual(mintBytes, roots0Pda) ||
        bytesEqual(ata, roots0Pda) ||
        bytesEqual(ownerBytes, guardian0Pda) ||
        bytesEqual(mintBytes, guardian0Pda) ||
        bytesEqual(ata, guardian0Pda) ||
        (execVaultGuardInBytes !== null &&
          (bytesEqual(ownerBytes, execVaultGuardInBytes) ||
            bytesEqual(mintBytes, execVaultGuardInBytes) ||
            bytesEqual(ata, execVaultGuardInBytes))) ||
        (execVaultGuardOutBytes !== null &&
          (bytesEqual(ownerBytes, execVaultGuardOutBytes) ||
            bytesEqual(mintBytes, execVaultGuardOutBytes) ||
            bytesEqual(ata, execVaultGuardOutBytes))) ||
        (withdrawVaultGuardBytes !== null &&
          (bytesEqual(ownerBytes, withdrawVaultGuardBytes) ||
            bytesEqual(mintBytes, withdrawVaultGuardBytes) ||
            bytesEqual(ata, withdrawVaultGuardBytes)))
      ) {
        throw new FirewallError(
          'setupAtas cannot reference Audren GlobalRootHistory, PoolGuardian, or VaultGuard PDAs',
          400,
        )
      }
      if (seenSetupAtas.has(ataB58)) continue

      const ownerIsPoolMember = poolPubkeys.some((p) => bytesEqual(ownerBytes, p))
      const matchesExecInMintAndProg =
        execMeta !== null &&
        req.mint === execMeta.mintIn &&
        req.tokenProgram === execMeta.tokenProgIn
      const matchesExecOutMintAndProg =
        execMeta !== null &&
        req.mint === execMeta.mintOut &&
        req.tokenProgram === execMeta.tokenProgOut
      const isAllowedPda =
        execMeta !== null &&
        ((req.owner === vaultAuthB58 &&
          (matchesExecInMintAndProg || matchesExecOutMintAndProg)) ||
          (req.owner === execMeta.escrowPda &&
            ((matchesExecInMintAndProg && !execMeta.nativeSolIn && ataB58 === execMeta.escrowIn) ||
              (matchesExecOutMintAndProg && !execMeta.nativeSolOut && ataB58 === execMeta.escrowOut))))
      const isIntermediateEscrowAta =
        execMeta !== null &&
        req.owner === execMeta.escrowPda &&
        req.mint !== execMeta.mintIn &&
        req.mint !== execMeta.mintOut &&
        writableExecRouterPubkeys.has(ataB58)
      if (isIntermediateEscrowAta) {
        intermediateEscrowAtaCount += 1
        if (intermediateEscrowAtaCount > MAX_INTERMEDIATE_ESCROW_SETUP_ATAS) {
          throw new FirewallError(
            `At most ${MAX_INTERMEDIATE_ESCROW_SETUP_ATAS} intermediate-hop escrow setupAtas are permitted`,
            400,
          )
        }
      }
      const isWithdrawRecipientAta =
        isTokenWithdraw &&
        ataB58 === transactMeta!.recipientAccount &&
        req.mint === transactMeta!.mint &&
        req.tokenProgram === transactMeta!.tokenProgram
      const isRelayerWithdrawFeeAta =
        isTokenWithdraw &&
        transactMeta!.relayerFee > 0n &&
        ownerIsPoolMember &&
        selfPayFeeMints.has(req.mint) &&
        ataB58 === transactMeta!.feeRecipient &&
        req.mint === transactMeta!.mint &&
        req.tokenProgram === transactMeta!.tokenProgram
      const isRelayerExecFeeAta =
        execMeta !== null &&
        execMeta.relayerFee > 0n &&
        ownerIsPoolMember &&
        selfPayFeeMints.has(req.mint) &&
        req.mint === execMeta.feeMint &&
        req.tokenProgram === execMeta.feeTokenProg &&
        ataB58 === execMeta.feeRecipient

      if (
        !isAllowedPda &&
        !isIntermediateEscrowAta &&
        !isWithdrawRecipientAta &&
        !isRelayerWithdrawFeeAta &&
        !isRelayerExecFeeAta
      ) {
        throw new FirewallError(
          'Relayer setupAtas only allowed for active ExecViaEscrow vault/escrow ATAs (including writable intermediate-hop escrow ATAs), allowlisted relayer fee ATA, or SPL/Token-2022 Withdraw recipient ATA',
          400,
        )
      }
      let role: SetupAtaRole = 'vault_or_escrow'
      if (isWithdrawRecipientAta) {
        role = 'withdraw_recipient'
      } else if (isIntermediateEscrowAta) {
        role = 'intermediate_escrow'
      } else if (isRelayerWithdrawFeeAta || isRelayerExecFeeAta) {
        role = 'relayer_fee'
      }
      seenSetupAtas.add(ataB58)
      setupAtas.push({ owner: ownerBytes, mint: mintBytes, tokenProgram: tpBytes, ata, role })
    }
  }

  // Verify the 3 protocol-enforced relayer fee channels (supporting multi-payer relayer pools)
  let watchedRelayerFeeAta: string | null = null
  let watchedRelayerFeeMint: string | null = null
  let nativeSolFeeToRelayer = 0n
  let nativeSolFeeRecipient: string | null = null

  if (transactMeta) {
    if (transactMeta.assetMode === ASSET_MODE_PUBLIC && transactMeta.relayerFee > 0n) {
      // Mode 2: Public Transact Withdraw (atomic WSOL unwrap -> native SOL, or SPL/Token-2022 -> relayer ATA)
      if (transactMeta.unwrapWsol) {
        if (!transactMeta.feeRecipient || !poolB58Set.has(transactMeta.feeRecipient)) {
          throw new FirewallError(
            `Withdraw (unwrapWsol) relayer_fee > 0 requires relayer_fee_recipient to match a configured relayer (${relayerB58})`,
            400,
          )
        }
        nativeSolFeeToRelayer = transactMeta.relayerFee
        nativeSolFeeRecipient = transactMeta.feeRecipient
      } else if (transactMeta.mint && transactMeta.tokenProgram) {
        const tpBytes = base58Decode(transactMeta.tokenProgram)
        const mintBytes = base58Decode(transactMeta.mint)
        const matchedFeeAta = poolPubkeys
          .map((pk) => base58Encode(deriveAta(pk, tpBytes, mintBytes)))
          .find((ata) => ata === transactMeta.feeRecipient)
        if (!matchedFeeAta) {
          const expectedFeeAta = base58Encode(deriveAta(relayerPubkey, tpBytes, mintBytes))
          throw new FirewallError(
            `SPL/Token-2022 Withdraw relayer_fee > 0 requires relayer_fee_recipient to match a configured relayer ATA (${expectedFeeAta})`,
            400,
          )
        }
        watchedRelayerFeeAta = matchedFeeAta
        watchedRelayerFeeMint = transactMeta.mint
      }
    }
  } else if (execMeta) {
    // Mode 3: ExecViaEscrow (SPL/Token-2022 input-leg fee OR `EXEC_FLAG_FEE_ON_OUTPUT` output-leg fee).
    // Strictly requires protocol-enforced on-chain `relayerFee > 0`; router-side `platformFeeBps`
    // with `relayerFee === 0` is NOT protocol-enforced on-chain and earns zero self-pay credit.
    if (execMeta.relayerFee > 0n) {
      const feeTpBytes = base58Decode(execMeta.feeTokenProg)
      const feeMintBytes = base58Decode(execMeta.feeMint)
      const matchedFeeAta = poolPubkeys
        .map((pk) => base58Encode(deriveAta(pk, feeTpBytes, feeMintBytes)))
        .find((ata) => ata === execMeta.feeRecipient)
      if (!matchedFeeAta) {
        const expectedFeeAta = base58Encode(deriveAta(relayerPubkey, feeTpBytes, feeMintBytes))
        throw new FirewallError(
          `ExecViaEscrow relayer_fee > 0 requires relayer_fee_recipient to match a configured relayer ATA (${expectedFeeAta})`,
          400,
        )
      }
      watchedRelayerFeeAta = matchedFeeAta
      watchedRelayerFeeMint = execMeta.feeMint
    }
  }

  return {
    isBatch: false,
    audrenInstructions: [single],
    opKind: single.opKind,
    tag: single.tag,
    ixData: single.ixData,
    decodedAccounts: single.decodedAccounts,
    nullifiers: single.nullifiers,
    poolId: single.poolId,
    outLaneId: single.outLaneId,
    pages: single.pages,
    setupAtas,
    preInstructions,
    transactMeta: single.transactMeta,
    execMeta: single.execMeta,
    shieldedCm2Fee: single.shieldedCm2Fee,
    shieldedCm2Fees: single.shieldedCm2Fee ? [single.shieldedCm2Fee] : [],
    watchedRelayerFeeAta,
    watchedRelayerFeeMint,
    nativeSolFeeToRelayer,
    nativeSolFeeRecipient,
  }
}

export { AUDREN_PROGRAM_ID }
