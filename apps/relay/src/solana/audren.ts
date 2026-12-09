import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_PROGRAM_ID as AUDREN_PROGRAM_ID_STR,
  BUNDLES_PER_PAGE,
  BUNDLE_PAGE_LEN,
  CLASSIC_TOKEN_PROGRAM_ID as CLASSIC_TOKEN_PROGRAM_ID_STR,
  CU_LIMIT_EXEC_VIA_ESCROW_BASE,
  CU_LIMIT_OPEN_PAGE,
  CU_LIMIT_TRANSACT_FULL_EXIT,
  CU_LIMIT_TRANSACT_PRIVATE,
  CU_LIMIT_TRANSACT_WITHDRAW,
  CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
  EPOCH_RING_LEN,
  EXEC_EXT_FLAG_NATIVE_SOL_OUT,
  EXEC_EXT_FLAG_NEXT_BUNDLE,
  EXEC_EXT_FLAG_NEXT_KEM,
  EXEC_EXT_FLAG_NEXT_SIBLING,
  EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS,
  EXEC_FLAG_EXTENDED,
  EXEC_FLAG_FEE_ON_OUTPUT,
  EXEC_FLAG_NATIVE_SOL_IN,
  EXEC_FLAG_NEXT_MEMO,
  EXEC_FLAG_NEXT_NF,
  EXEC_FLAG_OUT_KEM_CAPSULE,
  EXEC_FLAG_REFUND_LEFTOVER,
  EXEC_FLAG_ZERO_OUTPUT,
  KEMS_PER_PAGE,
  KEM_PAGE_LEN,
  MAX_VAULT_GUARD_WINDOW_SLOTS,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  NF_PAGE_LEN,
  NF_PER_PAGE,
  NUM_ESCROW_SHARDS,
  OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT,
  OPEN_PAGE_KEM_LOOKAHEAD_SLOT,
  OPEN_PAGE_KIND_BUNDLE,
  OPEN_PAGE_KIND_KEM,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SIBLING,
  OPEN_PAGE_KIND_SUBROOT,
  OPEN_PAGE_MEMO_LOOKAHEAD_SLOT,
  OPEN_PAGE_NF_LOOKAHEAD_SLOT,
  OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT,
  OPEN_PAGE_SUBROOT_LOOKAHEAD_SLOT,
  OPEN_PAGE_WIRE_LEN,
  PAUSE_HARD_FREEZE,
  PAUSE_OPEN,
  PAUSE_SOFT,
  PROTOCOL_VERSION,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  SIBLINGS_PER_PAGE,
  SIBLING_PAGE_LEN,
  SLOT_RING_LEN,
  SUBROOTS_PER_PAGE,
  SUBROOT_CHUNK_BUNDLES,
  SUBROOT_PAGE_LEN,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  TAG_OPEN_PAGE,
  TAG_REGISTER_KEM_KEY,
  TAG_TRANSACT,
  TOKEN_2022_PROGRAM_ID as TOKEN_2022_PROGRAM_ID_STR,
  TRANSACT_FLAG_NEXT_BUNDLE,
  TRANSACT_FLAG_NEXT_KEM,
  TRANSACT_FLAG_NEXT_MEMO,
  TRANSACT_FLAG_NEXT_NF,
  TRANSACT_FLAG_NEXT_SIBLING,
  VK_ID_DEFAULT,
  WITHDRAW_FLAG_UNWRAP_WSOL,
  WSOL_MINT as WSOL_MINT_STR,
  XWING_CT_LEN,
  buildOpenPageInstruction,
  computeNoteCommitment,
  computeTransactEffBlinding,
  decodeAudrenProgramError,
  decodePoolState,
  decodeTreeState,
  decodeVaultGuard,
  deriveAssetId,
  deriveBundlePdaSync,
  deriveEscrowPdaSync,
  deriveGuardianPdaSync,
  deriveKemPdaSync,
  deriveMemoPdaSync,
  deriveNfPagePdaSync,
  deriveNullifierPdaSync,
  derivePoolPdaSync,
  deriveRentVaultPdaSync,
  deriveRootsPdaSync,
  deriveSiblingPdaSync,
  deriveSubrootPdaSync,
  deriveTreePdaSync,
  deriveUnwrapPdaSync,
  deriveVaultAuthPdaSync,
  deriveVaultGuardPdaSync,
  deterministicDepositRentFee,
  evaluateVaultGuardOutflow,
  frFromBeBytesStrict,
  frToBeBytes,
  inspectToken2022UnsafeSelfPay,
  planAutoOpenPages,
  tryDecryptMemoEntry,
  type FullViewingKey,
  type TreeState,
} from '@audren-xyz/sdk'
import { TRUSTED_FREEZE_AUTHORITY_MINTS } from '../env'
import {
  SYSTEM_PROGRAM_ID,
  base58Decode,
  base58Encode,
  bytesEqual,
  deriveAta,
  readU16le,
  readU32le,
  readU64le,
} from './codec'
import type { SolanaAccountMeta, SolanaInstruction } from '../types'

// ============================================================================
// Audren v2 Protocol Constants, PDAs & Wire Parsers
// Verified byte-for-byte against `crates/audren-core` and `program/src/lib.rs`
// ============================================================================

export {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_PROGRAM_ID_STR,
  BUNDLES_PER_PAGE,
  BUNDLE_PAGE_LEN,
  CU_LIMIT_EXEC_VIA_ESCROW_BASE,
  CU_LIMIT_OPEN_PAGE,
  CU_LIMIT_TRANSACT_FULL_EXIT,
  CU_LIMIT_TRANSACT_PRIVATE,
  CU_LIMIT_TRANSACT_WITHDRAW,
  CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
  KEMS_PER_PAGE,
  KEM_PAGE_LEN,
  MAX_VAULT_GUARD_WINDOW_SLOTS,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  NF_PAGE_LEN,
  NF_PER_PAGE,
  NUM_ESCROW_SHARDS,
  OPEN_PAGE_KIND_BUNDLE,
  OPEN_PAGE_KIND_KEM,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SIBLING,
  OPEN_PAGE_KIND_SUBROOT,
  OPEN_PAGE_WIRE_LEN,
  PAUSE_HARD_FREEZE,
  PAUSE_OPEN,
  PAUSE_SOFT,
  PROTOCOL_VERSION,
  SIBLINGS_PER_PAGE,
  SIBLING_PAGE_LEN,
  SUBROOTS_PER_PAGE,
  SUBROOT_CHUNK_BUNDLES,
  SUBROOT_PAGE_LEN,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  TAG_REGISTER_KEM_KEY,
  TAG_TRANSACT,
  VK_ID_DEFAULT,
  decodeAudrenProgramError,
  decodePoolState,
  decodeTreeState,
  decodeVaultGuard,
  deterministicDepositRentFee,
  evaluateVaultGuardOutflow,
}

export const ELGAMAL_REGISTRY_ID_STR = 'regVYJW7tcT8zipN5YiBvHsvR5jXW1uLFxaHSbugABg'
export const ELGAMAL_REGISTRY_ID = base58Decode(ELGAMAL_REGISTRY_ID_STR)

export const AUDREN_PROGRAM_ID = base58Decode(AUDREN_PROGRAM_ID_STR)

export function pickRandomEscrowShard(): number {
  const b = new Uint8Array(1)
  crypto.getRandomValues(b)
  return b[0]! % NUM_ESCROW_SHARDS
}

const toPdaBytes = (derived: { addressBytes: Uint8Array; bump: number }) => ({
  address: derived.addressBytes,
  bump: derived.bump,
})

export const derivePoolPda = (poolId = 0) => toPdaBytes(derivePoolPdaSync(poolId))
export const deriveVaultAuthPda = (poolId = 0) => toPdaBytes(deriveVaultAuthPdaSync(poolId))
export const deriveTreePda = (poolId = 0) => toPdaBytes(deriveTreePdaSync(poolId))
export const deriveRentVaultPda = (poolId = 0) => toPdaBytes(deriveRentVaultPdaSync(poolId))
export const deriveBundlePda = (poolId: number, seq: bigint) =>
  toPdaBytes(deriveBundlePdaSync(poolId, seq))
export const deriveSiblingPda = (poolId: number, seq: bigint) =>
  toPdaBytes(deriveSiblingPdaSync(poolId, seq))
export const deriveSubrootPda = (poolId: number, seq: bigint) =>
  toPdaBytes(deriveSubrootPdaSync(poolId, seq))
export const deriveMemoPda = (poolId: number, seq: bigint) =>
  toPdaBytes(deriveMemoPdaSync(poolId, seq))
export const deriveKemPda = (poolId: number, seq: bigint) =>
  toPdaBytes(deriveKemPdaSync(poolId, seq))
export const deriveNfPagePda = (poolId: number, seq: bigint) =>
  toPdaBytes(deriveNfPagePdaSync(poolId, seq))
export const deriveRootsPda = (poolId = 0, programId?: string | Uint8Array) =>
  toPdaBytes(deriveRootsPdaSync(poolId, programId))
export const deriveNullifierPda = (poolId: number, nf32: Uint8Array) =>
  toPdaBytes(deriveNullifierPdaSync(poolId, nf32))
export const deriveEscrowPda = (poolId: number, shardId: number) =>
  toPdaBytes(deriveEscrowPdaSync(poolId, shardId))
export const deriveUnwrapPda = (poolId: number, nf0: Uint8Array) =>
  toPdaBytes(deriveUnwrapPdaSync(poolId, nf0))
export const deriveGuardianPda = (poolId = 0) => toPdaBytes(deriveGuardianPdaSync(poolId))
export const deriveVaultGuardPda = (poolId: number, mint: string | Uint8Array) =>
  toPdaBytes(deriveVaultGuardPdaSync(poolId, mint))

function popcount3(mask: number): number {
  return (mask & 1) + ((mask >> 1) & 1) + ((mask >> 2) & 1)
}

function isAllZero32(b: Uint8Array): boolean {
  for (let i = 0; i < 32; i++) if (b[i] !== 0) return false
  return true
}

function isSupportedTokenProgram(programB58: string): boolean {
  return programB58 === CLASSIC_TOKEN_PROGRAM_ID_STR || programB58 === TOKEN_2022_PROGRAM_ID_STR
}

export const CLASSIC_SPL_ATA_LEN = 165
export const TOKEN_2022_BASE_ATA_LEN = 170

const TOKEN_2022_ACCOUNT_TYPE_OFFSET = 165
const TOKEN_2022_ACCOUNT_TYPE_MINT = 1
const TOKEN_2022_TLV_START = 166
const TOKEN_2022_EXT_TRANSFER_FEE_CONFIG = 1
const TOKEN_2022_EXT_DEFAULT_ACCOUNT_STATE = 6
const TOKEN_2022_EXT_NON_TRANSFERABLE = 9
const TOKEN_2022_EXT_INTEREST_BEARING_CONFIG = 10
const TOKEN_2022_EXT_TRANSFER_HOOK = 14
const TOKEN_2022_EXT_SCALED_UI_AMOUNT = 25
const TOKEN_2022_EXT_PAUSABLE = 26

export interface MintSafetyInfo {
  safeForSelfPay: boolean
  hasFreezeAuthority: boolean
  hasUntrustedFreezeAuthority: boolean
  hasPausableExt: boolean
  hasMutableTransferFeeAuthority: boolean
  hasUnsafeToken2022Ext: boolean
  hasTransferFeeConfigExt: boolean
  ataByteLen: number
  reason: string | null
}

export function computeToken2022AtaByteLen(
  tokenProgram: string | null | undefined,
  mintBytes: Uint8Array | null | undefined,
): number {
  if (tokenProgram !== TOKEN_2022_PROGRAM_ID_STR) {
    return CLASSIC_SPL_ATA_LEN
  }
  if (
    !mintBytes ||
    mintBytes.byteLength <= TOKEN_2022_TLV_START ||
    mintBytes[TOKEN_2022_ACCOUNT_TYPE_OFFSET] !== TOKEN_2022_ACCOUNT_TYPE_MINT
  ) {
    return TOKEN_2022_BASE_ATA_LEN
  }
  let hasTransferFee = false
  let hasNonTransferable = false
  let hasTransferHook = false
  let hasPausable = false
  const dv = new DataView(mintBytes.buffer, mintBytes.byteOffset, mintBytes.byteLength)
  let pos = TOKEN_2022_TLV_START
  while (pos + 4 <= mintBytes.byteLength) {
    const extType = dv.getUint16(pos, true)
    if (extType === 0) break
    const extLen = dv.getUint16(pos + 2, true)
    const valStart = pos + 4
    const valEnd = valStart + extLen
    if (valEnd > mintBytes.byteLength) break
    if (extType === TOKEN_2022_EXT_TRANSFER_FEE_CONFIG && extLen >= 108) {
      hasTransferFee = true
    } else if (extType === TOKEN_2022_EXT_NON_TRANSFERABLE) {
      hasNonTransferable = true
    } else if (extType === TOKEN_2022_EXT_TRANSFER_HOOK && extLen >= 64) {
      hasTransferHook = true
    } else if (extType === TOKEN_2022_EXT_PAUSABLE) {
      hasPausable = true
    }
    pos = valEnd
  }
  return (
    TOKEN_2022_BASE_ATA_LEN +
    (hasTransferFee ? 12 : 0) +
    (hasNonTransferable ? 4 : 0) +
    (hasTransferHook ? 5 : 0) +
    (hasPausable ? 4 : 0)
  )
}

export function parseMintSafetyInfo(
  mint: string,
  tokenProgram: string,
  mintBytes: Uint8Array | null | undefined,
  trustedFreezeMints: ReadonlySet<string> = TRUSTED_FREEZE_AUTHORITY_MINTS,
): MintSafetyInfo {
  if (mint === WSOL_MINT_STR) {
    return {
      safeForSelfPay: true,
      hasFreezeAuthority: false,
      hasUntrustedFreezeAuthority: false,
      hasPausableExt: false,
      hasMutableTransferFeeAuthority: false,
      hasUnsafeToken2022Ext: false,
      hasTransferFeeConfigExt: false,
      ataByteLen: CLASSIC_SPL_ATA_LEN,
      reason: null,
    }
  }
  const defaultAtaByteLen =
    tokenProgram === TOKEN_2022_PROGRAM_ID_STR ? TOKEN_2022_BASE_ATA_LEN : CLASSIC_SPL_ATA_LEN
  if (!isSupportedTokenProgram(tokenProgram) || !mintBytes || mintBytes.byteLength < 82 || mintBytes[45] !== 1) {
    return {
      safeForSelfPay: false,
      hasFreezeAuthority: false,
      hasUntrustedFreezeAuthority: false,
      hasPausableExt: false,
      hasMutableTransferFeeAuthority: false,
      hasUnsafeToken2022Ext: true,
      hasTransferFeeConfigExt: false,
      ataByteLen: defaultAtaByteLen,
      reason: 'Invalid or uninitialized mint account',
    }
  }
  if (tokenProgram === CLASSIC_TOKEN_PROGRAM_ID_STR && mintBytes.byteLength !== 82) {
    return {
      safeForSelfPay: false,
      hasFreezeAuthority: false,
      hasUntrustedFreezeAuthority: false,
      hasPausableExt: false,
      hasMutableTransferFeeAuthority: false,
      hasUnsafeToken2022Ext: true,
      hasTransferFeeConfigExt: false,
      ataByteLen: CLASSIC_SPL_ATA_LEN,
      reason: 'Invalid classic SPL mint account length',
    }
  }

  const freezeOpt = readU32le(mintBytes, 46)
  if (freezeOpt !== 0 && freezeOpt !== 1) {
    return {
      safeForSelfPay: false,
      hasFreezeAuthority: true,
      hasUntrustedFreezeAuthority: true,
      hasPausableExt: false,
      hasMutableTransferFeeAuthority: false,
      hasUnsafeToken2022Ext: true,
      hasTransferFeeConfigExt: false,
      ataByteLen: defaultAtaByteLen,
      reason: 'Malformed SPL freeze_authority option tag',
    }
  }
  const hasFreezeAuthority = freezeOpt === 1
  const hasUntrustedFreezeAuthority = hasFreezeAuthority && !trustedFreezeMints.has(mint)

  let hasPausableExt = false
  let hasMutableTransferFeeAuthority = false
  let hasUnsafeToken2022Ext = false
  let hasTransferFeeConfigExt = false

  if (tokenProgram === TOKEN_2022_PROGRAM_ID_STR && mintBytes.byteLength !== 82) {
    if (
      mintBytes.byteLength <= TOKEN_2022_ACCOUNT_TYPE_OFFSET ||
      mintBytes[TOKEN_2022_ACCOUNT_TYPE_OFFSET] !== TOKEN_2022_ACCOUNT_TYPE_MINT ||
      !mintBytes.subarray(82, TOKEN_2022_ACCOUNT_TYPE_OFFSET).every((b) => b === 0)
    ) {
      hasUnsafeToken2022Ext = true
    } else {
      hasUnsafeToken2022Ext = inspectToken2022UnsafeSelfPay(mintBytes)
      const dv = new DataView(mintBytes.buffer, mintBytes.byteOffset, mintBytes.byteLength)
      let pos = TOKEN_2022_TLV_START
      while (pos + 4 <= mintBytes.byteLength) {
        const extType = dv.getUint16(pos, true)
        if (extType === 0) break
        const extLen = dv.getUint16(pos + 2, true)
        const valStart = pos + 4
        const valEnd = valStart + extLen
        if (valEnd > mintBytes.byteLength) {
          hasUnsafeToken2022Ext = true
          break
        }
        if (extType === TOKEN_2022_EXT_PAUSABLE) {
          hasPausableExt = true
        } else if (extType === TOKEN_2022_EXT_DEFAULT_ACCOUNT_STATE) {
          if (extLen < 1 || mintBytes[valStart] === 2) {
            hasUnsafeToken2022Ext = true
          }
        } else if (
          extType === TOKEN_2022_EXT_SCALED_UI_AMOUNT ||
          extType === TOKEN_2022_EXT_INTEREST_BEARING_CONFIG
        ) {
          hasUnsafeToken2022Ext = true
        } else if (extType === TOKEN_2022_EXT_TRANSFER_HOOK) {
          if (extLen < 64) {
            hasUnsafeToken2022Ext = true
          } else {
            for (let i = 0; i < 64; i++) {
              if (mintBytes[valStart + i] !== 0) {
                hasUnsafeToken2022Ext = true
                break
              }
            }
          }
        } else if (extType === TOKEN_2022_EXT_TRANSFER_FEE_CONFIG) {
          if (extLen < 108) {
            hasUnsafeToken2022Ext = true
          } else {
            hasTransferFeeConfigExt = true
            for (let i = 0; i < 32; i++) {
              if (mintBytes[valStart + i] !== 0) {
                hasMutableTransferFeeAuthority = true
                break
              }
            }
          }
        }
        pos = valEnd
      }
    }
  }

  let reason: string | null = null
  if (hasPausableExt) {
    reason = 'Token-2022 mint carries Pausable extension'
  } else if (hasMutableTransferFeeAuthority) {
    reason = 'Token-2022 mint carries mutable transfer_fee_config_authority'
  } else if (hasUntrustedFreezeAuthority) {
    reason = 'Mint carries untrusted FreezeAuthority'
  } else if (hasUnsafeToken2022Ext) {
    reason = 'Token-2022 mint carries extensions excluded from self-pay fee credit'
  }

  return {
    safeForSelfPay: reason === null,
    hasFreezeAuthority,
    hasUntrustedFreezeAuthority,
    hasPausableExt,
    hasMutableTransferFeeAuthority,
    hasUnsafeToken2022Ext,
    hasTransferFeeConfigExt,
    ataByteLen: computeToken2022AtaByteLen(tokenProgram, mintBytes),
    reason,
  }
}

export function toSolanaInstruction(ix: {
  programId: string
  accounts: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>
  data: Uint8Array
}): SolanaInstruction {
  return {
    programId: base58Decode(ix.programId),
    accounts: ix.accounts.map((a) => ({
      pubkey: base58Decode(a.pubkey),
      isSigner: a.isSigner,
      isWritable: a.isWritable,
    })),
    data: ix.data,
  }
}

export const OPEN_PAGE_BUMP_PADDING_THRESHOLD = 240
export const OPEN_PAGE_CU_PER_BUMP_RETRY = 1_500

export function computeOpenPageCuLimitForBump(bump: number): number {
  const clampedBump = Math.max(0, Math.min(255, Math.trunc(bump)))
  return (
    CU_LIMIT_OPEN_PAGE +
    (clampedBump < OPEN_PAGE_BUMP_PADDING_THRESHOLD
      ? (OPEN_PAGE_BUMP_PADDING_THRESHOLD - clampedBump) * OPEN_PAGE_CU_PER_BUMP_RETRY
      : 0)
  )
}

export function deriveOpenPageBumpFromIx(openIx: SolanaInstruction): number {
  if (openIx.data.length !== OPEN_PAGE_WIRE_LEN || openIx.data[0] !== TAG_OPEN_PAGE) {
    return 255
  }
  const pageKind = openIx.data[1]!
  const poolId = readU32le(openIx.data, 2)
  const pageSeq = readU64le(openIx.data, 6)
  if (pageKind === OPEN_PAGE_KIND_BUNDLE) return deriveBundlePda(poolId, pageSeq).bump
  if (pageKind === OPEN_PAGE_KIND_SIBLING) return deriveSiblingPda(poolId, pageSeq).bump
  if (pageKind === OPEN_PAGE_KIND_SUBROOT) return deriveSubrootPda(poolId, pageSeq).bump
  if (pageKind === OPEN_PAGE_KIND_MEMO) return deriveMemoPda(poolId, pageSeq).bump
  if (pageKind === OPEN_PAGE_KIND_KEM) return deriveKemPda(poolId, pageSeq).bump
  if (pageKind === OPEN_PAGE_KIND_NULLIFIER) return deriveNfPagePda(poolId, pageSeq).bump
  return 255
}

export function computeOpenPageIxCuLimit(openIx: SolanaInstruction): number {
  return computeOpenPageCuLimitForBump(deriveOpenPageBumpFromIx(openIx))
}

export function buildOpenPageSolanaIx(params: {
  payer: string
  pageKind: number
  poolId: number
  pageSeq: bigint
  maxPayerDeficit?: bigint
}): SolanaInstruction {
  return toSolanaInstruction(
    buildOpenPageInstruction({
      payer: params.payer,
      pageKind: params.pageKind,
      poolId: params.poolId,
      pageSeq: params.pageSeq,
      maxPayerDeficit: params.maxPayerDeficit ?? 0n,
    }),
  )
}

function isValidRootRing(rootRingKind: number, rootRingIdx: number): boolean {
  if (rootRingKind === ROOT_RING_SLOT) {
    return rootRingIdx < SLOT_RING_LEN
  }
  if (rootRingKind === ROOT_RING_EPOCH) {
    return rootRingIdx < EPOCH_RING_LEN
  }
  return false
}

export function extractNullifierPdas(tag: number, accounts: SolanaAccountMeta[]): string[] {
  if ((tag !== TAG_TRANSACT && tag !== TAG_EXEC_VIA_ESCROW) || accounts.length < 13) return []
  const out = [base58Encode(accounts[3]!.pubkey)]
  if (!bytesEqual(accounts[4]!.pubkey, SYSTEM_PROGRAM_ID)) {
    out.push(base58Encode(accounts[4]!.pubkey))
  }
  return out
}

export interface ParsedPageAccounts {
  bundlePage: string
  siblingPage: string
  subrootPage: string
  memoPage: string
  nfPage: string
  kemPage: string | null
  nextBundle: string | null
  nextSibling: string | null
  nextMemo: string | null
  nextKem: string | null
  nextNf: string | null
}

export interface ParsedTransactMeta extends ParsedPageAccounts {
  poolId: number
  vkId: number
  outLaneId: number
  outputMask: number
  kemMask: number
  kemCount: number
  outputCount: number
  assetMode: number
  flags: number
  rootRingKind: number
  rootRingIdx: number
  unwrapWsol: boolean
  opKind: 'transfer' | 'withdraw'
  nf0: Uint8Array
  nf1: Uint8Array
  cm0: Uint8Array
  cm1: Uint8Array
  cm2: Uint8Array
  bInner: Uint8Array
  publicAmountOut: bigint
  relayerFee: bigint
  mint: string | null
  vaultAta: string | null
  tokenProgram: string | null
  recipientAccount: string | null
  feeRecipient: string | null
  vaultGuard: string | null
  trailingHookAccountsStartIdx: number
  hasTrailingHookAccounts: boolean
  cm2Memo: Uint8Array | null
  cm2KemCt: Uint8Array | null
}

/**
 * Parse Audren v2 `Transact` (`0x14`) wire payload (`412 + popcount(output_mask)*106 + popcount(kem_mask)*1120 B`)
 * and account layout (13 fixed head + optional 7/8 outflow + optional kemPage + optional rollovers + hooks).
 */
export function parseTransactMeta(
  ixData: Uint8Array,
  accounts: SolanaAccountMeta[],
): ParsedTransactMeta | null {
  const FIXED_LEN = 412
  if (ixData.length < FIXED_LEN || ixData[0] !== TAG_TRANSACT || accounts.length < 13) return null
  const poolId = readU32le(ixData, 1)
  const vkId = ixData[5]!
  const outputMask = ixData[6]!
  const assetMode = ixData[7]!
  const flags = ixData[8]!
  const kemMask = ixData[9]!
  const rootRingKind = ixData[10]!
  const rootRingIdx = ixData[11]!
  const ALLOWED_FLAGS =
    TRANSACT_FLAG_NEXT_MEMO |
    TRANSACT_FLAG_NEXT_KEM |
    TRANSACT_FLAG_NEXT_NF |
    WITHDRAW_FLAG_UNWRAP_WSOL |
    TRANSACT_FLAG_NEXT_BUNDLE |
    TRANSACT_FLAG_NEXT_SIBLING
  if (
    (outputMask & ~0x07) !== 0 ||
    (kemMask & ~outputMask) !== 0 ||
    popcount3(kemMask) > 2 ||
    (assetMode !== ASSET_MODE_PRIVATE && assetMode !== ASSET_MODE_PUBLIC) ||
    (flags & ~ALLOWED_FLAGS) !== 0 ||
    !isValidRootRing(rootRingKind, rootRingIdx)
  ) {
    return null
  }
  const outputCount = popcount3(outputMask)
  const kemCount = popcount3(kemMask)
  const expectedLen = FIXED_LEN + outputCount * MEMO_ENTRY_WIRE_LEN + kemCount * XWING_CT_LEN
  if (ixData.length !== expectedLen) return null

  const unwrapWsol = (flags & WITHDRAW_FLAG_UNWRAP_WSOL) !== 0
  if (unwrapWsol && assetMode !== ASSET_MODE_PUBLIC) return null
  if ((flags & TRANSACT_FLAG_NEXT_KEM) !== 0 && kemCount === 0) return null
  if (
    outputCount === 0 &&
    (flags &
      (TRANSACT_FLAG_NEXT_BUNDLE |
        TRANSACT_FLAG_NEXT_SIBLING |
        TRANSACT_FLAG_NEXT_MEMO |
        TRANSACT_FLAG_NEXT_KEM)) !==
      0
  ) {
    return null
  }

  const nf0 = ixData.subarray(204, 236)
  const nf1 = ixData.subarray(236, 268)
  const cm0 = ixData.subarray(268, 300)
  const cm1 = ixData.subarray(300, 332)
  const cm2 = ixData.subarray(332, 364)
  const bInner = ixData.subarray(364, 396)
  const publicAmountOut = readU64le(ixData, 396)
  const relayerFee = readU64le(ixData, 404)

  if (unwrapWsol && publicAmountOut === 0n) return null
  if (assetMode === ASSET_MODE_PRIVATE && (publicAmountOut !== 0n || relayerFee !== 0n)) {
    return null
  }
  if (assetMode === ASSET_MODE_PUBLIC && publicAmountOut === 0n) return null

  if (isAllZero32(nf0)) return null
  if (!bytesEqual(accounts[1]!.pubkey, derivePoolPda(poolId).address)) return null
  if (!bytesEqual(accounts[2]!.pubkey, deriveRootsPda(poolId).address)) return null
  if (!bytesEqual(accounts[3]!.pubkey, deriveNullifierPda(poolId, nf0).address)) return null
  if (isAllZero32(nf1)) {
    if (!bytesEqual(accounts[4]!.pubkey, SYSTEM_PROGRAM_ID)) return null
  } else {
    if (bytesEqual(nf0, nf1)) return null
    if (!bytesEqual(accounts[4]!.pubkey, deriveNullifierPda(poolId, nf1).address)) return null
  }
  if (!bytesEqual(accounts[5]!.pubkey, deriveTreePda(poolId).address)) return null
  if (!bytesEqual(accounts[6]!.pubkey, deriveRentVaultPda(poolId).address)) return null
  if (!bytesEqual(accounts[12]!.pubkey, SYSTEM_PROGRAM_ID)) return null

  const bundlePage = base58Encode(accounts[7]!.pubkey)
  const siblingPage = base58Encode(accounts[8]!.pubkey)
  const subrootPage = base58Encode(accounts[9]!.pubkey)
  const memoPage = base58Encode(accounts[10]!.pubkey)
  const nfPage = base58Encode(accounts[11]!.pubkey)

  let cm2Memo: Uint8Array | null = null
  let cm2KemCt: Uint8Array | null = null
  if ((outputMask & 0x04) !== 0) {
    const idx = (outputMask & 1) + ((outputMask >> 1) & 1)
    const off = FIXED_LEN + idx * MEMO_ENTRY_WIRE_LEN
    cm2Memo = ixData.subarray(off, off + MEMO_ENTRY_WIRE_LEN)
  }
  if ((kemMask & 0x04) !== 0) {
    const kIdx = (kemMask & 1) + ((kemMask >> 1) & 1)
    const kOff = FIXED_LEN + outputCount * MEMO_ENTRY_WIRE_LEN + kIdx * XWING_CT_LEN
    cm2KemCt = ixData.subarray(kOff, kOff + XWING_CT_LEN)
  }

  let mint: string | null = null
  let vaultAta: string | null = null
  let tokenProgram: string | null = null
  let recipientAccount: string | null = null
  let feeRecipient: string | null = null
  let vaultGuard: string | null = null
  let cursor = 13

  if (assetMode === ASSET_MODE_PUBLIC) {
    const outAccs = unwrapWsol ? 8 : 7
    if (accounts.length < cursor + outAccs) return null
    const expectedVaultAuth = deriveVaultAuthPda(poolId).address
    if (!bytesEqual(accounts[cursor++]!.pubkey, expectedVaultAuth)) return null
    const mintBytes = accounts[cursor++]!.pubkey
    const vaultAtaBytes = accounts[cursor++]!.pubkey
    const tokenProgBytes = accounts[cursor++]!.pubkey
    mint = base58Encode(mintBytes)
    tokenProgram = base58Encode(tokenProgBytes)
    if (!isSupportedTokenProgram(tokenProgram)) return null
    const expectedVaultAta = deriveAta(expectedVaultAuth, tokenProgBytes, mintBytes)
    if (!bytesEqual(vaultAtaBytes, expectedVaultAta)) return null
    vaultAta = base58Encode(vaultAtaBytes)
    recipientAccount = base58Encode(accounts[cursor++]!.pubkey)
    feeRecipient = base58Encode(accounts[cursor++]!.pubkey)
    const vgAcc = accounts[cursor++]!
    const expectedVaultGuard = deriveVaultGuardPda(poolId, mintBytes).address
    if (!bytesEqual(vgAcc.pubkey, expectedVaultGuard) || !vgAcc.isWritable) return null
    vaultGuard = base58Encode(expectedVaultGuard)
    if (recipientAccount === vaultGuard || (relayerFee > 0n && feeRecipient === vaultGuard)) {
      return null
    }
    if (unwrapWsol) {
      if (mint !== WSOL_MINT_STR || tokenProgram !== CLASSIC_TOKEN_PROGRAM_ID_STR) return null
      const unwrapAcc = accounts[cursor++]!
      if (!bytesEqual(unwrapAcc.pubkey, deriveUnwrapPda(poolId, nf0).address) || !unwrapAcc.isWritable) {
        return null
      }
    }
  }

  let kemPage: string | null = null
  if (kemCount > 0) {
    if (cursor >= accounts.length) return null
    kemPage = base58Encode(accounts[cursor++]!.pubkey)
  }

  const hasNextBundle = (flags & TRANSACT_FLAG_NEXT_BUNDLE) !== 0
  const hasNextSibling = (flags & TRANSACT_FLAG_NEXT_SIBLING) !== 0
  const hasNextMemo = (flags & TRANSACT_FLAG_NEXT_MEMO) !== 0
  const hasNextKem = (flags & TRANSACT_FLAG_NEXT_KEM) !== 0
  const hasNextNf = (flags & TRANSACT_FLAG_NEXT_NF) !== 0
  const rollCount =
    (hasNextBundle ? 1 : 0) +
    (hasNextSibling ? 1 : 0) +
    (hasNextMemo ? 1 : 0) +
    (hasNextKem ? 1 : 0) +
    (hasNextNf ? 1 : 0)
  if (accounts.length < cursor + rollCount) return null
  const nextBundle = hasNextBundle ? base58Encode(accounts[cursor++]!.pubkey) : null
  const nextSibling = hasNextSibling ? base58Encode(accounts[cursor++]!.pubkey) : null
  const nextMemo = hasNextMemo ? base58Encode(accounts[cursor++]!.pubkey) : null
  const nextKem = hasNextKem ? base58Encode(accounts[cursor++]!.pubkey) : null
  const nextNf = hasNextNf ? base58Encode(accounts[cursor++]!.pubkey) : null
  const trailingHookAccountsStartIdx = cursor
  const hasTrailingHookAccounts = accounts.length > cursor

  return {
    poolId,
    vkId,
    outLaneId: 0,
    outputMask,
    kemMask,
    kemCount,
    outputCount,
    assetMode,
    flags,
    rootRingKind,
    rootRingIdx,
    unwrapWsol,
    opKind: assetMode === ASSET_MODE_PRIVATE ? 'transfer' : 'withdraw',
    nf0,
    nf1,
    cm0,
    cm1,
    cm2,
    bInner,
    publicAmountOut,
    relayerFee,
    mint,
    vaultAta,
    tokenProgram,
    recipientAccount,
    feeRecipient,
    vaultGuard,
    trailingHookAccountsStartIdx,
    hasTrailingHookAccounts,
    cm2Memo,
    cm2KemCt,
    bundlePage,
    siblingPage,
    subrootPage,
    memoPage,
    nfPage,
    kemPage,
    nextBundle,
    nextSibling,
    nextMemo,
    nextKem,
    nextNf,
  }
}

/**
 * Mode 1 Relayer Fee Verification (Audren v2 Private `ASSET_MODE_PRIVATE` Transfers):
 * Uses ONLY the hot Worker's read-only `FullViewingKey` (`spendPk`, `nk`, `xwingSeed`)
 * to decapsulate the `1,120 B` X-Wing capsule + decrypt the `106 B` static `memo[2]` AND
 * strictly verify `computeNoteCommitment(stealthOwner, assetId, amount, computeTransactEffBlinding(nf0, 2, blinding)) == cm2`.
 */
export function verifyShieldedCm2RelayerFee(
  fvk: FullViewingKey,
  meta: ParsedTransactMeta,
): { mint: string; amount: bigint } | null {
  if (meta.assetMode !== ASSET_MODE_PRIVATE || !meta.cm2Memo || !meta.cm2KemCt) return null
  const dec = tryDecryptMemoEntry(fvk, meta.cm2Memo, meta.cm2KemCt, false, false)
  if (!dec || dec.isSelfMemo || dec.amount <= 0n || isAllZero32(dec.mint)) return null
  try {
    const nf0Fr = frFromBeBytesStrict(meta.nf0)
    const effBlind = computeTransactEffBlinding(nf0Fr, 2, frFromBeBytesStrict(dec.blinding))
    const expectedCm2 = frToBeBytes(
      computeNoteCommitment(
        frFromBeBytesStrict(dec.stealthOwner),
        deriveAssetId(dec.mint),
        dec.amount,
        effBlind,
      ),
    )
    if (!bytesEqual(expectedCm2, meta.cm2)) return null
    return {
      mint: base58Encode(dec.mint),
      amount: dec.amount,
    }
  } catch {
    return null
  }
}

export interface ParsedExecEscrowMeta extends ParsedPageAccounts {
  poolId: number
  vkId: number
  outLaneId: number
  shardId: number
  changeMask: number
  outputCount: number
  /** Mandatory outputs unconditionally emitted on-chain (excludes conditional `REFUND_LEFTOVER` note). */
  minOutputCount: number
  kemCount: number
  flags: number
  extFlags: number
  rootRingKind: number
  rootRingIdx: number
  feeOnOutput: boolean
  refundLeftover: boolean
  zeroOutput: boolean
  nativeSolIn: boolean
  nativeSolOut: boolean
  separateHookAccounts: boolean
  hasOutKem: boolean
  needsRootWrite: boolean
  amountIn: bigint
  minAmountOut: bigint
  relayerFee: bigint
  mintIn: string
  vaultIn: string
  escrowIn: string
  tokenProgIn: string
  vaultGuardIn: string
  mintOut: string
  vaultOut: string
  escrowOut: string
  tokenProgOut: string
  targetProgramId: string
  feeRecipient: string | null
  feeMint: string
  feeTokenProg: string
  escrowPda: string
  routerAccountsStartIdx: number
  routerAccountsEndIdx: number
  hasTrailingHookAccounts: boolean
}

/**
 * Parse Audren v2 `ExecViaEscrow` (`0x15`) wire payload (`623 B` base header + optional `extFlags`/
 * `routerAccountsCount` + `routerIxData` + `changeMemos` + optional `1,120 B` `outKemCt`) and account layout.
 */
export function parseExecEscrowMeta(
  ixData: Uint8Array,
  accounts: SolanaAccountMeta[],
): ParsedExecEscrowMeta | null {
  const BASE_HEADER_LEN = 623
  // Minimum accounts: 15 fixed head + 6 input leg + 5 output leg + >= 1 router account = 27
  if (ixData.length < BASE_HEADER_LEN || ixData[0] !== TAG_EXEC_VIA_ESCROW || accounts.length < 27) {
    return null
  }
  const poolId = readU32le(ixData, 1)
  const vkId = ixData[5]!
  const shardId = ixData[6]!
  const changeMask = ixData[7]!
  const flags = ixData[8]!
  const rootRingKind = ixData[9]!
  const rootRingIdx = ixData[10]!
  const ALLOWED_FLAGS =
    EXEC_FLAG_NEXT_MEMO |
    EXEC_FLAG_OUT_KEM_CAPSULE |
    EXEC_FLAG_NEXT_NF |
    EXEC_FLAG_FEE_ON_OUTPUT |
    EXEC_FLAG_REFUND_LEFTOVER |
    EXEC_FLAG_ZERO_OUTPUT |
    EXEC_FLAG_NATIVE_SOL_IN |
    EXEC_FLAG_EXTENDED
  if (
    shardId >= NUM_ESCROW_SHARDS ||
    (changeMask & ~0x03) !== 0 ||
    (flags & ~ALLOWED_FLAGS) !== 0 ||
    !isValidRootRing(rootRingKind, rootRingIdx)
  ) {
    return null
  }
  const hasOutKem = (flags & EXEC_FLAG_OUT_KEM_CAPSULE) !== 0
  const feeOnOutput = (flags & EXEC_FLAG_FEE_ON_OUTPUT) !== 0
  const refundLeftover = (flags & EXEC_FLAG_REFUND_LEFTOVER) !== 0
  const zeroOutput = (flags & EXEC_FLAG_ZERO_OUTPUT) !== 0
  const nativeSolIn = (flags & EXEC_FLAG_NATIVE_SOL_IN) !== 0
  const hasExtended = (flags & EXEC_FLAG_EXTENDED) !== 0

  let extFlags = 0
  let headerLen = BASE_HEADER_LEN
  if (hasExtended) {
    if (ixData.length < headerLen + 1) return null
    extFlags = ixData[headerLen++]!
    const ALLOWED_EXT_FLAGS =
      EXEC_EXT_FLAG_NATIVE_SOL_OUT |
      EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS |
      EXEC_EXT_FLAG_NEXT_BUNDLE |
      EXEC_EXT_FLAG_NEXT_SIBLING |
      EXEC_EXT_FLAG_NEXT_KEM
    if (extFlags === 0 || (extFlags & ~ALLOWED_EXT_FLAGS) !== 0) return null
  }
  const nativeSolOut = (extFlags & EXEC_EXT_FLAG_NATIVE_SOL_OUT) !== 0
  const separateHookAccounts = (extFlags & EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS) !== 0
  const hasNextBundle = (extFlags & EXEC_EXT_FLAG_NEXT_BUNDLE) !== 0
  const hasNextSibling = (extFlags & EXEC_EXT_FLAG_NEXT_SIBLING) !== 0
  const hasNextKem = (extFlags & EXEC_EXT_FLAG_NEXT_KEM) !== 0
  const hasNextMemo = (flags & EXEC_FLAG_NEXT_MEMO) !== 0
  const hasNextNf = (flags & EXEC_FLAG_NEXT_NF) !== 0

  if (zeroOutput && hasOutKem) return null
  if (hasNextKem && !hasOutKem) return null

  let explicitRouterAccCount = 0
  if (separateHookAccounts) {
    if (ixData.length < headerLen + 1) return null
    explicitRouterAccCount = ixData[headerLen++]!
    if (explicitRouterAccCount < 1 || explicitRouterAccCount > 64) return null
  }

  const routerIxLen = readU16le(ixData, 621)
  const changeCount = (changeMask & 1) + ((changeMask >> 1) & 1)
  const kemBytes = hasOutKem ? XWING_CT_LEN : 0
  if (ixData.length !== headerLen + routerIxLen + changeCount * MEMO_ENTRY_WIRE_LEN + kemBytes) {
    return null
  }

  const nf0 = ixData.subarray(203, 235)
  const nf1 = ixData.subarray(235, 267)
  const outBlinding = ixData.subarray(483, 515)
  if (isAllZero32(nf0)) return null
  if (!(zeroOutput && !refundLeftover) && isAllZero32(outBlinding)) return null
  if (!bytesEqual(accounts[1]!.pubkey, derivePoolPda(poolId).address)) return null
  if (!bytesEqual(accounts[2]!.pubkey, deriveRootsPda(poolId).address)) return null
  if (!bytesEqual(accounts[3]!.pubkey, deriveNullifierPda(poolId, nf0).address)) return null
  if (isAllZero32(nf1)) {
    if (!bytesEqual(accounts[4]!.pubkey, SYSTEM_PROGRAM_ID)) return null
  } else {
    if (bytesEqual(nf0, nf1)) return null
    if (!bytesEqual(accounts[4]!.pubkey, deriveNullifierPda(poolId, nf1).address)) return null
  }
  if (!bytesEqual(accounts[5]!.pubkey, deriveTreePda(poolId).address)) return null
  if (!bytesEqual(accounts[6]!.pubkey, deriveRentVaultPda(poolId).address)) return null
  if (!bytesEqual(accounts[14]!.pubkey, SYSTEM_PROGRAM_ID)) return null

  const bundlePage = base58Encode(accounts[7]!.pubkey)
  const siblingPage = base58Encode(accounts[8]!.pubkey)
  const subrootPage = base58Encode(accounts[9]!.pubkey)
  const memoPage = base58Encode(accounts[10]!.pubkey)
  const nfPage = base58Encode(accounts[11]!.pubkey)

  const amountIn = readU64le(ixData, 427)
  const minAmountOut = readU64le(ixData, 435)
  const relayerFee = readU64le(ixData, 443)
  if (amountIn === 0n) return null
  if (feeOnOutput && relayerFee === 0n) return null
  if (zeroOutput && (feeOnOutput || minAmountOut > 0n || nativeSolOut)) return null

  const expectedVaultAuth = deriveVaultAuthPda(poolId).address
  const expectedEscrow = deriveEscrowPda(poolId, shardId).address
  if (!bytesEqual(accounts[12]!.pubkey, expectedEscrow)) return null
  if ((nativeSolIn || nativeSolOut) && !accounts[12]!.isWritable) return null
  const targetProgramId = base58Encode(accounts[13]!.pubkey)

  let cursor = 15
  let feeRecipient: string | null = null

  // Input leg (6 | 7)
  if (cursor + 6 > accounts.length) return null
  const vaInBytes = accounts[cursor++]!.pubkey
  const mintInBytes = accounts[cursor++]!.pubkey
  const vaultInBytes = accounts[cursor++]!.pubkey
  const escrowInAcc = accounts[cursor++]!
  const escrowInBytes = escrowInAcc.pubkey
  const tokenProgInBytes = accounts[cursor++]!.pubkey
  const vaultGuardInAcc = accounts[cursor++]!
  const tokenProgIn = base58Encode(tokenProgInBytes)
  const mintIn = base58Encode(mintInBytes)
  if (!bytesEqual(vaInBytes, expectedVaultAuth) || !isSupportedTokenProgram(tokenProgIn)) {
    return null
  }
  if (!bytesEqual(vaultInBytes, deriveAta(expectedVaultAuth, tokenProgInBytes, mintInBytes))) {
    return null
  }
  const expectedVaultGuardIn = deriveVaultGuardPda(poolId, mintInBytes).address
  if (!bytesEqual(vaultGuardInAcc.pubkey, expectedVaultGuardIn) || !vaultGuardInAcc.isWritable) {
    return null
  }
  const vaultGuardIn = base58Encode(expectedVaultGuardIn)
  if (nativeSolIn) {
    if (mintIn !== WSOL_MINT_STR || tokenProgIn !== CLASSIC_TOKEN_PROGRAM_ID_STR) return null
    if (!escrowInAcc.isWritable) return null
    if (!bytesEqual(escrowInBytes, deriveUnwrapPda(poolId, nf0).address)) return null
  } else if (!bytesEqual(escrowInBytes, deriveAta(expectedEscrow, tokenProgInBytes, mintInBytes))) {
    return null
  }
  const vaultIn = base58Encode(vaultInBytes)
  const escrowIn = base58Encode(escrowInBytes)

  if (relayerFee > 0n && !feeOnOutput) {
    if (cursor >= accounts.length) return null
    feeRecipient = base58Encode(accounts[cursor++]!.pubkey)
    if (feeRecipient === vaultGuardIn) return null
  }

  // Output leg (5 | 6)
  if (cursor + 5 > accounts.length) return null
  const vaOutBytes = accounts[cursor++]!.pubkey
  const mintOutBytes = accounts[cursor++]!.pubkey
  const vaultOutBytes = accounts[cursor++]!.pubkey
  const escrowOutBytes = accounts[cursor++]!.pubkey
  const tokenProgOutBytes = accounts[cursor++]!.pubkey
  const tokenProgOut = base58Encode(tokenProgOutBytes)
  const mintOut = base58Encode(mintOutBytes)
  if (!bytesEqual(vaOutBytes, expectedVaultAuth) || !isSupportedTokenProgram(tokenProgOut)) {
    return null
  }
  if (!bytesEqual(vaultOutBytes, deriveAta(expectedVaultAuth, tokenProgOutBytes, mintOutBytes))) {
    return null
  }
  if (nativeSolOut) {
    if (mintOut !== WSOL_MINT_STR || tokenProgOut !== CLASSIC_TOKEN_PROGRAM_ID_STR) return null
    if (!bytesEqual(escrowOutBytes, expectedEscrow)) return null
  } else if (zeroOutput && nativeSolIn && mintOut === mintIn) {
    if (!bytesEqual(escrowOutBytes, escrowInBytes) && !bytesEqual(escrowOutBytes, expectedEscrow)) {
      return null
    }
  } else if (!bytesEqual(escrowOutBytes, deriveAta(expectedEscrow, tokenProgOutBytes, mintOutBytes))) {
    return null
  }
  const sameMint = mintIn === mintOut
  const escrowAliases = sameMint && nativeSolIn === nativeSolOut
  if (escrowAliases && !zeroOutput && refundLeftover) return null
  const vaultOut = base58Encode(vaultOutBytes)
  const escrowOut = base58Encode(escrowOutBytes)

  if (relayerFee > 0n && feeOnOutput) {
    if (cursor >= accounts.length) return null
    feeRecipient = base58Encode(accounts[cursor++]!.pubkey)
  }

  let kemPage: string | null = null
  if (hasOutKem) {
    if (cursor >= accounts.length) return null
    kemPage = base58Encode(accounts[cursor++]!.pubkey)
  }

  const rolloverCount =
    (hasNextBundle ? 1 : 0) +
    (hasNextSibling ? 1 : 0) +
    (hasNextMemo ? 1 : 0) +
    (hasNextKem ? 1 : 0) +
    (hasNextNf ? 1 : 0)
  const routerAccountsStartIdx = cursor + rolloverCount
  const routerAccountsEndIdx = separateHookAccounts
    ? routerAccountsStartIdx + explicitRouterAccCount
    : accounts.length
  const routerCount = routerAccountsEndIdx - routerAccountsStartIdx
  if (routerAccountsEndIdx > accounts.length || routerCount < 1 || routerCount > 64) return null
  if (separateHookAccounts && accounts.length - routerAccountsEndIdx > 64) return null
  const nextBundle = hasNextBundle ? base58Encode(accounts[cursor++]!.pubkey) : null
  const nextSibling = hasNextSibling ? base58Encode(accounts[cursor++]!.pubkey) : null
  const nextMemo = hasNextMemo ? base58Encode(accounts[cursor++]!.pubkey) : null
  const nextKem = hasNextKem ? base58Encode(accounts[cursor++]!.pubkey) : null
  const nextNf = hasNextNf ? base58Encode(accounts[cursor++]!.pubkey) : null

  const needsRootWrite = !(zeroOutput && changeMask === 0 && !refundLeftover)
  const minOutputCount = changeCount + (zeroOutput ? 0 : 1)
  const outputCount = minOutputCount + (refundLeftover ? 1 : 0)

  return {
    poolId,
    vkId,
    outLaneId: 0,
    shardId,
    changeMask,
    outputCount,
    minOutputCount,
    kemCount: hasOutKem ? 1 : 0,
    flags,
    extFlags,
    rootRingKind,
    rootRingIdx,
    feeOnOutput,
    refundLeftover,
    zeroOutput,
    nativeSolIn,
    nativeSolOut,
    separateHookAccounts,
    hasOutKem,
    needsRootWrite,
    amountIn,
    minAmountOut,
    relayerFee,
    mintIn,
    vaultIn,
    escrowIn,
    tokenProgIn,
    vaultGuardIn,
    mintOut,
    vaultOut,
    escrowOut,
    tokenProgOut,
    targetProgramId,
    feeRecipient,
    feeMint: feeOnOutput ? mintOut : mintIn,
    feeTokenProg: feeOnOutput ? tokenProgOut : tokenProgIn,
    escrowPda: base58Encode(expectedEscrow),
    routerAccountsStartIdx,
    routerAccountsEndIdx,
    hasTrailingHookAccounts: accounts.length > routerAccountsEndIdx,
    bundlePage,
    siblingPage,
    subrootPage,
    memoPage,
    nfPage,
    kemPage,
    nextBundle,
    nextSibling,
    nextMemo,
    nextKem,
    nextNf,
  }
}

export type PageSlotName =
  | 'bundlePage'
  | 'siblingPage'
  | 'subrootPage'
  | 'memoPage'
  | 'kemPage'
  | 'nfPage'
  | 'nextBundle'
  | 'nextSibling'
  | 'nextMemo'
  | 'nextKem'
  | 'nextNf'

export interface PageSlotEntry {
  slot: PageSlotName
  pda: string
}

export function listReferencedPageSlots(pages: ParsedPageAccounts): PageSlotEntry[] {
  const slots: PageSlotEntry[] = [
    { slot: 'bundlePage', pda: pages.bundlePage },
    { slot: 'siblingPage', pda: pages.siblingPage },
    { slot: 'subrootPage', pda: pages.subrootPage },
    { slot: 'memoPage', pda: pages.memoPage },
    { slot: 'nfPage', pda: pages.nfPage },
  ]
  if (pages.kemPage) slots.push({ slot: 'kemPage', pda: pages.kemPage })
  if (pages.nextBundle) slots.push({ slot: 'nextBundle', pda: pages.nextBundle })
  if (pages.nextSibling) slots.push({ slot: 'nextSibling', pda: pages.nextSibling })
  if (pages.nextMemo) slots.push({ slot: 'nextMemo', pda: pages.nextMemo })
  if (pages.nextKem) slots.push({ slot: 'nextKem', pda: pages.nextKem })
  if (pages.nextNf) slots.push({ slot: 'nextNf', pda: pages.nextNf })
  return slots
}

export interface FetchedAccountMeta {
  bytes: Uint8Array
  owner: string
}

export type MissingPagePlanResult =
  | { ok: true; openPageIxs: SolanaInstruction[] }
  | { ok: false; error: string }

function isInitializedAudrenPage(acc: FetchedAccountMeta | null | undefined): boolean {
  return Boolean(acc && acc.owner === AUDREN_PROGRAM_ID_STR && acc.bytes.length > 0)
}

interface TreeCounters {
  nextBundleIndex: bigint
  nextSiblingIndex: bigint
  subrootCount: bigint
  nextMemoIndex: bigint
  nextKemIndex: bigint
  nfCount: bigint
  digits?: Uint8Array
}

export function planMissingOpenPageIxs(params: {
  payerB58: string
  poolId: number
  treeAcc: FetchedAccountMeta | null | undefined
  pages: ParsedPageAccounts
  pageSlots: PageSlotEntry[]
  pageAccs: Array<FetchedAccountMeta | null | undefined>
  outputCount?: number
  kemCount?: number
  nullifierCount?: number
  treeCounters?: TreeCounters
  alreadyScheduledPdas?: Set<string>
  maxPayerDeficit?: bigint
}): MissingPagePlanResult {
  const {
    payerB58,
    poolId,
    treeAcc,
    pages,
    pageSlots,
    pageAccs,
    outputCount = 3,
    kemCount = 0,
    treeCounters,
    alreadyScheduledPdas,
  } = params
  const missing: PageSlotEntry[] = []
  for (let i = 0; i < pageSlots.length; i++) {
    const slot = pageSlots[i]!
    if (!isInitializedAudrenPage(pageAccs[i]) && !alreadyScheduledPdas?.has(slot.pda)) {
      missing.push(slot)
    }
  }
  if (missing.length === 0) {
    return { ok: true, openPageIxs: [] }
  }

  let counters: TreeCounters
  if (treeCounters) {
    counters = treeCounters
  } else {
    if (!treeAcc || treeAcc.owner !== AUDREN_PROGRAM_ID_STR || treeAcc.bytes.length === 0) {
      return {
        ok: false,
        error: `Cannot open missing page(s): TreeState for pool ${poolId} is not initialized`,
      }
    }
    let tree: TreeState
    try {
      tree = decodeTreeState(treeAcc.bytes)
    } catch {
      return {
        ok: false,
        error: `Cannot open missing page(s): invalid TreeState for pool ${poolId}`,
      }
    }
    if (tree.poolId !== poolId) {
      return { ok: false, error: `TreeState poolId mismatch for pool ${poolId}` }
    }
    counters = {
      nextBundleIndex: tree.nextBundleIndex,
      nextSiblingIndex: tree.nextSiblingIndex,
      subrootCount: tree.subrootCount,
      nextMemoIndex: tree.nextMemoIndex,
      nextKemIndex: tree.nextKemIndex,
      nfCount: tree.nfCount,
    }
  }

  const curBundle = counters.nextBundleIndex / BigInt(BUNDLES_PER_PAGE)
  const curSibling = counters.nextSiblingIndex / BigInt(SIBLINGS_PER_PAGE)
  const curSubroot = counters.subrootCount / BigInt(SUBROOTS_PER_PAGE)
  const curMemo = counters.nextMemoIndex / BigInt(MEMO_NOTES_PER_PAGE)
  const curKem = counters.nextKemIndex / BigInt(KEMS_PER_PAGE)
  const curNf = counters.nfCount / BigInt(NF_PER_PAGE)

  const deriveKindPda = (pageKind: number, seq: bigint): string => {
    if (pageKind === OPEN_PAGE_KIND_BUNDLE) return base58Encode(deriveBundlePda(poolId, seq).address)
    if (pageKind === OPEN_PAGE_KIND_SIBLING) return base58Encode(deriveSiblingPda(poolId, seq).address)
    if (pageKind === OPEN_PAGE_KIND_SUBROOT) return base58Encode(deriveSubrootPda(poolId, seq).address)
    if (pageKind === OPEN_PAGE_KIND_MEMO) return base58Encode(deriveMemoPda(poolId, seq).address)
    if (pageKind === OPEN_PAGE_KIND_KEM) return base58Encode(deriveKemPda(poolId, seq).address)
    return base58Encode(deriveNfPagePda(poolId, seq).address)
  }

  const seenOpened = alreadyScheduledPdas ?? new Set<string>()
  const openPageIxs: SolanaInstruction[] = []

  for (const item of missing) {
    const clampedOut = Math.max(0, Math.min(4, Math.trunc(outputCount)))
    if (
      clampedOut === 0 &&
      (item.slot === 'bundlePage' ||
        item.slot === 'siblingPage' ||
        item.slot === 'subrootPage' ||
        item.slot === 'memoPage' ||
        item.slot === 'kemPage' ||
        item.slot === 'nextBundle' ||
        item.slot === 'nextSibling' ||
        item.slot === 'nextMemo' ||
        item.slot === 'nextKem')
    ) {
      continue
    }
    if (kemCount === 0 && (item.slot === 'kemPage' || item.slot === 'nextKem')) {
      continue
    }

    let pageKind: number
    let expectedSeq: bigint

    if (item.slot === 'bundlePage') {
      pageKind = OPEN_PAGE_KIND_BUNDLE
      expectedSeq = curBundle
    } else if (item.slot === 'siblingPage') {
      pageKind = OPEN_PAGE_KIND_SIBLING
      expectedSeq = curSibling
    } else if (item.slot === 'subrootPage') {
      pageKind = OPEN_PAGE_KIND_SUBROOT
      expectedSeq = curSubroot
    } else if (item.slot === 'memoPage') {
      pageKind = OPEN_PAGE_KIND_MEMO
      expectedSeq = curMemo
    } else if (item.slot === 'kemPage') {
      pageKind = OPEN_PAGE_KIND_KEM
      expectedSeq = curKem
    } else if (item.slot === 'nfPage') {
      pageKind = OPEN_PAGE_KIND_NULLIFIER
      expectedSeq = curNf
    } else if (item.slot === 'nextBundle') {
      pageKind = OPEN_PAGE_KIND_BUNDLE
      expectedSeq =
        curBundle > 0n && pages.bundlePage === deriveKindPda(OPEN_PAGE_KIND_BUNDLE, curBundle - 1n)
          ? curBundle
          : curBundle + 1n
    } else if (item.slot === 'nextSibling') {
      pageKind = OPEN_PAGE_KIND_SIBLING
      expectedSeq =
        curSibling > 0n && pages.siblingPage === deriveKindPda(OPEN_PAGE_KIND_SIBLING, curSibling - 1n)
          ? curSibling
          : curSibling + 1n
    } else if (item.slot === 'nextMemo') {
      pageKind = OPEN_PAGE_KIND_MEMO
      expectedSeq =
        curMemo > 0n && pages.memoPage === deriveKindPda(OPEN_PAGE_KIND_MEMO, curMemo - 1n)
          ? curMemo
          : curMemo + 1n
    } else if (item.slot === 'nextKem') {
      pageKind = OPEN_PAGE_KIND_KEM
      expectedSeq =
        curKem > 0n && pages.kemPage === deriveKindPda(OPEN_PAGE_KIND_KEM, curKem - 1n)
          ? curKem
          : curKem + 1n
    } else {
      pageKind = OPEN_PAGE_KIND_NULLIFIER
      expectedSeq =
        curNf > 0n && pages.nfPage === deriveKindPda(OPEN_PAGE_KIND_NULLIFIER, curNf - 1n)
          ? curNf
          : curNf + 1n
    }

    const expectedPda = deriveKindPda(pageKind, expectedSeq)
    if (item.pda !== expectedPda) {
      return {
        ok: false,
        error: `Unopened ${item.slot} PDA (${item.pda}) does not match expected canonical PDA (${expectedPda}) for seq ${expectedSeq.toString()}`,
      }
    }

    if (item.slot === 'nextBundle' && expectedSeq > curBundle) {
      if (counters.nextBundleIndex % BigInt(BUNDLES_PER_PAGE) < OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT) {
        return { ok: false, error: `Premature rollover OpenPage rejected for nextBundle` }
      }
    } else if (item.slot === 'nextSibling' && expectedSeq > curSibling) {
      if (counters.nextSiblingIndex % BigInt(SIBLINGS_PER_PAGE) < OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT) {
        return { ok: false, error: `Premature rollover OpenPage rejected for nextSibling` }
      }
    } else if (item.slot === 'nextMemo' && expectedSeq > curMemo) {
      if (counters.nextMemoIndex % BigInt(MEMO_NOTES_PER_PAGE) < OPEN_PAGE_MEMO_LOOKAHEAD_SLOT) {
        return { ok: false, error: `Premature rollover OpenPage rejected for nextMemo` }
      }
    } else if (item.slot === 'nextKem' && expectedSeq > curKem) {
      if (counters.nextKemIndex % BigInt(KEMS_PER_PAGE) < OPEN_PAGE_KEM_LOOKAHEAD_SLOT) {
        return { ok: false, error: `Premature rollover OpenPage rejected for nextKem` }
      }
    } else if (item.slot === 'nextNf' && expectedSeq > curNf) {
      if (counters.nfCount % BigInt(NF_PER_PAGE) < OPEN_PAGE_NF_LOOKAHEAD_SLOT) {
        return { ok: false, error: `Premature rollover OpenPage rejected for nextNf` }
      }
    } else if (pageKind === OPEN_PAGE_KIND_SUBROOT && expectedSeq > curSubroot) {
      if (counters.subrootCount % BigInt(SUBROOTS_PER_PAGE) < OPEN_PAGE_SUBROOT_LOOKAHEAD_SLOT) {
        return { ok: false, error: `Premature OpenPage rejected for subrootPage` }
      }
    }

    if (!seenOpened.has(expectedPda)) {
      seenOpened.add(expectedPda)
      openPageIxs.push(
        buildOpenPageSolanaIx({
          payer: payerB58,
          pageKind,
          poolId,
          pageSeq: expectedSeq,
          maxPayerDeficit: params.maxPayerDeficit,
        }),
      )
    }
  }

  return { ok: true, openPageIxs }
}

export function planBatchMissingOpenPageIxs(params: {
  payerB58: string
  entries: Array<{
    poolId: number
    outLaneId: number
    outputCount: number
    kemCount?: number
    nullifierCount: number
    pages: ParsedPageAccounts
  }>
  fetchedAccounts: Map<string, FetchedAccountMeta | null>
  maxPayerDeficit?: bigint
}): MissingPagePlanResult {
  const { payerB58, entries, fetchedAccounts } = params
  const countersByPool = new Map<number, TreeCounters>()
  const alreadyScheduledPdas = new Set<string>()
  const openPageIxs: SolanaInstruction[] = []

  for (const entry of entries) {
    const treePda = base58Encode(deriveTreePda(entry.poolId).address)
    const treeAcc = fetchedAccounts.get(treePda) ?? null
    const pageSlots = listReferencedPageSlots(entry.pages)
    const pageAccs = pageSlots.map((s) => fetchedAccounts.get(s.pda) ?? null)

    let counters = countersByPool.get(entry.poolId)
    if (!counters && treeAcc && treeAcc.owner === AUDREN_PROGRAM_ID_STR && treeAcc.bytes.length > 0) {
      try {
        const tree = decodeTreeState(treeAcc.bytes)
        if (tree.poolId === entry.poolId) {
          counters = {
            nextBundleIndex: tree.nextBundleIndex,
            nextSiblingIndex: tree.nextSiblingIndex,
            subrootCount: tree.subrootCount,
            nextMemoIndex: tree.nextMemoIndex,
            nextKemIndex: tree.nextKemIndex,
            nfCount: tree.nfCount,
            digits: new Uint8Array(tree.digits),
          }
          countersByPool.set(entry.poolId, counters)
        }
      } catch {
        // Handled cleanly inside planMissingOpenPageIxs
      }
    }

    const res = planMissingOpenPageIxs({
      payerB58,
      poolId: entry.poolId,
      treeAcc,
      pages: entry.pages,
      pageSlots,
      pageAccs,
      outputCount: entry.outputCount,
      kemCount: entry.kemCount ?? 0,
      nullifierCount: entry.nullifierCount,
      treeCounters: counters,
      alreadyScheduledPdas,
      maxPayerDeficit: params.maxPayerDeficit,
    })
    if (!res.ok) return res
    openPageIxs.push(...res.openPageIxs)

    if (counters) {
      if (entry.outputCount > 0) {
        if (counters.digits) {
          // Exact Regular Redundant Binary Forest transition matching program/src/forest.rs:253-302
          const lowestTwo = counters.digits.findIndex((d) => d === 2)
          if (lowestTwo >= 0 && lowestTwo + 1 < counters.digits.length) {
            counters.digits[lowestTwo] = 0
            counters.digits[lowestTwo + 1] = (counters.digits[lowestTwo + 1] ?? 0) + 1
            if (lowestTwo === 7) {
              counters.subrootCount += 1n
            }
          }
          counters.digits[0] = (counters.digits[0] ?? 0) + 1
        }
        counters.nextBundleIndex += 1n
        counters.nextSiblingIndex += 1n
        counters.nextMemoIndex += BigInt(entry.outputCount)
        counters.nextKemIndex += BigInt(entry.kemCount ?? 0)
      }
      counters.nfCount += BigInt(entry.nullifierCount)
    }
  }

  return { ok: true, openPageIxs }
}

export interface ProactiveLookaheadCandidate {
  poolId: number
  laneId: number
  pageKind: number
  pageSeq: bigint
  pda: string
  laneRentVaultPda: string
}

export function listProactiveLookaheadCandidates(params: {
  entries: Array<{
    poolId: number
    outLaneId: number
    outputCount: number
    kemCount?: number
    nullifierCount: number
  }>
  fetchedAccounts: Map<string, FetchedAccountMeta | null>
  alreadyScheduledPdas: ReadonlySet<string>
}): ProactiveLookaheadCandidate[] {
  const { entries, fetchedAccounts, alreadyScheduledPdas } = params
  const totalsByPool = new Map<
    number,
    { poolId: number; numBundles: number; numSiblings: number; numMemos: number; numKems: number; numNfs: number }
  >()
  for (const entry of entries) {
    const hasOut = entry.outputCount > 0 ? 1 : 0
    const prev = totalsByPool.get(entry.poolId)
    if (prev) {
      prev.numBundles += hasOut
      prev.numSiblings += hasOut
      prev.numMemos += entry.outputCount
      prev.numKems += entry.kemCount ?? 0
      prev.numNfs += entry.nullifierCount
    } else {
      totalsByPool.set(entry.poolId, {
        poolId: entry.poolId,
        numBundles: hasOut,
        numSiblings: hasOut,
        numMemos: entry.outputCount,
        numKems: entry.kemCount ?? 0,
        numNfs: entry.nullifierCount,
      })
    }
  }

  const out: ProactiveLookaheadCandidate[] = []
  const seen = new Set<string>(alreadyScheduledPdas)

  for (const pool of totalsByPool.values()) {
    const treePda = base58Encode(deriveTreePda(pool.poolId).address)
    const treeAcc = fetchedAccounts.get(treePda)
    if (!treeAcc || treeAcc.owner !== AUDREN_PROGRAM_ID_STR || treeAcc.bytes.length === 0) continue
    let tree: TreeState
    try {
      tree = decodeTreeState(treeAcc.bytes)
    } catch {
      continue
    }
    if (tree.poolId !== pool.poolId) continue

    const targets = planAutoOpenPages({
      poolId: pool.poolId,
      tree,
      numBundles: pool.numBundles,
      numSiblings: pool.numSiblings,
      numMemos: pool.numMemos,
      numKems: pool.numKems,
      numNfs: pool.numNfs,
      existingPages: seen,
    })
    const rentVaultPda = base58Encode(deriveRentVaultPda(pool.poolId).address)
    for (const target of targets) {
      if (seen.has(target.pda)) continue
      const existingAcc = fetchedAccounts.get(target.pda)
      if (isInitializedAudrenPage(existingAcc)) {
        seen.add(target.pda)
        continue
      }
      seen.add(target.pda)
      out.push({
        poolId: pool.poolId,
        laneId: 0,
        pageKind: target.pageKind,
        pageSeq: target.pageSeq,
        pda: target.pda,
        laneRentVaultPda: rentVaultPda,
      })
    }
  }

  return out
}
