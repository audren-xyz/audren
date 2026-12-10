/**
 * SPL Token-2022 mint extension parsers and fee-on-transfer net amount helpers.
 *
 * Shared canonical implementation used by `@audren-xyz/sdk`, `audren-xyz/gateway`, and `apps/web`
 * so wallets and gateways never drift on Token-2022 TLV offsets or epoch-aware fee selection.
 */

import { base58Decode, base58Encode, type DerivedPda, findProgramAddressSync } from './pda.js';

const TOKEN_2022_ACCOUNT_TYPE_OFFSET = 165;
const TOKEN_2022_ACCOUNT_TYPE_MINT = 1;
const TOKEN_2022_TLV_START = 166;

const EXT_TRANSFER_FEE_CONFIG = 1;
const EXT_DEFAULT_ACCOUNT_STATE = 6;
const EXT_NON_TRANSFERABLE = 9;
const EXT_INTEREST_BEARING_CONFIG = 10;
const EXT_PERMANENT_DELEGATE = 12;
const EXT_TRANSFER_HOOK = 14;
const EXT_SCALED_UI_AMOUNT = 25;
const EXT_PAUSABLE = 26;

/** Maximum TransferFeeConfig basis points permitted for relayer self-pay fee settlement (5%). */
export const MAX_SELF_PAY_TRANSFER_FEE_BPS = 500;

export interface Token2022TransferFee {
  bps: bigint;
  maxFee: bigint;
  epoch: bigint;
}

/**
 * Parse a Token-2022 mint's `TransferFeeConfig` extension (TLV type `1`, 108 bytes)
 * and select the active fee schedule for `currentEpoch` (`newer_transfer_fee` if
 * `BigInt(currentEpoch) >= newerEpoch`, else `older_transfer_fee`).
 *
 * Returns `null` if the mint has no `TransferFeeConfig` extension or the active `bps === 0n`.
 */
const U64_MAX = 0xffff_ffff_ffff_ffffn;

export function parseToken2022TransferFeeConfig(
  mintData: Uint8Array | null | undefined,
  currentEpoch: bigint | number,
): Token2022TransferFee | null {
  let epoch: bigint;
  if (typeof currentEpoch === 'bigint') {
    if (currentEpoch < 0n || currentEpoch > U64_MAX) {
      throw new RangeError(`currentEpoch must be a u64 bigint, got ${String(currentEpoch)}`);
    }
    epoch = currentEpoch;
  } else if (typeof currentEpoch === 'number' && Number.isSafeInteger(currentEpoch) && currentEpoch >= 0) {
    epoch = BigInt(currentEpoch);
  } else {
    throw new RangeError(`currentEpoch must be a non-negative integer or u64 bigint, got ${String(currentEpoch)}`);
  }
  if (
    !(mintData instanceof Uint8Array) ||
    mintData.byteLength <= TOKEN_2022_TLV_START ||
    mintData[TOKEN_2022_ACCOUNT_TYPE_OFFSET] !== TOKEN_2022_ACCOUNT_TYPE_MINT
  ) {
    return null;
  }
  const dv = new DataView(mintData.buffer, mintData.byteOffset, mintData.byteLength);
  let pos = TOKEN_2022_TLV_START;
  while (pos + 4 <= mintData.byteLength) {
    const extType = dv.getUint16(pos, true);
    if (extType === 0) break;
    const extLen = dv.getUint16(pos + 2, true);
    const valStart = pos + 4;
    const valEnd = valStart + extLen;
    if (valEnd > mintData.byteLength) break;
    if (extType === EXT_TRANSFER_FEE_CONFIG && extLen >= 108) {
      // TransferFeeConfig layout:
      //   0..32   transfer_fee_config_authority
      //   32..64  withdraw_withheld_authority
      //   64..72  withheld_amount (u64 LE)
      //   72..90  older_transfer_fee { epoch: u64 LE, maximum_fee: u64 LE, bps: u16 LE }
      //   90..108 newer_transfer_fee { epoch: u64 LE, maximum_fee: u64 LE, bps: u16 LE }
      const olderEpoch = dv.getBigUint64(valStart + 72, true);
      const olderMaxFee = dv.getBigUint64(valStart + 80, true);
      const olderBps = BigInt(dv.getUint16(valStart + 88, true));

      const newerEpoch = dv.getBigUint64(valStart + 90, true);
      const newerMaxFee = dv.getBigUint64(valStart + 98, true);
      const newerBps = BigInt(dv.getUint16(valStart + 106, true));

      const active: Token2022TransferFee =
        epoch >= newerEpoch
          ? { epoch: newerEpoch, maxFee: newerMaxFee, bps: newerBps }
          : { epoch: olderEpoch, maxFee: olderMaxFee, bps: olderBps };
      return active.bps === 0n ? null : active;
    }
    pos = valEnd;
  }
  return null;
}

/**
 * Compute exact net received base units after SPL Token-2022 `TransferFee` ceiling deduction.
 */
export function computeToken2022NetAmount(
  grossAmount: bigint,
  fee: Token2022TransferFee | null,
): bigint {
  if (typeof grossAmount !== 'bigint') {
    throw new RangeError(`grossAmount must be a bigint, got ${typeof grossAmount}`);
  }
  if (!fee || fee.bps <= 0n || grossAmount <= 0n) return grossAmount;
  const rawFee =
    fee.bps >= 10_000n ? grossAmount : (grossAmount * fee.bps + 9_999n) / 10_000n;
  const capped = rawFee > fee.maxFee ? fee.maxFee : rawFee;
  return grossAmount > capped ? grossAmount - capped : 0n;
}

export interface Token2022SelfPaySafetyResult {
  /** `true` when safe for relayer self-pay fee settlement; `false` when unsafe/malformed. */
  safe: boolean;
  /** Human-readable reason explaining why the mint was rejected (omitted when `safe === true`). */
  reason?: string;
  /** Disallowed or malformed extension names detected on the mint. */
  extensions: string[];
}

/**
 * Inspect a Token-2022 mint for extensions unsafe for relayer self-pay fee settlement, returning
 * both a boolean verdict and a human-readable explanation of which extension failed.
 */
export function inspectToken2022SelfPaySafety(
  mintData: Uint8Array | null | undefined,
): Token2022SelfPaySafetyResult {
  if (mintData == null) return { safe: true, extensions: [] };
  if (!(mintData instanceof Uint8Array)) {
    return { safe: false, reason: 'Mint account data is malformed.', extensions: ['MalformedMint'] };
  }
  if (mintData.byteLength === 82) return { safe: true, extensions: [] };
  if (
    mintData.byteLength < TOKEN_2022_TLV_START ||
    mintData[TOKEN_2022_ACCOUNT_TYPE_OFFSET] !== TOKEN_2022_ACCOUNT_TYPE_MINT
  ) {
    return {
      safe: false,
      reason: 'Token-2022 mint header is truncated or has an invalid account type.',
      extensions: ['MalformedMint'],
    };
  }
  for (let i = 82; i < TOKEN_2022_ACCOUNT_TYPE_OFFSET; i++) {
    if (mintData[i] !== 0) {
      return {
        safe: false,
        reason: 'Token-2022 mint has non-zero reserved padding bytes.',
        extensions: ['MalformedMint'],
      };
    }
  }
  const dv = new DataView(mintData.buffer, mintData.byteOffset, mintData.byteLength);
  let pos = TOKEN_2022_TLV_START;
  while (pos < mintData.byteLength) {
    if (pos + 2 > mintData.byteLength) {
      return {
        safe: false,
        reason: 'Token-2022 TLV extension header is truncated.',
        extensions: ['MalformedTlv'],
      };
    }
    const extType = dv.getUint16(pos, true);
    // SPL Token-2022 uses a 2-byte `ExtensionType::Uninitialized` (`0x0000`) terminator
    // (including 355 -> 357 byte Multisig::LEN padding in `adjust_len_for_multisig`).
    if (extType === 0) break;
    if (pos + 4 > mintData.byteLength) {
      return {
        safe: false,
        reason: 'Token-2022 TLV extension header is truncated.',
        extensions: ['MalformedTlv'],
      };
    }
    const extLen = dv.getUint16(pos + 2, true);
    const valStart = pos + 4;
    const valEnd = valStart + extLen;
    if (valEnd > mintData.byteLength) {
      return {
        safe: false,
        reason: 'Token-2022 TLV extension payload is truncated.',
        extensions: ['MalformedTlv'],
      };
    }
    if (extType === EXT_NON_TRANSFERABLE) {
      return {
        safe: false,
        reason: 'Mint has the Token-2022 NonTransferable extension and cannot settle self-pay fees.',
        extensions: ['NonTransferable'],
      };
    }
    if (extType === EXT_INTEREST_BEARING_CONFIG) {
      return {
        safe: false,
        reason: 'Mint has the Token-2022 InterestBearingConfig extension.',
        extensions: ['InterestBearingConfig'],
      };
    }
    if (extType === EXT_PERMANENT_DELEGATE) {
      return {
        safe: false,
        reason: 'Mint has a Token-2022 PermanentDelegate authority that can claw back fee balances.',
        extensions: ['PermanentDelegate'],
      };
    }
    if (extType === EXT_SCALED_UI_AMOUNT) {
      return {
        safe: false,
        reason: 'Mint has the Token-2022 ScaledUiAmount extension.',
        extensions: ['ScaledUiAmount'],
      };
    }
    if (extType === EXT_PAUSABLE) {
      return {
        safe: false,
        reason: 'Mint has the Token-2022 Pausable extension.',
        extensions: ['Pausable'],
      };
    }
    if (extType === EXT_DEFAULT_ACCOUNT_STATE) {
      if (extLen < 1) {
        return {
          safe: false,
          reason: 'Mint has a malformed Token-2022 DefaultAccountState extension.',
          extensions: ['MalformedTlv'],
        };
      }
      if (mintData[valStart] === 2) {
        return {
          safe: false,
          reason: 'Mint sets DefaultAccountState=Frozen (new token accounts start frozen).',
          extensions: ['DefaultAccountStateFrozen'],
        };
      }
    }
    if (extType === EXT_TRANSFER_HOOK) {
      if (extLen < 64) {
        return {
          safe: false,
          reason: 'Mint has a malformed Token-2022 TransferHook extension.',
          extensions: ['TransferHook'],
        };
      }
      for (let i = 0; i < 64; i++) {
        if (mintData[valStart + i] !== 0) {
          return {
            safe: false,
            reason: 'Mint has an active Token-2022 TransferHook program or authority.',
            extensions: ['TransferHook'],
          };
        }
      }
    }
    if (extType === EXT_TRANSFER_FEE_CONFIG) {
      if (extLen < 108) {
        return {
          safe: false,
          reason: 'Mint has a malformed Token-2022 TransferFeeConfig extension.',
          extensions: ['TransferFeeConfig'],
        };
      }
      for (let i = 0; i < 32; i++) {
        if (mintData[valStart + i] !== 0) {
          return {
            safe: false,
            reason: 'Mint has a mutable Token-2022 TransferFeeConfig authority.',
            extensions: ['MutableTransferFeeConfig'],
          };
        }
      }
      const olderBps = dv.getUint16(valStart + 88, true);
      const newerBps = dv.getUint16(valStart + 106, true);
      if (olderBps > MAX_SELF_PAY_TRANSFER_FEE_BPS || newerBps > MAX_SELF_PAY_TRANSFER_FEE_BPS) {
        return {
          safe: false,
          reason: `Mint has a Token-2022 transfer fee above ${MAX_SELF_PAY_TRANSFER_FEE_BPS} bps (5%).`,
          extensions: ['HighTransferFee'],
        };
      }
    }
    pos = valEnd;
  }
  return { safe: true, extensions: [] };
}

/**
 * Return `true` if a Token-2022 mint carries extensions unsafe for relayer self-pay fee settlement:
 * - Malformed length (`!== 82` and `< 166`), non-zero padding in `[82..165]`, non-Mint account
 *   type at offset `165`, truncated TLV value, or trailing partial TLV header (`1..3` bytes)
 * - `DefaultAccountState` (6) if truncated (`< 1` byte) or `Frozen` (`state === 2`)
 * - `NonTransferable` (9), `InterestBearingConfig` (10), `PermanentDelegate` (12), `ScaledUiAmount` (25), or `Pausable` (26)
 * - `TransferHook` (14) if truncated (`< 64` bytes) or carrying any non-zero `authority` or `program_id`
 * - `TransferFeeConfig` (1) if truncated (`< 108` bytes), carrying a non-zero mutable
 *   `transfer_fee_config_authority` (`[0..32]`), or either older or newer fee > 500 bps (5%)
 */
export function inspectToken2022UnsafeSelfPay(mintData: Uint8Array | null | undefined): boolean {
  return !inspectToken2022SelfPaySafety(mintData).safe;
}

/**
 * Compute exact net input amount reaching `escrow_in_ata` when funding an `ExecViaEscrow`
 * router CPI for a classic SPL or Token-2022 `TransferFeeConfig` mint.
 */
export function computeExecRouterInputAmount(
  grossAmountIn: bigint,
  mintData: Uint8Array | null | undefined,
  currentEpoch: bigint | number,
): bigint {
  const fee = parseToken2022TransferFeeConfig(mintData, currentEpoch);
  return computeToken2022NetAmount(grossAmountIn, fee);
}

/**
 * Parse a Token-2022 mint's `TransferHook` extension (TLV type `14`, 64 bytes:
 * `[0..32] authority`, `[32..64] program_id`).
 *
 * Returns the base58 hook program ID if non-zero, or `null` when absent / unset.
 */
export function parseToken2022TransferHook(
  mintData: Uint8Array | null | undefined,
): string | null {
  if (
    !(mintData instanceof Uint8Array) ||
    mintData.byteLength <= TOKEN_2022_TLV_START ||
    mintData[TOKEN_2022_ACCOUNT_TYPE_OFFSET] !== TOKEN_2022_ACCOUNT_TYPE_MINT
  ) {
    return null;
  }
  const dv = new DataView(mintData.buffer, mintData.byteOffset, mintData.byteLength);
  let pos = TOKEN_2022_TLV_START;
  while (pos + 4 <= mintData.byteLength) {
    const extType = dv.getUint16(pos, true);
    if (extType === 0) break;
    const extLen = dv.getUint16(pos + 2, true);
    const valStart = pos + 4;
    const valEnd = valStart + extLen;
    if (valEnd > mintData.byteLength) break;
    if (extType === EXT_TRANSFER_HOOK && extLen >= 64) {
      const progBytes = mintData.subarray(valStart + 32, valStart + 64);
      let anyNonZero = false;
      for (let i = 0; i < 32; i++) {
        if (progBytes[i] !== 0) {
          anyNonZero = true;
          break;
        }
      }
      return anyNonZero ? base58Encode(progBytes) : null;
    }
    pos = valEnd;
  }
  return null;
}

const EXTRA_ACCOUNT_METAS_SEED = new TextEncoder().encode('extra-account-metas');

/**
 * Derive the canonical SPL TransferHook `ExtraAccountMetaList` PDA
 * `["extra-account-metas", mint]` under `hookProgramId`.
 */
export function deriveExtraAccountMetaListPda(
  mint: string | Uint8Array,
  hookProgramId: string | Uint8Array,
): DerivedPda {
  const mintBytes = typeof mint === 'string' ? base58Decode(mint) : mint;
  const hookBytes = typeof hookProgramId === 'string' ? base58Decode(hookProgramId) : hookProgramId;
  if (mintBytes.byteLength !== 32) {
    throw new RangeError(`mint must be 32 bytes, got ${mintBytes.byteLength}`);
  }
  if (hookBytes.byteLength !== 32) {
    throw new RangeError(`hookProgramId must be 32 bytes, got ${hookBytes.byteLength}`);
  }
  return findProgramAddressSync([EXTRA_ACCOUNT_METAS_SEED, mintBytes], hookBytes);
}
