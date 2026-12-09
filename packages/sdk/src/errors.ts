import {
  AUDREN_ERRORS,
  AUDREN_PROGRAM_ID,
  CLASSIC_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
} from './constants.js';

export interface DecodedAudrenError {
  /** Custom Audren v2 program error code (`6000..=6041`), or `null` for non-custom Solana errors. */
  code: number | null;
  /** Canonical Audren error name (e.g. `SlippageExceeded`), or `null` for generic Solana errors. */
  name: string | null;
  /** Plain-English explanation of what went wrong. */
  message: string;
  /** Actionable next step for the user or developer. */
  hint: string;
}

export interface DecodeAudrenErrorOptions {
  /** Optional Solana simulation / transaction logs used to attribute `Custom(6000..=6041)` to Audren. */
  logs?: readonly string[] | null;
  /** Expected Audren program ID (defaults to canonical `AUDREN_PROGRAM_ID`). */
  programId?: string;
  /**
   * When `true`, `Custom(6000..=6041)` codes are decoded ONLY if `logs` explicitly attribute the
   * innermost failure to `programId` (preventing false positives from Anchor DEX / Kamino CPIs
   * that also number custom errors starting at `6000`).
   */
  requireProgramAttribution?: boolean;
  /**
   * Include generic Solana runtime errors (`BlockhashExpired`, `InsufficientSol`, `InsufficientFunds`).
   * Defaults to `true`; gateways acting as fee payer should pass `false` so client-wallet tips are omitted.
   */
  includeGenericSolanaErrors?: boolean;
}

const AUDREN_ERROR_DETAILS: Record<number, { message: string; hint: string }> = {
  6000: {
    message: 'Invalid Audren v2 instruction format.',
    hint: 'Update to the latest Audren v2 wallet or SDK version and retry.',
  },
  6001: {
    message: 'Invalid Audren pool or vault address.',
    hint: 'Check that your wallet and cluster (Mainnet vs Devnet) match.',
  },
  6002: {
    message: 'Invalid account supplied to Audren.',
    hint: 'Re-sync your wallet state and try again.',
  },
  6003: {
    message: 'Invalid pool tree state account.',
    hint: 'Re-sync pool state and retry.',
  },
  6004: {
    message: 'Pool bundle page is full and needs the next page opened.',
    hint: 'Retry — the wallet or gateway will open the next page automatically.',
  },
  6005: {
    message: 'Pool bundle page rolled over during another transaction.',
    hint: 'Retry to refresh the latest page sequence.',
  },
  6006: {
    message: 'Pool subroot page mismatch.',
    hint: 'Retry to refresh the latest pool state.',
  },
  6007: {
    message: 'Invalid pool root ring reference.',
    hint: 'Re-sync your wallet and generate a fresh BLS12-381 proof.',
  },
  6008: {
    message: 'Pool root ring index is out of bounds.',
    hint: 'Re-sync your wallet and generate a fresh proof.',
  },
  6009: {
    message: 'Pool root snapshot expired before the transaction landed.',
    hint: 'Retry — your wallet will build a proof against the latest settled root.',
  },
  6010: {
    message: 'Zero-knowledge proof verification failed on Solana.',
    hint: 'Re-sync your wallet and retry with a freshly generated proof.',
  },
  6011: {
    message: 'Unsupported verifying key ID.',
    hint: 'Ensure your SDK matches the active pool verifying key version.',
  },
  6012: {
    message: 'One or more backing notes were already spent.',
    hint: 'Re-sync your wallet to refresh your current unspent balance.',
  },
  6013: {
    message: 'On-chain Poseidon2 hash check failed.',
    hint: 'Retry the transaction.',
  },
  6014: {
    message: 'Swap or DeFi output fell below your minimum slippage limit.',
    hint: 'Re-quote for current market prices or slightly raise your slippage tolerance.',
  },
  6015: {
    message: 'Protocol custody invariant check failed.',
    hint: 'Re-quote and retry; if using a custom router, verify its escrow accounts.',
  },
  6016: {
    message: 'Amount arithmetic overflow.',
    hint: 'Reduce the amount and try again.',
  },
  6017: {
    message: 'Pool vault token balance check failed.',
    hint: 'Re-sync your wallet balance and verify the selected token mint.',
  },
  6018: {
    message: 'Encrypted memo page is full.',
    hint: 'Retry — the next memo page will be opened automatically.',
  },
  6019: {
    message: 'Encrypted memo page rolled over during another transaction.',
    hint: 'Retry to pick up the newest memo page.',
  },
  6020: {
    message: 'Token account is missing or does not match the expected mint/owner.',
    hint: 'Re-quote or retry so required associated token accounts are created first.',
  },
  6021: {
    message: 'Swap route referenced a protected Audren custody account.',
    hint: 'Re-quote to pick a compatible route.',
  },
  6022: {
    message: 'DeFi router left unspent input tokens in escrow.',
    hint: 'Re-quote or enable leftover refund mode so unused input returns as a shielded note.',
  },
  6023: {
    message: 'Nullifier page is full.',
    hint: 'Retry — the next nullifier page will be opened automatically.',
  },
  6024: {
    message: 'Nullifier page rolled over during another transaction.',
    hint: 'Retry to pick up the newest nullifier page.',
  },
  6025: {
    message: 'Invalid escrow shard index.',
    hint: 'Retry with a valid shard index (0-15).',
  },
  6026: {
    message: 'Cryptographic scalar was outside the BLS12-381 field range.',
    hint: 'Re-sync your wallet and retry.',
  },
  6027: {
    message: 'This Audren pool is currently paused or hard-frozen.',
    hint: 'Under a soft pause (level 1), full whole-note exits remain enabled; under a hard freeze (level 2), all spends are halted until governance investigates.',
  },
  6028: {
    message: 'Caller is not authorized for this admin or guardian action.',
    hint: 'Verify the pool authority or active PoolGuardian signer.',
  },
  6029: {
    message: 'Requested page sequence is out of range.',
    hint: 'Re-sync pool state and retry.',
  },
  6030: {
    message: 'Target DeFi program is not allowed for escrow execution.',
    hint: 'Choose a standard Solana DEX, lending, or vault route.',
  },
  6031: {
    message: 'External DeFi router attempted to alter escrow account authority.',
    hint: 'Aborted safely on-chain; use a different route.',
  },
  6032: {
    message: 'External DeFi router left the escrow account in an invalid state.',
    hint: 'Aborted safely on-chain; re-quote or pick a different route.',
  },
  6033: {
    message: 'Pool vault outflow circuit breaker cap exceeded for this mint.',
    hint: 'Wait for the rolling slot window to replenish or withdraw a smaller amount.',
  },
  6034: {
    message: 'Pool reached its maximum height-26 bundle capacity.',
    hint: 'Switch to the next active Audren pool.',
  },
  6035: {
    message: 'Sibling record page is full.',
    hint: 'Retry — the next sibling page will be opened automatically.',
  },
  6036: {
    message: 'Sibling record page rolled over during another transaction.',
    hint: 'Retry to pick up the newest sibling page.',
  },
  6037: {
    message: 'X-Wing KEM envelope page is full.',
    hint: 'Retry — the next KEM envelope page will be opened automatically.',
  },
  6038: {
    message: 'X-Wing KEM envelope page rolled over during another transaction.',
    hint: 'Retry to pick up the newest KEM envelope page.',
  },
  6039: {
    message: 'Governance timelock delay has not elapsed yet.',
    hint: 'Wait until the queued ETA slot is reached before executing this action.',
  },
  6040: {
    message: 'Queued governance timelock action hash or kind does not match.',
    hint: 'Queue the exact action parameters first or cancel the stale pending action.',
  },
  6041: {
    message: 'X-Wing KEM capsule binding (kem_id) did not match the memo header.',
    hint: 'Re-encrypt the recipient memo with the matching X-Wing capsule and retry.',
  },
};

function extractLogsFromInput(input: unknown): readonly string[] | null {
  if (!input || typeof input !== 'object') return null;
  const obj = input as Record<string, unknown>;
  if (Array.isArray(obj.logs) && obj.logs.every((l) => typeof l === 'string')) {
    return obj.logs as string[];
  }
  for (const key of ['data', 'details'] as const) {
    const nested = obj[key];
    if (nested && typeof nested === 'object') {
      const rec = nested as Record<string, unknown>;
      if (Array.isArray(rec.logs) && rec.logs.every((l) => typeof l === 'string')) {
        return rec.logs as string[];
      }
    }
  }
  return null;
}

function findInnermostFailingProgram(logs: readonly string[]): string | null {
  for (const line of logs) {
    const m = line.match(/^Program ([1-9A-HJ-NP-Za-km-z]{32,44}) failed:/);
    if (m?.[1]) return m[1];
  }
  return null;
}

function stringifyErrorCandidate(input: unknown): string {
  if (typeof input === 'string') return input;
  if (input instanceof Error) return input.message;
  if (input && typeof input === 'object') {
    const obj = input as Record<string, unknown>;
    const parts: string[] = [];
    if (typeof obj.message === 'string' && obj.message.trim().length > 0) {
      parts.push(obj.message.trim());
    }
    try {
      parts.push(JSON.stringify(input));
    } catch {
      // ignore circular structures
    }
    return parts.join(' ');
  }
  return String(input ?? '');
}

function extractSolanaInstructionCustomCode(input: unknown, depth = 0): number | null {
  if (depth > 5 || !input || typeof input !== 'object') return null;
  if (Array.isArray(input)) {
    for (const item of input) {
      const found = extractSolanaInstructionCustomCode(item, depth + 1);
      if (found !== null) return found;
    }
    return null;
  }
  const obj = input as Record<string, unknown>;
  if (typeof obj.Custom === 'number' && Number.isInteger(obj.Custom)) {
    return obj.Custom;
  }
  for (const key of ['InstructionError', 'err', 'data', 'details'] as const) {
    if (key in obj) {
      const found = extractSolanaInstructionCustomCode(obj[key], depth + 1);
      if (found !== null) return found;
    }
  }
  return null;
}

export function decodeAudrenProgramError(
  input: unknown,
  options?: DecodeAudrenErrorOptions,
): DecodedAudrenError | null {
  const expectedProgramId = options?.programId?.trim() || AUDREN_PROGRAM_ID;
  const includeGeneric = options?.includeGenericSolanaErrors ?? true;
  const logs = options?.logs ?? extractLogsFromInput(input);
  const failingProgram = logs ? findInnermostFailingProgram(logs) : null;

  const canDecodeAudrenCustom =
    failingProgram !== null
      ? failingProgram === expectedProgramId
      : !options?.requireProgramAttribution;

  const fromObj = extractSolanaInstructionCustomCode(input);
  if (fromObj !== null && canDecodeAudrenCustom && fromObj in AUDREN_ERROR_DETAILS) {
    const detail = AUDREN_ERROR_DETAILS[fromObj]!;
    return {
      code: fromObj,
      name: AUDREN_ERRORS[fromObj] ?? null,
      message: detail.message,
      hint: detail.hint,
    };
  }

  const text = stringifyErrorCandidate(input);
  const logText = logs ? logs.join('\n') : '';
  const combined = logText ? `${text}\n${logText}` : text;
  if (!combined) return null;

  const isInsufficientSolHint =
    /attempt to debit an account but found no record of a prior credit|insufficient lamports|insufficient funds for rent|insufficientfundsforfee|insufficientfundsforrent/i.test(
      combined,
    );
  const canDecodeSplTokenInsufficientFunds =
    includeGeneric &&
    !isInsufficientSolHint &&
    (failingProgram !== null
      ? failingProgram === CLASSIC_TOKEN_PROGRAM_ID || failingProgram === TOKEN_2022_PROGRAM_ID
      : !options?.requireProgramAttribution &&
        /token|spl|insufficient/i.test(combined) &&
        !combined.includes(SYSTEM_PROGRAM_ID));

  const hexMatch = combined.match(/custom program error:\s*0x([0-9a-fA-F]+)/i);
  if (hexMatch?.[1]) {
    const code = Number.parseInt(hexMatch[1], 16);
    if (canDecodeAudrenCustom && code in AUDREN_ERROR_DETAILS) {
      const detail = AUDREN_ERROR_DETAILS[code]!;
      return {
        code,
        name: AUDREN_ERRORS[code] ?? null,
        message: detail.message,
        hint: detail.hint,
      };
    }
    if (code === 1 && canDecodeSplTokenInsufficientFunds) {
      return {
        code: null,
        name: 'InsufficientFunds',
        message: 'Insufficient token balance for this transaction.',
        hint: 'Lower the amount or top up your wallet balance and try again.',
      };
    }
  }

  const decMatch = combined.match(/(?:"Custom"\s*:\s*|\bCustom\(\s*)(\d+)\s*[})]/);
  if (decMatch?.[1]) {
    const code = Number.parseInt(decMatch[1], 10);
    if (canDecodeAudrenCustom && code in AUDREN_ERROR_DETAILS) {
      const detail = AUDREN_ERROR_DETAILS[code]!;
      return {
        code,
        name: AUDREN_ERRORS[code] ?? null,
        message: detail.message,
        hint: detail.hint,
      };
    }
    if (code === 1 && canDecodeSplTokenInsufficientFunds) {
      return {
        code: null,
        name: 'InsufficientFunds',
        message: 'Insufficient token balance for this transaction.',
        hint: 'Lower the amount or top up your wallet balance and try again.',
      };
    }
  }

  const AMBIGUOUS_NAMES = new Set([
    'InvalidInstruction',
    'InvalidPda',
    'InvalidAccount',
    'Overflow',
    'Unauthorized',
    'SlippageExceeded',
    'InvalidTokenAccount',
    'InvalidTargetProgram',
  ]);
  if (canDecodeAudrenCustom) {
    for (const [codeStr, name] of Object.entries(AUDREN_ERRORS)) {
      const qualified = combined.includes(`AudrenError::${name}`);
      const unambiguousWord =
        !AMBIGUOUS_NAMES.has(name) && new RegExp(`\\b${name}\\b`).test(combined);
      if (qualified || unambiguousWord) {
        const code = Number(codeStr);
        const detail = AUDREN_ERROR_DETAILS[code]!;
        return {
          code,
          name,
          message: detail.message,
          hint: detail.hint,
        };
      }
    }
  }

  if (!includeGeneric) {
    return null;
  }

  if (/blockhash not found|blockhashnotfound|block height exceeded/i.test(combined)) {
    return {
      code: null,
      name: 'BlockhashExpired',
      message: 'Transaction approval expired before reaching Solana.',
      hint: 'Click Retry to sign with a fresh blockhash (approve within ~60 seconds).',
    };
  }
  if (isInsufficientSolHint) {
    return {
      code: null,
      name: 'InsufficientSol',
      message: 'Not enough SOL in your wallet to cover this amount plus Solana network & rent fees.',
      hint: 'Leave at least ~0.005 SOL for fees (or switch to Gateway mode so fees come out of your shielded note).',
    };
  }

  return null;
}
