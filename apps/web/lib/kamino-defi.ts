/**
 * Canonical Mainnet Kamino Lending (`KLend2g3c…`) & Kamino Prime USDC Yield Vault (`KvauGMsp…`)
 * instruction builders for single-transaction atomic `ExecViaEscrow` (`Tag 6`) execution.
 *
 * All addresses and Anchor discriminators match verified Solana Mainnet IDLs and confirmed
 * `ExecViaEscrow` settlements (`4CWAS6Ae…` for Kamino Lending, `58owZkFX…` for Kamino Vault).
 */

import {
  CLASSIC_TOKEN_PROGRAM_ID,
  concatBytes,
  deriveAssociatedTokenAddressSync,
  toBase64,
  u64le,
  type RouterAccountMeta,
  type RouterSwapInstruction,
} from '@/lib/audren-crypto'

export const USDC_MAINNET_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
export const JLP_MAINNET_MINT = '27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4'
export const JITOSOL_MAINNET_MINT = 'J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn'

const SYSVAR_INSTRUCTIONS = 'Sysvar1nstructions1111111111111111111111111'

// Kamino Lending Main Market — USDC Reserve ($160M+ TVL)
export const KLEND_PROGRAM_ID = 'KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD'
export const KLEND_MAIN_MARKET = '7u3HeHxYDLhnCoErrtycNokbQYbWGzLs6JSDqGAv5PfF'
export const KLEND_MAIN_MARKET_AUTH = '9DrvZvyWh1HuAoZxvYWMvkf2XCzryCpGgHqrMjyDWpmo'
export const KLEND_SCOPE_PRICES = '3t4JZcueEzTbVP6kLxXrL3VpWx45jDer4eqysweBchNH'
export const KLEND_USDC_RESERVE = 'D6q6wuQSrifJKZYpR1M8R4YawnLDtDsMmWM1NbBmgJ59'
export const KLEND_USDC_SUPPLY_VAULT = 'Bgq7trRgVMeq33yt235zM2onQ4bRDBsY5EWiTetF4qw6'
export const KLEND_CUSDC_MINT = 'B8V6WVjPxW1UGwVDfxH2d2r8SyT4cqn7dQRK6XneVa7D'

// Kamino Vaults — Prime USDC Vault (single-reserve allocation into KLEND_USDC_RESERVE)
export const KVAULT_PROGRAM_ID = 'KvauGMspG5k6rtzrqqn7WNn3oZdyKqLKwK2XWQ8FLjd'
export const KVAULT_PRIME_USDC_STATE = '8AMY55aBV8JboErk4H4hzCsiApnxKxnFtpKi9t8qMTH'
export const KVAULT_PRIME_USDC_TOKEN_VAULT = 'GnxZi2MeZ4Kp8icDGMje1SVMcT7H6q93N4nS7PRs6cj7'
export const KVAULT_PRIME_USDC_AUTH = 'EYM1yuKbwvfDCEfqUTW4a9rJrpEEFg4dqtCd4mrs5kuj'
export const KVAULT_PRIME_USDC_SHARES_MINT = 'FFC3xZPuie63y2iq7WFz8JQg9Dxa5E1kn8FDQpE3GJ31'
export const KVAULT_PRIME_USDC_CTOKEN_VAULT = 'Gg5R7HB4WbHp7dS8Su1ozPr1XwMcUCvY6NSvyixwd32J'
export const KVAULT_GLOBAL_CONFIG = 'BKyTcUe6daNG8HbgBix2ugdRHbykG2dK9hPBBqhUyoEX'
export const KVAULT_EVENT_AUTH = '24tHwQyJJ9akVXxnvkekGfAoeUJXXS7mE6kQNioNySsK'

// Verified Anchor discriminators (`sha256("global:<ix>")[0..8]`)
export const DISC_KLEND_REFRESH_RESERVE = Uint8Array.from([2, 218, 138, 235, 79, 201, 25, 102])
const DISC_KLEND_DEPOSIT_RESERVE_LIQUIDITY = Uint8Array.from([169, 201, 30, 126, 6, 205, 102, 68])
const DISC_KLEND_REDEEM_RESERVE_COLLATERAL = Uint8Array.from([234, 117, 181, 125, 185, 142, 220, 29])
const DISC_KVAULT_DEPOSIT = Uint8Array.from([242, 35, 198, 137, 82, 225, 242, 182])
const DISC_KVAULT_WITHDRAW_FROM_AVAILABLE = Uint8Array.from([19, 131, 112, 155, 170, 220, 34, 57])
const DISC_KVAULT_WITHDRAW = Uint8Array.from([183, 18, 70, 156, 148, 109, 161, 34])

export type KaminoActionId =
  | 'klend_supply'
  | 'klend_redeem'
  | 'kvault_deposit'
  | 'kvault_withdraw'

export interface KaminoQuoteResponse {
  action: KaminoActionId
  protocolName: string
  marketName: string
  inMint: string
  outMint: string
  inSymbol: string
  outSymbol: string
  amountIn: string
  expectedOut: string
  rate: number
  apyPct: number | null
  tvlUsd: number | null
  tokensAvailableUnits: string | null
  useDisinvestWithdraw: boolean
}

export interface KaminoExecPlan {
  action: KaminoActionId
  protocolLabel: string
  inMint: string
  outMint: string
  routerProg: string
  routerIxData: Uint8Array
  routerAccounts: RouterAccountMeta[]
  preInstructions: RouterSwapInstruction[]
  extraWritablePubkeys: string[]
  feeOnOutput: boolean
  routerCuLimit: number
}

function makeKlendRefreshReservePreIx(): RouterSwapInstruction {
  return {
    programId: KLEND_PROGRAM_ID,
    accounts: [
      { pubkey: KLEND_USDC_RESERVE, isSigner: false, isWritable: true },
      { pubkey: KLEND_MAIN_MARKET, isSigner: false, isWritable: false },
      { pubkey: KLEND_PROGRAM_ID, isSigner: false, isWritable: false },
      { pubkey: KLEND_PROGRAM_ID, isSigner: false, isWritable: false },
      { pubkey: KLEND_PROGRAM_ID, isSigner: false, isWritable: false },
      { pubkey: KLEND_SCOPE_PRICES, isSigner: false, isWritable: false },
    ],
    data: toBase64(DISC_KLEND_REFRESH_RESERVE),
  }
}

export function buildKaminoExecPlan(params: {
  action: KaminoActionId
  escrowPda: string
  amountIn: bigint
  useDisinvestWithdraw?: boolean
}): KaminoExecPlan {
  const { action, escrowPda, amountIn, useDisinvestWithdraw = false } = params
  const ata = (mint: string) =>
    deriveAssociatedTokenAddressSync(escrowPda, mint, CLASSIC_TOKEN_PROGRAM_ID).address

  const escrowUsdcAta = ata(USDC_MAINNET_MINT)
  const escrowCUsdcAta = ata(KLEND_CUSDC_MINT)
  const escrowSharesAta = ata(KVAULT_PRIME_USDC_SHARES_MINT)

  if (action === 'klend_supply') {
    const refreshPreIx = makeKlendRefreshReservePreIx()
    return {
      action,
      protocolLabel: 'Kamino Lending (Main Market)',
      inMint: USDC_MAINNET_MINT,
      outMint: KLEND_CUSDC_MINT,
      routerProg: KLEND_PROGRAM_ID,
      routerIxData: concatBytes(DISC_KLEND_DEPOSIT_RESERVE_LIQUIDITY, u64le(amountIn)),
      routerAccounts: [
        { pubkey: escrowPda, isSigner: true, isWritable: false },
        { pubkey: KLEND_USDC_RESERVE, isSigner: false, isWritable: true },
        { pubkey: KLEND_MAIN_MARKET, isSigner: false, isWritable: false },
        { pubkey: KLEND_MAIN_MARKET_AUTH, isSigner: false, isWritable: false },
        { pubkey: USDC_MAINNET_MINT, isSigner: false, isWritable: false },
        { pubkey: KLEND_USDC_SUPPLY_VAULT, isSigner: false, isWritable: true },
        { pubkey: KLEND_CUSDC_MINT, isSigner: false, isWritable: true },
        { pubkey: escrowUsdcAta, isSigner: false, isWritable: true },
        { pubkey: escrowCUsdcAta, isSigner: false, isWritable: true },
        { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
        { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
        { pubkey: SYSVAR_INSTRUCTIONS, isSigner: false, isWritable: false },
      ],
      preInstructions: [refreshPreIx],
      extraWritablePubkeys: [KLEND_USDC_RESERVE],
      feeOnOutput: false,
      routerCuLimit: 240_000,
    }
  }

  if (action === 'klend_redeem') {
    const refreshPreIx = makeKlendRefreshReservePreIx()
    return {
      action,
      protocolLabel: 'Kamino Lending (Main Market)',
      inMint: KLEND_CUSDC_MINT,
      outMint: USDC_MAINNET_MINT,
      routerProg: KLEND_PROGRAM_ID,
      routerIxData: concatBytes(DISC_KLEND_REDEEM_RESERVE_COLLATERAL, u64le(amountIn)),
      routerAccounts: [
        { pubkey: escrowPda, isSigner: true, isWritable: false },
        { pubkey: KLEND_MAIN_MARKET, isSigner: false, isWritable: false },
        { pubkey: KLEND_USDC_RESERVE, isSigner: false, isWritable: true },
        { pubkey: KLEND_MAIN_MARKET_AUTH, isSigner: false, isWritable: false },
        { pubkey: USDC_MAINNET_MINT, isSigner: false, isWritable: false },
        { pubkey: KLEND_CUSDC_MINT, isSigner: false, isWritable: true },
        { pubkey: KLEND_USDC_SUPPLY_VAULT, isSigner: false, isWritable: true },
        { pubkey: escrowCUsdcAta, isSigner: false, isWritable: true },
        { pubkey: escrowUsdcAta, isSigner: false, isWritable: true },
        { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
        { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
        { pubkey: SYSVAR_INSTRUCTIONS, isSigner: false, isWritable: false },
      ],
      preInstructions: [refreshPreIx],
      extraWritablePubkeys: [KLEND_USDC_RESERVE],
      feeOnOutput: true,
      routerCuLimit: 240_000,
    }
  }

  if (action === 'kvault_deposit') {
    return {
      action,
      protocolLabel: 'Kamino Vault (Prime USDC)',
      inMint: USDC_MAINNET_MINT,
      outMint: KVAULT_PRIME_USDC_SHARES_MINT,
      routerProg: KVAULT_PROGRAM_ID,
      routerIxData: concatBytes(DISC_KVAULT_DEPOSIT, u64le(amountIn)),
      routerAccounts: [
        { pubkey: escrowPda, isSigner: true, isWritable: true },
        { pubkey: KVAULT_PRIME_USDC_STATE, isSigner: false, isWritable: true },
        { pubkey: KVAULT_PRIME_USDC_TOKEN_VAULT, isSigner: false, isWritable: true },
        { pubkey: USDC_MAINNET_MINT, isSigner: false, isWritable: false },
        { pubkey: KVAULT_PRIME_USDC_AUTH, isSigner: false, isWritable: false },
        { pubkey: KVAULT_PRIME_USDC_SHARES_MINT, isSigner: false, isWritable: true },
        { pubkey: escrowUsdcAta, isSigner: false, isWritable: true },
        { pubkey: escrowSharesAta, isSigner: false, isWritable: true },
        { pubkey: KLEND_PROGRAM_ID, isSigner: false, isWritable: false },
        { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
        { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
        { pubkey: KVAULT_EVENT_AUTH, isSigner: false, isWritable: false },
        { pubkey: KVAULT_PROGRAM_ID, isSigner: false, isWritable: false },
        // Remaining accounts (reserve must be writable for internal vault refresh)
        { pubkey: KLEND_USDC_RESERVE, isSigner: false, isWritable: true },
        { pubkey: KLEND_MAIN_MARKET, isSigner: false, isWritable: false },
      ],
      preInstructions: [],
      extraWritablePubkeys: [],
      feeOnOutput: false,
      routerCuLimit: 280_000,
    }
  }

  // kvault_withdraw: use compact `withdrawFromAvailable` when idle vault liquidity covers the
  // withdrawal, or full reserve-disinvesting `withdraw` (+ zero-signer `refreshReserve`) when
  // funds have been invested into KLEND_USDC_RESERVE.
  const withdrawFromAvailableAccounts: RouterAccountMeta[] = [
    { pubkey: escrowPda, isSigner: true, isWritable: false },
    { pubkey: KVAULT_PRIME_USDC_STATE, isSigner: false, isWritable: true },
    { pubkey: KVAULT_GLOBAL_CONFIG, isSigner: false, isWritable: false },
    { pubkey: KVAULT_PRIME_USDC_TOKEN_VAULT, isSigner: false, isWritable: true },
    { pubkey: KVAULT_PRIME_USDC_AUTH, isSigner: false, isWritable: false },
    { pubkey: escrowUsdcAta, isSigner: false, isWritable: true },
    { pubkey: USDC_MAINNET_MINT, isSigner: false, isWritable: true },
    { pubkey: escrowSharesAta, isSigner: false, isWritable: true },
    { pubkey: KVAULT_PRIME_USDC_SHARES_MINT, isSigner: false, isWritable: true },
    { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: KLEND_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: KVAULT_EVENT_AUTH, isSigner: false, isWritable: false },
    { pubkey: KVAULT_PROGRAM_ID, isSigner: false, isWritable: false },
  ]

  if (useDisinvestWithdraw) {
    const refreshPreIx = makeKlendRefreshReservePreIx()
    return {
      action,
      protocolLabel: 'Kamino Vault (Prime USDC · disinvest)',
      inMint: KVAULT_PRIME_USDC_SHARES_MINT,
      outMint: USDC_MAINNET_MINT,
      routerProg: KVAULT_PROGRAM_ID,
      routerIxData: concatBytes(DISC_KVAULT_WITHDRAW, u64le(amountIn)),
      routerAccounts: [
        ...withdrawFromAvailableAccounts,
        // withdrawFromReserveAccounts
        { pubkey: KVAULT_PRIME_USDC_STATE, isSigner: false, isWritable: true },
        { pubkey: KLEND_USDC_RESERVE, isSigner: false, isWritable: true },
        { pubkey: KVAULT_PRIME_USDC_CTOKEN_VAULT, isSigner: false, isWritable: true },
        { pubkey: KLEND_MAIN_MARKET, isSigner: false, isWritable: false },
        { pubkey: KLEND_MAIN_MARKET_AUTH, isSigner: false, isWritable: false },
        { pubkey: KLEND_USDC_SUPPLY_VAULT, isSigner: false, isWritable: true },
        { pubkey: KLEND_CUSDC_MINT, isSigner: false, isWritable: true },
        { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
        { pubkey: SYSVAR_INSTRUCTIONS, isSigner: false, isWritable: false },
        // outer eventAuthority + program
        { pubkey: KVAULT_EVENT_AUTH, isSigner: false, isWritable: false },
        { pubkey: KVAULT_PROGRAM_ID, isSigner: false, isWritable: false },
        // remaining accounts
        { pubkey: KLEND_USDC_RESERVE, isSigner: false, isWritable: true },
        { pubkey: KLEND_MAIN_MARKET, isSigner: false, isWritable: false },
      ],
      preInstructions: [refreshPreIx],
      extraWritablePubkeys: [KLEND_USDC_RESERVE],
      feeOnOutput: true,
      routerCuLimit: 360_000,
    }
  }

  return {
    action,
    protocolLabel: 'Kamino Vault (Prime USDC)',
    inMint: KVAULT_PRIME_USDC_SHARES_MINT,
    outMint: USDC_MAINNET_MINT,
    routerProg: KVAULT_PROGRAM_ID,
    routerIxData: concatBytes(DISC_KVAULT_WITHDRAW_FROM_AVAILABLE, u64le(amountIn)),
    routerAccounts: [
      ...withdrawFromAvailableAccounts,
      { pubkey: KLEND_USDC_RESERVE, isSigner: false, isWritable: true },
      { pubkey: KLEND_MAIN_MARKET, isSigner: false, isWritable: false },
    ],
    preInstructions: [],
    extraWritablePubkeys: [],
    feeOnOutput: true,
    routerCuLimit: 280_000,
  }
}
