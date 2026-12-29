import {
  SYSTEM_PROGRAM_ID,
  bytesEqual,
  deriveDefiEphemeralRandom,
  digestEqual,
  openDefiDynMemo,
  parseAssetVault,
  sealSelfBackupRandom,
  type AssetIdKb,
  type AudrenLedgerState,
  type AudrenWallet,
  type DigestKb,
  type ParsedAssetVault,
  type ixDepositMasp,
} from "@audren-xyz/sdk";

type DepositParams = Parameters<typeof ixDepositMasp>[0];

/**
 * The note a deposit creates, and the encrypted memo the wallet finds it by.
 *
 * The program credits what actually arrives in the vault. A memo sealed here carries the amount expected before
 * the user approves, so it must be certain: SOL and classic SPL tokens arrive in full. A Token-2022 mint can take
 * a transfer fee that changes with the epoch, and a memo with another amount than the credited one would hide the
 * note from this wallet for good. For those, the program writes the credited amount into the memo itself, for a
 * one-time owner key that the seed restores.
 */
export function shieldNote(
  wallet: AudrenWallet,
  p: { isToken2022: boolean; assetId: AssetIdKb; expectedCredit: bigint; memoPageId: number },
): {
  deposit: Pick<DepositParams, "ownerPk" | "rho" | "sb55" | "defiDst">;
  /** Position and credited amount of the note once the deposit is on chain, or `null`. */
  find: (ledger: Pick<AudrenLedgerState, "leaves" | "memos">) => { globalPos: number; amount: bigint } | null;
} {
  const { memoPageId } = p;
  if (!p.isToken2022) {
    const sb = sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, p.expectedCredit, p.assetId);
    return {
      deposit: { ownerPk: wallet.ownerPk, rho: sb.rho, sb55: { viewTag: sb.viewTag, backup55: sb.backup55, memoPageId } },
      find: (ledger) => {
        const globalPos = ledger.leaves.findIndex((cm) => digestEqual(cm, sb.cm));
        return globalPos >= 0 ? { globalPos, amount: p.expectedCredit } : null;
      },
    };
  }
  const once = deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey);
  return {
    deposit: {
      ownerPk: once.ephemPk,
      rho: once.dstRho,
      defiDst: { defiNonce: once.defiNonce, viewTag: once.viewTagDst, mask16: once.maskDst, memoPageId },
    },
    find: (ledger) => {
      for (const memo of ledger.memos) {
        const cm: DigestKb | undefined = ledger.leaves[memo.globalPos];
        if (!cm || !bytesEqual(memo.payload.subarray(0, 12), once.defiNonce)) continue;
        const note = openDefiDynMemo(wallet.spendSk, wallet.defiViewKey, false, memo.viewTag, memo.payload, cm);
        if (note) return { globalPos: memo.globalPos, amount: note.amount };
      }
      return null;
    },
  };
}

/**
 * The vault a deposit of this token goes to, or `null` when it does not exist yet. A vault that holds another mint
 * or counts in other decimals than the token on screen would turn the entered amount into a different one.
 */
export function vaultForDeposit(
  info: Uint8Array | null | undefined,
  asset: { mint: string; decimals: number; isNativeSol?: boolean },
): ParsedAssetVault | null {
  if (!info) return null;
  const vault = parseAssetVault(info);
  if (vault.mintKey !== (asset.isNativeSol ? SYSTEM_PROGRAM_ID : asset.mint) || vault.decimals !== asset.decimals) {
    throw new Error(
      "Nothing was shielded. The Vault on Solana does not describe this token the way your wallet shows it. Refresh your Vault, and do not deposit this token while the message stays.",
    );
  }
  return vault;
}
