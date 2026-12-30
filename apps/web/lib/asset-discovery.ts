import {
  ASSET_KIND,
  NATIVE_SOL_ASSET,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  WSOL_MINT,
  associatedTokenAddress,
  base58Encode,
  deriveAssetId,
  deriveMetaplexMetadataPda,
  getWellKnownTokens,
  isPubkeyString,
  lookupWellKnownToken,
  parseMetaplexMetadataAccount,
  parseMintAccountData,
  readAssetVaults,
  resolveTokenLabel,
  shortMintLabel,
  type AssetIdKb,
  type AssetRef,
  type ParsedAssetVault,
  type SolanaRpcClient,
  type TokenDescriptor,
} from "@audren-xyz/sdk";

type AssetCluster = "mainnet-beta" | "devnet";

export const NATIVE_SOL_ASSET_KEY = "native:SOL";

export interface DiscoveredAsset extends TokenDescriptor {
  /** Distinct UI key: `"native:SOL"` for Native SOL, or Base58 mint pubkey for SPL/Token-2022 (incl. SPL WSOL). */
  assetKey: string;
  publicBalance: bigint;
  /** Balance held specifically in the wallet's canonical Associated Token Account (used by Shield Max). */
  canonicalPublicBalance: bigint;
  /** The `attempt` of the token's vault, which is part of its asset id. Absent means 0, as for nearly every token. */
  attempt?: number;
  /** Undefined for native SOL or if the pool account listing failed. */
  registeredTokenVault?: boolean;
  /** Last successful pool listing, used only to retain a public label during an outage. */
  previousPoolListing?: boolean;
  /** True when the RPC read for this asset's public balance failed (distinguishes RPC failure from genuine 0). */
  balanceUnavailable?: boolean;
  /** Kept only to identify a draft or a receipt during an incomplete listing. */
  detailsUnavailable?: boolean;
  isNativeSol?: boolean;
  hasTransferFee?: boolean;
  transferFeeBps?: number;
  transferFeeMax?: bigint;
  transferFeeEpochUnknown?: boolean;
  unsupportedReason?: string;
}

/** Never show a different token, balance, or Card while the requested mint is missing. */
export function selectedAsset<T extends Pick<DiscoveredAsset, "assetKey">>(assets: readonly T[], key: string): T | null {
  return assets.find((asset) => asset.assetKey === key) ?? null;
}

type AssetIdentity = Pick<DiscoveredAsset, "mint" | "decimals" | "attempt" | "isNativeSol">;

/** The token as its vault and the SDK name it. The app lists native SOL under the wrapped SOL mint, which is another asset. */
export function assetRef(asset: AssetIdentity): Required<AssetRef> {
  return asset.isNativeSol ? { ...NATIVE_SOL_ASSET } : { mint: asset.mint, decimals: asset.decimals, attempt: asset.attempt ?? 0 };
}

/** The id that notes of this asset carry. It covers the decimals, so wrong ones match no note. */
export function assetIdOf(asset: AssetIdentity): AssetIdKb {
  const { mint, decimals, attempt } = assetRef(asset);
  return deriveAssetId(mint, decimals, attempt);
}

/**
 * The asset each note id stands for. A note names its token by a 62-bit id, and two mints can be made to share
 * one, so an id alone never decides what a note is worth: the pool's vault at that id holds one full mint, and
 * only the asset with that mint is returned. An asset whose vault was not confirmed is left out, and its notes
 * show as an unknown token rather than under a name that may be wrong.
 */
export function assetsByNoteId<T extends AssetIdentity & Pick<DiscoveredAsset, "registeredTokenVault" | "previousPoolListing">>(
  assets: readonly T[],
): { get(id: AssetIdKb): T | undefined } {
  const key = (id: AssetIdKb) => `${id[0]}:${id[1]}`;
  const byId = new Map<string, T | null>();
  for (const asset of assets) {
    if (asset.isNativeSol || (asset.registeredTokenVault ?? asset.previousPoolListing) !== true) continue;
    const id = key(assetIdOf(asset));
    // One id has one vault, so two mints that both claim it cannot both be right.
    byId.set(id, byId.has(id) ? null : asset);
  }
  const sol = assets.find((asset) => asset.isNativeSol);
  const solId = key(assetIdOf({ ...NATIVE_SOL_ASSET, isNativeSol: true }));
  if (sol && !byId.has(solId)) byId.set(solId, sol);
  return { get: (id) => byId.get(key(id)) ?? undefined };
}

/**
 * The vaults of a sample whose notes exist only in this browser. A check of real notes must read them from Solana
 * (`readAssetVaults`): what is stated here is true by construction for a sample and proves nothing about a payment.
 */
export function sampleAssetVaults(assets: readonly AssetRef[]): ParsedAssetVault[] {
  return assets.map(
    ({ mint, decimals, attempt = 0 }) =>
      ({
        epoch: 0,
        assetId: deriveAssetId(mint, decimals, attempt),
        assetKind: mint === SYSTEM_PROGRAM_ID ? ASSET_KIND.NATIVE_SOL : ASSET_KIND.SPL_TOKEN,
        mintKey: mint,
        decimals,
        attempt,
      }) as ParsedAssetVault,
  );
}

/** Sort order is a suggestion only until the user sets proof terms. */
export function proofAssetChoice<T extends Pick<DiscoveredAsset, "assetKey">>(
  assets: readonly T[], chosen: string | null, preset: string | null,
) {
  const key = chosen ?? preset ?? assets[0]?.assetKey ?? NATIVE_SOL_ASSET_KEY;
  return { key, asset: selectedAsset(assets, key) };
}

type MintResult = "added" | "missing" | "cancelled";

/** A wallet connection or a manual refresh can supersede a discovery.
 * Complete Add against the first accepted list that checked this mint.
 * The caller separately decides whether to switch the current form. */
export class MintAdditions {
  private pending = new Set<{ mint: string; finish: (result: MintResult) => void }>();
  private revision = 0;

  get generation() { return this.revision; }

  waitFor(mint: string): Promise<MintResult> {
    return new Promise((finish) => this.pending.add({ mint, finish }));
  }

  accept(checked: readonly string[], assets: readonly Pick<DiscoveredAsset, "assetKey" | "detailsUnavailable">[]) {
    for (const request of this.pending) {
      if (!checked.includes(request.mint)) continue;
      this.pending.delete(request);
      const asset = selectedAsset(assets, request.mint);
      request.finish(asset && !asset.detailsUnavailable ? "added" : "missing");
    }
  }

  reset() {
    this.revision++;
    for (const request of this.pending) request.finish("cancelled");
    this.pending.clear();
  }
}

export type AssetSnapshot = { cluster: AssetCluster; owner: string | null; assets: DiscoveredAsset[] };

/** The part of a token's details that decides what its issuer takes from a transfer. */
export type IssuerFee = Pick<DiscoveredAsset, "hasTransferFee" | "transferFeeBps" | "transferFeeMax" | "transferFeeEpochUnknown">;

/** A single user-selected transfer can still be priced if a bulk listing failed.
 * Return fee fields only. Nothing here refreshes the public balance. */
export async function readIssuerFee(
  rpc: Pick<SolanaRpcClient, "getAccountInfo" | "getEpochInfo">,
  asset: DiscoveredAsset,
) {
  const [mint, epoch] = await Promise.all([
    rpc.getAccountInfo(asset.mint, "confirmed").catch(() => null),
    rpc.getEpochInfo("confirmed").catch(() => null),
  ]);
  if (!mint || !epoch) throw new Error("Couldn’t verify the current issuer fee. Try again in a moment.");
  const parsed = parseMintAccountData(asset.mint, mint.owner, mint.data, epoch.epoch);
  if (!parsed.isToken2022 || !parsed.initialized || parsed.decimals !== asset.decimals || parsed.transferFeeEpochUnknown) {
    throw new Error("Couldn’t confirm this token’s transfer settings. Refresh the wallet and try again.");
  }
  const { hasTransferFee, transferFeeBps, transferFeeMax, transferFeeEpochUnknown } = parsed;
  return { hasTransferFee, transferFeeBps, transferFeeMax, transferFeeEpochUnknown };
}

/** Discovery can outlive an account change. Keep the asset list while withholding another wallet’s numbers. */
export function assetsForWallet(snapshot: AssetSnapshot, connected: string | null): DiscoveredAsset[] {
  if (snapshot.owner === connected) return snapshot.assets;
  return snapshot.assets.map((asset) => ({
    ...asset, publicBalance: 0n, canonicalPublicBalance: 0n, balanceUnavailable: Boolean(connected),
  }));
}

const partlyRead = (a: DiscoveredAsset): boolean => Boolean(a.balanceUnavailable || a.detailsUnavailable || a.transferFeeEpochUnknown);

/** Whether a token that was read completely before could be read only in part now. */
export const knowsLess = (before: readonly DiscoveredAsset[], now: readonly DiscoveredAsset[]): boolean =>
  now.some((a) => partlyRead(a) && before.some((b) => b.assetKey === a.assetKey && !partlyRead(b)));

const CONTRADICTED_MINT_REASON =
  "The Solana RPC reports other decimals or another token program for this mint than the ones it is known to have, so an amount could be wrong by a large factor. Your funds are not affected. Reload the page, or use another RPC provider if this stays.";

type AssetDiscoveryRpc = Pick<
  SolanaRpcClient,
  "getBalance" | "call" | "getAccountInfo" | "getMultipleAccountsRich" | "getEpochInfo" | "discoverPoolMints"
>;

/** Text shown for a token: the symbol, marked when it is not from the curated registry. */
export function tokenLabel(asset: { symbol: string; verified?: boolean; isNativeSol?: boolean }): string {
  return asset.isNativeSol || asset.verified ? asset.symbol : `${asset.symbol} (unverified)`;
}

/**
 * Lists every asset the wallet can show: Native SOL, the connected wallet's public token accounts, mints
 * the user added by hand, the curated registry, and EVERY mint registered in the pool.
 *
 * The set of accounts read here never depends on which shielded notes the wallet holds. Pool mints come
 * from one query for all asset vaults, and metadata is fetched for all of them, so an RPC provider
 * cannot learn a hidden holding from the lookups. Shielded notes are matched to these assets locally.
 *
 * Labels come from `resolveTokenLabel`: a registry mint shows its registry symbol; any other mint shows
 * its creator's symbol only when that symbol cannot be mistaken for a registry token.
 */
export async function discoverDynamicAssets(params: {
  rpc: AssetDiscoveryRpc;
  cluster: AssetCluster;
  walletAddress: string | null;
  extraMints?: readonly string[];
  /** Tokens this wallet has a confirmed deposit of. The pool listing can be some seconds older than that deposit. */
  deposited?: readonly Required<AssetRef>[];
  previous?: AssetSnapshot;
  programId: string;
  epoch?: number;
}): Promise<DiscoveredAsset[]> {
  const { rpc, cluster, walletAddress, extraMints = [], deposited = [], programId, epoch = 0 } = params;
  const byKey = new Map<string, DiscoveredAsset>();

  const discoveredMintBalances = new Map<string, { balance: bigint; canonicalBalance: bigint }>();
  const failedTokenPrograms = new Set<string>();
  const fetchProgramTokens = async (owner: string, tokenProgram: string) => {
    try {
      const res = (await rpc.call("getTokenAccountsByOwner", [
        owner,
        { programId: tokenProgram },
        { encoding: "base64", commitment: "confirmed" },
      ])) as { value?: Array<{ pubkey?: string; account?: { data?: [string, string] } }> };
      for (const item of res?.value ?? []) {
        const b64 = item?.account?.data?.[0];
        if (!b64) continue;
        const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
        if (raw.length < 72) continue;
        const mint = base58Encode(raw.slice(0, 32));
        const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
        const amt = dv.getBigUint64(64, true);
        const canonicalAta = associatedTokenAddress(owner, mint, tokenProgram).address;
        const isCanonical = !item.pubkey || item.pubkey === canonicalAta;
        const prev = discoveredMintBalances.get(mint);
        discoveredMintBalances.set(mint, {
          balance: (prev?.balance ?? 0n) + amt,
          canonicalBalance: (prev?.canonicalBalance ?? 0n) + (isCanonical ? amt : 0n),
        });
      }
    } catch {
      failedTokenPrograms.add(tokenProgram);
    }
  };

  let solBalance = 0n;
  let solUnavailable = false;
  const [poolMints] = await Promise.all([
    rpc.discoverPoolMints(programId, [], epoch).catch(() => null),
    walletAddress
      ? rpc.getBalance(walletAddress, "confirmed").then(
          (lamports) => {
            solBalance = lamports;
          },
          () => {
            solUnavailable = true;
          },
        )
      : Promise.resolve(),
    walletAddress ? fetchProgramTokens(walletAddress, SPL_TOKEN_PROGRAM_ID) : Promise.resolve(),
    walletAddress ? fetchProgramTokens(walletAddress, TOKEN_2022_PROGRAM_ID) : Promise.resolve(),
  ]);

  byKey.set(NATIVE_SOL_ASSET_KEY, {
    assetKey: NATIVE_SOL_ASSET_KEY,
    mint: WSOL_MINT,
    symbol: "SOL",
    name: "Native Solana",
    decimals: 9,
    tokenProgram: SPL_TOKEN_PROGRAM_ID,
    isToken2022: false,
    isNativeSol: true,
    verified: true,
    shortMint: shortMintLabel(WSOL_MINT),
    isCardSupported: true,
    publicBalance: solBalance,
    canonicalPublicBalance: solBalance,
    balanceUnavailable: solUnavailable,
  });

  const wellKnown = getWellKnownTokens(cluster);
  const mintsToInspect = new Set<string>();
  for (const m of discoveredMintBalances.keys()) mintsToInspect.add(m);
  for (const m of [...extraMints, ...deposited.map((d) => d.mint)]) {
    if (isPubkeyString(m)) mintsToInspect.add(m);
  }
  for (const wk of wellKnown) mintsToInspect.add(wk.mint);
  for (const pm of poolMints?.poolAccounts ?? []) {
    if (isPubkeyString(pm.mint)) mintsToInspect.add(pm.mint);
  }

  const mintList = Array.from(mintsToInspect);
  let mintReadFailed = false;
  // Every one of these was checked: the listing and the vault read take only vaults whose own fields give their address,
  // and the program takes a deposit only into the vault of exactly this token. No mint can have two.
  const vaults = new Map<string, Required<AssetRef>>();
  for (const v of [...(poolMints?.poolAccounts ?? []), ...deposited]) vaults.set(v.mint, { mint: v.mint, decimals: v.decimals, attempt: v.attempt });
  const confirmedMissing = new Set<string>();
  if (mintList.length > 0) {
    try {
      const [mintInfos, metaInfos, epochInfo] = await Promise.all([
        rpc.getMultipleAccountsRich(mintList, "confirmed"),
        rpc
          .getMultipleAccountsRich(mintList.map((m) => deriveMetaplexMetadataPda(m)), "confirmed")
          .catch(() => mintList.map(() => null)),
        rpc.getEpochInfo("confirmed").catch(() => null),
      ]);
      const currentEpoch = epochInfo ? BigInt(epochInfo.epoch) : undefined;
      for (let i = 0; i < mintList.length; i++) {
        const mint = mintList[i];
        const info = mintInfos[i];
        const metaInfo = metaInfos[i];
        const wk = lookupWellKnownToken(mint, cluster);
        const balRec = discoveredMintBalances.get(mint);
        const isWsolSpl = mint === WSOL_MINT;
        if (!info) {
          confirmedMissing.add(mint);
          if (wk) {
            const tokProg = wk.tokenProgram ?? SPL_TOKEN_PROGRAM_ID;
            byKey.set(mint, {
              ...wk,
              assetKey: mint,
              symbol: isWsolSpl ? "WSOL" : wk.symbol,
              name: isWsolSpl ? "Wrapped SOL (SPL)" : wk.name,
              isNativeSol: false,
              publicBalance: balRec?.balance ?? 0n,
              canonicalPublicBalance: balRec?.canonicalBalance ?? 0n,
              balanceUnavailable: Boolean(walletAddress && failedTokenPrograms.has(tokProg)),
            });
          }
          continue;
        }
        const parsed = parseMintAccountData(mint, info.owner, info.data, currentEpoch);
        const metaplex = metaInfo?.data ? parseMetaplexMetadataAccount(metaInfo.data) : null;
        const label = isWsolSpl
          ? { symbol: "WSOL", name: "Wrapped SOL (SPL)", verified: true }
          : resolveTokenLabel({
              mint,
              cluster,
              embeddedSymbol: parsed.embeddedSymbol,
              embeddedName: parsed.embeddedName,
              metaplexSymbol: metaplex?.symbol,
              metaplexName: metaplex?.name,
            });
        // Decimals and token program never change for a mint. An answer that contradicts the registry, or what this
        // wallet read before, would scale every amount typed and shown, so the known values stay and the token is blocked.
        const known = wk ?? (params.previous?.cluster === cluster ? params.previous.assets.find((a) => a.assetKey === mint) : undefined);
        const contradicts =
          (known !== undefined && (parsed.decimals !== known.decimals || info.owner !== known.tokenProgram)) ||
          (vaults.has(mint) && vaults.get(mint)!.decimals !== parsed.decimals);
        const unsupportedReason = contradicts ? CONTRADICTED_MINT_REASON : parsed.unsupportedReason;
        byKey.set(mint, {
          assetKey: mint,
          mint,
          symbol: label.symbol,
          name: label.name,
          decimals: contradicts ? (known ?? vaults.get(mint)!).decimals : parsed.decimals,
          tokenProgram: contradicts && known ? known.tokenProgram : info.owner,
          isToken2022: contradicts && known ? known.isToken2022 : parsed.isToken2022,
          isNativeSol: false,
          verified: label.verified,
          shortMint: shortMintLabel(mint),
          isCardSupported: !unsupportedReason,
          publicBalance: balRec?.balance ?? 0n,
          canonicalPublicBalance: balRec?.canonicalBalance ?? 0n,
          balanceUnavailable: Boolean(walletAddress && failedTokenPrograms.has(info.owner)),
          hasTransferFee: parsed.hasTransferFee,
          transferFeeBps: parsed.transferFeeBps,
          transferFeeMax: parsed.transferFeeMax,
          transferFeeEpochUnknown: parsed.transferFeeEpochUnknown,
          unsupportedReason,
        });
      }
    } catch {
      mintReadFailed = true;
      for (const wk of wellKnown) {
        const isWsolSpl = wk.mint === WSOL_MINT;
        if (!byKey.has(wk.mint)) {
          const balRec = discoveredMintBalances.get(wk.mint);
          byKey.set(wk.mint, {
            ...wk,
            assetKey: wk.mint,
            symbol: isWsolSpl ? "WSOL" : wk.symbol,
            name: isWsolSpl ? "Wrapped SOL (SPL)" : wk.name,
            isNativeSol: false,
            publicBalance: balRec?.balance ?? 0n,
            canonicalPublicBalance: balRec?.canonicalBalance ?? 0n,
            balanceUnavailable: failedTokenPrograms.has(wk.tokenProgram ?? SPL_TOKEN_PROGRAM_ID),
          });
        }
      }
    }
  }

  // When the listing failed, the vault of every token in the list is read by address instead. The list is made of
  // public inputs only, so this says nothing about the notes the wallet holds.
  if (!poolMints && !mintReadFailed) {
    const assets = Array.from(byKey.values()).filter((a) => !a.isNativeSol).map(({ mint, decimals }) => ({ mint, decimals }));
    const read = await readAssetVaults(rpc, { assets, programId, epoch }).catch(() => []);
    for (const { mintKey: mint, decimals, attempt } of read) vaults.set(mint, { mint, decimals, attempt });
  }

  // A failed listing can omit a token without the mint having disappeared.
  // Only use earlier public metadata locally. Never add old mints to an RPC
  // request, carry a balance forward or undo a successful negative lookup.
  const previous = params.previous;
  if (previous?.cluster === cluster && (mintReadFailed || !poolMints || failedTokenPrograms.size)) {
    for (const asset of previous.assets) {
      if (asset.isNativeSol || confirmedMissing.has(asset.mint)) continue;
      const wasListed = asset.registeredTokenVault ?? asset.previousPoolListing;
      const current = byKey.get(asset.assetKey);
      if (current) {
        // A current public account or Add can supply the mint even when the pool list fails.
        if (!poolMints) Object.assign(current, { previousPoolListing: wasListed, attempt: asset.attempt });
        continue;
      }
      if (previous.owner !== walletAddress && !wasListed && !extraMints.includes(asset.mint)) continue;
      const incomplete = mintsToInspect.has(asset.mint)
        ? mintReadFailed
        : (!poolMints && wasListed !== false) || failedTokenPrograms.has(asset.tokenProgram);
      if (!incomplete) continue;
      byKey.set(asset.assetKey, {
        ...asset,
        registeredTokenVault: undefined,
        previousPoolListing: poolMints ? undefined : wasListed,
        detailsUnavailable: true,
        balanceUnavailable: Boolean(walletAddress),
        publicBalance: 0n,
        canonicalPublicBalance: 0n,
        isCardSupported: false,
        unsupportedReason: "Retry token sync to check the current token settings.",
        transferFeeEpochUnknown: Boolean(asset.hasTransferFee),
      });
    }
  }
  for (const asset of byKey.values()) {
    if (asset.isNativeSol) continue;
    const vault = vaults.get(asset.mint);
    if (vault && vault.decimals === asset.decimals) Object.assign(asset, { registeredTokenVault: true, attempt: vault.attempt });
    // A failed listing is not evidence of a missing vault.
    else if (poolMints) asset.registeredTokenVault = false;
  }
  // Wallet-held positive balances first (Native SOL leading), then the rest alphabetically.
  return Array.from(byKey.values()).sort((a, b) => {
    const aHas = a.publicBalance > 0n ? 1 : 0;
    const bHas = b.publicBalance > 0n ? 1 : 0;
    if (aHas !== bHas) return bHas - aHas;
    if (a.isNativeSol !== b.isNativeSol) return a.isNativeSol ? -1 : 1;
    return a.symbol.localeCompare(b.symbol);
  });
}
