import {
  ASSET_KIND,
  ASSET_VAULT_SIZE,
  CARD_ACCOUNT_SIZE,
  CLUSTER_ID_MAINNET,
  COMPACT_MEMO_CAP,
  COMPACT_MEMO_ENTRY,
  COMPACT_MEMO_HDR,
  COMPACT_MEMO_PAGE_SIZE,
  CT_PAGE_CAP,
  CT_PAGE_HDR,
  CT_PAGE_SIZE,
  CT_REC_HDR,
  CT_REC_TOTAL,
  DEFAULT_PROGRAM_ID,
  DEFI_TICKET_CANCEL_HASH_OFF,
  DEFI_TICKET_SALT_OFF,
  DEFI_TICKET_SIZE,
  DOM_MAIL_CHAIN,
  DOM_MEMO_CHAIN,
  KEM_MODE_XWING,
  IMT_LOG_OFF,
  IMT_RING,
  IMT_ROOTS_OFF,
  IMT_SHARD_SIZE,
  ImtShardClient,
  LEAF_PAGE_CAP,
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MAGIC,
  MASP_ACT_BP_OFF,
  MASP_POOL_SIZE,
  MASP_ROOTS_OFF,
  NF_PAGE_CAP,
  NF_PAGE_HDR,
  NF_PAGE_SIZE,
  POOL_CFG_AUTH_CT_COUNT_OFF,
  POOL_CFG_AUTH_MEMO_COUNT_OFF,
  POOL_CFG_AUTH_VERSION_OFF,
  POOL_CFG_AUTH_VERSION_V1,
  POOL_CFG_CLUSTER_ID_OFF,
  POOL_CFG_CT_HEAD_OFF,
  POOL_CFG_MEMO_HEAD_OFF,
  POOL_CONFIG_SIZE,
  SPL_TOKEN_PROGRAM_ID,
  STEALTH_DIR_HDR,
  STEALTH_DIR_SIG_OFF,
  STEALTH_DIR_SIZE,
  STEALTH_XWING_MAIL_LEN,
  SYSTEM_PROGRAM_ID,
  VAULT_ATTEMPT_OFF,
  WSOL_MINT,
  XWING_CT_LEN,
  RedundantForestClient,
  assetVaultPda,
  base58Decode,
  cardAtaPda,
  cardPda,
  computeCardConfigHash,
  computeHistoryChainStep,
  ctPagePda,
  defiTicketPda,
  deriveAssetId,
  digestToBytes,
  imtShardOf,
  imtShardPda,
  leafPagePda,
  maspPoolPda,
  memoPagePda,
  nfPagePda,
  parseAssetVault,
  poolConfigPda,
  pubkeyBytes,
  stealthDirPda,
  utf8,
} from "../dist/index.js";

/**
 * Raw accounts of a small, fully consistent pool: what an honest RPC would return for these notes, spends and memos. The
 * last `unfolded` spends of every shard are still pending.
 */
export function buildMockLedgerAccounts({
  programId = DEFAULT_PROGRAM_ID,
  epoch = 0,
  leaves,
  nullifiers = [],
  memos = [],
  mails = [],
  unfolded = 0,
  clusterId = base58Decode(CLUSTER_ID_MAINNET),
}) {
  const forest = RedundantForestClient.fromLeafCommitments(leaves);
  const poolData = new Uint8Array(MASP_POOL_SIZE);
  poolData.set(utf8(MAGIC.POOL), 0);
  const pdv = new DataView(poolData.buffer);
  pdv.setUint32(8, epoch, true);
  poolData[14] = forest.sealedCount;
  pdv.setUint32(16, forest.nextSeq, true);
  poolData.set(forest.digits, 20);
  pdv.setUint32(32, nullifiers.length, true);
  for (let i = 0; i < forest.activeBasePos.length; i++) {
    pdv.setUint32(MASP_ACT_BP_OFF + i * 4, forest.activeBasePos[i], true);
  }
  for (let i = 0; i < forest.roots.length; i++) {
    poolData.set(digestToBytes(forest.roots[i]), MASP_ROOTS_OFF + i * 32);
  }

  const leafPageCount = leaves.length === 0 ? 0 : Math.ceil(leaves.length / LEAF_PAGE_CAP);
  const nfPageCount = nullifiers.length === 0 ? 0 : Math.ceil(nullifiers.length / NF_PAGE_CAP);
  const leafPages = [];
  for (let p = 0; p < leafPageCount; p++) {
    const page = new Uint8Array(LEAF_PAGE_SIZE);
    page.set(utf8(MAGIC.LEAF), 0);
    const dv = new DataView(page.buffer);
    dv.setUint32(8, epoch, true);
    dv.setUint32(12, p, true);
    const slice = leaves.slice(p * LEAF_PAGE_CAP, (p + 1) * LEAF_PAGE_CAP);
    dv.setUint16(16, slice.length, true);
    for (let i = 0; i < slice.length; i++) {
      page.set(digestToBytes(slice[i]), LEAF_PAGE_HDR + i * 32);
    }
    leafPages.push(page);
  }

  const nfPages = [];
  for (let p = 0; p < nfPageCount; p++) {
    const page = new Uint8Array(NF_PAGE_SIZE);
    page.set(utf8(MAGIC.NF_PAGE), 0);
    const dv = new DataView(page.buffer);
    dv.setUint32(8, epoch, true);
    dv.setUint32(12, p, true);
    const slice = nullifiers.slice(p * NF_PAGE_CAP, (p + 1) * NF_PAGE_CAP);
    dv.setUint16(16, slice.length, true);
    for (let i = 0; i < slice.length; i++) {
      page.set(slice[i], NF_PAGE_HDR + i * 32);
    }
    nfPages.push(page);
  }

  const activeMemoPage = Math.floor(memos.length / COMPACT_MEMO_CAP);
  const memoPages = [];
  let memoHead = new Uint8Array(32);
  const pidBytes = base58Decode(programId);
  for (let p = 0; p <= activeMemoPage; p++) {
    const slice = memos.slice(p * COMPACT_MEMO_CAP, (p + 1) * COMPACT_MEMO_CAP);
    if (p === activeMemoPage && slice.length === 0) {
      memoPages.push(null);
      continue;
    }
    const page = new Uint8Array(COMPACT_MEMO_PAGE_SIZE);
    page.set(utf8(MAGIC.CMP), 0);
    const dv = new DataView(page.buffer);
    dv.setUint32(8, epoch, true);
    dv.setUint32(12, p, true);
    dv.setUint16(16, slice.length, true);
    for (let i = 0; i < slice.length; i++) {
      const off = COMPACT_MEMO_HDR + i * COMPACT_MEMO_ENTRY;
      page[off] = 0;
      dv.setUint32(off + 1, slice[i].globalPos, true);
      page[off + 5] = slice[i].flags;
      page.set(slice[i].viewTag, off + 6);
      page.set(slice[i].payload, off + 9);
      const ord = p * COMPACT_MEMO_CAP + i;
      memoHead = computeHistoryChainStep(DOM_MEMO_CHAIN, pidBytes, epoch, ord, memoHead, page.subarray(off, off + COMPACT_MEMO_ENTRY));
    }
    memoPages.push(page);
  }

  const activeCtPage = Math.floor(mails.length / CT_PAGE_CAP);
  const ctPages = [];
  let ctHead = new Uint8Array(32);
  for (let p = 0; p <= activeCtPage; p++) {
    const slice = mails.slice(p * CT_PAGE_CAP, (p + 1) * CT_PAGE_CAP);
    if (p === activeCtPage && slice.length === 0) {
      ctPages.push(null);
      continue;
    }
    const page = new Uint8Array(CT_PAGE_SIZE);
    page.set(utf8(MAGIC.CTP), 0);
    const dv = new DataView(page.buffer);
    dv.setUint32(8, epoch, true);
    dv.setUint32(12, p, true);
    dv.setUint16(16, CT_PAGE_HDR + slice.length * CT_REC_TOTAL, true);
    dv.setUint16(18, slice.length, true);
    for (let i = 0; i < slice.length; i++) {
      const off = CT_PAGE_HDR + i * CT_REC_TOTAL;
      dv.setUint16(off, STEALTH_XWING_MAIL_LEN, true);
      page[off + 2] = 0;
      page[off + 3] = KEM_MODE_XWING;
      dv.setUint32(off + 4, slice[i].globalPos, true);
      const vt = slice[i].mail.subarray(XWING_CT_LEN, XWING_CT_LEN + 3);
      page.set(vt, off + 8);
      page[off + 11] = 0;
      page.set(slice[i].mail, off + CT_REC_HDR);
      const ord = p * CT_PAGE_CAP + i;
      ctHead = computeHistoryChainStep(DOM_MAIL_CHAIN, pidBytes, epoch, ord, ctHead, page.subarray(off, off + CT_REC_TOTAL));
    }
    ctPages.push(page);
  }

  const [cfgAddress, { data: cfgData }] = mockPoolConfig({ programId, epoch, clusterId });
  const cdv = new DataView(cfgData.buffer);
  cdv.setUint32(160, activeMemoPage, true);
  cdv.setUint32(164, activeCtPage, true);
  cfgData.set(memoHead, POOL_CFG_MEMO_HEAD_OFF);
  cfgData.set(ctHead, POOL_CFG_CT_HEAD_OFF);
  cdv.setUint32(POOL_CFG_AUTH_MEMO_COUNT_OFF, memos.length, true);
  cdv.setUint32(POOL_CFG_AUTH_CT_COUNT_OFF, mails.length, true);

  const accounts = new Map();
  accounts.set(maspPoolPda(programId, epoch).address, { data: poolData, owner: programId });
  accounts.set(cfgAddress, { data: cfgData, owner: programId });
  leafPages.forEach((d, i) => accounts.set(leafPagePda(programId, epoch, i).address, { data: d, owner: programId }));
  nfPages.forEach((d, i) => accounts.set(nfPagePda(programId, epoch, i).address, { data: d, owner: programId }));
  memoPages.forEach((d, i) => {
    if (d) accounts.set(memoPagePda(programId, epoch, i).address, { data: d, owner: programId });
  });
  ctPages.forEach((d, i) => {
    if (d) accounts.set(ctPagePda(programId, epoch, i).address, { data: d, owner: programId });
  });

  for (const s of new Set(nullifiers.map(imtShardOf))) {
    const claims = nullifiers.filter((nf) => imtShardOf(nf) === s);
    const data = mockImtShard(s, claims, { epoch, folded: Math.max(0, claims.length - unfolded) });
    accounts.set(imtShardPda(programId, epoch, s).address, { data, owner: programId });
  }

  return { poolData, cfgData, leafPages, nfPages, memoPages, ctPages, accounts, memoHead, ctHead };
}

/** `[address, account]` of the settings of a new pool, which name the cluster it was made for. */
export function mockPoolConfig({ programId = DEFAULT_PROGRAM_ID, epoch = 0, clusterId = base58Decode(CLUSTER_ID_MAINNET) } = {}) {
  const data = new Uint8Array(POOL_CONFIG_SIZE);
  data.set(utf8(MAGIC.CFG), 0);
  new DataView(data.buffer).setUint32(8, epoch, true);
  data[POOL_CFG_AUTH_VERSION_OFF] = POOL_CFG_AUTH_VERSION_V1;
  data.set(clusterId, POOL_CFG_CLUSTER_ID_OFF);
  return [poolConfigPda(programId, epoch).address, { data, owner: programId, lamports: 1n }];
}

/** The data of a mint. With a fee it is a Token-2022 mint with TransferFeeConfig, whose newer fee applies from epoch 9. */
export function mockMintData({ decimals, feeBps = 0, laterFeeBps = feeBps }) {
  const withFee = feeBps > 0 || laterFeeBps > 0;
  const data = new Uint8Array(withFee ? 278 : 82);
  const view = new DataView(data.buffer);
  data[44] = decimals;
  data[45] = 1;
  if (!withFee) return data;
  data[165] = 1;
  view.setUint16(166, 1, true);
  view.setUint16(168, 108, true);
  for (const [at, bps] of [[170 + 72, feeBps], [170 + 90, laterFeeBps]]) {
    view.setBigUint64(at, 9n, true);
    view.setBigUint64(at + 8, 10n ** 12n, true);
    view.setUint16(at + 16, bps, true);
  }
  return data;
}

/** The token account that `owner` has for `mint`. */
export function mockTokenAccount({ mint, owner, amount, tokenProgram = SPL_TOKEN_PROGRAM_ID }) {
  const data = new Uint8Array(165);
  data.set(pubkeyBytes(mint), 0);
  data.set(pubkeyBytes(owner), 32);
  new DataView(data.buffer).setBigUint64(64, amount, true);
  data[108] = 1;
  return { data, owner: tokenProgram, lamports: 2_039_280n };
}

/** The account of a shard into which `claims` were spent in this order, the first `folded` of them being in its tree. */
export function mockImtShard(shard, claims, { epoch = 0, folded = claims.length } = {}) {
  const data = new Uint8Array(IMT_SHARD_SIZE);
  const oldest = Math.max(0, folded - IMT_RING + 1);
  const tree = ImtShardClient.fromNullifiers(claims.slice(0, oldest));
  for (let f = oldest; f <= folded; f++) {
    if (f > oldest) tree.claim(claims[f - 1]);
    data.set(tree.root(), IMT_ROOTS_OFF + (f % IMT_RING) * 32);
  }
  const dv = new DataView(data.buffer);
  data.set(utf8(MAGIC.IMT), 0);
  dv.setUint32(8, epoch, true);
  data[12] = shard;
  dv.setUint32(16, folded + 1, true);
  dv.setUint32(20, claims.length, true);
  data.set(tree.root(), 32);
  claims.forEach((nf, i) => data.set(nf, IMT_LOG_OFF + (i % IMT_RING) * 32));
  return data;
}

/** The tokens the tests use, with the decimals of their mints. */
export const mockAsset = (mint, attempt = 0) => ({ mint, decimals: mint === SYSTEM_PROGRAM_ID || mint === WSOL_MINT ? 9 : 6, attempt });

/**
 * `[address, account]` of the vault behind the asset id of `mint` (`SYSTEM_PROGRAM_ID` for native SOL). `heldMint` is the
 * mint stored in it: another one than `mint` stands for a vault an RPC made up for that id.
 */
export function mockAssetVault(mint, { programId = DEFAULT_PROGRAM_ID, epoch = 0, attempt = 0, decimals = mockAsset(mint).decimals, heldMint = mint, tokenProgram = SPL_TOKEN_PROGRAM_ID } = {}) {
  const assetId = deriveAssetId(mint, decimals, attempt);
  const data = new Uint8Array(ASSET_VAULT_SIZE);
  const dv = new DataView(data.buffer);
  data.set(utf8(MAGIC.VAULT), 0);
  dv.setUint32(8, epoch, true);
  dv.setUint32(12, assetId[0], true);
  dv.setUint32(16, assetId[1], true);
  data[20] = heldMint === SYSTEM_PROGRAM_ID ? ASSET_KIND.NATIVE_SOL : tokenProgram === SPL_TOKEN_PROGRAM_ID ? ASSET_KIND.SPL_TOKEN : ASSET_KIND.TOKEN_2022;
  data[21] = decimals;
  data[VAULT_ATTEMPT_OFF] = attempt;
  data.set(pubkeyBytes(heldMint), 32);
  if (heldMint !== SYSTEM_PROGRAM_ID) data.set(pubkeyBytes(tokenProgram), 64);
  return [assetVaultPda(programId, epoch, assetId).address, { data, owner: programId, lamports: 1n }];
}

/** The same vaults parsed, as `readAssetVaults` returns them. */
export const mockAssetVaults = (...mints) => mints.map((mint) => parseAssetVault(mockAssetVault(mint)[1].data));

/** The account `InitSpendingCard` writes for `card`, whoever sends it. */
export function mockCardAccount(card, { wotsRoot = card.root, reclaimDest = card.terms.reclaimDest, nextTap = 0, lamports = 10_000_000n } = {}) {
  const { programId, assetKind, mintKey, inactivitySlots } = card.terms;
  const configHash = computeCardConfigHash({ ...card.terms, cardId: card.cardId, wotsRoot, recoveryRoot: card.recoveryRoot, reclaimDest, hint: card.hint });
  const pubkey = cardPda(programId, card.cardId, configHash).address;
  const data = new Uint8Array(CARD_ACCOUNT_SIZE);
  const dv = new DataView(data.buffer);
  data.set(utf8(MAGIC.CARD), 0);
  data.set(card.cardId, 8);
  data.set(wotsRoot, 40);
  data[72] = assetKind;
  data[73] = 9;
  dv.setUint16(76, nextTap, true);
  if (assetKind !== ASSET_KIND.NATIVE_SOL) {
    data[73] = 6;
    data.set(pubkeyBytes(mintKey), 80);
    data.set(pubkeyBytes(SPL_TOKEN_PROGRAM_ID), 112);
    data.set(pubkeyBytes(cardAtaPda(programId, pubkey).address), 224);
  }
  data.set(card.recoveryRoot, 144);
  data.set(pubkeyBytes(reclaimDest), 176);
  dv.setBigUint64(208, inactivitySlots, true);
  data.set(configHash, 256);
  data.set(card.hint, 288);
  return { pubkey, lamports, owner: programId, data };
}

/** An open swap ticket for the note with nullifier `nf`, from the vault at `srcVault` to the one at `dstVault`. */
export function mockDefiTicket({ nf, srcVault, dstVault, keys, amount = 0n, minOut = 0n, expirySlot = 0n }) {
  const data = new Uint8Array(DEFI_TICKET_SIZE);
  const dv = new DataView(data.buffer);
  data.set(utf8(MAGIC.TKT), 0);
  data[14] = 1; // refund leftover
  dv.setBigUint64(16, amount, true);
  dv.setBigUint64(24, minOut, true);
  dv.setBigUint64(32, expirySlot, true);
  data.set(nf, 56);
  data.set(pubkeyBytes(srcVault), 88);
  data.set(pubkeyBytes(dstVault), 120);
  dv.setBigUint64(394, amount, true);
  if (keys) {
    data.set(keys.defiNonce, 344);
    data.set(keys.escrowSalt, DEFI_TICKET_SALT_OFF);
    data.set(keys.cancelHash, DEFI_TICKET_CANCEL_HASH_OFF);
  }
  return { pubkey: defiTicketPda(DEFAULT_PROGRAM_ID, 0, nf).address, lamports: 4_000_000n, owner: DEFAULT_PROGRAM_ID, executable: false, data };
}

/** `[address, account]` of the directory entry the program writes for these keys, or of a revoked one. It checks no signature. */
export function mockStealthDir({ owner, ownerPk, xwingPk, signature }, { revoked = false } = {}) {
  const data = new Uint8Array(STEALTH_DIR_SIZE);
  const pda = stealthDirPda(DEFAULT_PROGRAM_ID, owner);
  data.set(utf8(MAGIC.DIR), 0);
  data.set(pubkeyBytes(owner), 8);
  data[73] = pda.bump;
  if (!revoked) {
    data.set(digestToBytes(ownerPk), 40);
    data[72] = KEM_MODE_XWING;
    data.set(signature, STEALTH_DIR_SIG_OFF);
    data.set(xwingPk, STEALTH_DIR_HDR);
  }
  return [pda.address, { data, owner: DEFAULT_PROGRAM_ID, lamports: 1n }];
}
