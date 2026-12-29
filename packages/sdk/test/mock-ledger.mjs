import {
  ASSET_KIND,
  ASSET_VAULT_SIZE,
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
  DOM_MAIL_CHAIN,
  DOM_MEMO_CHAIN,
  KEM_MODE_XWING,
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
  POOL_CFG_CT_HEAD_OFF,
  POOL_CFG_MEMO_HEAD_OFF,
  POOL_CONFIG_SIZE,
  SPL_TOKEN_PROGRAM_ID,
  STEALTH_XWING_MAIL_LEN,
  SYSTEM_PROGRAM_ID,
  XWING_CT_LEN,
  ImtClient,
  RedundantForestClient,
  assetVaultPda,
  base58Decode,
  computeHistoryChainStep,
  ctPagePda,
  deriveAssetId,
  digestToBytes,
  imtShardPda,
  leafPagePda,
  maspPoolPda,
  memoPagePda,
  nfPagePda,
  parseAssetVault,
  poolConfigPda,
  pubkeyBytes,
  utf8,
} from "../dist/index.js";

/** Raw accounts of a small, fully consistent pool: what an honest RPC would return for these notes, spends and memos. */
export function buildMockLedgerAccounts({
  programId = DEFAULT_PROGRAM_ID,
  epoch = 0,
  leaves,
  nullifiers = [],
  memos = [],
  mails = [],
  authVersion = POOL_CFG_AUTH_VERSION_V1,
  authMemoCount = memos.length,
  authCtCount = mails.length,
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
  const imt = new ImtClient();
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
      imt.insert(slice[i]);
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
      if (authVersion === POOL_CFG_AUTH_VERSION_V1 && ord < authMemoCount) {
        memoHead = computeHistoryChainStep(
          DOM_MEMO_CHAIN,
          pidBytes,
          epoch,
          ord,
          memoHead,
          page.subarray(off, off + COMPACT_MEMO_ENTRY),
        );
      }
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
      if (authVersion === POOL_CFG_AUTH_VERSION_V1 && ord < authCtCount) {
        ctHead = computeHistoryChainStep(
          DOM_MAIL_CHAIN,
          pidBytes,
          epoch,
          ord,
          ctHead,
          page.subarray(off, off + CT_REC_TOTAL),
        );
      }
    }
    ctPages.push(page);
  }

  const cfgData = new Uint8Array(POOL_CONFIG_SIZE);
  cfgData.set(utf8(MAGIC.CFG), 0);
  const cdv = new DataView(cfgData.buffer);
  cdv.setUint32(8, epoch, true);
  cdv.setUint32(160, activeMemoPage, true);
  cdv.setUint32(164, activeCtPage, true);
  if (authVersion === POOL_CFG_AUTH_VERSION_V1) {
    cfgData.set(memoHead, POOL_CFG_MEMO_HEAD_OFF);
    cfgData.set(ctHead, POOL_CFG_CT_HEAD_OFF);
    cdv.setUint32(POOL_CFG_AUTH_MEMO_COUNT_OFF, authMemoCount, true);
    cdv.setUint32(POOL_CFG_AUTH_CT_COUNT_OFF, authCtCount, true);
    cfgData[POOL_CFG_AUTH_VERSION_OFF] = POOL_CFG_AUTH_VERSION_V1;
  }

  const accounts = new Map();
  accounts.set(maspPoolPda(programId, epoch).address, { data: poolData, owner: programId });
  accounts.set(poolConfigPda(programId, epoch).address, { data: cfgData, owner: programId });
  leafPages.forEach((d, i) => accounts.set(leafPagePda(programId, epoch, i).address, { data: d, owner: programId }));
  nfPages.forEach((d, i) => accounts.set(nfPagePda(programId, epoch, i).address, { data: d, owner: programId }));
  memoPages.forEach((d, i) => {
    if (d) accounts.set(memoPagePda(programId, epoch, i).address, { data: d, owner: programId });
  });
  ctPages.forEach((d, i) => {
    if (d) accounts.set(ctPagePda(programId, epoch, i).address, { data: d, owner: programId });
  });

  const touchedShards = Array.from(new Set(nullifiers.map((nf) => nf[0])));
  for (const s of touchedShards) {
    const sh = new Uint8Array(1056);
    sh.set(utf8(MAGIC.IMT), 0);
    const sdv = new DataView(sh.buffer);
    sdv.setUint32(8, epoch, true);
    sh[12] = s;
    sdv.setUint32(16, imt.shards[s].nextIdx(), true);
    sh.set(imt.shards[s].root(), 32);
    accounts.set(imtShardPda(programId, epoch, s).address, { data: sh, owner: programId });
  }

  return { poolData, cfgData, leafPages, nfPages, memoPages, ctPages, accounts, memoHead, ctHead };
}

/**
 * `[address, account]` of the vault behind the asset id of `mint` (`SYSTEM_PROGRAM_ID` for native SOL). `heldMint` is the
 * mint stored in it: another one than `mint` stands for a token made to share the id.
 */
export function mockAssetVault(mint, { programId = DEFAULT_PROGRAM_ID, epoch = 0, decimals = mint === SYSTEM_PROGRAM_ID ? 9 : 6, heldMint = mint } = {}) {
  const assetId = deriveAssetId(mint);
  const data = new Uint8Array(ASSET_VAULT_SIZE);
  const dv = new DataView(data.buffer);
  data.set(utf8(MAGIC.VAULT), 0);
  dv.setUint32(8, epoch, true);
  dv.setUint32(12, assetId[0], true);
  dv.setUint32(16, assetId[1], true);
  data[20] = heldMint === SYSTEM_PROGRAM_ID ? ASSET_KIND.NATIVE_SOL : ASSET_KIND.SPL_TOKEN;
  data[21] = decimals;
  data.set(pubkeyBytes(heldMint), 32);
  if (heldMint !== SYSTEM_PROGRAM_ID) data.set(pubkeyBytes(SPL_TOKEN_PROGRAM_ID), 64);
  return [assetVaultPda(programId, epoch, assetId).address, { data, owner: programId, lamports: 1n }];
}

/** The same vaults parsed, as `readAssetVaults` returns them. */
export const mockAssetVaults = (...mints) => mints.map((mint) => parseAssetVault(mockAssetVault(mint)[1].data));
