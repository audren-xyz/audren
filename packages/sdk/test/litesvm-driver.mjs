/**
 * Live Cross-SDK LiteSVM Driver for `crates/audren-ffi/tests/cross_sdk_litesvm.rs`.
 *
 * Reads a JSON request from stdin describing on-chain v2 `TreeState` + `GlobalRootHistory` +
 * `BundlePage` + `SiblingPage` + `MemoPage` + `KemEnvelopePage` + `NullifierPage` raw bytes
 * from a live LiteSVM instance, ingests them via TypeScript `CompactWalletStore`, proves a
 * real BLS12-381 Groth16 proof inside `@audren-xyz/sdk/prover` WASM, compiles a complete
 * Audren v2 instruction (`Deposit 0x12` / `Transact 0x14`), and writes the resulting
 * instruction JSON to stdout for Rust LiteSVM to execute on-chain against `audren.so`.
 */

import { readFileSync } from 'node:fs';
import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  CLASSIC_TOKEN_PROGRAM_ID,
  CompactWalletStore,
  MEMO_ENTRY_WIRE_LEN,
  VK_ID_DEFAULT,
  WSOL_MINT,
  base58Decode,
  buildDepositInstruction,
  buildExecViaEscrowInstruction,
  buildTransactInstruction,
  computeDepositUserPre,
  computeExecCtxHash,
  computeTransactCtxHash,
  decodeGlobalRootHistory,
  deriveAssetId,
  deriveAssociatedTokenAddressSync,
  deriveEscrowPdaSync,
  deriveKeysFromSeed,
  deriveRefundBlinding,
  deriveStealthOwner,
  deriveVaultAuthPdaSync,
  encryptNoteMemo,
  encryptSelfNoteMemo,
  exportFullViewingKey,
  frFromBeBytesStrict,
  frToBeBytes,
  prepareDynamicNoteMemo,
} from '../dist/index.js';
import {
  AudrenWasmProver,
  dummyInputWitness,
  dummyOutputWitness,
} from '../dist/prover-entry.js';

const fromHex = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const WSOL_MINT_BYTES = base58Decode(WSOL_MINT);

const req = JSON.parse(readFileSync(0, 'utf8'));

function toInputWitness(spendSk, assetId, note, path) {
  return {
    spendSk,
    tweak: frFromBeBytesStrict(note.tweak),
    assetId,
    amount: note.amount,
    blinding: frFromBeBytesStrict(note.blinding),
    isDummy: false,
    bundleKind: note.bundleKind,
    slotInBundle: note.slotInBundle,
    bundleIndex: note.bundleIndex,
    sibA: frFromBeBytesStrict(note.sibA),
    sibB: frFromBeBytesStrict(note.sibB),
    sibC: frFromBeBytesStrict(note.sibC),
    producerNf0: frFromBeBytesStrict(note.producerNf0),
    execOtherOutAmount: note.execOtherOutAmount,
    execOtherRfdAmount: note.execOtherRfdAmount,
    merklePath: path,
  };
}

if (req.action === 'deposit_sol') {
  const recip = deriveKeysFromSeed(fromHex(req.recipient_seed_hex));
  const enc = encryptNoteMemo(recip.fullAddress, BigInt(req.amount), WSOL_MINT_BYTES);
  const userPre = frToBeBytes(
    computeDepositUserPre(
      frFromBeBytesStrict(enc.stealthOwner),
      frFromBeBytesStrict(enc.blinding),
    ),
  );
  const vaultAuth = deriveVaultAuthPdaSync(req.pool_id, req.program_id).address;
  const vaultAta = deriveAssociatedTokenAddressSync(
    vaultAuth,
    WSOL_MINT,
    CLASSIC_TOKEN_PROGRAM_ID,
  ).address;
  const ix = buildDepositInstruction({
    programId: req.program_id,
    depositor: req.depositor,
    poolId: req.pool_id,
    mint: WSOL_MINT,
    sourceAccount: req.depositor,
    vaultAta,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
    amount: BigInt(req.amount),
    userPre,
    memo106: enc.memoEntry,
    kemCt: enc.kemCt,
    nativeSol: true,
    feeFromAmount: Boolean(req.fee_from_amount),
    bundleSeq: BigInt(req.bundle_seq),
    subrootSeq: BigInt(req.subroot_seq),
    memoSeq: BigInt(req.memo_seq),
    kemSeq: BigInt(req.kem_seq),
  });
  process.stdout.write(
    JSON.stringify({
      program_id: ix.programId,
      accounts: ix.accounts.map((a) => ({
        pubkey: a.pubkey,
        is_signer: a.isSigner,
        is_writable: a.isWritable,
      })),
      data_hex: toHex(ix.data),
    }),
  );
} else if (req.action === 'transact_transfer') {
  const sender = deriveKeysFromSeed(fromHex(req.sender_seed_hex));
  const recip = deriveKeysFromSeed(fromHex(req.recipient_seed_hex));
  const fvk = exportFullViewingKey(sender);

  const treeRaw = fromHex(req.tree_raw_hex);
  const roots = decodeGlobalRootHistory(fromHex(req.roots_raw_hex));
  const bundlePages = [{ pageSeq: 0n, data: fromHex(req.bundle_raw_hex) }];
  const siblingPages = req.sibling_raw_hex
    ? [{ pageSeq: 0n, data: fromHex(req.sibling_raw_hex) }]
    : [];
  const memoPages = [{ pageSeq: 0n, data: fromHex(req.memo_raw_hex) }];
  const kemPages = req.kem_raw_hex ? [{ pageSeq: 0n, data: fromHex(req.kem_raw_hex) }] : [];
  const nfPages = req.nf_raw_hex ? [{ pageSeq: 0n, data: fromHex(req.nf_raw_hex) }] : [];

  const store = new CompactWalletStore(req.pool_id, 0n);
  store.ingestBundlePages(bundlePages);
  store.ingestMemoPages({ fvk, bundlePages, siblingPages, memoPages, kemPages });
  if (nfPages.length > 0) store.ingestNullifierPages(nfPages);
  store.authenticateNotesWithFvk(fvk, treeRaw, roots);

  const note = store.unspentNotes(WSOL_MINT_BYTES)[0];
  if (!note) throw new Error('TS CompactWalletStore found no unspent note');

  const { snapshot, paths } = store.buildWitnessesFromTreeAndRoots([note], treeRaw, roots);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);
  const sendAmt = BigInt(req.send_amount);
  const changeAmt = note.amount - sendAmt;

  const out0 = encryptNoteMemo(recip.fullAddress, sendAmt, WSOL_MINT_BYTES);
  const out1 = encryptSelfNoteMemo(fvk, changeAmt, WSOL_MINT_BYTES);
  const memosBytes = new Uint8Array(2 * MEMO_ENTRY_WIRE_LEN);
  memosBytes.set(out0.memoEntry, 0);
  memosBytes.set(out1.memoEntry, MEMO_ENTRY_WIRE_LEN);

  const ctxHash = computeTransactCtxHash({
    programId: req.program_id,
    poolId: req.pool_id,
    vkId: VK_ID_DEFAULT,
    outputMask: 0b011,
    kemMask: 0b001,
    assetMode: ASSET_MODE_PRIVATE,
    unwrapWsol: false,
    recipientKey: new Uint8Array(32),
    relayerFeeKey: new Uint8Array(32),
    publicAssetId: new Uint8Array(32),
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    memosBytes,
  });

  const prover = await AudrenWasmProver.init();
  let res;
  try {
    res = prover.prove(
      {
        peaks: snapshot.peaks.map(frFromBeBytesStrict),
        txAssetId: wsolAsset,
        publicAssetId: 0n,
        publicAmountOut: 0n,
        relayerFeeAmount: 0n,
        ctxHash,
        omitNf1: true,
        inputs: [
          toInputWitness(sender.spendSk, wsolAsset, note, paths[0]),
          dummyInputWitness(sender.spendSk, wsolAsset, 0x7777n),
        ],
        outputs: [
          {
            isActive: true,
            stealthOwner: frFromBeBytesStrict(out0.stealthOwner),
            assetId: wsolAsset,
            amount: sendAmt,
            blinding: frFromBeBytesStrict(out0.blinding),
          },
          {
            isActive: true,
            stealthOwner: frFromBeBytesStrict(out1.stealthOwner),
            assetId: wsolAsset,
            amount: changeAmt,
            blinding: frFromBeBytesStrict(out1.blinding),
          },
          dummyOutputWitness(wsolAsset),
        ],
      },
      new Uint8Array(32).fill(0xab),
    );
  } finally {
    prover.dispose();
  }

  const ix = buildTransactInstruction({
    programId: req.program_id,
    payer: req.payer,
    poolId: req.pool_id,
    vkId: VK_ID_DEFAULT,
    outputMask: 0b011,
    kemMask: 0b001,
    rootRingKind: snapshot.ringKind,
    rootRingIdx: snapshot.ringIdx,
    proof192: res.proof192,
    nf0: res.nf0,
    nf1: res.nf1,
    cm0: res.cm0,
    cm1: res.cm1,
    cm2: res.cm2,
    bInner: res.bInner,
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    memos: [out0.memoEntry, out1.memoEntry],
    kemCts: [out0.kemCt],
    bundleSeq: BigInt(req.out_bundle_seq),
    siblingSeq: BigInt(req.out_sibling_seq),
    subrootSeq: BigInt(req.out_subroot_seq),
    memoSeq: BigInt(req.out_memo_seq),
    nfPageSeq: BigInt(req.out_nf_seq),
    kemSeq: BigInt(req.out_kem_seq),
  });

  process.stdout.write(
    JSON.stringify({
      program_id: ix.programId,
      accounts: ix.accounts.map((a) => ({
        pubkey: a.pubkey,
        is_signer: a.isSigner,
        is_writable: a.isWritable,
      })),
      data_hex: toHex(ix.data),
      nf0_hex: toHex(res.nf0),
      cm0_hex: toHex(res.cm0),
      cm1_hex: toHex(res.cm1),
      root_ring_kind: snapshot.ringKind,
      root_ring_idx: snapshot.ringIdx,
    }),
  );
} else if (req.action === 'transact_withdraw_sol') {
  const sender = deriveKeysFromSeed(fromHex(req.sender_seed_hex));
  const fvk = exportFullViewingKey(sender);

  const treeRaw = fromHex(req.tree_raw_hex);
  const roots = decodeGlobalRootHistory(fromHex(req.roots_raw_hex));
  const bundlePages = [{ pageSeq: 0n, data: fromHex(req.bundle_raw_hex) }];
  const siblingPages = req.sibling_raw_hex
    ? [{ pageSeq: 0n, data: fromHex(req.sibling_raw_hex) }]
    : [];
  const memoPages = [{ pageSeq: 0n, data: fromHex(req.memo_raw_hex) }];
  const kemPages = req.kem_raw_hex ? [{ pageSeq: 0n, data: fromHex(req.kem_raw_hex) }] : [];
  const nfPages = req.nf_raw_hex ? [{ pageSeq: 0n, data: fromHex(req.nf_raw_hex) }] : [];

  const store = new CompactWalletStore(req.pool_id, 0n);
  store.ingestBundlePages(bundlePages);
  store.ingestMemoPages({ fvk, bundlePages, siblingPages, memoPages, kemPages });
  if (nfPages.length > 0) store.ingestNullifierPages(nfPages);
  store.authenticateNotesWithFvk(fvk, treeRaw, roots);

  const note = store.unspentNotes(WSOL_MINT_BYTES)[0];
  if (!note) throw new Error('TS CompactWalletStore found no unspent note for withdraw');

  const { snapshot, paths } = store.buildWitnessesFromTreeAndRoots([note], treeRaw, roots);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);
  const feeAmt = BigInt(req.relayer_fee_amount);
  const pubOut = note.amount - feeAmt;

  const ctxHash = computeTransactCtxHash({
    programId: req.program_id,
    poolId: req.pool_id,
    vkId: VK_ID_DEFAULT,
    outputMask: 0,
    kemMask: 0,
    assetMode: ASSET_MODE_PUBLIC,
    unwrapWsol: true,
    recipientKey: req.recipient,
    relayerFeeKey: req.relayer_fee_recipient,
    publicAssetId: frToBeBytes(wsolAsset),
    publicAmountOut: pubOut,
    relayerFeeAmount: feeAmt,
    memosBytes: new Uint8Array(0),
  });

  const prover = await AudrenWasmProver.init();
  let res;
  try {
    res = prover.prove(
      {
        peaks: snapshot.peaks.map(frFromBeBytesStrict),
        txAssetId: wsolAsset,
        publicAssetId: wsolAsset,
        publicAmountOut: pubOut,
        relayerFeeAmount: feeAmt,
        ctxHash,
        omitNf1: true,
        inputs: [
          toInputWitness(sender.spendSk, wsolAsset, note, paths[0]),
          dummyInputWitness(sender.spendSk, wsolAsset, 0x9999n),
        ],
        outputs: [
          dummyOutputWitness(wsolAsset),
          dummyOutputWitness(wsolAsset),
          dummyOutputWitness(wsolAsset),
        ],
      },
      new Uint8Array(32).fill(0xcd),
    );
  } finally {
    prover.dispose();
  }

  const vaultAuth = deriveVaultAuthPdaSync(req.pool_id, req.program_id).address;
  const vaultAta = deriveAssociatedTokenAddressSync(
    vaultAuth,
    WSOL_MINT,
    CLASSIC_TOKEN_PROGRAM_ID,
  ).address;

  const ix = buildTransactInstruction({
    programId: req.program_id,
    payer: req.payer,
    poolId: req.pool_id,
    vkId: VK_ID_DEFAULT,
    outputMask: 0,
    kemMask: 0,
    rootRingKind: snapshot.ringKind,
    rootRingIdx: snapshot.ringIdx,
    proof192: res.proof192,
    nf0: res.nf0,
    nf1: res.nf1,
    cm0: res.cm0,
    cm1: res.cm1,
    cm2: res.cm2,
    bInner: res.bInner,
    publicAmountOut: pubOut,
    relayerFeeAmount: feeAmt,
    memos: [],
    kemCts: [],
    bundleSeq: BigInt(req.out_bundle_seq),
    siblingSeq: BigInt(req.out_sibling_seq),
    subrootSeq: BigInt(req.out_subroot_seq),
    memoSeq: BigInt(req.out_memo_seq),
    nfPageSeq: BigInt(req.out_nf_seq),
    publicOutflow: {
      mint: WSOL_MINT,
      vaultAta,
      tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
      recipient: req.recipient,
      relayerFeeRecipient: req.relayer_fee_recipient,
      unwrapWsol: true,
    },
  });

  process.stdout.write(
    JSON.stringify({
      program_id: ix.programId,
      accounts: ix.accounts.map((a) => ({
        pubkey: a.pubkey,
        is_signer: a.isSigner,
        is_writable: a.isWritable,
      })),
      data_hex: toHex(ix.data),
      public_amount_out: pubOut.toString(),
      root_ring_kind: snapshot.ringKind,
      root_ring_idx: snapshot.ringIdx,
    }),
  );
} else if (req.action === 'exec_via_escrow_swap') {
  const sender = deriveKeysFromSeed(fromHex(req.sender_seed_hex));
  const recip = deriveKeysFromSeed(fromHex(req.recipient_seed_hex));
  const fvk = exportFullViewingKey(sender);

  const treeRaw = fromHex(req.tree_raw_hex);
  const roots = decodeGlobalRootHistory(fromHex(req.roots_raw_hex));
  const bundlePages = [{ pageSeq: 0n, data: fromHex(req.bundle_raw_hex) }];
  const siblingPages = req.sibling_raw_hex
    ? [{ pageSeq: 0n, data: fromHex(req.sibling_raw_hex) }]
    : [];
  const memoPages = [{ pageSeq: 0n, data: fromHex(req.memo_raw_hex) }];
  const kemPages = req.kem_raw_hex ? [{ pageSeq: 0n, data: fromHex(req.kem_raw_hex) }] : [];
  const nfPages = req.nf_raw_hex ? [{ pageSeq: 0n, data: fromHex(req.nf_raw_hex) }] : [];

  const store = new CompactWalletStore(req.pool_id, 0n);
  store.ingestBundlePages(bundlePages);
  store.ingestMemoPages({ fvk, bundlePages, siblingPages, memoPages, kemPages });
  if (nfPages.length > 0) store.ingestNullifierPages(nfPages);
  store.authenticateNotesWithFvk(fvk, treeRaw, roots);

  const note = store.unspentNotes(WSOL_MINT_BYTES)[0];
  if (!note) throw new Error('TS CompactWalletStore found no unspent note for exec_via_escrow_swap');

  const { snapshot, paths } = store.buildWitnessesFromTreeAndRoots([note], treeRaw, roots);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);
  const outMintBytes = base58Decode(req.mint_out);
  const outAsset = deriveAssetId(outMintBytes);

  const amountIn = BigInt(req.amount_in);
  const minAmountOut = BigInt(req.min_amount_out);
  const changeAmt = note.amount - amountIn;

  const ch0 = encryptSelfNoteMemo(fvk, changeAmt, WSOL_MINT_BYTES);
  const dynOut = prepareDynamicNoteMemo(recip.fullAddress);
  const rfdBlinding = deriveRefundBlinding(dynOut.blinding);
  const escrowShard = Number(req.escrow_shard ?? 0);
  const escrowPda = deriveEscrowPdaSync(req.pool_id, escrowShard, req.program_id).address;
  const vaultAuth = deriveVaultAuthPdaSync(req.pool_id, req.program_id).address;
  const vaultInAta = deriveAssociatedTokenAddressSync(
    vaultAuth,
    WSOL_MINT,
    CLASSIC_TOKEN_PROGRAM_ID,
  ).address;
  const vaultOutAta = deriveAssociatedTokenAddressSync(
    vaultAuth,
    req.mint_out,
    CLASSIC_TOKEN_PROGRAM_ID,
  ).address;
  const escrowInSlot = deriveAssociatedTokenAddressSync(
    escrowPda,
    WSOL_MINT,
    CLASSIC_TOKEN_PROGRAM_ID,
  ).address;
  const escrowOutSlot = deriveAssociatedTokenAddressSync(
    escrowPda,
    req.mint_out,
    CLASSIC_TOKEN_PROGRAM_ID,
  ).address;
  const routerIxData = fromHex(req.router_ix_data_hex);
  const routerAccounts = req.router_accounts.map((a) => ({
    pubkey: a.pubkey,
    isSigner: Boolean(a.is_signer),
    isWritable: Boolean(a.is_writable),
  }));

  const execOptions = { refundLeftover: true };
  const ctxHash = computeExecCtxHash({
    programId: req.program_id,
    poolId: req.pool_id,
    vkId: VK_ID_DEFAULT,
    escrowShard,
    changeMask: 0b01,
    options: execOptions,
    hasOutKem: true,
    assetIn: frToBeBytes(wsolAsset),
    amountIn,
    relayerFeeAmount: 0n,
    assetOut: frToBeBytes(outAsset),
    minAmountOut,
    routerProgram: req.router_program,
    routerAccounts,
    writableCtx: {
      payer: req.payer,
      escrowInAta: escrowInSlot,
      escrowOutAta: escrowOutSlot,
      vaultInAta,
      vaultOutAta,
    },
    outStealthOwner: dynOut.stealthOwner,
    outBlinding: dynOut.blinding,
    rfdBlinding,
    dynMemoHead: dynOut.dynMemoHead,
    dynMask72: dynOut.dynMask72,
    routerIxData,
    changeMemos: ch0.memoEntry,
  });

  const prover = await AudrenWasmProver.init();
  let res;
  try {
    res = prover.prove(
      {
        peaks: snapshot.peaks.map(frFromBeBytesStrict),
        txAssetId: wsolAsset,
        publicAssetId: wsolAsset,
        publicAmountOut: amountIn,
        relayerFeeAmount: 0n,
        ctxHash,
        omitNf1: true,
        execParams: {
          outAssetId: outAsset,
          outStealthOwner: frFromBeBytesStrict(dynOut.stealthOwner),
          outBlinding: frFromBeBytesStrict(dynOut.blinding),
          rfdBlinding: frFromBeBytesStrict(rfdBlinding),
        },
        inputs: [
          toInputWitness(sender.spendSk, wsolAsset, note, paths[0]),
          dummyInputWitness(sender.spendSk, wsolAsset, 0x8888n),
        ],
        outputs: [
          {
            isActive: true,
            stealthOwner: frFromBeBytesStrict(ch0.stealthOwner),
            assetId: wsolAsset,
            amount: changeAmt,
            blinding: frFromBeBytesStrict(ch0.blinding),
          },
          dummyOutputWitness(wsolAsset),
          dummyOutputWitness(wsolAsset),
        ],
      },
      new Uint8Array(32).fill(0xef),
    );
  } finally {
    prover.dispose();
  }

  const ix = buildExecViaEscrowInstruction({
    programId: req.program_id,
    payer: req.payer,
    poolId: req.pool_id,
    vkId: VK_ID_DEFAULT,
    escrowShard,
    changeMask: 0b01,
    options: execOptions,
    rootRingKind: snapshot.ringKind,
    rootRingIdx: snapshot.ringIdx,
    proof192: res.proof192,
    nf0: res.nf0,
    nf1: res.nf1,
    cm0: res.cm0,
    cm1: res.cm1,
    execPre: res.execPre,
    outPre: res.outPre,
    rfdPre: res.rfdPre,
    amountIn,
    minAmountOut,
    relayerFeeAmount: 0n,
    outStealthOwner: dynOut.stealthOwner,
    outBlinding: dynOut.blinding,
    dynMemoHead: dynOut.dynMemoHead,
    dynMask72: dynOut.dynMask72,
    routerProgram: req.router_program,
    routerIxData,
    routerAccounts,
    hookAccounts: [],
    changeMemos: [ch0.memoEntry],
    outKemCt: dynOut.kemCt,
    mintIn: WSOL_MINT,
    vaultInAta,
    escrowInSlot,
    tokenProgIn: CLASSIC_TOKEN_PROGRAM_ID,
    mintOut: req.mint_out,
    vaultOutAta,
    escrowOutSlot,
    tokenProgOut: CLASSIC_TOKEN_PROGRAM_ID,
    bundleSeq: BigInt(req.out_bundle_seq),
    siblingSeq: BigInt(req.out_sibling_seq),
    subrootSeq: BigInt(req.out_subroot_seq),
    memoSeq: BigInt(req.out_memo_seq),
    nfPageSeq: BigInt(req.out_nf_seq),
    kemSeq: BigInt(req.out_kem_seq),
  });

  process.stdout.write(
    JSON.stringify({
      program_id: ix.programId,
      accounts: ix.accounts.map((a) => ({
        pubkey: a.pubkey,
        is_signer: a.isSigner,
        is_writable: a.isWritable,
      })),
      data_hex: toHex(ix.data),
      nf0_hex: toHex(res.nf0),
      root_ring_kind: snapshot.ringKind,
      root_ring_idx: snapshot.ringIdx,
    }),
  );
} else {
  throw new Error(`Unknown action ${req.action}`);
}
