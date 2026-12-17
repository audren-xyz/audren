/**
 * Complete Wire Instruction Data & Typed Solana Instruction Builders for ALL 22 Audren Instructions (`0x01..=0x16`)
 * plus Context Hash & LMS Message Helpers — bit-for-bit aligned with `program/src/`.
 */

import {
  COMPACT_DEP_MEMO_LEN,
  COMPACT_TX_MEMO_LEN,
  DEFAULT_PROGRAM_ID,
  DEP_FLAGS,
  DOM,
  ESCROW_FLAGS,
  ESCROW_FLAGS2,
  EXIT_FLAGS,
  IMT_WITNESS_LEN,
  IX_TAG,
  LMS_TOTAL_SIG_LEN,
  PUB_INPUT_LEN,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TX_FLAGS,
  VERIFY_FLAGS,
  XWING_CT_LEN,
  XWING_PK_LEN,
} from "./constants.js";
import {
  cardPda,
  concatBytes,
  escrowPda,
  kemKeyRegistryPda,
  kemPagePda,
  ledgerPagePda,
  poolPda,
  pubkeyBytes,
  sha256Slices,
  solSinkPda,
  ticketPda,
  unwrapPda,
  utf8,
  vaultAuthPda,
  vaultGuardPda,
} from "./pda.js";
import type { AccountMeta, SolanaInstruction } from "./solana-tx.js";

function u16le(v: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, v, true);
  return b;
}

function u32le(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, true);
  return b;
}

function u64le(v: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, true);
  return b;
}

// =============================================================================
// Context Hash & LMS Signing Message Builders
// =============================================================================

export function computeTxCtxHash(
  nOut: number,
  nKem: number,
  memos: Uint8Array,
  feeAta?: string | Uint8Array,
  kemCts: Uint8Array = new Uint8Array(0),
): Uint8Array {
  const feeB = feeAta ? pubkeyBytes(feeAta) : new Uint8Array(32);
  return sha256Slices(utf8(DOM.CTX_TX), new Uint8Array([nOut, nKem]), memos, feeB, kemCts);
}

export function computeExitCtxHash(
  dst: string | Uint8Array,
  unwrapSol: boolean,
  feeAta?: string | Uint8Array,
): Uint8Array {
  const dom = utf8(unwrapSol ? DOM.CTX_EXIT_SOL : DOM.CTX_EXIT);
  return feeAta
    ? sha256Slices(dom, pubkeyBytes(dst), pubkeyBytes(feeAta))
    : sha256Slices(dom, pubkeyBytes(dst));
}

export function computeEscrowCtxHash(
  flags: number,
  header183: Uint8Array,
  feeAta?: string | Uint8Array,
  kemCt: Uint8Array = new Uint8Array(0),
  pubDst?: string | Uint8Array,
  zeroOutRouterProg?: string | Uint8Array,
  zeroOutRouterIx?: Uint8Array,
  zeroOutRouterAccounts?: AccountMeta[],
): Uint8Array {
  if (header183.length !== 183) throw new RangeError(`Expected 183-byte escrow header, got ${header183.length}`);
  const isPub = (flags & ESCROW_FLAGS.IS_PUBLIC_OUT) !== 0;
  const zeroOut = (flags & ESCROW_FLAGS.ZERO_OUTPUT) !== 0;
  const feeB = feeAta ? pubkeyBytes(feeAta) : new Uint8Array(32);
  const pubDstB = isPub && pubDst ? pubkeyBytes(pubDst) : new Uint8Array(32);
  let zeroOutH: Uint8Array = new Uint8Array(32);
  if (zeroOut && zeroOutRouterProg && zeroOutRouterIx) {
    let accH: Uint8Array = new Uint8Array(32);
    for (const a of zeroOutRouterAccounts ?? []) {
      accH = sha256Slices(accH, pubkeyBytes(a.pubkey), new Uint8Array([a.isWritable ? 1 : 0]));
    }
    zeroOutH = sha256Slices(pubkeyBytes(zeroOutRouterProg), accH, zeroOutRouterIx);
  }
  return sha256Slices(utf8(DOM.CTX_ESCROW), new Uint8Array([flags]), header183, feeB, kemCt, pubDstB, zeroOutH);
}

export function buildCardPayMessage(
  cardPdaAddr: string | Uint8Array,
  cardAta: string | Uint8Array,
  dstAta: string | Uint8Array,
  amount: bigint,
): Uint8Array {
  return concatBytes(
    utf8(DOM.CARD_PAY),
    pubkeyBytes(cardPdaAddr),
    pubkeyBytes(cardAta),
    pubkeyBytes(dstAta),
    u64le(amount),
  );
}

export function buildCardSwapMessage(
  cardPdaAddr: string | Uint8Array,
  inAta: string | Uint8Array,
  outAta: string | Uint8Array,
  routerProg: string | Uint8Array,
  amtIn: bigint,
  minOut: bigint,
  routerIxData: Uint8Array,
): Uint8Array {
  return concatBytes(
    utf8(DOM.CARD_SWAP),
    pubkeyBytes(cardPdaAddr),
    pubkeyBytes(inAta),
    pubkeyBytes(outAta),
    pubkeyBytes(routerProg),
    u64le(amtIn),
    u64le(minOut),
    sha256Slices(routerIxData),
  );
}

export function buildCardSweepMessage(
  cardPdaAddr: string | Uint8Array,
  cardAta: string | Uint8Array,
  sweepBody71: Uint8Array,
  rentDst: string | Uint8Array,
): Uint8Array {
  if (sweepBody71.length !== 71) throw new RangeError(`Expected 71-byte sweep body, got ${sweepBody71.length}`);
  return concatBytes(
    utf8(DOM.CARD_SWEEP),
    pubkeyBytes(cardPdaAddr),
    pubkeyBytes(cardAta),
    sweepBody71,
    pubkeyBytes(rentDst),
  );
}

/** Domain-bound chunk hash for `0x06 InitCommittedBuf` / `0x07 WriteCommittedChunk` (`SHA256(idx || offset_le || chunk)`). */
export function computeCommittedChunkHash(chunkIdx: number, offset: number, chunk: Uint8Array): Uint8Array {
  return sha256Slices(new Uint8Array([chunkIdx & 0xff]), u32le(offset), chunk);
}

// =============================================================================
// Raw Instruction Data Builders for ALL 22 Instructions (`0x01..=0x16`)
// =============================================================================

/** `0x01 InitPool` */
export function buildInitPoolData(): Uint8Array {
  return new Uint8Array([IX_TAG.InitPool]);
}

/** `0x02 Deposit` */
export function buildDepositData(params: {
  flags: number;
  stealth: Uint8Array;
  blind4: Uint8Array;
  amount: bigint;
  memo21: Uint8Array;
  dynMask?: bigint;
  kemCt?: Uint8Array;
}): Uint8Array {
  if (params.stealth.length !== 32 || params.blind4.length !== 16 || params.memo21.length !== COMPACT_DEP_MEMO_LEN) {
    throw new RangeError("Invalid deposit field lengths");
  }
  const hasDyn = (params.flags & DEP_FLAGS.DYNAMIC_MEMO) !== 0;
  const hasKem = (params.flags & DEP_FLAGS.HAS_KEM) !== 0;
  if (hasDyn !== (params.dynMask !== undefined)) {
    throw new RangeError("DEP_FLAGS.DYNAMIC_MEMO must match dynMask presence");
  }
  if (hasKem !== (params.kemCt !== undefined)) {
    throw new RangeError("DEP_FLAGS.HAS_KEM must match kemCt presence");
  }
  const parts: Uint8Array[] = [
    new Uint8Array([IX_TAG.Deposit, params.flags]),
    params.stealth,
    params.blind4,
    u64le(params.amount),
    params.memo21,
  ];
  if (params.dynMask !== undefined) parts.push(u64le(params.dynMask));
  if (params.kemCt) {
    if (params.kemCt.length !== XWING_CT_LEN) throw new RangeError("Invalid X-Wing CT length");
    parts.push(params.kemCt);
  }
  return concatBytes(...parts);
}

/** `0x03 OpenPage` */
export function buildOpenPageData(pageKind: 0 | 1, targetSeq: number): Uint8Array {
  return concatBytes(new Uint8Array([IX_TAG.OpenPage, pageKind]), u32le(targetSeq));
}

/** `0x04 InitOrResetBuf` */
export function buildInitOrResetBufData(totalLen: number, sessionId: number, chunk0: Uint8Array): Uint8Array {
  return concatBytes(
    new Uint8Array([IX_TAG.InitOrResetBuf]),
    u32le(totalLen),
    u32le(sessionId),
    new Uint8Array([0]),
    chunk0,
  );
}

/** `0x05 WriteChunk` */
export function buildWriteChunkData(sessionId: number, chunkIdx: number, offset: number, chunk: Uint8Array): Uint8Array {
  return concatBytes(
    new Uint8Array([IX_TAG.WriteChunk]),
    u32le(sessionId),
    new Uint8Array([chunkIdx]),
    u32le(offset),
    chunk,
  );
}

/** `0x06 InitCommittedBuf` */
export function buildInitCommittedBufData(totalLen: number, chunkHashes: Uint8Array[], chunk0: Uint8Array): Uint8Array {
  if (chunkHashes.length === 0 || chunkHashes.length > 12) {
    throw new RangeError(`chunkHashes count must be 1..=12, got ${chunkHashes.length}`);
  }
  for (const h of chunkHashes) {
    if (h.length !== 32) throw new RangeError("Each chunk hash must be 32 bytes");
  }
  return concatBytes(
    new Uint8Array([IX_TAG.InitCommittedBuf]),
    u32le(totalLen),
    new Uint8Array([chunkHashes.length]),
    ...chunkHashes,
    chunk0,
  );
}

/** `0x07 WriteCommittedChunk` */
export function buildWriteCommittedChunkData(chunkIdx: number, offset: number, chunk: Uint8Array): Uint8Array {
  return concatBytes(
    new Uint8Array([IX_TAG.WriteCommittedChunk, chunkIdx]),
    u32le(offset),
    chunk,
  );
}

/** `0x08 VerifyAndMintTicket` */
export function buildVerifyAndMintTicketData(params: {
  mode: number;
  keepBufferOpen?: boolean;
  auxLen?: number;
  ticketNonce: bigint;
  ticketBump: number;
  authExec?: string | Uint8Array;
  pubInputs: Uint8Array;
  tailOffset?: number;
  tailBytes?: Uint8Array;
}): Uint8Array {
  if (params.pubInputs.length !== PUB_INPUT_LEN) {
    throw new RangeError(`Expected ${PUB_INPUT_LEN}-byte pubInputs, got ${params.pubInputs.length}`);
  }
  if (params.mode !== 2 && params.mode !== 3 && params.mode !== 4) {
    throw new RangeError(
      `Unsupported on-chain SmallWood mode ${params.mode}: on-chain verifier accepts modes 2 (SW128_DB), 3 (SW160_DB), or 4 (SW128_N16_DB)`,
    );
  }
  const hasAux = params.auxLen !== undefined && params.auxLen > 0;
  let modeFlags = params.mode & 0x0f;
  if (params.keepBufferOpen) modeFlags |= VERIFY_FLAGS.KEEP_BUFFER_OPEN;
  if (hasAux) modeFlags |= VERIFY_FLAGS.HAS_AUX;
  const authExec = params.authExec ? pubkeyBytes(params.authExec) : new Uint8Array(32);
  const parts: Uint8Array[] = [
    new Uint8Array([IX_TAG.VerifyAndMintTicket, modeFlags]),
    u64le(params.ticketNonce),
    new Uint8Array([params.ticketBump]),
    authExec,
    params.pubInputs,
  ];
  if (hasAux) parts.push(u16le(params.auxLen!));
  if (params.tailBytes && params.tailBytes.length > 0) {
    if (params.tailOffset === undefined) throw new RangeError("tailOffset required when tailBytes is provided");
    parts.push(u32le(params.tailOffset), params.tailBytes);
  }
  return concatBytes(...parts);
}

/** `0x09 Transact` */
export function buildTransactData(params: {
  nOut: 1 | 2 | 3;
  nKem: 0 | 1 | 2;
  flags?: number;
  memos: Uint8Array;
  imtWitness0: Uint8Array;
  imtWitness1: Uint8Array;
}): Uint8Array {
  if (params.nKem > 0 && params.nOut <= params.nKem) {
    throw new RangeError(`nOut (${params.nOut}) must exceed nKem (${params.nKem}) because slot 0 is reserved for change`);
  }
  if (params.memos.length !== params.nOut * COMPACT_TX_MEMO_LEN) {
    throw new RangeError(`Expected ${params.nOut * COMPACT_TX_MEMO_LEN}-byte memos, got ${params.memos.length}`);
  }
  if (params.imtWitness0.length !== IMT_WITNESS_LEN || params.imtWitness1.length !== IMT_WITNESS_LEN) {
    throw new RangeError(`Expected ${IMT_WITNESS_LEN}-byte IMT witnesses`);
  }
  return concatBytes(
    new Uint8Array([IX_TAG.Transact, params.nOut, params.nKem, params.flags ?? 0]),
    params.memos,
    params.imtWitness0,
    params.imtWitness1,
  );
}

/** `0x0A ExecViaEscrow` */
export function buildExecViaEscrowHeader183(params: {
  outFee: bigint;
  minOut: bigint;
  outStealth?: Uint8Array;
  outAsset: Uint8Array;
  outBlind4?: Uint8Array;
  chgMemo13: Uint8Array;
  outViewTag3?: Uint8Array;
  outDynMask?: bigint;
  outMtag2?: Uint8Array;
  refStealth?: Uint8Array;
  refBlind4?: Uint8Array;
  refViewTag3?: Uint8Array;
  refDynMask?: bigint;
  refMtag2?: Uint8Array;
}): Uint8Array {
  const hdr = concatBytes(
    u64le(params.outFee),
    u64le(params.minOut),
    params.outStealth ?? new Uint8Array(32),
    params.outAsset,
    params.outBlind4 ?? new Uint8Array(16),
    params.chgMemo13,
    params.outViewTag3 ?? new Uint8Array(3),
    u64le(params.outDynMask ?? 0n),
    params.outMtag2 ?? new Uint8Array(2),
    params.refStealth ?? new Uint8Array(32),
    params.refBlind4 ?? new Uint8Array(16),
    params.refViewTag3 ?? new Uint8Array(3),
    u64le(params.refDynMask ?? 0n),
    params.refMtag2 ?? new Uint8Array(2),
  );
  if (hdr.length !== 183) throw new Error(`Internal escrow header length error: ${hdr.length} != 183`);
  return hdr;
}

export function buildExecViaEscrowData(params: {
  shard: number;
  escrowBump: number;
  flags: number;
  flags2?: number;
  inHookCount?: number;
  outHookCount?: number;
  header183: Uint8Array;
  imtWitness0: Uint8Array;
  imtWitness1: Uint8Array;
  routerIxData: Uint8Array;
}): Uint8Array {
  if (params.header183.length !== 183) throw new RangeError("header183 must be 183 bytes");
  if (params.imtWitness0.length !== IMT_WITNESS_LEN || params.imtWitness1.length !== IMT_WITNESS_LEN) {
    throw new RangeError(`Expected ${IMT_WITNESS_LEN}-byte IMT witnesses`);
  }
  return concatBytes(
    new Uint8Array([
      IX_TAG.ExecViaEscrow,
      params.shard,
      params.escrowBump,
      params.flags,
      params.flags2 ?? 0,
      params.inHookCount ?? 0,
      params.outHookCount ?? 0,
    ]),
    params.header183,
    params.imtWitness0,
    params.imtWitness1,
    u16le(params.routerIxData.length),
    params.routerIxData,
  );
}

/** `0x0B Exit` */
export function buildExitData(params: {
  mode: number;
  flags?: number;
  pubInputs: Uint8Array;
  imtWitness0: Uint8Array;
  imtWitness1: Uint8Array;
  tailOffset?: number;
  tailBytes?: Uint8Array;
}): Uint8Array {
  if (params.pubInputs.length !== PUB_INPUT_LEN) {
    throw new RangeError(`Expected ${PUB_INPUT_LEN}-byte pubInputs, got ${params.pubInputs.length}`);
  }
  if (params.imtWitness0.length !== IMT_WITNESS_LEN || params.imtWitness1.length !== IMT_WITNESS_LEN) {
    throw new RangeError(`Expected ${IMT_WITNESS_LEN}-byte IMT witnesses`);
  }
  if (params.mode !== 2 && params.mode !== 3 && params.mode !== 4) {
    throw new RangeError(
      `Unsupported on-chain SmallWood mode ${params.mode}: on-chain verifier accepts modes 2 (SW128_DB), 3 (SW160_DB), or 4 (SW128_N16_DB)`,
    );
  }
  const modeFlags = (params.mode & 0x07) | ((params.flags ?? 0) & ~0x07);
  const parts: Uint8Array[] = [
    new Uint8Array([IX_TAG.Exit, modeFlags]),
    params.pubInputs,
    params.imtWitness0,
    params.imtWitness1,
  ];
  if (params.tailBytes && params.tailBytes.length > 0) {
    if (params.tailOffset === undefined) throw new RangeError("tailOffset required when tailBytes is provided");
    parts.push(u32le(params.tailOffset), params.tailBytes);
  }
  return concatBytes(...parts);
}

/** `0x0C CloseProofBuf` */
export function buildCloseProofBufData(): Uint8Array {
  return new Uint8Array([IX_TAG.CloseProofBuf]);
}

/** `0x0D CloseTicket` */
export function buildCloseTicketData(): Uint8Array {
  return new Uint8Array([IX_TAG.CloseTicket]);
}

/** `0x0E RegisterKemKey` */
export function buildRegisterKemKeyData(xwingPk: Uint8Array): Uint8Array {
  if (xwingPk.length !== XWING_PK_LEN) throw new RangeError("Invalid X-Wing pk length");
  return concatBytes(new Uint8Array([IX_TAG.RegisterKemKey]), xwingPk);
}

/** `0x0F InitVaultGuard` */
export function buildInitVaultGuardData(params: {
  mint: string | Uint8Array;
  maxSingleTx: bigint;
  windowCap: bigint;
  guardBump: number;
}): Uint8Array {
  return concatBytes(
    new Uint8Array([IX_TAG.InitVaultGuard]),
    pubkeyBytes(params.mint),
    u64le(params.maxSingleTx),
    u64le(params.windowCap),
    new Uint8Array([params.guardBump]),
  );
}

/** `0x10 SetPaused` */
export function buildSetPausedData(newState: 0 | 1 | 2): Uint8Array {
  return new Uint8Array([IX_TAG.SetPaused, newState]);
}

/** `0x11 UpdatePool` */
export function buildUpdatePoolData(action: number, payload: Uint8Array = new Uint8Array(0)): Uint8Array {
  return concatBytes(new Uint8Array([IX_TAG.UpdatePool, action]), payload);
}

/** `0x12 InitCard` */
export function buildInitCardData(lmsRoot: Uint8Array, lmsI: Uint8Array, recHash: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([IX_TAG.InitCard]), lmsRoot, lmsI, recHash);
}

/** `0x13 CardPay` */
export function buildCardPayData(q: number, amount: bigint, lmsSig: Uint8Array): Uint8Array {
  if (lmsSig.length !== LMS_TOTAL_SIG_LEN) throw new RangeError("Invalid LMS signature length");
  return concatBytes(new Uint8Array([IX_TAG.CardPay]), u32le(q), u64le(amount), lmsSig);
}

/** `0x14 CardSwap` */
export function buildCardSwapData(
  q: number,
  amtIn: bigint,
  minOut: bigint,
  lmsSig: Uint8Array,
  routerIxData: Uint8Array,
): Uint8Array {
  if (lmsSig.length !== LMS_TOTAL_SIG_LEN) throw new RangeError("Invalid LMS signature length");
  return concatBytes(
    new Uint8Array([IX_TAG.CardSwap]),
    u32le(q),
    u64le(amtIn),
    u64le(minOut),
    u16le(routerIxData.length),
    lmsSig,
    routerIxData,
  );
}

/** `0x15 CardSweepClose` */
export function buildCardSweepBody71(params: {
  closeCard: boolean;
  nextLedger?: boolean;
  stealth: Uint8Array;
  blind4: Uint8Array;
  memo21: Uint8Array;
}): Uint8Array {
  if (params.stealth.length !== 32 || params.blind4.length !== 16 || params.memo21.length !== COMPACT_DEP_MEMO_LEN) {
    throw new RangeError("Invalid CardSweepClose field lengths");
  }
  return concatBytes(
    new Uint8Array([params.closeCard ? 1 : 0, params.nextLedger ? 1 : 0]),
    params.stealth,
    params.blind4,
    params.memo21,
  );
}

export function buildCardSweepCloseData(q: number, sweepBody71: Uint8Array, lmsSig: Uint8Array): Uint8Array {
  if (sweepBody71.length !== 71 || lmsSig.length !== LMS_TOTAL_SIG_LEN) {
    throw new RangeError("Invalid CardSweepClose body or LMS sig length");
  }
  return concatBytes(new Uint8Array([IX_TAG.CardSweepClose]), u32le(q), sweepBody71, lmsSig);
}

/** `0x16 EmergencySweepCard` (`75 B`; memos are encrypted on-chain under `rec_sweep`) */
export function buildEmergencySweepCardData(params: {
  closeCard: boolean;
  nextLedger?: boolean;
  relayerTip: bigint;
  ownerSpendPk: Uint8Array;
  preimage: Uint8Array;
}): Uint8Array {
  if (params.ownerSpendPk.length !== 32 || params.preimage.length !== 32) {
    throw new RangeError("Invalid EmergencySweepCard spendPk or preimage length");
  }
  return concatBytes(
    new Uint8Array([IX_TAG.EmergencySweepCard, params.closeCard ? 1 : 0, params.nextLedger ? 1 : 0]),
    u64le(params.relayerTip),
    params.ownerSpendPk,
    params.preimage,
  );
}

// =============================================================================
// High-Level Typed SolanaInstruction Builders (Program ID + Exact Account Metas)
// =============================================================================

export function createInitPoolIx(payer: string, programId = DEFAULT_PROGRAM_ID): SolanaInstruction {
  return {
    programId,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: poolPda(programId).address, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data: buildInitPoolData(),
  };
}

export function createOpenPageIx(params: {
  payer: string;
  pageKind: 0 | 1;
  curSeq: number;
  targetSeq: number;
  programId?: string;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const curPage = params.pageKind === 0 ? ledgerPagePda(pid, params.curSeq).address : kemPagePda(pid, params.curSeq).address;
  const targetPage = params.pageKind === 0 ? ledgerPagePda(pid, params.targetSeq).address : kemPagePda(pid, params.targetSeq).address;
  return {
    programId: pid,
    keys: [
      { pubkey: params.payer, isSigner: true, isWritable: true },
      { pubkey: poolPda(pid).address, isSigner: false, isWritable: false },
      { pubkey: curPage, isSigner: false, isWritable: false },
      { pubkey: targetPage, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data: buildOpenPageData(params.pageKind, params.targetSeq),
  };
}

export function createDepositIx(params: {
  depositor: string;
  srcAtaOrSys: string;
  mint: string;
  vaultAta: string;
  tokenProgram?: string;
  ledgerSeq: number;
  flags: number;
  stealth: Uint8Array;
  blind4: Uint8Array;
  amount: bigint;
  memo21: Uint8Array;
  dynMask?: bigint;
  kemCt?: Uint8Array;
  kemSeq?: number;
  rentPayer?: string;
  hookAccounts?: AccountMeta[];
  programId?: string;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const keys: AccountMeta[] = [
    { pubkey: params.depositor, isSigner: true, isWritable: true },
    { pubkey: poolPda(pid).address, isSigner: false, isWritable: true },
    { pubkey: params.srcAtaOrSys, isSigner: false, isWritable: (params.flags & DEP_FLAGS.NATIVE_SOL) === 0 },
    { pubkey: params.mint, isSigner: false, isWritable: false },
    { pubkey: params.vaultAta, isSigner: false, isWritable: true },
    { pubkey: params.tokenProgram ?? SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: ledgerPagePda(pid, params.ledgerSeq).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];
  if ((params.flags & DEP_FLAGS.SEPARATE_RENT_PAYER) !== 0 && params.rentPayer) {
    keys.push({ pubkey: params.rentPayer, isSigner: true, isWritable: true });
  }
  if ((params.flags & DEP_FLAGS.NEXT_LEDGER) !== 0) {
    keys.push({ pubkey: ledgerPagePda(pid, params.ledgerSeq + 1).address, isSigner: false, isWritable: true });
  }
  if ((params.flags & DEP_FLAGS.HAS_KEM) !== 0) {
    const kseq = params.kemSeq ?? 0;
    keys.push({ pubkey: kemPagePda(pid, kseq).address, isSigner: false, isWritable: true });
    if ((params.flags & DEP_FLAGS.NEXT_KEM) !== 0) {
      keys.push({ pubkey: kemPagePda(pid, kseq + 1).address, isSigner: false, isWritable: true });
    }
  }
  if (params.hookAccounts) keys.push(...params.hookAccounts);
  return {
    programId: pid,
    keys,
    data: buildDepositData(params),
  };
}

export function createInitOrResetBufIx(params: {
  owner: string;
  buffer: string;
  totalLen: number;
  sessionId: number;
  chunk0: Uint8Array;
  programId?: string;
}): SolanaInstruction {
  return {
    programId: params.programId ?? DEFAULT_PROGRAM_ID,
    keys: [
      { pubkey: params.owner, isSigner: true, isWritable: true },
      { pubkey: params.buffer, isSigner: false, isWritable: true },
    ],
    data: buildInitOrResetBufData(params.totalLen, params.sessionId, params.chunk0),
  };
}

export function createWriteChunkIx(params: {
  owner: string;
  buffer: string;
  sessionId: number;
  chunkIdx: number;
  offset: number;
  chunk: Uint8Array;
  programId?: string;
}): SolanaInstruction {
  return {
    programId: params.programId ?? DEFAULT_PROGRAM_ID,
    keys: [
      { pubkey: params.owner, isSigner: true, isWritable: true },
      { pubkey: params.buffer, isSigner: false, isWritable: true },
    ],
    data: buildWriteChunkData(params.sessionId, params.chunkIdx, params.offset, params.chunk),
  };
}

export function createInitCommittedBufIx(params: {
  owner: string;
  buffer: string;
  totalLen: number;
  chunkHashes: Uint8Array[];
  chunk0: Uint8Array;
  programId?: string;
}): SolanaInstruction {
  return {
    programId: params.programId ?? DEFAULT_PROGRAM_ID,
    keys: [
      { pubkey: params.owner, isSigner: true, isWritable: true },
      { pubkey: params.buffer, isSigner: false, isWritable: true },
    ],
    data: buildInitCommittedBufData(params.totalLen, params.chunkHashes, params.chunk0),
  };
}

export function createWriteCommittedChunkIx(params: {
  uploader: string;
  buffer: string;
  chunkIdx: number;
  offset: number;
  chunk: Uint8Array;
  programId?: string;
}): SolanaInstruction {
  return {
    programId: params.programId ?? DEFAULT_PROGRAM_ID,
    keys: [
      { pubkey: params.uploader, isSigner: true, isWritable: true },
      { pubkey: params.buffer, isSigner: false, isWritable: true },
    ],
    data: buildWriteCommittedChunkData(params.chunkIdx, params.offset, params.chunk),
  };
}

export function createVerifyAndMintTicketIx(params: {
  owner: string;
  buffer: string;
  mode: number;
  keepBufferOpen?: boolean;
  auxLen?: number;
  ticketNonce: bigint;
  authExec?: string | Uint8Array;
  pubInputs: Uint8Array;
  tailOffset?: number;
  tailBytes?: Uint8Array;
  programId?: string;
}): { instruction: SolanaInstruction; ticketAddress: string } {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const tk = ticketPda(pid, params.owner, params.ticketNonce);
  return {
    ticketAddress: tk.address,
    instruction: {
      programId: pid,
      keys: [
        { pubkey: params.owner, isSigner: true, isWritable: true },
        { pubkey: params.buffer, isSigner: false, isWritable: true },
        { pubkey: tk.address, isSigner: false, isWritable: true },
        { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
      ],
      data: buildVerifyAndMintTicketData({ ...params, ticketBump: tk.bump }),
    },
  };
}

export function createTransactIx(params: {
  executor: string;
  ticket: string;
  ticketOwner: string;
  ledgerSeq: number;
  nOut: 1 | 2 | 3;
  nKem: 0 | 1 | 2;
  flags?: number;
  memos: Uint8Array;
  imtWitness0: Uint8Array;
  imtWitness1: Uint8Array;
  buffer?: string;
  kemSeq?: number;
  feeAccounts?: {
    vaultAta: string;
    mint: string;
    feeAta: string;
    tokenProgram?: string;
    hookAccounts?: AccountMeta[];
  };
  programId?: string;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const flags = params.flags ?? 0;
  const keys: AccountMeta[] = [
    { pubkey: params.executor, isSigner: true, isWritable: true },
    { pubkey: poolPda(pid).address, isSigner: false, isWritable: true },
    { pubkey: params.ticket, isSigner: false, isWritable: true },
    { pubkey: params.ticketOwner, isSigner: false, isWritable: true },
    { pubkey: ledgerPagePda(pid, params.ledgerSeq).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];
  if ((flags & TX_FLAGS.NEXT_LEDGER) !== 0) {
    keys.push({ pubkey: ledgerPagePda(pid, params.ledgerSeq + 1).address, isSigner: false, isWritable: true });
  }
  if (params.nKem > 0) {
    if (!params.buffer) throw new Error("buffer required when nKem > 0");
    const kseq = params.kemSeq ?? 0;
    keys.push({ pubkey: params.buffer, isSigner: false, isWritable: true });
    keys.push({ pubkey: kemPagePda(pid, kseq).address, isSigner: false, isWritable: true });
    if ((flags & TX_FLAGS.NEXT_KEM) !== 0) {
      keys.push({ pubkey: kemPagePda(pid, kseq + 1).address, isSigner: false, isWritable: true });
    }
  }
  if ((flags & TX_FLAGS.HAS_FEE) !== 0) {
    if (!params.feeAccounts) throw new Error("feeAccounts required when TX_FLAGS.HAS_FEE is set");
    keys.push(
      { pubkey: vaultAuthPda(pid).address, isSigner: false, isWritable: false },
      { pubkey: params.feeAccounts.vaultAta, isSigner: false, isWritable: true },
      { pubkey: params.feeAccounts.mint, isSigner: false, isWritable: false },
      { pubkey: params.feeAccounts.feeAta, isSigner: false, isWritable: true },
      { pubkey: params.feeAccounts.tokenProgram ?? SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
      { pubkey: vaultGuardPda(pid, params.feeAccounts.mint).address, isSigner: false, isWritable: true },
    );
    if (params.feeAccounts.hookAccounts) keys.push(...params.feeAccounts.hookAccounts);
  }
  return { programId: pid, keys, data: buildTransactData(params) };
}

export function createExecViaEscrowIx(params: {
  executor: string;
  ticket: string;
  ticketOwner: string;
  shard: number;
  vaultIn: string;
  escrowIn: string;
  mintIn: string;
  tokenProgIn?: string;
  vaultOutOrDst: string;
  escrowOut: string;
  mintOut: string;
  tokenProgOut?: string;
  feeAta: string;
  nf0: Uint8Array;
  ledgerSeq: number;
  flags: number;
  flags2?: number;
  header183: Uint8Array;
  imtWitness0: Uint8Array;
  imtWitness1: Uint8Array;
  routerProgramId: string;
  routerAccounts: AccountMeta[];
  routerIxData: Uint8Array;
  buffer?: string;
  kemSeq?: number;
  inHookAccounts?: AccountMeta[];
  outHookAccounts?: AccountMeta[];
  programId?: string;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const esc = escrowPda(pid, params.shard);
  const flags2 = params.flags2 ?? 0;
  const inHooks = params.inHookAccounts ?? [];
  const outHooks = params.outHookAccounts ?? [];
  const keys: AccountMeta[] = [
    { pubkey: params.executor, isSigner: true, isWritable: true },
    { pubkey: poolPda(pid).address, isSigner: false, isWritable: true },
    { pubkey: params.ticket, isSigner: false, isWritable: true },
    { pubkey: params.ticketOwner, isSigner: false, isWritable: true },
    { pubkey: vaultAuthPda(pid).address, isSigner: false, isWritable: false },
    { pubkey: esc.address, isSigner: false, isWritable: true },
    { pubkey: params.vaultIn, isSigner: false, isWritable: true },
    { pubkey: params.escrowIn, isSigner: false, isWritable: true },
    { pubkey: params.mintIn, isSigner: false, isWritable: false },
    { pubkey: params.tokenProgIn ?? SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: params.vaultOutOrDst, isSigner: false, isWritable: true },
    { pubkey: params.escrowOut, isSigner: false, isWritable: true },
    { pubkey: params.mintOut, isSigner: false, isWritable: false },
    { pubkey: params.tokenProgOut ?? SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: params.feeAta, isSigner: false, isWritable: true },
    { pubkey: vaultGuardPda(pid, params.mintIn).address, isSigner: false, isWritable: true },
    { pubkey: unwrapPda(pid, params.nf0).address, isSigner: false, isWritable: true },
    { pubkey: solSinkPda(pid).address, isSigner: false, isWritable: true },
    { pubkey: ledgerPagePda(pid, params.ledgerSeq).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];
  if ((flags2 & ESCROW_FLAGS2.NEXT_LEDGER) !== 0) {
    keys.push({ pubkey: ledgerPagePda(pid, params.ledgerSeq + 1).address, isSigner: false, isWritable: true });
  }
  if ((params.flags & ESCROW_FLAGS.OUT_KEM_CAPSULE) !== 0) {
    if (!params.buffer) throw new Error("buffer required when OUT_KEM_CAPSULE is set");
    const kseq = params.kemSeq ?? 0;
    keys.push({ pubkey: params.buffer, isSigner: false, isWritable: true });
    keys.push({ pubkey: kemPagePda(pid, kseq).address, isSigner: false, isWritable: true });
    if ((flags2 & ESCROW_FLAGS2.NEXT_KEM) !== 0) {
      keys.push({ pubkey: kemPagePda(pid, kseq + 1).address, isSigner: false, isWritable: true });
    }
  }
  if (params.routerAccounts.length === 0) {
    throw new RangeError("createExecViaEscrowIx requires at least 1 routerAccount (program minimum is 22 accounts)");
  }
  keys.push(...inHooks, ...outHooks);
  keys.push({ pubkey: params.routerProgramId, isSigner: false, isWritable: false });
  keys.push(...params.routerAccounts);
  return {
    programId: pid,
    keys,
    data: buildExecViaEscrowData({
      shard: params.shard,
      escrowBump: esc.bump,
      flags: params.flags,
      flags2,
      inHookCount: inHooks.length,
      outHookCount: outHooks.length,
      header183: params.header183,
      imtWitness0: params.imtWitness0,
      imtWitness1: params.imtWitness1,
      routerIxData: params.routerIxData,
    }),
  };
}

export function createExitIx(params: {
  payer: string;
  buffer: string;
  vaultAta: string;
  mint: string;
  destination: string;
  tokenProgram?: string;
  ledgerSeq: number;
  mode: number;
  flags?: number;
  pubInputs: Uint8Array;
  imtWitness0: Uint8Array;
  imtWitness1: Uint8Array;
  nf0?: Uint8Array;
  feeAta?: string;
  tailOffset?: number;
  tailBytes?: Uint8Array;
  hookAccounts?: AccountMeta[];
  programId?: string;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const flags = params.flags ?? 0;
  const keys: AccountMeta[] = [
    { pubkey: params.payer, isSigner: true, isWritable: true },
    { pubkey: poolPda(pid).address, isSigner: false, isWritable: true },
    { pubkey: params.buffer, isSigner: false, isWritable: true },
    { pubkey: vaultAuthPda(pid).address, isSigner: false, isWritable: false },
    { pubkey: params.vaultAta, isSigner: false, isWritable: true },
    { pubkey: params.mint, isSigner: false, isWritable: false },
    { pubkey: params.destination, isSigner: false, isWritable: true },
    { pubkey: params.tokenProgram ?? SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: vaultGuardPda(pid, params.mint).address, isSigner: false, isWritable: true },
    { pubkey: ledgerPagePda(pid, params.ledgerSeq).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];
  if ((flags & EXIT_FLAGS.UNWRAP_SOL) !== 0) {
    const nf0 = params.nf0 ?? params.pubInputs.subarray(32, 64);
    keys.push(
      { pubkey: unwrapPda(pid, nf0).address, isSigner: false, isWritable: true },
      { pubkey: solSinkPda(pid).address, isSigner: false, isWritable: true },
    );
  }
  if ((flags & EXIT_FLAGS.NEXT_LEDGER) !== 0) {
    keys.push({ pubkey: ledgerPagePda(pid, params.ledgerSeq + 1).address, isSigner: false, isWritable: true });
  }
  if ((flags & EXIT_FLAGS.HAS_FEE) !== 0) {
    if (!params.feeAta) throw new Error("feeAta required when EXIT_FLAGS.HAS_FEE is set");
    keys.push({ pubkey: params.feeAta, isSigner: false, isWritable: true });
  }
  if (params.hookAccounts) keys.push(...params.hookAccounts);
  return { programId: pid, keys, data: buildExitData(params) };
}

export function createCloseProofBufIx(owner: string, buffer: string, programId = DEFAULT_PROGRAM_ID): SolanaInstruction {
  return {
    programId,
    keys: [
      { pubkey: owner, isSigner: true, isWritable: true },
      { pubkey: buffer, isSigner: false, isWritable: true },
    ],
    data: buildCloseProofBufData(),
  };
}

export function createCloseTicketIx(
  caller: string,
  ticket: string,
  ticketOwner: string,
  programId = DEFAULT_PROGRAM_ID,
): SolanaInstruction {
  return {
    programId,
    keys: [
      { pubkey: caller, isSigner: true, isWritable: true },
      { pubkey: ticket, isSigner: false, isWritable: true },
      { pubkey: ticketOwner, isSigner: false, isWritable: true },
    ],
    data: buildCloseTicketData(),
  };
}

export function createRegisterKemKeyIx(
  payer: string,
  xwingPk: Uint8Array,
  programId = DEFAULT_PROGRAM_ID,
): SolanaInstruction {
  return {
    programId,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: kemKeyRegistryPda(programId, xwingPk).address, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data: buildRegisterKemKeyData(xwingPk),
  };
}

export function createInitVaultGuardIx(params: {
  authority: string;
  mint: string;
  maxSingleTx: bigint;
  windowCap: bigint;
  programId?: string;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const g = vaultGuardPda(pid, params.mint);
  return {
    programId: pid,
    keys: [
      { pubkey: params.authority, isSigner: true, isWritable: true },
      { pubkey: poolPda(pid).address, isSigner: false, isWritable: true },
      { pubkey: g.address, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data: buildInitVaultGuardData({
      mint: params.mint,
      maxSingleTx: params.maxSingleTx,
      windowCap: params.windowCap,
      guardBump: g.bump,
    }),
  };
}

export function createSetPausedIx(params: {
  signer: string;
  newState: 0 | 1 | 2;
  programId?: string;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  return {
    programId: pid,
    keys: [
      { pubkey: params.signer, isSigner: true, isWritable: true },
      { pubkey: poolPda(pid).address, isSigner: false, isWritable: true },
    ],
    data: buildSetPausedData(params.newState),
  };
}

export function createUpdatePoolIx(params: {
  authority: string;
  action: number;
  payload?: Uint8Array;
  vaultGuardMint?: string;
  programId?: string;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const keys: AccountMeta[] = [
    { pubkey: params.authority, isSigner: true, isWritable: true },
    { pubkey: poolPda(pid).address, isSigner: false, isWritable: true },
  ];
  if (params.vaultGuardMint) {
    keys.push({ pubkey: vaultGuardPda(pid, params.vaultGuardMint).address, isSigner: false, isWritable: true });
  }
  return {
    programId: pid,
    keys,
    data: buildUpdatePoolData(params.action, params.payload),
  };
}

export function createInitCardIx(params: {
  payer: string;
  lmsRoot: Uint8Array;
  lmsI: Uint8Array;
  recHash: Uint8Array;
  programId?: string;
}): { instruction: SolanaInstruction; cardAddress: string } {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const c = cardPda(pid, params.lmsRoot, params.lmsI, params.recHash);
  return {
    cardAddress: c.address,
    instruction: {
      programId: pid,
      keys: [
        { pubkey: params.payer, isSigner: true, isWritable: true },
        { pubkey: c.address, isSigner: false, isWritable: true },
        { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
      ],
      data: buildInitCardData(params.lmsRoot, params.lmsI, params.recHash),
    },
  };
}

export function createCardPayIx(params: {
  payer: string;
  cardAddress: string;
  cardAta: string;
  dstAta: string;
  tokenProgram?: string;
  q: number;
  amount: bigint;
  lmsSig: Uint8Array;
  programId?: string;
}): SolanaInstruction {
  return {
    programId: params.programId ?? DEFAULT_PROGRAM_ID,
    keys: [
      { pubkey: params.payer, isSigner: true, isWritable: true },
      { pubkey: params.cardAddress, isSigner: false, isWritable: true },
      { pubkey: params.cardAta, isSigner: false, isWritable: true },
      { pubkey: params.dstAta, isSigner: false, isWritable: true },
      { pubkey: params.tokenProgram ?? SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data: buildCardPayData(params.q, params.amount, params.lmsSig),
  };
}

export function createCardSwapIx(params: {
  payer: string;
  cardAddress: string;
  inAta: string;
  outAta: string;
  tokenProgram?: string;
  routerProgramId: string;
  routerAccounts: AccountMeta[];
  q: number;
  amtIn: bigint;
  minOut: bigint;
  lmsSig: Uint8Array;
  routerIxData: Uint8Array;
  programId?: string;
}): SolanaInstruction {
  if (params.routerAccounts.length === 0) {
    throw new RangeError("createCardSwapIx requires at least 1 routerAccount (program minimum is 7 accounts)");
  }
  return {
    programId: params.programId ?? DEFAULT_PROGRAM_ID,
    keys: [
      { pubkey: params.payer, isSigner: true, isWritable: true },
      { pubkey: params.cardAddress, isSigner: false, isWritable: true },
      { pubkey: params.inAta, isSigner: false, isWritable: true },
      { pubkey: params.outAta, isSigner: false, isWritable: true },
      { pubkey: params.tokenProgram ?? SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
      { pubkey: params.routerProgramId, isSigner: false, isWritable: false },
      ...params.routerAccounts,
    ],
    data: buildCardSwapData(params.q, params.amtIn, params.minOut, params.lmsSig, params.routerIxData),
  };
}

export function createCardSweepCloseIx(params: {
  payer: string;
  cardAddress: string;
  cardAta: string;
  vaultAta: string;
  tokenProgram?: string;
  rentDst: string;
  ledgerSeq: number;
  nextLedger?: boolean;
  q: number;
  sweepBody71: Uint8Array;
  lmsSig: Uint8Array;
  programId?: string;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const bodyNextLedger = (params.sweepBody71[1] & 1) !== 0;
  const nextLedger = params.nextLedger ?? bodyNextLedger;
  if (nextLedger !== bodyNextLedger) {
    throw new RangeError("createCardSweepCloseIx: nextLedger must match sweepBody71[1] & 1");
  }
  const keys: AccountMeta[] = [
    { pubkey: params.payer, isSigner: true, isWritable: true },
    { pubkey: params.cardAddress, isSigner: false, isWritable: true },
    { pubkey: params.cardAta, isSigner: false, isWritable: true },
    { pubkey: poolPda(pid).address, isSigner: false, isWritable: true },
    { pubkey: params.vaultAta, isSigner: false, isWritable: true },
    { pubkey: params.tokenProgram ?? SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: params.rentDst, isSigner: false, isWritable: true },
    { pubkey: ledgerPagePda(pid, params.ledgerSeq).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];
  if (nextLedger) {
    keys.push({ pubkey: ledgerPagePda(pid, params.ledgerSeq + 1).address, isSigner: false, isWritable: true });
  }
  return { programId: pid, keys, data: buildCardSweepCloseData(params.q, params.sweepBody71, params.lmsSig) };
}

export function createEmergencySweepCardIx(params: {
  relayer: string;
  cardAddress: string;
  cardAta: string;
  vaultTok: string;
  vaultWsol: string;
  ledgerSeq: number;
  closeCard: boolean;
  nextLedger?: boolean;
  relayerTip: bigint;
  ownerSpendPk: Uint8Array;
  preimage: Uint8Array;
  programId?: string;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const keys: AccountMeta[] = [
    { pubkey: params.relayer, isSigner: true, isWritable: true },
    { pubkey: params.cardAddress, isSigner: false, isWritable: true },
    { pubkey: params.cardAta, isSigner: false, isWritable: true },
    { pubkey: poolPda(pid).address, isSigner: false, isWritable: true },
    { pubkey: params.vaultTok, isSigner: false, isWritable: true },
    { pubkey: params.vaultWsol, isSigner: false, isWritable: true },
    { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: ledgerPagePda(pid, params.ledgerSeq).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];
  if (params.nextLedger) {
    keys.push({ pubkey: ledgerPagePda(pid, params.ledgerSeq + 1).address, isSigner: false, isWritable: true });
  }
  return { programId: pid, keys, data: buildEmergencySweepCardData(params) };
}
