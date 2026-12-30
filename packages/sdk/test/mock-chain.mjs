// A small Solana with the Audren program on it, behind the JSON-RPC interface. It reads the transactions an app sends, checks
// what the program checks of them (proof, context, nullifier, expiry, route) and moves tokens and notes accordingly. Pages are
// always open and shards always folded; the real program is tested in program/. A gateway and an exchange answer there too.
import assert from "node:assert/strict";
import * as sdk from "../dist/index.js";
import { buildMockLedgerAccounts, mockAssetVault, mockDefiTicket, mockMintData, mockStealthDir, mockTokenAccount } from "./mock-ledger.mjs";

const { ATA_PROGRAM, AUDREN, JUPITER, SYSTEM } = {
  ATA_PROGRAM: sdk.ASSOCIATED_TOKEN_PROGRAM_ID, AUDREN: sdk.DEFAULT_PROGRAM_ID, JUPITER: sdk.JUPITER_V6_PROGRAM_ID, SYSTEM: sdk.SYSTEM_PROGRAM_ID,
};
const E = sdk.AUDREN_ERROR;
const { IX_TAG, SPEND_FLAGS, SPEND_EXT_FLAGS, TKT_FLAGS, MEMO_FLAG } = sdk;
const TOKEN_PROGRAMS = [sdk.SPL_TOKEN_PROGRAM_ID, sdk.TOKEN_2022_PROGRAM_ID];
const view = (data) => new DataView(data.buffer, data.byteOffset, data.byteLength);
const same = (a, b) => sdk.bytesToHex(a) === sdk.bytesToHex(b);
const wallet = (lamports) => ({ data: new Uint8Array(0), owner: SYSTEM, lamports });

/** The error a program returns; the transaction then changes nothing. */
class Refused extends Error {
  constructor(code) {
    super(`custom program error ${code}`);
    this.code = code;
  }
}
const check = (condition, code) => {
  if (!condition) throw new Refused(code);
};

/** The memo of a note whose amount only the program knows: it hides amount and token under the owner's mask. */
function maskedMemo(nonce, mask, amount, assetId) {
  const payload = new Uint8Array(55);
  payload.set(nonce, 0);
  const plain = view(payload.subarray(12));
  plain.setBigUint64(0, amount, true);
  assetId.forEach((limb, i) => plain.setUint32(8 + i * 4, limb, true));
  for (let i = 0; i < 16; i++) payload[12 + i] ^= mask[i];
  return payload;
}

/** Reads instruction data from front to back. */
function reader(data, at = 0) {
  const take = (n) => {
    assert.ok(at + n <= data.length, "instruction data is too short");
    return data.slice(at, (at += n));
  };
  return {
    bytes: take,
    key: () => sdk.base58Encode(take(32)),
    digest: () => sdk.digestFromBytes(take(32)),
    u16: () => view(take(2)).getUint16(0, true),
    u32: () => view(take(4)).getUint32(0, true),
    u64: () => view(take(8)).getBigUint64(0, true),
    memo: (name) => ({ viewTag: take(3), [name]: take(55) }),
  };
}

/** The instructions of a v1 transaction as the runtime gives them to the programs. */
function parseTransaction(wire) {
  const read = reader(wire);
  const [version, signers, readonlySigners, readonlyOthers] = read.bytes(4);
  assert.equal(version, 0x81);
  const config = read.u32();
  read.bytes(32); // recent blockhash
  const [ixCount, keyCount] = read.bytes(2);
  const keys = Array.from({ length: keyCount }, (_, i) => ({
    pubkey: read.key(),
    isSigner: i < signers,
    isWritable: i < signers ? i < signers - readonlySigners : i < keyCount - readonlyOthers,
  }));
  // Two config bits hold the 8-byte priority fee, each other one is a 4-byte value.
  const heads = [];
  for (let mask = config; mask; mask >>>= 1) if (mask & 1) read.bytes(4);
  for (let i = 0; i < ixCount; i++) {
    const [program, accounts] = read.bytes(2);
    heads.push([program, accounts, read.u16()]);
  }
  const instructions = heads.map(([program, accounts, size]) => ({
    programId: keys[program].pubkey,
    keys: [...read.bytes(accounts)].map((i) => keys[i]),
    data: read.bytes(size),
  }));
  return { instructions, signature: sdk.base58Encode(read.bytes(64)) };
}

export class MockChain {
  slot = 1_000;
  /** What the exchange does wrong: it fails, or leaves some of the input. */
  route = { leaves: 0n, fails: false };
  /** Whether a transaction is lost on its way to the network, or its answer on the way back. Gets its instructions. */
  loses = () => false;
  losesAnswer = () => false;
  state = { leaves: [], memos: [], mails: [], nullifiers: [], accounts: new Map() };

  constructor(prover) {
    this.prover = prover;
    this.addToken(SYSTEM, { decimals: 9 });
  }

  // ---- What a test arranges and looks at ----

  /** A token whose vault is registered. */
  addToken(mint, { decimals, feeBps = 0, minDeposit = 0n, attester }) {
    const tokenProgram = feeBps ? sdk.TOKEN_2022_PROGRAM_ID : sdk.SPL_TOKEN_PROGRAM_ID;
    const [address, vault] = mockAssetVault(mint, { decimals, tokenProgram });
    view(vault.data).setBigUint64(128, minDeposit, true);
    if (attester) vault.data.set(sdk.base58Decode(attester), 208);
    this.state.accounts.set(address, vault);
    if (mint === SYSTEM) return;
    const assetId = sdk.deriveAssetId(mint, decimals);
    this.state.accounts.set(mint, { data: mockMintData({ decimals, feeBps }), owner: tokenProgram, lamports: 1n });
    const owner = sdk.vaultAuthPda(AUDREN, 0, assetId).address;
    this.state.accounts.set(sdk.vaultAtaPda(AUDREN, 0, assetId).address, mockTokenAccount({ mint, owner, amount: 0n, tokenProgram }));
  }

  giveSol(owner, lamports) {
    this.state.accounts.set(owner, wallet(this.sol(owner) + lamports));
  }

  giveToken(owner, mint, amount) {
    const tokenProgram = this.state.accounts.get(mint).owner;
    this.state.accounts.set(sdk.associatedTokenAddress(owner, mint, tokenProgram).address, mockTokenAccount({ mint, owner, amount, tokenProgram }));
  }

  sol(address) {
    return this.state.accounts.get(address)?.lamports ?? 0n;
  }

  // ---- The programs ----

  /** All or nothing, like a transaction. */
  run(instructions, state = this.state) {
    const next = structuredClone(state);
    instructions.forEach((ix, index) => {
      try {
        this.#execute(next, ix);
      } catch (error) {
        if (error instanceof Refused) error.index = index;
        throw error;
      }
    });
    return next;
  }

  #execute(state, ix) {
    if (ix.programId === ATA_PROGRAM) return this.#createTokenAccount(state, ix);
    if (TOKEN_PROGRAMS.includes(ix.programId)) {
      const [source, , destination, authority] = ix.keys.map((k) => k.pubkey);
      check(ix.data[0] === 12 && ix.keys[3].isSigner, 5);
      return void this.#moveToken(state, source, destination, reader(ix.data, 1).u64(), authority);
    }
    if (ix.programId === JUPITER) return this.#runRoute(state, ix);
    assert.equal(ix.programId, AUDREN, "a program this chain does not have");
    switch (ix.data[0]) {
      case IX_TAG.InitLeafPage: case IX_TAG.InitCompactMemoPage: case IX_TAG.InitCiphertextPage: case IX_TAG.FoldNullifiers: return;
      case IX_TAG.WriteProofChunk: return this.#writeProof(state, ix);
      case IX_TAG.RegisterStealthDir: return this.#registerKeys(state, ix);
      case IX_TAG.DepositMasp: return this.#deposit(state, ix);
      case IX_TAG.SpendMasp: return this.#spend(state, ix);
      case IX_TAG.StartResumableSpend: return this.#startSpend(state, ix);
      case IX_TAG.FinishResumableSpend: return this.#finishSpend(state, ix);
      case IX_TAG.OpenDefiEscrow: return this.#openSwap(state, ix);
      case IX_TAG.SettleDefiEscrow: return this.#settleSwap(state, ix);
      case IX_TAG.InitSpendingCard: return this.#openCard(state, ix);
      case IX_TAG.CardPay: return this.#payWithCard(state, ix);
      case IX_TAG.CardReclaim: return this.#reclaimCard(state, ix);
      default: assert.fail(`tag ${ix.data[0]} is not on this chain`);
    }
  }

  #createTokenAccount({ accounts }, { keys }) {
    const [, ata, owner, mint, , tokenProgram] = keys.map((k) => k.pubkey);
    assert.equal(ata, sdk.associatedTokenAddress(owner, mint, tokenProgram).address);
    check(accounts.get(mint)?.owner === tokenProgram, 2);
    if (!accounts.has(ata)) accounts.set(ata, mockTokenAccount({ mint, owner, amount: 0n, tokenProgram }));
  }

  #balance({ accounts }, address) {
    const account = accounts.get(address);
    check(account && TOKEN_PROGRAMS.includes(account.owner), 2);
    return view(account.data).getBigUint64(64, true);
  }

  /** Returns what arrives after the token's own fee. */
  #moveToken(state, from, to, amount, authority) {
    const [source, target] = [state.accounts.get(from), state.accounts.get(to)];
    check(source && target && same(source.data.subarray(0, 32), target.data.subarray(0, 32)), 3);
    check(sdk.base58Encode(source.data.subarray(32, 64)) === authority, 4);
    check(this.#balance(state, from) >= amount, 1);
    const mint = sdk.base58Encode(source.data.subarray(0, 32));
    const { owner, data } = state.accounts.get(mint);
    const info = sdk.parseMintAccountData(mint, owner, data, 5);
    const net = amount - (info.hasTransferFee ? sdk.computeToken2022TransferFee(amount, info.transferFeeBps, info.transferFeeMax) : 0n);
    view(source.data).setBigUint64(64, this.#balance(state, from) - amount, true);
    view(target.data).setBigUint64(64, this.#balance(state, to) + net, true);
    return net;
  }

  #moveSol({ accounts }, from, to, lamports) {
    check((accounts.get(from)?.lamports ?? 0n) >= lamports, 1);
    accounts.get(from).lamports -= lamports;
    if (accounts.has(to)) accounts.get(to).lamports += lamports;
    else accounts.set(to, wallet(lamports));
  }

  /** The route of the mock exchange: `[1, in, out]`, from the user's first token account to the second. */
  #runRoute(state, { data, keys }) {
    const [user, input, pool, poolIn, poolOut, output] = keys.map((k) => k.pubkey);
    check(!this.route.fails && keys[0].isSigner, 6_001);
    const read = reader(data, 1);
    this.#moveToken(state, input, poolIn, read.u64() - this.route.leaves, user);
    this.#moveToken(state, poolOut, output, read.u64(), pool);
  }

  // ---- Audren ----

  #vault({ accounts }, address) {
    const vault = sdk.parseAssetVault(accounts.get(address).data);
    return { ...vault, authority: sdk.vaultAuthPda(AUDREN, 0, vault.assetId).address, account: sdk.vaultAtaPda(AUDREN, 0, vault.assetId).address, isSol: vault.mintKey === SYSTEM };
  }

  #addNote(state, commitment, memo, mail) {
    const globalPos = state.leaves.push(commitment) - 1;
    if (memo) state.memos.push({ globalPos, ...memo });
    if (mail) state.mails.push({ globalPos, mail });
  }

  #registerKeys({ accounts }, { data, keys }) {
    const [ownerPk, xwingPk, signature] = [data.slice(3, 35), data.slice(35, -64), data.slice(-64)];
    const [address, entry] = mockStealthDir({ owner: keys[0].pubkey, ownerPk: sdk.digestFromBytes(ownerPk), xwingPk, signature });
    check(address === keys[1].pubkey && !accounts.has(address), E.DirectoryEntryFinal);
    accounts.set(address, entry);
  }

  #deposit(state, { data, keys }) {
    const read = reader(data, 2);
    const [amount, ownerPk, rho] = [read.u64(), read.digest(), read.digest()];
    const key = (i) => keys[i].pubkey;
    const vault = this.#vault(state, key(4));
    if (vault.isSol) this.#moveSol(state, key(0), vault.authority, amount);
    const credited = vault.isSol ? amount : this.#moveToken(state, key(7), vault.account, amount, key(0));
    const forProgram = (data[1] & sdk.DEP_FLAGS.HAS_DEFI_DST) !== 0;
    const [nonce, viewTag] = forProgram ? [read.bytes(12), read.bytes(3)] : [];
    const memo = forProgram
      ? { flags: MEMO_FLAG.DEFI_DST, viewTag, payload: maskedMemo(nonce, read.bytes(16), credited, vault.assetId) }
      : { flags: MEMO_FLAG.DEPOSIT_SB, ...read.memo("payload") };
    this.#addNote(state, sdk.hashNoteU64(ownerPk, rho, credited, vault.assetId), memo);
  }

  #writeProof({ accounts }, { data, keys }) {
    const read = reader(data, 1);
    const address = sdk.proofBufPda(AUDREN, keys[0].pubkey, read.u64()).address;
    read.bytes(1); // bump
    const [offset, total] = [read.u16(), read.u16()];
    const proof = accounts.get(address)?.proof ?? new Uint8Array(total);
    proof.set(data.subarray(14), offset);
    accounts.set(address, { ...wallet(1n), proof });
  }

  /** The one proof check: the statement is put together from what the instruction and its accounts say. */
  #verify(state, proofBuf, { suiteId, domainCtx, targetSeq, nullifiers, cmChg, cmBob, pubTotal, pubAsset }) {
    const forest = sdk.RedundantForestClient.fromLeafCommitments(state.leaves.slice(0, targetSeq));
    const proofBytes = state.accounts.get(proofBuf)?.proof;
    check(proofBytes, E.BadProofLen);
    const [nf1, nf2] = nullifiers;
    check(this.prover.verifySpend({
      suiteId, domainCtx, proofBytes, nf1, nf2,
      forestRoots: forest.forestRoots(), forestBasePos: forest.forestBasePos(),
      hasChg: Boolean(cmChg), cmChg, hasBob: Boolean(cmBob), cmBob, pubTotal, pubAsset,
    }), E.BadProofLen);
    state.accounts.delete(proofBuf);
  }

  #claim(state, nullifiers) {
    for (const nf of nullifiers) {
      check(!state.nullifiers.some((spent) => same(spent, nf)), E.DoubleSpend);
      state.nullifiers.push(nf);
    }
  }

  /** What `0x04` and `0x13` have in common, after their own first fields. */
  #readSpend(read, suiteId, flags, ext, nf1) {
    const has = (flag) => (flags & flag) !== 0;
    const terms = { suiteId, flags: flags & ~(SPEND_FLAGS.PROOF_IN_ACC | SPEND_FLAGS.AUTO_CLOSE_PROOF), epoch: 0, nullifiers: [nf1] };
    assert.ok(ext & SPEND_EXT_FLAGS.HAS_TARGET_SEQ && ext & SPEND_EXT_FLAGS.HAS_VALID_UNTIL);
    terms.targetSeq = read.u32();
    terms.validUntilSlot = read.u64();
    terms.pubAmount = ext & SPEND_EXT_FLAGS.HAS_PUB_AMOUNT ? read.u64() : 0n;
    terms.relayerFee = ext & SPEND_EXT_FLAGS.HAS_RELAYER_FEE ? read.u64() : 0n;
    if (suiteId === sdk.SUITE_2IN_UNION) terms.nullifiers.push(read.bytes(32));
    if (has(SPEND_FLAGS.HAS_CHG)) terms.cmChg = read.bytes(32);
    if (has(SPEND_FLAGS.HAS_BOB)) terms.cmBob = read.bytes(32);
    return terms;
  }

  #readMemos(read, { flags }) {
    const memos = {};
    if (flags & SPEND_FLAGS.HAS_SB55) memos.sb55 = read.memo("backup55");
    if (flags & SPEND_FLAGS.HAS_BOB_CH55) memos.bobCh55 = read.memo("memo55");
    if (flags & SPEND_FLAGS.HAS_BOB_XWING) memos.bobXwing = read.bytes(sdk.STEALTH_XWING_MAIL_LEN);
    return memos;
  }

  #settleSpend(state, terms, memos, proofBuf, publicKeys) {
    const { nullifiers, pubAmount, relayerFee, cmChg, cmBob, suiteId, targetSeq } = terms;
    check(BigInt(this.slot) <= terms.validUntilSlot, E.TicketExpired);
    const pubTotal = pubAmount + relayerFee;
    const vault = pubTotal > 0n ? this.#vault(state, publicKeys[0]) : undefined;
    const paid = publicKeys.slice(vault?.isSol ? 2 : 5);
    const recipient = pubAmount > 0n ? paid.shift() : undefined;
    const feeDest = relayerFee > 0n ? paid.shift() : undefined;
    const domainCtx = sdk.computeSpendCtx({ ...terms, ...memos, recipient, feeDest, assetVault: vault && publicKeys[0] });
    this.#verify(state, proofBuf, { suiteId, domainCtx, targetSeq, nullifiers, cmChg, cmBob, pubTotal, pubAsset: vault?.assetId ?? [0, 0] });
    this.#claim(state, nullifiers);
    for (const [to, amount] of [[recipient, pubAmount], [feeDest, relayerFee]]) {
      if (amount > 0n && vault.isSol) this.#moveSol(state, vault.authority, to, amount);
      else if (amount > 0n) this.#moveToken(state, vault.account, to, amount, vault.authority);
    }
    const { sb55, bobCh55, bobXwing } = memos;
    if (cmChg) this.#addNote(state, sdk.digestFromBytes(cmChg), sb55 && { flags: MEMO_FLAG.SPEND_CHG_SB, viewTag: sb55.viewTag, payload: sb55.backup55 });
    if (cmBob) this.#addNote(state, sdk.digestFromBytes(cmBob), bobCh55 && { flags: MEMO_FLAG.CONTACT_CH, viewTag: bobCh55.viewTag, payload: bobCh55.memo55 }, bobXwing);
  }

  #spend(state, { data, keys }) {
    const read = reader(data, 1);
    const [suiteId, flags, ext] = read.bytes(3);
    const inlineProof = read.u16();
    const nf1 = read.bytes(32);
    const witness = read.u16();
    const terms = this.#readSpend(read, suiteId, flags, ext, nf1);
    read.bytes(witness + inlineProof);
    const memos = this.#readMemos(read, terms);
    this.#readRelayer(read, terms, keys);
    this.#settleSpend(state, terms, memos, this.#proofAccount(state, keys), keys.slice(6).map((k) => k.pubkey));
  }

  /** A proof that names its sender is good for that sender only. */
  #readRelayer(read, terms, keys) {
    if (!(terms.flags & SPEND_FLAGS.BOUND_RELAYER)) return;
    terms.boundRelayer = read.key();
    check(terms.boundRelayer === keys[0].pubkey, E.RelayerMismatch);
  }

  #proofAccount({ accounts }, keys) {
    return keys.find((k) => accounts.get(k.pubkey)?.proof)?.pubkey;
  }

  #startSpend(state, { data, keys }) {
    const read = reader(data, 1);
    const [suiteId, flags, ext] = read.bytes(3);
    const nonce = read.u64();
    read.bytes(9); // bump and time to live
    const terms = this.#readSpend(read, suiteId, flags, ext, read.bytes(32));
    const hashed = [terms.pubAmount > 0n, terms.relayerFee > 0n, flags & SPEND_FLAGS.HAS_SB55, flags & (SPEND_FLAGS.HAS_BOB_CH55 | SPEND_FLAGS.HAS_BOB_XWING)];
    read.bytes(32 * hashed.filter(Boolean).length); // recipient, fee account and hashes of the memos, which finishing repeats
    this.#readRelayer(read, terms, keys);
    state.accounts.set(sdk.proofStatePda(AUDREN, keys[0].pubkey, nonce).address, { ...wallet(1n), terms });
  }

  #finishSpend(state, { data, keys }) {
    const { terms } = state.accounts.get(keys[4].pubkey);
    const read = reader(data, 2);
    read.bytes(read.u16() + read.u16());
    const shards = new Set(terms.nullifiers.map(sdk.imtShardOf)).size;
    this.#settleSpend(state, terms, this.#readMemos(read, terms), keys[5].pubkey, keys.slice(7 + shards).map((k) => k.pubkey));
    state.accounts.delete(keys[4].pubkey);
  }

  #openSwap(state, { data, keys }) {
    const key = (i) => keys[i].pubkey;
    const read = reader(data, 1);
    const [suiteId, flags, , , nRouter] = read.bytes(5);
    const [targetSeq, swapInAmount, relayerFee, minOut, expirySlot] = [read.u32(), read.u64(), read.u64(), read.u64(), read.u64()];
    const [inlineProof, witness] = [read.u16(), read.u16()];
    const nf1 = read.bytes(32);
    const [routerProg, routerIxHash, routerAccsHash] = [read.key(), read.bytes(32), read.bytes(32)];
    const [recBundle, escrowSalt, cancelHash] = [read.bytes(sdk.DEFI_REC_LEN), read.bytes(32), read.bytes(32)];
    const cmChg = flags & TKT_FLAGS.HAS_CHG ? read.bytes(32) : undefined;
    read.bytes(witness + inlineProof);
    const sb55 = flags & TKT_FLAGS.HAS_SB55 ? read.memo("backup55") : undefined;
    const [src, dst] = [this.#vault(state, key(7)), this.#vault(state, key(15))];
    const [escrow, escrowSrcAta, escrowDstAta] = [key(12), key(13), key(14)];
    assert.equal(escrow, sdk.escrowAuthPda(AUDREN, 0, nf1, escrowSalt).address);
    check(dst.depositAttester === SYSTEM || keys.some((k) => k.isSigner && k.pubkey === dst.depositAttester), E.MissingDepositAttester);

    const terms = { epoch: 0, suiteId, flags, nRouter, targetSeq, swapInAmount, relayerFee, minOut, expirySlot, srcVault: key(7), dstVault: key(15), escrowSrcAta, escrowDstAta, recBundle, routerProg, routerIxHash, routerAccsHash, escrowSalt, cancelHash };
    this.#verify(state, this.#proofAccount(state, keys), {
      suiteId, targetSeq, nullifiers: [nf1], cmChg, pubTotal: swapInAmount + relayerFee, pubAsset: src.assetId, domainCtx: sdk.computeTicketOpenCtx({ ...terms, sb55 }),
    });
    this.#claim(state, [nf1]);
    const funded = this.#moveToken(state, src.account, escrowSrcAta, swapInAmount, src.authority);
    if (cmChg) this.#addNote(state, sdk.digestFromBytes(cmChg), sb55 && { flags: MEMO_FLAG.SPEND_CHG_SB, viewTag: sb55.viewTag, payload: sb55.backup55 });
    const ticket = mockDefiTicket({ nf: nf1, srcVault: key(7), dstVault: key(15), keys: { defiNonce: recBundle.slice(96, 108), escrowSalt, cancelHash }, amount: swapInAmount, minOut, expirySlot });
    state.accounts.set(key(6), { ...ticket, terms: { ...terms, funded, escrow, before: this.#balance(state, escrowDstAta) } });
  }

  #settleSwap(state, { data, keys }) {
    const key = (i) => keys[i].pubkey;
    const terms = state.accounts.get(key(4))?.terms;
    check(terms, E.BadOwner);
    const [src, dst] = [this.#vault(state, key(5)), this.#vault(state, key(12))];
    const { recBundle, escrow, escrowSrcAta, escrowDstAta, funded } = terms;
    const signed = (attester) => attester === SYSTEM || keys.some((k) => k.isSigner && k.pubkey === attester);
    /** Sweeps `amount` into a vault and gives its owner a note for what arrives. */
    const credit = (vault, account, amount, rhoAt, tagAt, maskAt, flag, least) => {
      const net = this.#moveToken(state, account, vault.account, amount, escrow);
      check(net >= least, flag === MEMO_FLAG.DEFI_DST && net < terms.minOut ? E.SlippageExceeded : E.BadAmount);
      const payload = maskedMemo(recBundle.subarray(96, 108), recBundle.subarray(maskAt, maskAt + 16), net, vault.assetId);
      const commitment = sdk.hashNoteU64(sdk.digestFromBytes(recBundle.slice(0, 32)), sdk.digestFromBytes(recBundle.slice(rhoAt, rhoAt + 32)), net, vault.assetId);
      return () => this.#addNote(state, commitment, { flags: flag, viewTag: recBundle.slice(tagAt, tagAt + 3), payload });
    };
    const refund = (amount, least) => credit(src, escrowSrcAta, amount, 64, 111, 130, MEMO_FLAG.DEFI_REFUND, least);

    if (data[1] !== 0) {
      if (data[1] === 2) check(same(sdk.ticketCancelHash(data.slice(2)), terms.cancelHash), E.Unauthorized);
      else check(BigInt(this.slot) > terms.expirySlot, E.TicketExpired);
      refund(funded, 1n)();
    } else {
      check(BigInt(this.slot) <= terms.expirySlot, E.TicketExpired);
      let at = 18;
      if ((state.leaves.length & 255) === 255) at++;
      if (data[2] & 1) at++;
      const routerAccs = keys.slice(at + 1, at + 1 + terms.nRouter);
      const routerIxData = data.slice(3);
      const { routerIxHash, routerAccsHash } = sdk.hashRouterSpec(routerIxData, routerAccs);
      check(key(at) === terms.routerProg && same(routerIxHash, terms.routerIxHash) && same(routerAccsHash, terms.routerAccsHash), E.EscrowFirewall);
      check(signed(dst.depositAttester), E.MissingDepositAttester);
      const had = this.#balance(state, escrowSrcAta);
      this.#execute(state, { programId: terms.routerProg, data: routerIxData, keys: routerAccs.map((k) => ({ ...k, isSigner: k.pubkey === escrow })) });
      const left = funded - (had - this.#balance(state, escrowSrcAta));
      if (left > 0n) check(signed(src.depositAttester), E.MissingDepositAttester);
      const returned = left > 0n ? refund(left, src.minDeposit) : undefined;
      const output = this.#balance(state, escrowDstAta);
      check(output > terms.before, E.SlippageExceeded);
      credit(dst, escrowDstAta, output, 32, 108, 114, MEMO_FLAG.DEFI_DST, terms.minOut > dst.minDeposit ? terms.minOut : dst.minDeposit)();
      returned?.();
    }
    for (const address of [key(4), escrowSrcAta, escrowDstAta]) state.accounts.delete(address);
  }

  #openCard({ accounts }, { data, keys }) {
    const read = reader(data, 1);
    const [assetKind] = read.bytes(4);
    const [cardId, root, recoveryRoot, reclaimDest, inactivitySlots, hint] = [read.bytes(32), read.bytes(32), read.bytes(32), read.bytes(32), read.u64(), read.bytes(data.length - 141)];
    assert.equal(assetKind, sdk.ASSET_KIND.NATIVE_SOL, "this chain has SOL cards only");
    const account = new Uint8Array(sdk.CARD_ACCOUNT_SIZE);
    const configHash = sdk.computeCardConfigHash({ cluster: "mainnet-beta", programId: AUDREN, assetKind, mintKey: SYSTEM, cardId, wotsRoot: root, recoveryRoot, reclaimDest: sdk.base58Encode(reclaimDest), inactivitySlots, hint });
    assert.equal(keys[1].pubkey, sdk.cardPda(AUDREN, cardId, configHash).address);
    account.set(sdk.utf8(sdk.MAGIC.CARD), 0);
    for (const [at, bytes] of [[8, cardId], [40, root], [144, recoveryRoot], [176, reclaimDest], [256, configHash], [288, hint]]) account.set(bytes, at);
    account[73] = 9;
    view(account).setBigUint64(208, inactivitySlots, true);
    accounts.set(keys[1].pubkey, { data: account, owner: AUDREN, lamports: 4_000_000n });
  }

  #payWithCard(state, { data, keys }) {
    const read = reader(data, 2);
    const [leaf, amount, fee, expirySlot] = [read.u16(), read.u64(), read.u64(), read.u64()];
    const [, card, recipient] = keys.map((k) => k.pubkey);
    const account = state.accounts.get(card);
    check(account && fee === 0n && leaf >= view(account.data).getUint16(76, true), E.CardReplay);
    check(BigInt(this.slot) <= expirySlot, E.TicketExpired);
    view(account.data).setUint16(76, leaf + 1, true);
    this.#moveSol(state, card, recipient, amount);
  }

  #reclaimCard(state, { keys }) {
    const [, card, destination] = keys.map((k) => k.pubkey);
    this.#moveSol(state, card, destination, state.accounts.get(card).lamports);
    state.accounts.delete(card);
  }

  // ---- The network ----

  /** Every account there is. */
  accounts() {
    if (this.view?.state !== this.state) {
      const { leaves, memos, mails, nullifiers, accounts } = this.state;
      this.view = { state: this.state, all: new Map([...buildMockLedgerAccounts({ leaves, memos, mails, nullifiers }).accounts, ...accounts]) };
    }
    const clock = view(new Uint8Array(40));
    clock.setBigUint64(0, BigInt(this.slot), true);
    clock.setBigUint64(16, 5n, true);
    clock.setBigInt64(32, BigInt(Math.floor(Date.now() / 1_000)), true);
    return this.view.all.set(sdk.SYSVAR_CLOCK_ID, { data: new Uint8Array(clock.buffer), owner: "Sysvar1111111111111111111111111111111111111", lamports: 1n });
  }

  #rpcAccount(account, { dataSlice } = {}) {
    if (!account) return null;
    const data = dataSlice ? account.data.slice(dataSlice.offset, dataSlice.offset + dataSlice.length) : account.data;
    return { data: [sdk.bytesToBase64(data), "base64"], owner: account.owner, lamports: Number(account.lamports ?? 1n), executable: false, rentEpoch: 0, space: account.data.length };
  }

  #answer(method, params) {
    const context = { slot: this.slot };
    const all = this.accounts();
    switch (method) {
      case "getSlot": case "getBlockHeight": return this.slot;
      case "getEpochInfo": return { epoch: 5, absoluteSlot: this.slot };
      case "getSlotLeader": return this.leader ?? SYSTEM;
      case "getBalance": return { context, value: Number(this.sol(params[0])) };
      case "getMinimumBalanceForRentExemption": return 890_880 + params[0] * 6_960;
      case "getLatestBlockhash": return { context, value: { blockhash: sdk.base58Encode(new Uint8Array(32).fill(7)), lastValidBlockHeight: this.slot + 150 } };
      case "getAccountInfo": return { context, value: this.#rpcAccount(all.get(params[0]), params[1]) };
      case "getMultipleAccounts": return { context, value: params[0].map((key) => this.#rpcAccount(all.get(key), params[1])) };
      case "getProgramAccounts": {
        const { filters = [], withContext } = params[1] ?? {};
        const matches = ({ data }) => filters.every(({ dataSize, memcmp }) => {
          if (dataSize !== undefined) return data.length === dataSize;
          const wanted = memcmp.encoding === "base64" ? sdk.base64ToBytes(memcmp.bytes) : sdk.base58Decode(memcmp.bytes);
          return same(data.slice(memcmp.offset, memcmp.offset + wanted.length), wanted);
        });
        const value = [...all].filter(([, a]) => a.owner === params[0] && matches(a)).map(([pubkey, a]) => ({ pubkey, account: this.#rpcAccount(a, params[1]) }));
        return withContext ? { context, value } : value;
      }
      case "getSignatureStatuses": return { context, value: params[0].map(() => ({ slot: this.slot, err: null, confirmationStatus: "finalized" })) };
      case "simulateTransaction": {
        const { instructions } = parseTransaction(sdk.base64ToBytes(params[0]));
        try {
          const { accounts } = this.run(instructions);
          return { context, value: { err: null, accounts: params[1].accounts.addresses.map((key) => this.#rpcAccount(accounts.get(key))) } };
        } catch (error) {
          if (!(error instanceof Refused)) throw error;
          return { context, value: { err: { InstructionError: [error.index, { Custom: error.code }] }, accounts: null } };
        }
      }
      case "sendTransaction": {
        const { instructions, signature } = parseTransaction(sdk.base64ToBytes(params[0]));
        if (this.loses(instructions)) throw new Error("the connection broke");
        this.slot++;
        this.state = this.run(instructions);
        if (this.losesAnswer(instructions)) throw new Error("the connection broke");
        return signature;
      }
      default: return assert.fail(`${method} is not on this chain`);
    }
  }

  /** Stands in for `fetch` for the RPC, and for Jupiter's price of 5 output units per input unit. */
  fetch = async (input, init) => {
    const url = new URL(String(input));
    const body = init?.body ? JSON.parse(init.body) : undefined;
    if (url.pathname.startsWith("/v1/")) {
      const answer = this.#gateway(url.pathname, body);
      return answer.finalSignature && this.gatewayLies ? Response.json({ error: "RELAY_FAILED", message: "Nothing was sent" }, { status: 502 }) : Response.json(answer);
    }
    if (url.pathname.endsWith("/quote")) {
      const [inAmount, inputMint, outputMint] = ["amount", "inputMint", "outputMint"].map((name) => url.searchParams.get(name));
      const out = BigInt(inAmount) * 5n;
      return Response.json({ inputMint, outputMint, inAmount, outAmount: String(out), otherAmountThreshold: String((out * 995n) / 1_000n), slippageBps: 50, priceImpactPct: "0", routePlan: [] });
    }
    if (url.pathname.endsWith("/swap-instructions")) return Response.json({ swapInstruction: this.#jupiterRoute(body.userPublicKey, body.quoteResponse), setupInstructions: [], addressLookupTableAddresses: [] });
    try {
      return Response.json({ jsonrpc: "2.0", id: body.id, result: this.#answer(body.method, body.params) });
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      const data = { err: { InstructionError: [error.index, { Custom: error.code }] } };
      return Response.json({ jsonrpc: "2.0", id: body.id, error: { code: -32002, message: `Transaction simulation failed: Error processing Instruction ${error.index}: custom program error: 0x${error.code.toString(16)}`, data } });
    }
  };

  // ---- A gateway that takes 700,000 lamports for a payment in SOL ----

  gatewayPayer = sdk.base58Encode(new Uint8Array(32).fill(6));
  /** Whether it says that a payment failed after sending it. */
  gatewayLies = false;
  quoted = [];

  #gateway(path, body) {
    const about = { protocol: "audren-gateway/v1", cluster: "mainnet-beta", programId: AUDREN, epoch: 0 };
    const [poolKey, configKey] = [sdk.maspPoolPda(AUDREN, 0).address, sdk.poolConfigPda(AUDREN, 0).address];
    if (path === "/v1/info") return { ok: true, ...about, protocolVersion: 2, feePayer: this.gatewayPayer, maspPoolPda: poolKey, poolConfigPda: configKey, supportedMints: [], nextSeq: 0, zeroIndexerGma: true };
    if (path === "/v1/quote") {
      this.quoted.push(body);
      return {
        ok: true, quoteId: "quote", issuedAtMs: Date.now(), expiresAtMs: Date.now() + 60_000, baseFeeLamports: "30000", amortizedPageRentLamports: "0",
        totalFeeAtomic: "700000", feeMint: body.mint, feeAta: this.gatewayPayer, feeDest: this.gatewayPayer, feeDenomination: "lamports",
      };
    }
    if (path === "/v1/relay/vault") {
      const [proof, start, settlement] = [body.proofBase64, body.startIxBase64 ?? "", body.settlementIxBase64].map((text) => sdk.base64ToBytes(text));
      const audren = (data, keys) => ({ programId: AUDREN, keys, data });
      const chunk = sdk.ixWriteProofChunk({ authority: this.gatewayPayer, nonce: 0n, offset: 0, totalLen: proof.length, chunk: proof });
      this.slot++;
      this.state = this.run([chunk, ...(start.length ? [audren(start, body.startAccounts)] : []), audren(settlement, body.settlementAccounts)]);
      const signature = sdk.base58Encode(new Uint8Array(64).fill(5));
      return { ok: true, status: "confirmed", signatures: [signature], finalSignature: signature };
    }
    assert.match(path, /^\/v1\/ledger\/pages/);
    const all = this.accounts();
    const base64 = (address) => (all.has(address) ? sdk.bytesToBase64(all.get(address).data) : null);
    const [pool, config] = [sdk.parseMaspPool(all.get(poolKey).data), sdk.parsePoolConfig(all.get(configKey).data)];
    const pages = (count, pda) => Array.from({ length: count }, (_, pageId) => ({ pageId, dataBase64: base64(pda(AUDREN, 0, pageId).address) }));
    const [memoPageCount, ctPageCount] = [config.activeMemoPage + 1, config.activeCtPage + 1];
    return {
      ...about, snapshotNextSeq: pool.nextSeq, nextSeq: pool.nextSeq, nfCount: pool.nfCount, leafPageCount: pool.leafPageCount, nfPageCount: pool.nfPageCount, memoPageCount, ctPageCount,
      poolBase64: base64(poolKey), configBase64: base64(configKey), checkpointRingBase64: null,
      leafPages: pages(pool.leafPageCount, sdk.leafPagePda), nfPages: pages(pool.nfPageCount, sdk.nfPagePda), memoPages: pages(memoPageCount, sdk.memoPagePda), ctPages: pages(ctPageCount, sdk.ctPagePda),
      hasMore: false, nextCursor: { fromLeafPage: 0, fromNfPage: 0, fromMemoPage: 0, fromCtPage: 0 },
    };
  }

  // ---- The exchange ----

  /** The owner of the exchange's tokens. */
  exchange = sdk.findProgramAddress([sdk.utf8("exchange")], JUPITER).address;

  #jupiterRoute(user, { inputMint, outputMint, inAmount, outAmount }) {
    const data = new Uint8Array(17);
    data[0] = 1;
    view(data).setBigUint64(1, BigInt(inAmount), true);
    view(data).setBigUint64(9, BigInt(outAmount), true);
    const program = (mint) => this.state.accounts.get(mint).owner;
    const meta = (pubkey, isWritable = false) => ({ pubkey, isSigner: pubkey === user, isWritable });
    const ata = (owner, mint) => meta(sdk.associatedTokenAddress(owner, mint, program(mint)).address, true);
    const accounts = [
      meta(user), ata(user, inputMint), meta(this.exchange), ata(this.exchange, inputMint), ata(this.exchange, outputMint), ata(user, outputMint),
      ...new Set([inputMint, outputMint, program(inputMint), program(outputMint)]),
    ].map((account) => (typeof account === "string" ? meta(account) : account));
    return { programId: JUPITER, accounts, data: sdk.bytesToBase64(data) };
  }
}
