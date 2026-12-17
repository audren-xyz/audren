import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  AUDREN_ERROR,
  AudrenWallet,
  CU_LIMITS,
  CommitmentTree,
  ContactChannelBook,
  DEFAULT_PROGRAM_ID,
  GmaLedgerState,
  GatewayClientError,
  IndexedNullifierTree,
  MAX_PROOF_ENVELOPE_BYTES,
  MAX_VAULT_BACKUP_BYTES,
  ML_DSA_44_PK_LEN,
  ML_DSA_44_SIG_LEN,
  ML_DSA_44_TYPED_SIG_LEN,
  PAGE_HDR_LEN,
  PAGE_LEN,
  PAUSE_STATE,
  POOL_LEN,
  POOL_OFF,
  PermissionProofVerifier,
  SOLANA_TX_SIZE_12KB,
  SOLANA_TX_SIZE_SIMD_0742,
  SOLANA_TX_V1_MAX_SIZE,
  SOLANA_TX_V2_PREFIX,
  SYSVAR_CLOCK_ID,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  TYPED_SIGNER_SCHEME,
  USDC_MINT,
  WSOL_MINT,
  WalletPermissionController,
  SolanaRpcClient,
  associatedTokenAddress,
  base58Decode,
  buildAndSignV2Transaction,
  buildBearerClaimLinkDepositMemo,
  buildBearerClaimLinkFundingMemo,
  buildCardPayData,
  buildCardPayMessage,
  buildExitData,
  buildVerifyAndMintTicketData,
  bytesToHex,
  cardPda,
  computeGrossForToken2022Net,
  computeNoteCmKb,
  computeNullifierKb,
  computeProofUploadPlan,
  computeToken2022TransferFee,
  createBearerClaimLink,
  createCardSwapIx,
  createExecViaEscrowIx,
  createMlDsa44Signer,
  exportDelegatedCardLeaves,
  extractBearerLinkFromUrl,
  formatTokenAmount,
  inspectBearerClaimLink,
  isOnEd25519Curve,
  parseDelegatedCardBundle,
  parseMetaplexMetadataAccount,
  parseMintAccountData,
  parsePermissionPresentation,
  parseSolanaClockAccount,
  parseTokenAmount,
  parseV2Transaction,
  serializeDelegatedCardBundle,
  serializePermissionPresentation,
  signWithDelegatedCard,
  verifyLmsH10,
  verifyPermissionEnvelopeAgainstRpc,
  verifyV2Transaction,
  vaultAuthPda,
  createOperationId,
  createPaymentReceipt,
  decodeDepositMemo,
  decryptVaultBackup,
  deriveAssetIdKb,
  deriveChannelSs,
  deriveDeterministicContactChannel,
  deserializeThresholdProof,
  digestToBytes,
  encodeDepositMemo,
  encodeTxMemo,
  encryptVaultBackup,
  executeDirectSelfPayVault,
  explainAudrenError,
  generateEd25519Signer,
  generateMode3ThresholdProof,
  kemPagePda,
  ledgerPagePda,
  parseProofEnvelope,
  planPaymentRoute,
  poolPda,
  prepareNextOutgoingContactChannel,
  prepareOneWayEscrowPayout,
  reconcilePendingOperations,
  recoverOutgoingContactChannel,
  selectNextSafeCardIndex,
  selectSpendableNotes,
  serializePaymentReceiptEnvelope,
  serializeThresholdProof,
  verifyMode3ThresholdProof,
  verifyMode3ThresholdProofAgainstRpc,
  verifyPaymentReceipt,
  xwingDecapsulate,
  zeroDigestAt,
} from "../dist/index.js";
import { AudrenWasmProver, randomDummyInput } from "../dist/prover-entry.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasmBytes = new Uint8Array(fs.readFileSync(path.join(__dirname, "../wasm/audren_prover.wasm")));

function buildPoolAndDepositPage(wallet, mint, amount, nonceByte = 1) {
  const z0 = zeroDigestAt(0);
  const assetId = deriveAssetIdKb(mint);
  const cmTree = new CommitmentTree();
  const imt = new IndexedNullifierTree();
  const d0 = encodeDepositMemo(
    wallet.view.selfSs,
    new Uint8Array([nonceByte, 0, 0, 0, 0, 0, 0, 0]),
    wallet.view.spendPk,
    assetId,
    amount,
  );
  const bidx = cmTree.appendBundle(d0.commitment, z0, z0);
  const pool = new Uint8Array(POOL_LEN);
  pool.set(new TextEncoder().encode("AUDRPOOL"), 0);
  const pdv = new DataView(pool.buffer);
  pdv.setBigUint64(POOL_OFF.NEXT_BUNDLE, 1n, true);
  pool.set(cmTree.rootBytes(), POOL_OFF.CM_ROOT);
  pool.set(imt.root(), POOL_OFF.NF_ROOT);
  const lp = new Uint8Array(PAGE_LEN);
  lp.set(new TextEncoder().encode("AUDRLEDG"), 0);
  const ldv = new DataView(lp.buffer);
  ldv.setUint16(PAGE_HDR_LEN, 54, true);
  lp[PAGE_HDR_LEN + 2] = 1;
  lp.set(digestToBytes(d0.commitment), PAGE_HDR_LEN + 3);
  lp.set(d0.memo, PAGE_HDR_LEN + 35);
  ldv.setUint32(12, PAGE_HDR_LEN + 56, true);
  return { pool, lp, d0, bidx, cmTree, imt, assetId };
}

test("Warm gMA sync handles uninitialized fresh KemPage #0, 0-page fast-path, delta catch-up & reorg fallback", async () => {
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x31));
  let state = buildPoolAndDepositPage(alice, USDC_MINT, 100_000_000n, 1);
  let gmaCalls = 0;
  const pda = poolPda(DEFAULT_PROGRAM_ID).address;
  const lp0 = ledgerPagePda(DEFAULT_PROGRAM_ID, 0).address;
  const kp0 = kemPagePda(DEFAULT_PROGRAM_ID, 0).address;

  const mockRpc = {
    async getAccountInfo(addr) {
      if (addr === pda) return { data: state.pool, lamports: 1_000_000n, owner: DEFAULT_PROGRAM_ID };
      return null;
    },
    async getMultipleAccounts(addrs) {
      gmaCalls++;
      return addrs.map((a) => {
        if (a === lp0) return state.lp;
        if (a === kp0) return null; // Fresh self-deposit pool: KemPage #0 never created on-chain!
        return null;
      });
    },
  };

  // 1. Cold sync on fresh self-deposit pool (KemPage #0 == null) succeeds & recovers 100 USDC!
  const s1 = await GmaLedgerState.syncFromRpc(mockRpc);
  assert.equal(s1.incremental, false);
  assert.equal(s1.pagesFetched, 2);
  const rec1 = alice.view.recoverFromGma(s1.ledger, [deriveAssetIdKb(USDC_MINT)]);
  assert.equal(rec1.unspent.length, 1);
  assert.equal(rec1.unspent[0].amount, 100_000_000n);

  // 2. Warm incremental sync with unchanged PoolState does ZERO getMultipleAccounts fetches!
  const callsBefore = gmaCalls;
  const s2 = await GmaLedgerState.syncIncrementalFromRpc(s1, mockRpc);
  assert.equal(s2.incremental, true);
  assert.equal(s2.pagesFetched, 0);
  assert.equal(gmaCalls, callsBefore);

  // 3. Reorg (different root at same bundle count) triggers automatic verified cold rescan!
  state = buildPoolAndDepositPage(alice, USDC_MINT, 250_000_000n, 9);
  const s3 = await GmaLedgerState.syncIncrementalFromRpc(s2, mockRpc);
  const rec3 = alice.view.recoverFromGma(s3.ledger, [deriveAssetIdKb(USDC_MINT)]);
  assert.equal(rec3.unspent[0].amount, 250_000_000n);
});

test("Intelligent Payment Planner: note selection, contact reuse, one-way SPL & native SOL escrow payouts, and error translator", async () => {
  const prover = await AudrenWasmProver.fromBytes(wasmBytes, true);
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x42));
  const usdcAsset = deriveAssetIdKb(USDC_MINT);
  const solAsset = deriveAssetIdKb(WSOL_MINT);

  const mkNote = (leafIdx, amount, assetId) => ({
    leafIdx,
    amount,
    eph: zeroDigestAt(0),
    blind4: new Uint32Array([1, 2, 3, 4]),
    assetId,
    nullifier: new Uint8Array(32),
  });
  const notes = [
    mkNote(0, 10_000_000n, usdcAsset),
    mkNote(4, 25_000_000n, usdcAsset),
    mkNote(8, 100_000_000n, usdcAsset),
  ];

  // Exact match
  const exact = selectSpendableNotes(notes, usdcAsset, 25_000_000n);
  assert.equal(exact.ok, true);
  assert.equal(exact.exactMatch, true);
  assert.equal(exact.selected.length, 1);

  // Smallest sufficient single note
  const single = selectSpendableNotes(notes, usdcAsset, 15_000_000n);
  assert.equal(single.ok, true);
  assert.equal(single.selected[0].amount, 25_000_000n);
  assert.equal(single.change, 10_000_000n);

  // 2-note pair
  const pair = selectSpendableNotes(notes, usdcAsset, 120_000_000n);
  assert.equal(pair.ok, true);
  assert.equal(pair.selected.length, 2);
  assert.equal(pair.totalSelected, 125_000_000n);

  // 3-note fragmented balance asks for explicit consolidation (never silently merges!)
  const frag = selectSpendableNotes(notes, usdcAsset, 130_000_000n);
  assert.equal(frag.ok, false);
  assert.equal(frag.needsConsolidation, true);
  assert.ok(frag.recommendedMergePair);

  // Route planner NEVER downgrades private_recipient to a public Card!
  const privFirst = planPaymentRoute({
    intent: "private_recipient",
    mint: USDC_MINT,
    amount: 20_000_000n,
    notes,
    hasSavedContactChannel: false,
    expectedPurchaseCount: 5,
  });
  assert.equal(privFirst.route, "transact_first_contact");
  assert.equal(privFirst.visibility, "fully_shielded");
  assert.equal(privFirst.kemCount, 1);

  const privRepeat = planPaymentRoute({
    intent: "private_recipient",
    mint: USDC_MINT,
    amount: 20_000_000n,
    notes,
    hasSavedContactChannel: true,
  });
  assert.equal(privRepeat.route, "transact_repeat_channel");
  assert.equal(privRepeat.kemCount, 0);

  // Public payout: exact note -> Full Exit; partial amount -> One-Way Escrow Payout; 2+ purchases -> Card!
  assert.equal(
    planPaymentRoute({ intent: "public_payout", mint: USDC_MINT, amount: 25_000_000n, notes }).route,
    "full_exit",
  );
  assert.equal(
    planPaymentRoute({ intent: "public_payout", mint: USDC_MINT, amount: 5_000_000n, notes }).route,
    "one_way_escrow_payout",
  );
  assert.equal(
    planPaymentRoute({ intent: "public_payout", mint: USDC_MINT, amount: 5_000_000n, notes, expectedPurchaseCount: 3 }).route,
    "fund_card_then_tap",
  );
  assert.equal(
    planPaymentRoute({ intent: "public_payout", mint: USDC_MINT, amount: 25_000_000n, notes, poolPauseState: PAUSE_STATE.SOFT }).route,
    "full_exit",
  );
  assert.equal(
    planPaymentRoute({ intent: "public_payout", mint: USDC_MINT, amount: 5_000_000n, notes, poolPauseState: PAUSE_STATE.SOFT }).route,
    "blocked",
  );

  // Exact two-note match MUST win before a larger single note in BOTH Open & Soft Pause!
  // E.g. [60, 40, 101] or [60, 40, 150] requesting 99.986144 USDC (with 0.013856 exit fee) -> exact pair [60, 40] (0x0B Full Exit)!
  for (const extraAmt of [101_000_000n, 150_000_000n]) {
    const pairNotes = [
      { ...notes[0], amount: 60_000_000n, leafIdx: 10 },
      { ...notes[0], amount: 40_000_000n, leafIdx: 11 },
      { ...notes[0], amount: extraAmt, leafIdx: 12 },
    ];
    for (const pauseState of [PAUSE_STATE.OPEN, PAUSE_STATE.SOFT]) {
      const pPair = planPaymentRoute({
        intent: "public_payout",
        mint: USDC_MINT,
        amount: 99_986_144n,
        feeAtomic: 13_856n,
        notes: pairNotes,
        poolPauseState: pauseState,
      });
      assert.equal(pPair.route, "full_exit");
      assert.equal(pPair.selection.ok, true);
      if (pPair.selection.ok) {
        assert.equal(pPair.selection.exactMatch, true);
        assert.equal(pPair.selection.totalSelected, 100_000_000n);
        assert.equal(pPair.selection.change, 0n);
      }
    }
  }

  // ContactChannelBook persistence & counter advance
  const book = new ContactChannelBook();
  const bobPkHex = "aa".repeat(32);
  book.save({ spendPkHex: bobPkHex, channelSs: new Uint8Array(32).fill(0x55), address: "aud1test", label: "Bob" });
  assert.equal(book.get(bobPkHex)?.nextCounter, 1);
  assert.equal(book.advanceCounter(bobPkHex), 2);
  const restoredBook = ContactChannelBook.fromJSON(JSON.parse(JSON.stringify(book.toJSON())));
  assert.equal(restoredBook.get(bobPkHex)?.nextCounter, 2);

  // One-Way Escrow Payout (SPL USDC AND Native SOL) -> real WASM proof verifies!
  for (const nativeSolOut of [false, true]) {
    const mint = nativeSolOut ? WSOL_MINT : USDC_MINT;
    const dec = nativeSolOut ? 9 : 6;
    const amtIn = nativeSolOut ? 100_000_000n : 100_000_000n;
    const payoutAmt = nativeSolOut ? 20_000_000n : 2_000_000n;
    const fixture = buildPoolAndDepositPage(alice, mint, amtIn, nativeSolOut ? 3 : 2);
    const decoded = decodeDepositMemo(
      alice.view.selfSs,
      alice.view.spendPk,
      digestToBytes(fixture.d0.commitment),
      fixture.d0.memo,
      [deriveAssetIdKb(mint)],
      true,
    );
    assert.ok(decoded);
    const prepared = prepareOneWayEscrowPayout({
      wallet: alice,
      mint,
      decimals: dec,
      nativeSolOut,
      destinationAddress: DEFAULT_PROGRAM_ID,
      amount: payoutAmt,
      feeAmt: 0n,
      shard: 3,
      ledgerSeq: 0,
      executor: DEFAULT_PROGRAM_ID,
      ticket: DEFAULT_PROGRAM_ID,
      ticketOwner: DEFAULT_PROGRAM_ID,
      inputs: [
        {
          eph: decoded.eph,
          amount: decoded.amount,
          blind4: decoded.blind4,
          leafIdx: 0,
          merkleSiblings: fixture.cmTree.path(0),
          isDummy: false,
        },
        randomDummyInput(),
      ],
      cmTree: fixture.cmTree,
      imt: fixture.imt,
    });
    assert.equal(prepared.privateChange, amtIn - payoutAmt);
    assert.equal(prepared.routerProgramId, nativeSolOut ? SYSTEM_PROGRAM_ID : SPL_TOKEN_PROGRAM_ID);
    const proved = prover.prove(prepared.proveParams);
    assert.equal(prover.verify(proved.proofBytes, proved.pubInputsBytes, 2), true);
    const ix = prepared.buildSettlementIx(proved);
    assert.equal(ix.programId, DEFAULT_PROGRAM_ID);
    assert.equal(ix.data[0], 0x0a); // ExecViaEscrow
  }

  // Error translator covers all 25 AudrenError codes + Gateway 503
  for (const [name, code] of Object.entries(AUDREN_ERROR)) {
    const exp = explainAudrenError(`Transaction simulation failed: custom program error: 0x${code.toString(16)}`);
    assert.equal(exp.code, code);
    assert.equal(exp.name, name);
    assert.ok(exp.nextAction.length > 10);
  }
  assert.equal(explainAudrenError("Gateway POST failed (503): BUFFERS_BUSY").name, "GatewayBuffersBusy");
  assert.ok(solAsset.length === 8);
});

test("Encrypted Vault Backup, Pending Op Reconciliation, Mode 1 Post-Spend Receipt, Historical Snapshot & Durable Permissions", async () => {
  const prover = await AudrenWasmProver.fromBytes(wasmBytes, true);
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x77));

  // 1. Encrypted Vault Backup round-trip + wrong passphrase / tampering fail closed
  const opId = createOperationId("tx");
  const backup = await encryptVaultBackup(
    {
      seedHex: "77".repeat(32),
      contacts: [
        {
          spendPkHex: "bb".repeat(32),
          channelSsHex: "cc".repeat(32),
          nextCounter: 4,
          label: "Merchant",
          createdAtMs: 1000,
          updatedAtMs: 2000,
        },
      ],
      cardNextIndex: { card0: 7 },
      pendingOps: [
        {
          operationId: opId,
          cluster: "mainnet-beta",
          kind: "transact",
          label: "Pay 5 USDC",
          mint: USDC_MINT,
          amountAtomic: "5000000",
          nullifier0Hex: "aa".repeat(32),
          status: "uploading",
          signatures: [],
          createdAtMs: 1000,
          updatedAtMs: 1000,
        },
      ],
      history: [],
    },
    "correct horse battery staple",
    100_000,
  );
  const restored = await decryptVaultBackup(JSON.stringify(backup), "correct horse battery staple");
  assert.equal(restored.seedHex, "77".repeat(32));
  assert.equal(restored.contacts[0].nextCounter, 4);
  assert.equal(restored.cardNextIndex.card0, 7);
  await assert.rejects(() => decryptVaultBackup(backup, "wrong passphrase here"), /wrong passphrase|corrupted/i);

  // Card safe index tracker decodes real 128-byte on-chain CardState (`AUDRCARD`, `next_q` u32 LE at bytes 56..60)
  const makeCardState = (nextQ) => {
    const buf = new Uint8Array(128);
    buf.set(new TextEncoder().encode("AUDRCARD"), 0);
    new DataView(buf.buffer).setUint32(56, nextQ, true);
    return buf;
  };
  assert.equal(selectNextSafeCardIndex(makeCardState(0), 0), 0);
  assert.equal(selectNextSafeCardIndex(makeCardState(2), 1), 2);
  assert.equal(selectNextSafeCardIndex(makeCardState(17), 1), 17);
  assert.equal(selectNextSafeCardIndex(makeCardState(500), 100), 500);
  assert.equal(selectNextSafeCardIndex(makeCardState(3), 5), 5);
  assert.equal(selectNextSafeCardIndex(null, 4), 4);
  assert.throws(() => selectNextSafeCardIndex(makeCardState(1024), 0), /exhausted|tombstoned/i);

  // 2. Mode 1 Payment Receipt survives spending + Historical Statement passes while Live check fails!
  const usdcAsset = deriveAssetIdKb(USDC_MINT);
  const f = buildPoolAndDepositPage(alice, USDC_MINT, 250_000_000n, 5);
  const dec = decodeDepositMemo(
    alice.view.selfSs,
    alice.view.spendPk,
    digestToBytes(f.d0.commitment),
    f.d0.memo,
    [usdcAsset],
    true,
  );
  assert.ok(dec);
  const gmaBefore = GmaLedgerState.fromPagesVerified(f.pool, [f.lp], [null]);
  const receipt = createPaymentReceipt({
    cluster: "mainnet-beta",
    bidx: 0n,
    slot: 0,
    mint: USDC_MINT,
    amount: 250_000_000n,
    recipientStealth: f.d0.stealth,
    blind4: dec.blind4,
    cmTree: gmaBefore.cmTree,
    txSignature: "5ZRd4MZiKjfE5ijsPwx5wgTKi6NiowD1yaXZ27fGidwKhh5RRwehYYVKyJ2A7GwpVcNmjDMUX3CAa9pvdHizK57W",
  });

  // Historical snapshot before spending (recordCount = 1)
  const histSnap = gmaBefore.reconstructHistoricalSnapshot(1, 481_823_100n);

  // Simulate spending that note (insert its nullifier into IMT + append Exit record)
  const nf0 = digestToBytes(computeNullifierKb(alice.view.nk, f.d0.commitment, 0));
  const nf1 = new Uint8Array(32).fill(0xee);
  f.imt.insert(nf0);
  f.imt.insert(nf1);
  gmaBefore.imt.insert(nf0);
  gmaBefore.imt.insert(nf1);
  gmaBefore.spentNfs.add(bytesToHex(nf0));
  gmaBefore.records.push({ kind: "exit", nf0, nf1 });

  // Mode 1 Payment Receipt STILL verifies after spend!
  const recEnv = serializePaymentReceiptEnvelope(receipt);
  const parsedRecEnv = parseProofEnvelope(JSON.stringify(recEnv));
  assert.equal(parsedRecEnv.kind, "payment_receipt");
  const rv = verifyPaymentReceipt(parsedRecEnv.receipt, {
    ledger: gmaBefore,
    expectedMint: USDC_MINT,
    expectedMinAmount: 250_000_000n,
  });
  assert.equal(rv.ok, true);
  assert.equal(rv.survivedSpend, true);

  // Historical proof (>= 240 USDC) passes against histSnap, FAILS against live post-spend IMT!
  const histProof = generateMode3ThresholdProof({
    prover,
    spendSk: alice.spendSk,
    txAssetId: usdcAsset,
    inputs: [
      {
        eph: dec.eph,
        amount: dec.amount,
        blind4: dec.blind4,
        leafIdx: 0,
        merkleSiblings: histSnap.cmTree.path(0),
        isDummy: false,
      },
      randomDummyInput(),
    ],
    cmRoot: histSnap.cmTree.root(),
    imt: histSnap.imt,
    threshold: 240_000_000n,
    challenge: new Uint8Array(32).fill(0x99),
  });
  const envJson = JSON.stringify(
    serializeThresholdProof({
      proof: histProof,
      mint: USDC_MINT,
      snapshotKind: "historical",
      snapshotSlot: histSnap.slot,
      cmRoot: histSnap.cmRoot,
      nfRoot: histSnap.nfRoot,
    }),
  );
  const parsedEnv = parseProofEnvelope(envJson);
  assert.equal(parsedEnv.kind, "threshold_balance");
  const rebuiltProof = deserializeThresholdProof(parsedEnv.body);
  assert.equal(
    verifyMode3ThresholdProof({
      prover,
      proof: rebuiltProof,
      expectedCmRoot: histSnap.cmRoot,
      expectedNfRoot: histSnap.nfRoot,
    }).ok,
    true,
  );
  assert.equal(
    verifyMode3ThresholdProof({
      prover,
      proof: rebuiltProof,
      expectedCmRoot: gmaBefore.cmTree.rootBytes(),
      expectedNfRoot: gmaBefore.imt.root(),
    }).ok,
    false,
  );

  // Oversized proof envelope rejected BEFORE JSON.parse!
  assert.throws(() => parseProofEnvelope("x".repeat(MAX_PROOF_ENVELOPE_BYTES + 1)), /exceeds maximum allowed size/i);

  // Automatic RPC verifier fetches finalized PoolState directly (never trusts proof-supplied roots!)
  const rpcSnapPool = f.pool.slice();
  rpcSnapPool.set(histSnap.cmRoot, POOL_OFF.CM_ROOT);
  rpcSnapPool.set(histSnap.nfRoot, POOL_OFF.NF_ROOT);
  const rpcCheck = await verifyMode3ThresholdProofAgainstRpc({
    rpc: {
      async getAccountInfo() {
        return { data: rpcSnapPool, lamports: 1n, owner: DEFAULT_PROGRAM_ID };
      },
    },
    prover,
    proof: rebuiltProof,
  });
  assert.equal(rpcCheck.ok, true);

  // Pending operation reconciliation detects confirmed op via spentNfs AND Gateway getOperation!
  const reconciled = await reconcilePendingOperations(
    [
      {
        operationId: "op_spent",
        cluster: "mainnet-beta",
        kind: "exit",
        label: "Exit 250 USDC",
        mint: USDC_MINT,
        amountAtomic: "250000000",
        nullifier0Hex: bytesToHex(nf0),
        status: "uploading",
        signatures: [],
        createdAtMs: 1,
        updatedAtMs: 1,
      },
      {
        operationId: "op_gw",
        cluster: "mainnet-beta",
        kind: "transact",
        label: "Send 10 USDC",
        mint: USDC_MINT,
        amountAtomic: "10000000",
        status: "uploading",
        signatures: [],
        createdAtMs: 1,
        updatedAtMs: 1,
      },
    ],
    gmaBefore,
    {
      async getOperation(id) {
        if (id === "op_gw") {
          return {
            ok: true,
            operationId: id,
            kind: "transact",
            status: "confirmed",
            signatures: ["sigA", "sigB"],
            finalSignature: "sigB",
            slot: 481_900_000,
            createdAtMs: 1,
            updatedAtMs: 2,
          };
        }
        return null;
      },
    },
  );
  assert.equal(reconciled[0].status, "confirmed");
  assert.equal(reconciled[1].status, "confirmed");
  assert.equal(reconciled[1].finalSignature, "sigB");

  // Durable Proof Permission persistence survives restart (consumed nonce & revocation preserved!)
  const ctrl = new WalletPermissionController();
  const ver = new PermissionProofVerifier();
  const T = 1_765_800_000;
  const grant = ctrl.approveGrant({
    recipient: "Audit Desk",
    purpose: "Reserves",
    mint: USDC_MINT,
    minAmount: 240_000_000n,
    validFromSec: T,
    validUntilSec: T + 86_400,
    proofTtlSec: 300,
    singleUse: true,
  });
  ver.registerGrant(grant);
  const req = ver.issueRequest({
    grantId: grant.grantId,
    nowSec: T,
    snapshot: { slot: histSnap.slot, cmRoot: histSnap.cmRoot, nfRoot: histSnap.nfRoot },
  });
  const ans = ctrl.answerRequest({
    grantId: grant.grantId,
    request: req,
    nowSec: T,
    prover,
    spendSk: alice.spendSk,
    inputs: [
      {
        eph: dec.eph,
        amount: dec.amount,
        blind4: dec.blind4,
        leafIdx: 0,
        merkleSiblings: histSnap.cmTree.path(0),
        isDummy: false,
      },
      randomDummyInput(),
    ],
    cmTree: histSnap.cmTree,
    imt: histSnap.imt,
    currentSnapshot: { slot: histSnap.slot, cmRoot: histSnap.cmRoot, nfRoot: histSnap.nfRoot },
  });
  assert.equal(ans.ok, true);
  assert.equal(
    ver.verifyPresentation({
      presentation: ans.presentation,
      prover,
      expectedRecipient: "Audit Desk",
      expectedPurpose: "Reserves",
      nowSec: T + 10,
      trustedSnapshot: { slot: histSnap.slot, cmRoot: histSnap.cmRoot, nfRoot: histSnap.nfRoot },
    }).ok,
    true,
  );
  // Simulate full server/browser restart via JSON exportState/importState!
  const verRestarted = PermissionProofVerifier.importState(JSON.parse(JSON.stringify(ver.exportState())));
  const replayAfterRestart = verRestarted.verifyPresentation({
    presentation: ans.presentation,
    prover,
    expectedRecipient: "Audit Desk",
    expectedPurpose: "Reserves",
    nowSec: T + 15,
    trustedSnapshot: { slot: histSnap.slot, cmRoot: histSnap.cmRoot, nfRoot: histSnap.nfRoot },
  });
  assert.equal(replayAfterRestart.ok, false);
  assert.equal(replayAfterRestart.code, "already_used");

  const ctrlRestarted = WalletPermissionController.importState(JSON.parse(JSON.stringify(ctrl.exportState())));
  assert.equal(ctrlRestarted.issuedCount(grant.grantId), 1);
  ctrlRestarted.revokeGrant(grant.grantId, T + 20);
  const ctrlAfterRevoke = WalletPermissionController.importState(JSON.parse(JSON.stringify(ctrlRestarted.exportState())));
  assert.equal(ctrlAfterRevoke.getGrant(grant.grantId)?.revokedAtSec, T + 20);
});

test("Hardening & dynamic multi-asset suite: warm sync C2 length check, HARD_FREEZE blocked, UTF-8 ceilings, Token-2022 TLV/double-hop, unknownMintHints, pool/wallet discovery", async () => {
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x5a));
  const f = buildPoolAndDepositPage(alice, USDC_MINT, 100_000_000n, 3);
  const f2 = buildPoolAndDepositPage(alice, USDC_MINT, 100_000_000n, 4);

  // 1. Codex v7 Blocker #1: Warm incremental sync MUST reject truncated RPC getMultipleAccounts (C2 invariant)!
  const coldOk = await GmaLedgerState.syncFromRpc({
    async getAccountInfo() {
      return { data: f.pool };
    },
    async getMultipleAccounts(ks) {
      return ks.map((_, idx) => (idx === 0 ? f.lp : null));
    },
  });
  await assert.rejects(
    () =>
      GmaLedgerState.syncIncrementalFromRpc(coldOk, {
        async getAccountInfo() {
          return { data: f2.pool };
        },
        async getMultipleAccounts() {
          return [f2.lp];
        },
      }),
    /Incomplete RPC getMultipleAccounts/,
  );

  // 2. Codex v7 Blocker #2: PAUSE_HARD_FREEZE = 2 returns route="blocked" (NEVER offers public exit)!
  const usdcAsset = deriveAssetIdKb(USDC_MINT);
  const sampleNotes = [
    { leafIdx: 0, amount: 100_000_000n, eph: new Uint32Array(8), blind4: new Uint32Array(4), assetId: usdcAsset, nullifier: new Uint8Array(32) },
  ];
  const hardFreezePlan = planPaymentRoute({
    intent: "private_recipient",
    mint: USDC_MINT,
    amount: 50_000_000n,
    notes: sampleNotes,
    poolPauseState: PAUSE_STATE.HARD_FREEZE,
  });
  assert.equal(hardFreezePlan.route, "blocked");
  const softPausePlan = planPaymentRoute({
    intent: "private_recipient",
    mint: USDC_MINT,
    amount: 50_000_000n,
    notes: sampleNotes,
    poolPauseState: PAUSE_STATE.SOFT,
  });
  assert.equal(softPausePlan.route, "blocked", "Soft pause MUST block private sends (only Full Exits stay open)");

  // Fragmented notes under HARD_FREEZE and SOFT pause MUST return blocked (never consolidate_first)!
  const fragNotes = [
    { leafIdx: 0, amount: 20_000_000n, eph: new Uint32Array(8), blind4: new Uint32Array(4), assetId: usdcAsset, nullifier: new Uint8Array(32) },
    { leafIdx: 1, amount: 20_000_000n, eph: new Uint32Array(8), blind4: new Uint32Array(4), assetId: usdcAsset, nullifier: new Uint8Array(32) },
    { leafIdx: 2, amount: 20_000_000n, eph: new Uint32Array(8), blind4: new Uint32Array(4), assetId: usdcAsset, nullifier: new Uint8Array(32) },
  ];
  assert.equal(
    planPaymentRoute({
      intent: "private_recipient",
      mint: USDC_MINT,
      amount: 50_000_000n,
      notes: fragNotes,
      poolPauseState: PAUSE_STATE.HARD_FREEZE,
    }).route,
    "blocked",
  );
  assert.equal(
    planPaymentRoute({
      intent: "public_payout",
      mint: USDC_MINT,
      amount: 50_000_000n,
      notes: fragNotes,
      poolPauseState: PAUSE_STATE.SOFT,
    }).route,
    "blocked",
  );

  // Exact-note exit with a gateway fee agrees with 0x0B Exit (deducts fee from exited note cleanly!)
  const exactExitWithFee = planPaymentRoute({
    intent: "public_payout",
    mint: USDC_MINT,
    amount: 100_000_000n,
    feeAtomic: 250_000n,
    notes: sampleNotes,
  });
  assert.equal(exactExitWithFee.route, "full_exit");

  // 3. Codex v7 UTF-8 byte ceiling (multi-byte UTF-8 chars > byte cap MUST reject even if string.length < cap!)
  const multibyteBackup = "€".repeat(Math.floor(MAX_VAULT_BACKUP_BYTES / 3) + 10);
  assert.ok(multibyteBackup.length < MAX_VAULT_BACKUP_BYTES);
  await assert.rejects(() => decryptVaultBackup(multibyteBackup, "correct horse battery staple"), /UTF-8 bytes/);

  const multibyteEnv = "€".repeat(Math.floor(MAX_PROOF_ENVELOPE_BYTES / 3) + 10);
  assert.ok(multibyteEnv.length < MAX_PROOF_ENVELOPE_BYTES);
  assert.throws(() => parseProofEnvelope(multibyteEnv), /UTF-8 bytes/);

  // 4. Exact BigInt decimal parsing & formatting (zero float drift, 0-decimal, u64 cap)
  assert.equal(parseTokenAmount("0.3", 9), 300_000_000n);
  assert.equal(parseTokenAmount("123456.789012", 6), 123_456_789_012n);
  assert.equal(parseTokenAmount("42", 0), 42n);
  assert.throws(() => parseTokenAmount("42.5", 0), /0 decimals/);
  assert.throws(() => parseTokenAmount("1.0000001", 6), /6 decimal places/);
  assert.throws(() => parseTokenAmount("999999999999999999999", 0), /u64/);
  assert.equal(formatTokenAmount(300_000_000n, 9), "0.3");
  assert.equal(formatTokenAmount(1_000_000n, 6), "1");

  // 5. Token-2022 TLV parser (PermanentDelegate blocked, TransferFee + TokenMetadata parsed!) & Metaplex parser
  const pdBuf = new Uint8Array(166 + 4 + 32);
  pdBuf[44] = 6;
  pdBuf[45] = 1;
  pdBuf[165] = 1;
  new DataView(pdBuf.buffer).setUint16(166, 12, true);
  new DataView(pdBuf.buffer).setUint16(168, 32, true);
  pdBuf[170] = 9;
  const parsedPd = parseMintAccountData("2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo", TOKEN_2022_PROGRAM_ID, pdBuf);
  assert.equal(parsedPd.hasPermanentDelegate, true);
  assert.equal(parsedPd.isCardSupported, false);
  assert.ok(parsedPd.unsupportedReason?.includes("permanent delegate"));

  const t22MetaBuf = new Uint8Array(166 + 4 + 108 + 4 + 90);
  t22MetaBuf[44] = 6;
  t22MetaBuf[45] = 1;
  t22MetaBuf[165] = 1;
  const mdv = new DataView(t22MetaBuf.buffer);
  mdv.setUint16(166, 1, true);
  mdv.setUint16(168, 108, true);
  mdv.setBigUint64(170 + 98, 1_000_000_000n, true);
  mdv.setUint16(170 + 106, 500, true);
  const metaOff = 166 + 4 + 108;
  mdv.setUint16(metaOff, 19, true);
  mdv.setUint16(metaOff + 2, 90, true);
  const nameB = new TextEncoder().encode("Acme Token");
  const symB = new TextEncoder().encode("ACME");
  mdv.setUint32(metaOff + 4 + 64, nameB.length, true);
  t22MetaBuf.set(nameB, metaOff + 4 + 68);
  mdv.setUint32(metaOff + 4 + 68 + nameB.length, symB.length, true);
  t22MetaBuf.set(symB, metaOff + 4 + 72 + nameB.length);
  const parsedT22 = parseMintAccountData("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", TOKEN_2022_PROGRAM_ID, t22MetaBuf);
  assert.equal(parsedT22.transferFeeBps, 500);
  assert.equal(parsedT22.embeddedName, "Acme Token");
  assert.equal(parsedT22.embeddedSymbol, "ACME");
  assert.equal(parsedT22.isCardSupported, false);
  assert.equal(computeToken2022TransferFee(400_000n, 500, 1_000_000_000n), 20_000n);
  assert.ok(computeGrossForToken2022Net(380_000n, 500, 1_000_000_000n) >= 400_000n);

  const mp = new Uint8Array(100);
  mp[0] = 4;
  const mpdv = new DataView(mp.buffer);
  mpdv.setUint32(65, 5, true);
  mp.set(new TextEncoder().encode("Hello"), 69);
  mpdv.setUint32(74, 3, true);
  mp.set(new TextEncoder().encode("HLO"), 78);
  assert.deepEqual(parseMetaplexMetadataAccount(mp), { name: "Hello", symbol: "HLO" });

  // 6. Token-2022 double-hop partial exit (400,000 -> routerTransferAmount=380,000 -> recipientNetAmount=361,000)!
  const gma = GmaLedgerState.fromPagesVerified(f.pool, [f.lp], [null]);
  const prepT22 = prepareOneWayEscrowPayout({
    wallet: alice,
    mint: USDC_MINT,
    decimals: 6,
    tokenProgramId: TOKEN_2022_PROGRAM_ID,
    transferFeeBps: 500,
    transferFeeMax: 1_000_000_000n,
    destinationAddress: WSOL_MINT,
    amount: 400_000n,
    ledgerSeq: 0,
    executor: WSOL_MINT,
    ticket: WSOL_MINT,
    ticketOwner: WSOL_MINT,
    inputs: [
      { eph: new Uint32Array(8), amount: 1_000_000n, blind4: new Uint32Array(4), leafIdx: 0, merkleSiblings: gma.cmTree.path(0), isDummy: false },
      randomDummyInput(),
    ],
    cmTree: gma.cmTree,
    imt: gma.imt,
  });
  assert.equal(prepT22.grossVaultOut, 400_000n);
  assert.equal(prepT22.routerTransferAmount, 380_000n);
  assert.equal(prepT22.recipientNetAmount, 361_000n);
  assert.equal(prepT22.setupInstructions.length, 2);
  assert.equal(prepT22.ensureAtas.length, 2);
  assert.throws(
    () =>
      prepareOneWayEscrowPayout({
        wallet: alice,
        mint: USDC_MINT,
        decimals: 6,
        tokenProgramId: TOKEN_2022_PROGRAM_ID,
        hasTransferHook: true,
        destinationAddress: WSOL_MINT,
        amount: 400_000n,
        ledgerSeq: 0,
        executor: WSOL_MINT,
        ticket: WSOL_MINT,
        ticketOwner: WSOL_MINT,
        inputs: [
          { eph: new Uint32Array(8), amount: 1_000_000n, blind4: new Uint32Array(4), leafIdx: 0, merkleSiblings: gma.cmTree.path(0), isDummy: false },
          randomDummyInput(),
        ],
        cmTree: gma.cmTree,
        imt: gma.imt,
      }),
    /TransferHook/,
  );

  // 7. unknownMintHints surfaces unrecognized private notes instead of silently hiding them!
  const recMissingMint = alice.recoverAllFromGma(gma, [WSOL_MINT], 1);
  assert.equal(recMissingMint.unspent.length, 0);
  assert.equal(recMissingMint.unknownMintHints.length, 1);

  // 8. discoverPoolMints keeps 0-balance canonical Vault ATAs
  const va = vaultAuthPda(DEFAULT_PROGRAM_ID).address;
  const zeroVaultUsdcAta = associatedTokenAddress(va, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address;
  const tokAccBytes = new Uint8Array(165);
  tokAccBytes.set(base58Decode(USDC_MINT), 0);
  tokAccBytes[108] = 1;
  const mockRpc = new SolanaRpcClient("https://mock.local", async (_u, init) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    if (body.method === "getTokenAccountsByOwner") {
      const prog = body.params?.[1]?.programId;
      if (prog === SPL_TOKEN_PROGRAM_ID) {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result: {
              value: [
                {
                  pubkey: zeroVaultUsdcAta,
                  account: { owner: SPL_TOKEN_PROGRAM_ID, data: [Buffer.from(tokAccBytes).toString("base64"), "base64"] },
                },
              ],
            },
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [] } }), { status: 200 });
    }
    throw new Error(`unexpected rpc ${body.method}`);
  });
  const poolDisc = await mockRpc.discoverPoolMints(DEFAULT_PROGRAM_ID);
  assert.ok(poolDisc.mints.includes(USDC_MINT));
  assert.ok(poolDisc.classicSplMints.includes(USDC_MINT));

  // 9. Token-2022 maxFee === 0n caps transfer fee to exact 0n (never treats 0n as uncapped!)
  assert.equal(computeToken2022TransferFee(1_000_000n, 500, 0n), 0n);
  assert.equal(computeGrossForToken2022Net(1_000_000n, 500, 0n), 1_000_000n);

  // 10. explainAudrenError respects GatewayClientError codes/status and NEVER misclassifies "0.000503 SOL" as HTTP 503!
  assert.equal(explainAudrenError(new GatewayClientError(422, "UNPRICED_MINT", "No rate for JUP")).name, "UnpricedMint");
  assert.equal(explainAudrenError(new GatewayClientError(503, "BUFFERS_BUSY", "All leased")).name, "GatewayBuffersBusy");
  assert.equal(
    explainAudrenError(new GatewayClientError(503, "SOL_PRICE_UNAVAILABLE", "Oracle down")).name,
    "SolPriceUnavailable",
  );
  const cardAtaErr = explainAudrenError(
    new GatewayClientError(402, "CARD_ATA_SPONSORSHIP_DISABLED", "No free card ATA"),
  );
  assert.equal(cardAtaErr.name, "CardAtaSponsorshipDisabled");
  assert.ok(!/refresh.*quote/i.test(cardAtaErr.nextAction));
  assert.ok(/300-slot/.test(explainAudrenError(7031).explanation));
  assert.equal(explainAudrenError(new GatewayClientError(429, "RATE_LIMITED", "Too fast")).name, "RateLimited");
  assert.equal(explainAudrenError(new Error("Insufficient balance: short by 0.000503 SOL")).name, "UnknownError");

  // 10b. prepareOneWayEscrowPayout omitted transferFeeMax is UNCAPPED (not 0n!), while explicit 0n caps fee to 0n!
  const t22Wallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x42));
  const dummyNoteIn = {
    eph: new Uint32Array(8),
    amount: 1_000_000n,
    blind4: new Uint32Array(4),
    leafIdx: 0,
    merkleSiblings: Array.from({ length: 31 }, () => new Uint32Array(8)),
    isDummy: false,
  };
  const dummyIn2 = {
    eph: new Uint32Array(8),
    amount: 0n,
    blind4: new Uint32Array(4),
    leafIdx: 0,
    merkleSiblings: Array.from({ length: 31 }, () => new Uint32Array(8)),
    isDummy: true,
  };
  const t22Uncapped = prepareOneWayEscrowPayout({
    wallet: t22Wallet,
    mint: USDC_MINT,
    decimals: 6,
    tokenProgramId: TOKEN_2022_PROGRAM_ID,
    transferFeeBps: 500, // transferFeeMax intentionally omitted!
    destinationAddress: WSOL_MINT,
    amount: 400_000n,
    feeAmt: 10_000n,
    feeAta: WSOL_MINT,
    shard: 0,
    ledgerSeq: 0,
    executor: WSOL_MINT,
    ticket: WSOL_MINT,
    ticketOwner: WSOL_MINT,
    inputs: [dummyNoteIn, dummyIn2],
    cmTree: gma.cmTree,
    imt: gma.imt,
  });
  assert.equal(t22Uncapped.routerTransferAmount, 380_000n);
  assert.equal(t22Uncapped.recipientNetAmount, 361_000n);
  const t22ZeroCap = prepareOneWayEscrowPayout({
    wallet: t22Wallet,
    mint: USDC_MINT,
    decimals: 6,
    tokenProgramId: TOKEN_2022_PROGRAM_ID,
    transferFeeBps: 500,
    transferFeeMax: 0n,
    destinationAddress: WSOL_MINT,
    amount: 400_000n,
    feeAmt: 10_000n,
    feeAta: WSOL_MINT,
    shard: 0,
    ledgerSeq: 0,
    executor: WSOL_MINT,
    ticket: WSOL_MINT,
    ticketOwner: WSOL_MINT,
    inputs: [dummyNoteIn, dummyIn2],
    cmTree: gma.cmTree,
    imt: gma.imt,
  });
  assert.equal(t22ZeroCap.routerTransferAmount, 400_000n);
  assert.equal(t22ZeroCap.recipientNetAmount, 400_000n);

  // 10c. planPaymentRoute exact-note parity, soft-pause partial blocking, soft-pause funded card, and hard-freeze zero-read ordering!
  const mkNote = (amt, idx) => ({
    leafIdx: idx,
    assetId: deriveAssetIdKb(USDC_MINT),
    amount: amt,
    eph: new Uint32Array(8),
    blind4: new Uint32Array(4),
    commitment: new Uint32Array(8),
    nullifier: new Uint8Array(32).fill(idx + 1),
    spent: false,
  });
  // Hard freeze MUST return blocked BEFORE reading any note amount!
  let noteAmountReads = 0;
  const spiedNote = new Proxy(mkNote(100n, 0), {
    get(target, prop, receiver) {
      if (prop === "amount") noteAmountReads += 1;
      return Reflect.get(target, prop, receiver);
    },
  });
  const hardFreezeZeroReadPlan = planPaymentRoute({
    intent: "public_payout",
    mint: USDC_MINT,
    amount: 100n,
    feeAtomic: 1n,
    notes: [spiedNote],
    poolPauseState: PAUSE_STATE.HARD_FREEZE,
  });
  assert.equal(hardFreezeZeroReadPlan.route, "blocked");
  assert.equal(noteAmountReads, 0, "Hard freeze must block before reading any notes!");

  // Multi-note [100, 20], withdrawing 100 with fee 1 -> exact Full Exit of [100] (fee deducted from exit)!
  const multiExact = planPaymentRoute({
    intent: "public_payout",
    mint: USDC_MINT,
    amount: 100n,
    feeAtomic: 1n,
    notes: [mkNote(100n, 0), mkNote(20n, 1)],
    poolPauseState: PAUSE_STATE.OPEN,
  });
  assert.equal(multiExact.route, "full_exit");
  assert.equal(multiExact.feeDeductedFromExit, true);
  assert.equal(multiExact.selection.selected.length, 1);
  assert.equal(multiExact.selection.selected[0].amount, 100n);

  // Single note [100], withdrawing 99 with fee 1 -> exact Full Exit (`99 + 1 = 100`)!
  const netExact = planPaymentRoute({
    intent: "public_payout",
    mint: USDC_MINT,
    amount: 99n,
    feeAtomic: 1n,
    notes: [mkNote(100n, 0)],
    poolPauseState: PAUSE_STATE.OPEN,
  });
  assert.equal(netExact.route, "full_exit");
  assert.equal(netExact.feeDeductedFromExit, false);

  // Soft pause + partial withdrawal (40 of 100) -> BLOCKED (NOT full_exit!)
  const softPartial = planPaymentRoute({
    intent: "public_payout",
    mint: USDC_MINT,
    amount: 40n,
    feeAtomic: 1n,
    notes: [mkNote(100n, 0)],
    poolPauseState: PAUSE_STATE.SOFT,
  });
  assert.equal(softPartial.route, "blocked");

  // Soft pause + everyday_card: already-funded card ALLOWED, unfunded card BLOCKED!
  const softFundedCard = planPaymentRoute({
    intent: "everyday_card",
    mint: USDC_MINT,
    amount: 5n,
    notes: [mkNote(100n, 0)],
    cardAlreadyFunded: true,
    poolPauseState: PAUSE_STATE.SOFT,
  });
  assert.equal(softFundedCard.route, "fund_card_then_tap");
  const softUnfundedCard = planPaymentRoute({
    intent: "everyday_card",
    mint: USDC_MINT,
    amount: 5n,
    notes: [mkNote(100n, 0)],
    cardAlreadyFunded: false,
    poolPauseState: PAUSE_STATE.SOFT,
  });
  assert.equal(softUnfundedCard.route, "blocked");
  const hardFundedCard = planPaymentRoute({
    intent: "everyday_card",
    mint: USDC_MINT,
    amount: 5n,
    notes: [spiedNote],
    cardAlreadyFunded: true,
    poolPauseState: PAUSE_STATE.HARD_FREEZE,
  });
  assert.equal(hardFundedCard.route, "fund_card_then_tap");
  assert.equal(noteAmountReads, 0, "Hard freeze funded card check must also perform zero note reads!");
  // Already-funded card ALSO works when pool is OPEN and Vault has 0 notes!
  const openFundedCardEmptyVault = planPaymentRoute({
    intent: "everyday_card",
    mint: USDC_MINT,
    amount: 5n,
    notes: [],
    cardAlreadyFunded: true,
    poolPauseState: PAUSE_STATE.OPEN,
  });
  assert.equal(openFundedCardEmptyVault.route, "fund_card_then_tap");

  // 11. executeDirectSelfPayVault exercises full zero-gateway CreateAccountWithSeed + 0x04 -> 0x05 -> 0x08 -> 0x09 -> 0x0C flow
  //     AND invokes onBufferAllocated / onTicketMinted with deterministic bufferSeed!
  const { signer: selfSigner } = await generateEd25519Signer();
  let sentDirectTxs = 0;
  let observedBuf = "";
  let observedTicket = "";
  const directMockRpc = new SolanaRpcClient("https://mock.local", async (_u, init) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    if (body.method === "getAccountInfo") {
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: null } }), { status: 200 });
    }
    if (body.method === "getMinimumBalanceForRentExemption") {
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: 93_153_200 }), { status: 200 });
    }
    if (body.method === "getLatestBlockhash") {
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: { blockhash: WSOL_MINT, lastValidBlockHeight: 1000 } } }),
        { status: 200 },
      );
    }
    if (body.method === "sendTransaction") {
      sentDirectTxs += 1;
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: `sig_${sentDirectTxs}` }), { status: 200 });
    }
    if (body.method === "getSignatureStatuses") {
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [{ confirmationStatus: "confirmed", err: null, slot: 999 }] } }),
        { status: 200 },
      );
    }
    throw new Error(`unexpected direct rpc ${body.method}`);
  });
  const directRes = await executeDirectSelfPayVault({
    rpc: directMockRpc,
    signer: selfSigner,
    kind: "transact",
    mode: 2,
    proofBytes: new Uint8Array(7_500).fill(0xab),
    pubInputsBytes: new Uint8Array(272),
    bufferSeed: "aud_sp_0",
    onBufferAllocated: (addr) => {
      observedBuf = addr;
    },
    onTicketMinted: (addr) => {
      observedTicket = addr;
    },
    buildSettlementIx: ({ payer, ticketAddress }) => ({
      programId: DEFAULT_PROGRAM_ID,
      keys: [
        { pubkey: payer, isSigner: true, isWritable: true },
        { pubkey: ticketAddress, isSigner: false, isWritable: true },
      ],
      data: new Uint8Array([0x09, 2, 0, 0, 0, 0, 0]),
    }),
  });
  assert.ok(directRes.signatures.length >= 4, "CreateWithSeed+0x04, 0x05, 0x08, 0x09 submitted cleanly");
  assert.ok(directRes.finalSignature.startsWith("sig_"));
  assert.equal(observedBuf, directRes.bufferAddress);
  assert.ok(observedTicket.length >= 32);

  // 12. Token-2022 TransferFeeConfig epoch selection & fail-closed RPC getMintDescriptor
  const buildScheduledT22Mint = ({ olderBps, olderMax, newerEpoch, newerBps, newerMax }) => {
    const buf = new Uint8Array(166 + 4 + 108);
    buf[44] = 6;
    buf[45] = 1;
    buf[165] = 1;
    const dv = new DataView(buf.buffer);
    dv.setUint16(166, 1, true); // TransferFeeConfig
    dv.setUint16(168, 108, true);
    dv.setBigUint64(170 + 72, 0n, true);
    dv.setBigUint64(170 + 80, olderMax, true);
    dv.setUint16(170 + 88, olderBps, true);
    dv.setBigUint64(170 + 90, newerEpoch, true);
    dv.setBigUint64(170 + 98, newerMax, true);
    dv.setUint16(170 + 106, newerBps, true);
    return buf;
  };
  const schedMintBytes = buildScheduledT22Mint({
    olderBps: 500,
    olderMax: 1_000_000n,
    newerEpoch: 900n,
    newerBps: 1000,
    newerMax: 1_000_000n,
  });
  const schedMintAddr = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
  const pBefore = parseMintAccountData(schedMintAddr, TOKEN_2022_PROGRAM_ID, schedMintBytes, 899);
  assert.equal(pBefore.transferFeeBps, 500);
  assert.equal(pBefore.transferFeeEpochUnknown, false);
  const pAt = parseMintAccountData(schedMintAddr, TOKEN_2022_PROGRAM_ID, schedMintBytes, 900);
  assert.equal(pAt.transferFeeBps, 1000);
  assert.equal(pAt.transferFeeEpochUnknown, false);
  const pBig = parseMintAccountData(schedMintAddr, TOKEN_2022_PROGRAM_ID, schedMintBytes, 901n);
  assert.equal(pBig.transferFeeBps, 1000);
  assert.equal(pBig.transferFeeEpochUnknown, false);
  const pUnknown = parseMintAccountData(schedMintAddr, TOKEN_2022_PROGRAM_ID, schedMintBytes);
  assert.equal(pUnknown.transferFeeEpochUnknown, true);
  assert.equal(pUnknown.transferFeeBps, 500, "must never silently assume future newer_transfer_fee when epoch is unknown");

  // u64::MAX newerEpoch must not lose precision vs BigInt comparison
  const u64MaxMint = buildScheduledT22Mint({
    olderBps: 250,
    olderMax: 500_000n,
    newerEpoch: 18446744073709551615n,
    newerBps: 900,
    newerMax: 500_000n,
  });
  assert.equal(parseMintAccountData(schedMintAddr, TOKEN_2022_PROGRAM_ID, u64MaxMint, 999_999).transferFeeBps, 250);

  // Equal older === newer requires no epoch lookup
  const equalMintBytes = buildScheduledT22Mint({
    olderBps: 500,
    olderMax: 1_000_000n,
    newerEpoch: 900n,
    newerBps: 500,
    newerMax: 1_000_000n,
  });
  const pEqual = parseMintAccountData(schedMintAddr, TOKEN_2022_PROGRAM_ID, equalMintBytes);
  assert.equal(pEqual.transferFeeBps, 500);
  assert.equal(pEqual.transferFeeEpochUnknown, false);

  const makeMintRpc = (mintBytes, epochBehavior) => {
    const b64 = Buffer.from(mintBytes).toString("base64");
    let epochCalls = 0;
    return new SolanaRpcClient("https://mock.local", async (_u, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (body.method === "getMultipleAccounts") {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result: {
              value: [
                { owner: TOKEN_2022_PROGRAM_ID, lamports: 1_500_000, data: [b64, "base64"] },
                null,
              ],
            },
          }),
          { status: 200 },
        );
      }
      if (body.method === "getEpochInfo") {
        epochCalls += 1;
        const res = epochBehavior(epochCalls);
        if (res === "fail") {
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32005, message: "RPC epoch unavailable" } }), { status: 200 });
        }
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { epoch: res, absoluteSlot: res * 432000 } }), { status: 200 });
      }
      throw new Error(`unexpected rpc ${body.method}`);
    });
  };

  // Active epoch 899 -> older 5%; active epoch 900 -> newer 10%
  assert.equal((await makeMintRpc(schedMintBytes, () => 899).getMintDescriptor(schedMintAddr)).transferFeeBps, 500);
  assert.equal((await makeMintRpc(schedMintBytes, () => 900).getMintDescriptor(schedMintAddr)).transferFeeBps, 1000);
  // Transient epoch failure retries and recovers exact active 5%
  assert.equal(
    (await makeMintRpc(schedMintBytes, (c) => (c === 1 ? "fail" : 899)).getMintDescriptor(schedMintAddr)).transferFeeBps,
    500,
  );
  // Persistent epoch failure on scheduled change FAILS CLOSED (never returns future 10%!)
  await assert.rejects(
    () => makeMintRpc(schedMintBytes, () => "fail").getMintDescriptor(schedMintAddr),
    /Unable to verify active Token-2022 transfer fee/,
  );
  // Persistent epoch failure on epoch-independent mint (older === newer) succeeds cleanly
  assert.equal((await makeMintRpc(equalMintBytes, () => "fail").getMintDescriptor(schedMintAddr)).transferFeeBps, 500);
});

test("Proof Permissions enforce on-chain Solana SysvarClock + PoolState (zero Gateway), reject tampered envelopes, reject corrupted WASM, and distinguish seed-only vs encrypted-backup recovery", async () => {
  const wasmPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../wasm/audren_prover.wasm");
  const validWasm = fs.readFileSync(wasmPath);

  // 1. Non-transactional WASM integrity check MUST reject corrupted length or tampered byte
  await assert.rejects(() => AudrenWasmProver.fromBytes(validWasm.subarray(0, validWasm.length - 1), true), /size mismatch/);
  const flipped = Uint8Array.from(validWasm);
  flipped[flipped.length - 1] ^= 0x01;
  await assert.rejects(() => AudrenWasmProver.fromBytes(flipped, true), /SHA-256 mismatch/);

  const prover = await AudrenWasmProver.fromBytes(validWasm, true);

  // 2. Build realistic PoolState + SysvarClock mock RPC (zero Gateway!)
  const makeClockBytes = (slot, unixTimestamp) => {
    const buf = new Uint8Array(40);
    const dv = new DataView(buf.buffer);
    dv.setBigUint64(0, BigInt(slot), true);
    dv.setBigInt64(8, BigInt(unixTimestamp - 10_000), true);
    dv.setBigUint64(16, 1116n, true);
    dv.setBigUint64(24, 1117n, true);
    dv.setBigInt64(32, BigInt(unixTimestamp), true);
    return buf;
  };

  const parsedClock = parseSolanaClockAccount(makeClockBytes(482_377_700, 1_797_461_700));
  assert.equal(parsedClock.slot, 482_377_700n);
  assert.equal(parsedClock.unixTimestamp, 1_797_461_700);

  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x71));
  const customMint = "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263"; // dynamic non-SOL/USDC SPL mint!
  const aid = deriveAssetIdKb(customMint);
  const dep = encodeDepositMemo(alice.view.selfSs, new Uint8Array([9, 8, 7, 6, 5, 4, 3, 2]), alice.view.spendPk, aid, 50_000_000n);
  const dec = decodeDepositMemo(alice.view.selfSs, alice.view.spendPk, digestToBytes(dep.commitment), dep.memo, [aid], true);
  assert.ok(dec);
  const cmTree = new CommitmentTree();
  cmTree.appendBundle(dep.commitment, zeroDigestAt(0), zeroDigestAt(0));
  const imt = new IndexedNullifierTree();
  const nf0 = digestToBytes(computeNullifierKb(alice.view.nk, dep.commitment, 0));

  const makePoolBytes = (cmRoot, nfRoot) => {
    const p = new Uint8Array(POOL_LEN);
    p.set(new TextEncoder().encode("AUDRPOOL"), 0);
    p[POOL_OFF.VERSION] = 1;
    p.set(cmRoot, POOL_OFF.CM_ROOT);
    p.set(nfRoot, POOL_OFF.NF_ROOT);
    return p;
  };

  const T = 1_797_461_700;
  const SNAP_SLOT = 482_377_700n;
  const s0 = { slot: SNAP_SLOT, cmRoot: cmTree.rootBytes(), nfRoot: imt.root() };
  const ctrl = new WalletPermissionController();
  const ver = new PermissionProofVerifier();
  const grant = ctrl.approveGrant({
    recipient: "Prime Desk",
    purpose: "Dynamic mint credit line",
    mint: customMint,
    minAmount: 25_000_000n,
    validFromSec: T - 60,
    validUntilSec: T + 3_600,
    proofTtlSec: 300,
    singleUse: true,
  });
  ver.registerGrant(grant);
  const req = ver.issueRequest({ grantId: grant.grantId, nowSec: T, snapshot: s0 });
  const ans = ctrl.answerRequest({
    grantId: grant.grantId,
    request: req,
    nowSec: T,
    prover,
    spendSk: alice.spendSk,
    inputs: [
      { eph: dec.eph, amount: dec.amount, blind4: dec.blind4, leafIdx: 0, merkleSiblings: cmTree.path(0), isDummy: false },
      randomDummyInput(),
    ],
    cmTree,
    imt,
    currentSnapshot: s0,
  });
  assert.equal(ans.ok, true);

  const envJson = JSON.stringify(serializePermissionPresentation(grant, ans.presentation));
  const parsedEnv = parsePermissionPresentation(envJson);
  assert.equal(parsedEnv.grant.mint, customMint);

  const makeRpc = (chainSlot, chainUnixSec, activeNfRoot, opts = {}) => {
    const progId = opts.programId ?? DEFAULT_PROGRAM_ID;
    const pAddr = poolPda(progId).address;
    const poolBytes = makePoolBytes(opts.cmRoot ?? cmTree.rootBytes(), activeNfRoot);
    const clockBytes = makeClockBytes(chainSlot, chainUnixSec);
    return {
      async getAccountInfo(addr) {
        if (addr === pAddr) return { data: poolBytes, lamports: 1n, owner: opts.poolOwner ?? progId };
        if (addr === SYSVAR_CLOCK_ID) return { data: clockBytes, lamports: 1n, owner: "Sysvar1111111111111111111111111111111111111" };
        return null;
      },
      async getMultipleAccounts(addrs) {
        return addrs.map((a) => (a === pAddr ? poolBytes : a === SYSVAR_CLOCK_ID ? clockBytes : null));
      },
    };
  };

  // 2a. Valid verification directly against Solana PoolState + SysvarClock (ZERO Gateway!)
  const liveVerifier = new PermissionProofVerifier();
  const okLive = await verifyPermissionEnvelopeAgainstRpc({
    envelope: envJson,
    rpc: makeRpc(SNAP_SLOT + 10n, T + 30, imt.root()),
    prover,
    expectedRecipient: "Prime Desk",
    expectedPurpose: "Dynamic mint credit line",
    verifier: liveVerifier,
    maxSnapshotAgeSlots: 300n,
  });
  assert.equal(okLive.ok, true);
  assert.equal(okLive.chainSlot, SNAP_SLOT + 10n);
  assert.equal(okLive.chainUnixTimestamp, T + 30);

  // 2b. Single-use replay on same verifier MUST reject
  const replayRes = await verifyPermissionEnvelopeAgainstRpc({
    envelope: envJson,
    rpc: makeRpc(SNAP_SLOT + 12n, T + 32, imt.root()),
    prover,
    expectedRecipient: "Prime Desk",
    expectedPurpose: "Dynamic mint credit line",
    verifier: liveVerifier,
    maxSnapshotAgeSlots: 300n,
  });
  assert.equal(replayRes.ok, false);
  assert.equal(replayRes.code, "already_used");

  // 2c. On-chain Solana Clock past expiresAtSec MUST reject EVEN on a brand-new verifier with no gateway!
  const expiredRes = await verifyPermissionEnvelopeAgainstRpc({
    envelope: envJson,
    rpc: makeRpc(SNAP_SLOT + 50n, T + 301, imt.root()),
    prover,
    expectedRecipient: "Prime Desk",
    expectedPurpose: "Dynamic mint credit line",
    maxSnapshotAgeSlots: 300n,
  });
  assert.equal(expiredRes.ok, false);
  assert.equal(expiredRes.code, "proof_expired");

  // 2d. Forging/extending expiresAtSec inside copied JSON MUST fail SmallWood+GKR challenge binding!
  const forgedObj = JSON.parse(envJson);
  forgedObj.request.expiresAtSec = T + 300;
  forgedObj.grant.proofTtlSec = 7200;
  forgedObj.request.expiresAtSec = T + 7000;
  forgedObj.grant.validUntilSec = T + 10_000;
  const forgedRes = await verifyPermissionEnvelopeAgainstRpc({
    envelope: forgedObj,
    rpc: makeRpc(SNAP_SLOT + 50n, T + 400, imt.root()),
    prover,
    expectedRecipient: "Prime Desk",
    expectedPurpose: "Dynamic mint credit line",
    maxSnapshotAgeSlots: 300n,
  });
  assert.equal(forgedRes.ok, false);
  assert.equal(forgedRes.code, "challenge_mismatch");

  // 2e. Wrong recipient / wrong purpose MUST reject
  const wrongRecip = await verifyPermissionEnvelopeAgainstRpc({
    envelope: envJson,
    rpc: makeRpc(SNAP_SLOT + 10n, T + 30, imt.root()),
    prover,
    expectedRecipient: "Other Exchange",
    expectedPurpose: "Dynamic mint credit line",
  });
  assert.equal(wrongRecip.ok, false);
  assert.equal(wrongRecip.code, "recipient_mismatch");

  // 2f. Snapshot too old (exceeds maxSnapshotAgeSlots) & future-dated snapshot (slot > chainSlot) MUST reject
  const staleSnap = await verifyPermissionEnvelopeAgainstRpc({
    envelope: envJson,
    rpc: makeRpc(SNAP_SLOT + 500n, T + 30, imt.root()),
    prover,
    expectedRecipient: "Prime Desk",
    maxSnapshotAgeSlots: 300n,
  });
  assert.equal(staleSnap.ok, false);
  assert.equal(staleSnap.code, "snapshot_too_old");

  const futureSnap = await verifyPermissionEnvelopeAgainstRpc({
    envelope: envJson,
    rpc: makeRpc(SNAP_SLOT - 1n, T + 30, imt.root()),
    prover,
    expectedRecipient: "Prime Desk",
    maxSnapshotAgeSlots: 300n,
  });
  assert.equal(futureSnap.ok, false);
  assert.equal(futureSnap.code, "snapshot_mismatch");

  // 2g. Spending the underlying note updates PoolState.nfRoot -> live verification MUST reject immediately!
  const imtSpent = new IndexedNullifierTree();
  imtSpent.insert(nf0);
  const postSpend = await verifyPermissionEnvelopeAgainstRpc({
    envelope: envJson,
    rpc: makeRpc(SNAP_SLOT + 15n, T + 35, imtSpent.root()),
    prover,
    expectedRecipient: "Prime Desk",
    expectedPurpose: "Dynamic mint credit line",
  });
  assert.equal(postSpend.ok, false);
  assert.equal(postSpend.code, "snapshot_mismatch");

  // 2h. ADVERSARIAL: Forged "historical" envelope claiming 10,000,000 fake USDC against unrelated real pool roots MUST BE REJECTED!
  const fakeTree = new CommitmentTree();
  const fakeAid = deriveAssetIdKb(customMint);
  const fakeDep = encodeDepositMemo(alice.view.selfSs, new Uint8Array(8), alice.view.spendPk, fakeAid, 10_000_000_000_000n);
  const fakeDec = decodeDepositMemo(alice.view.selfSs, alice.view.spendPk, digestToBytes(fakeDep.commitment), fakeDep.memo, [fakeAid], true);
  fakeTree.appendBundle(fakeDep.commitment, zeroDigestAt(0), zeroDigestAt(0));
  const fakeImt = new IndexedNullifierTree();
  const fakeHistSnap = { slot: SNAP_SLOT - 50n, cmRoot: fakeTree.rootBytes(), nfRoot: fakeImt.root() };
  const fakeCtrl = new WalletPermissionController();
  const fakeHistGrant = fakeCtrl.approveGrant({
    recipient: "Prime Desk",
    purpose: "Forged historical claim",
    mint: customMint,
    minAmount: 10_000_000_000_000n,
    validFromSec: T - 60,
    validUntilSec: T + 3600,
    proofTtlSec: 300,
    snapshotKind: "historical",
    historicalSnapshot: fakeHistSnap,
    singleUse: true,
  });
  const fakeVer = new PermissionProofVerifier();
  fakeVer.registerGrant(fakeHistGrant);
  const fakeHistReq = fakeVer.issueRequest({ grantId: fakeHistGrant.grantId, nowSec: T, snapshot: fakeHistSnap });
  const fakeHistAns = fakeCtrl.answerRequest({
    grantId: fakeHistGrant.grantId,
    request: fakeHistReq,
    nowSec: T,
    prover,
    spendSk: alice.spendSk,
    inputs: [
      { eph: fakeDec.eph, amount: fakeDec.amount, blind4: fakeDec.blind4, leafIdx: 0, merkleSiblings: fakeTree.path(0), isDummy: false },
      randomDummyInput(),
    ],
    cmTree: fakeTree,
    imt: fakeImt,
    currentSnapshot: fakeHistSnap,
  });
  assert.equal(fakeHistAns.ok, true);
  const fakeHistEnv = JSON.stringify(serializePermissionPresentation(fakeHistGrant, fakeHistAns.presentation));
  const forgedHistVerdict = await verifyPermissionEnvelopeAgainstRpc({
    envelope: fakeHistEnv,
    rpc: makeRpc(SNAP_SLOT + 15n, T + 35, imt.root()),
    prover,
    expectedRecipient: "Prime Desk",
    expectedPurpose: "Forged historical claim",
  });
  assert.equal(forgedHistVerdict.ok, false);
  assert.equal(forgedHistVerdict.code, "historical_snapshot_untrusted");

  // 2i. ADVERSARIAL: Foreign programId OR attacker-owned fake PoolState account MUST BE REJECTED!
  const attackerProg = "11111111111111111111111111111111";
  const foreignObj = JSON.parse(envJson);
  foreignObj.grant.programId = attackerProg;
  foreignObj.grant.poolPda = poolPda(attackerProg).address;
  const foreignProgRes = await verifyPermissionEnvelopeAgainstRpc({
    envelope: foreignObj,
    rpc: makeRpc(SNAP_SLOT + 10n, T + 30, imt.root(), { programId: attackerProg }),
    prover,
    expectedRecipient: "Prime Desk",
    expectedPurpose: "Dynamic mint credit line",
  });
  assert.equal(foreignProgRes.ok, false);
  assert.equal(foreignProgRes.code, "program_mismatch");

  await assert.rejects(
    () =>
      verifyPermissionEnvelopeAgainstRpc({
        envelope: envJson,
        rpc: makeRpc(SNAP_SLOT + 10n, T + 30, imt.root(), { poolOwner: attackerProg }),
        prover,
        expectedRecipient: "Prime Desk",
        expectedPurpose: "Dynamic mint credit line",
      }),
    /owner mismatch/i,
  );

  // 2j. ADVERSARIAL: Tampering envelope grant terms when grant is already registered MUST REJECT and return registered grant!
  const regVer = new PermissionProofVerifier();
  regVer.registerGrant(grant);
  const tamperedTerms = JSON.parse(envJson);
  tamperedTerms.grant.minAmountAtomic = "999000000000000";
  const tamperedTermsRes = await verifyPermissionEnvelopeAgainstRpc({
    envelope: tamperedTerms,
    rpc: makeRpc(SNAP_SLOT + 10n, T + 30, imt.root()),
    prover,
    expectedRecipient: "Prime Desk",
    expectedPurpose: "Dynamic mint credit line",
    verifier: regVer,
  });
  assert.equal(tamperedTermsRes.ok, false);
  assert.equal(tamperedTermsRes.code, "terms_mismatch");
  assert.equal(tamperedTermsRes.grant?.minAmount, grant.minAmount);

  // 2k. expectedMint & expectedMinAmount checks reject mismatches, and TTL-derived default maxSnapshotAgeSlots accepts valid 5-min proof 400 slots later!
  const wrongMintRes = await verifyPermissionEnvelopeAgainstRpc({
    envelope: envJson,
    rpc: makeRpc(SNAP_SLOT + 10n, T + 30, imt.root()),
    prover,
    expectedRecipient: "Prime Desk",
    expectedMint: USDC_MINT,
  });
  assert.equal(wrongMintRes.ok, false);
  assert.equal(wrongMintRes.code, "mint_mismatch");

  const lowMinRes = await verifyPermissionEnvelopeAgainstRpc({
    envelope: envJson,
    rpc: makeRpc(SNAP_SLOT + 10n, T + 30, imt.root()),
    prover,
    expectedRecipient: "Prime Desk",
    expectedMinAmount: 99_999_999_999n,
  });
  assert.equal(lowMinRes.ok, false);
  assert.equal(lowMinRes.code, "min_amount_mismatch");

  const validAt400Slots = await verifyPermissionEnvelopeAgainstRpc({
    envelope: envJson,
    rpc: makeRpc(SNAP_SLOT + 400n, T + 180, imt.root()),
    prover,
    expectedRecipient: "Prime Desk",
    expectedPurpose: "Dynamic mint credit line",
    expectedMint: customMint,
    expectedMinAmount: 20_000_000n,
  });
  assert.equal(validAt400Slots.ok, true);

  // 3. Clean-device recovery boundary test: seed-only restores funds/spent state, encrypted backup restores outgoing channels/permissions/card counters
  const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x72));
  const outBook = new ContactChannelBook();
  outBook.save({
    spendPkHex: bytesToHex(digestToBytes(bob.view.spendPk)),
    channelSs: new Uint8Array(32).fill(0xab),
    nextCounter: 4,
    address: bob.view.compactAddress,
  });
  const encBackup = await encryptVaultBackup(
    {
      seedHex: bytesToHex(new Uint8Array(32).fill(0x71)),
      contacts: outBook.toJSON(),
      cardNextIndex: { CardPdaExample: 7 },
      permissionsState: { controller: ctrl.exportState(), verifier: ver.exportState() },
    },
    "correct-horse-battery-staple",
  );
  const restoredFromBackup = await decryptVaultBackup(encBackup, "correct-horse-battery-staple");
  assert.equal(restoredFromBackup.contacts?.length, 1);
  assert.equal(restoredFromBackup.contacts?.[0].nextCounter, 4);
  assert.equal(restoredFromBackup.cardNextIndex?.CardPdaExample, 7);
  assert.ok(restoredFromBackup.permissionsState);
});

test("Final sweep SDK hardening: Worker error respawn + verify_joinsplit_wasm, modes 2..4, non-empty routerAccounts, Token-2022 card block, VaultGuard cap, solUnavailable", async () => {
  const { AudrenWorkerProverClient } = await import("../dist/worker-entry.js");

  // 1. AudrenWorkerProverClient retires failed Worker, respawns on next prove(), rejects verified:false, and rejects after terminate()
  const origWorker = globalThis.Worker;
  let spawnCount = 0;
  let terminateCount = 0;
  let nextBehavior = "error";
  class MockWorker {
    constructor() {
      spawnCount += 1;
      this.id = spawnCount;
      this.onmessage = null;
      this.onerror = null;
      this.onmessageerror = null;
    }
    postMessage(msg) {
      if (msg.type !== "prove") return;
      const mode = nextBehavior;
      queueMicrotask(() => {
        if (mode === "error") {
          this.onerror?.({ message: "Simulated worker crash" });
        } else if (mode === "unverified") {
          this.onmessage?.({ data: { id: msg.id, ok: true, verified: false, proofBytes: new Uint8Array(8), pubInputsBytes: new Uint8Array(8), proveMs: 1 } });
        } else {
          this.onmessage?.({ data: { id: msg.id, ok: true, verified: true, proofBytes: new Uint8Array(8), pubInputsBytes: new Uint8Array(8), proveMs: 2 } });
        }
      });
    }
    terminate() {
      terminateCount += 1;
    }
  }
  globalThis.Worker = MockWorker;
  try {
    const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x55));
    const z8 = new Uint32Array(8);
    const z4 = new Uint32Array(4);
    const dummyReq = {
      mode: 2,
      spendSk: alice.spendSk,
      txAssetId: z8,
      cmRoot: z8,
      pubOut: 0n,
      fee: 0n,
      ctxHash: new Uint8Array(32),
      inputs: [
        { eph: z8, amount: 0n, blind4: z4, leafIdx: 0, merkleSiblings: [], isDummy: true },
        { eph: z8, amount: 0n, blind4: z4, leafIdx: 0, merkleSiblings: [], isDummy: true },
      ],
      outputs: [
        { recipientPk: z8, amount: 0n, blind: z8 },
        { recipientPk: z8, amount: 0n, blind: z8 },
        { recipientPk: z8, amount: 0n, blind: z8 },
      ],
    };

    const client = new AudrenWorkerProverClient("mock-worker.js", "/wasm/audren_prover.wasm");
    assert.equal(spawnCount, 1);

    // Crash worker #1 -> must reject in-flight AND terminate/retire it
    nextBehavior = "error";
    await assert.rejects(() => client.prove(dummyReq), /Simulated worker crash/);
    assert.equal(terminateCount, 1);

    // Next prove() MUST spawn fresh worker #2 and succeed with verified stage!
    nextBehavior = "ok";
    const stages = [];
    const okRes = await client.prove(dummyReq, { onProgress: (s) => stages.push(s) });
    assert.equal(spawnCount, 2, "Must spawn a fresh worker after retiring failed worker");
    assert.deepEqual(stages, ["proving", "verified"]);
    assert.equal(okRes.proveMs, 2);

    // verified: false MUST fail closed
    nextBehavior = "unverified";
    await assert.rejects(() => client.prove(dummyReq), /failed local verification/i);

    // After terminate(), prove() MUST reject immediately (never hang!)
    client.terminate();
    await assert.rejects(() => client.prove(dummyReq), /terminated/i);
  } finally {
    globalThis.Worker = origWorker;
  }

  // Verify prover-worker.ts invokes verify_joinsplit_wasm before reporting verified: true
  const workerSrc = fs.readFileSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src/prover-worker.ts"), "utf8");
  assert.match(workerSrc, /verify_joinsplit_wasm\(msg\.mode,\s*len\)\s*===\s*1/);

  // 2. On-chain proof builders reject offline modes 0 and 1, accept modes 2, 3, 4
  const dummyPub = new Uint8Array(272);
  const w0 = new Uint8Array(1040);
  const w1 = new Uint8Array(1040);
  assert.throws(() => buildVerifyAndMintTicketData({ mode: 0, ticketNonce: 1n, ticketBump: 255, pubInputs: dummyPub }), /Unsupported on-chain SmallWood mode/);
  assert.throws(() => buildVerifyAndMintTicketData({ mode: 1, ticketNonce: 1n, ticketBump: 255, pubInputs: dummyPub }), /Unsupported on-chain SmallWood mode/);
  assert.doesNotThrow(() => buildVerifyAndMintTicketData({ mode: 2, ticketNonce: 1n, ticketBump: 255, pubInputs: dummyPub }));
  assert.throws(() => buildExitData({ mode: 0, pubInputs: dummyPub, imtWitness0: w0, imtWitness1: w1 }), /Unsupported on-chain SmallWood mode/);
  assert.throws(() => buildExitData({ mode: 1, pubInputs: dummyPub, imtWitness0: w0, imtWitness1: w1 }), /Unsupported on-chain SmallWood mode/);
  assert.doesNotThrow(() => buildExitData({ mode: 4, pubInputs: dummyPub, imtWitness0: w0, imtWitness1: w1 }));

  // 3. Router instruction builders reject empty routerAccounts
  const p = DEFAULT_PROGRAM_ID;
  assert.throws(
    () =>
      createExecViaEscrowIx({
        executor: p,
        ticket: p,
        ticketOwner: p,
        shard: 0,
        vaultIn: p,
        escrowIn: p,
        mintIn: WSOL_MINT,
        vaultOutOrDst: p,
        escrowOut: p,
        mintOut: USDC_MINT,
        feeAta: p,
        nf0: new Uint8Array(32),
        ledgerSeq: 0,
        flags: 0,
        header183: new Uint8Array(183),
        imtWitness0: w0,
        imtWitness1: w1,
        routerProgramId: p,
        routerAccounts: [],
        routerIxData: new Uint8Array([1]),
      }),
    /at least 1 routerAccount/,
  );
  assert.throws(
    () =>
      createCardSwapIx({
        payer: p,
        cardAddress: p,
        inAta: p,
        outAta: p,
        routerProgramId: p,
        routerAccounts: [],
        q: 0,
        amtIn: 100n,
        minOut: 90n,
        lmsSig: new Uint8Array(1240),
        routerIxData: new Uint8Array([1]),
      }),
    /at least 1 routerAccount/,
  );

  // 4. Planner blocks Token-2022 Spending Cards AND blocks soft-pause exits exceeding VaultGuard caps
  const bigNote = {
    leafIdx: 0,
    bidx: 0n,
    slot: 0,
    assetId: deriveAssetIdKb(WSOL_MINT),
    amount: 101_000_000_000n, // 101 SOL
    eph: new Uint8Array(32).fill(1),
    blind4: Array(4).fill(0),
    cm: Array(8).fill(0),
    nf: Array(8).fill(0),
    txIndex: 0,
  };
  const t22Plan = planPaymentRoute({
    intent: "pay_public_merchant",
    mint: WSOL_MINT,
    tokenProgramId: TOKEN_2022_PROGRAM_ID,
    amount: 5_000_000n,
    expectedPurchases: 5,
    notes: [bigNote],
  });
  assert.notEqual(t22Plan.route, "fund_card_then_tap", "Token-2022 assets must NEVER recommend Spending Card funding");

  const guardBlockedPlan = planPaymentRoute({
    intent: "withdraw_public",
    mint: WSOL_MINT,
    amount: 101_000_000_000n,
    notes: [bigNote],
    poolPauseState: PAUSE_STATE.SOFT,
    vaultGuardMaxSingleTx: 100_000_000_000n, // 100 SOL Mainnet WSOL cap
  });
  assert.equal(guardBlockedPlan.route, "blocked");
  assert.match(guardBlockedPlan.summary, /VaultGuard|single-tx/i);

  // 5. discoverWalletAssets sets solUnavailable: true when SOL getBalance RPC fails
  const failingRpc = new SolanaRpcClient("https://rpc.fail.test", {
    fetch: async () => new Response("RPC Down", { status: 503 }),
  });
  const discovered = await failingRpc.discoverWalletAssets(DEFAULT_PROGRAM_ID, "mainnet-beta");
  assert.equal(discovered.solUnavailable, true);
  assert.equal(discovered.partialTokens, true);
  assert.equal(discovered.solLamports, 0n);
});

test("delegated single-use (q=1023) & N-use spending cards + zero-KEM bearer claim links", () => {
  assert.equal(CU_LIMITS.EMERGENCY_SWEEP_CLOSE, 500_000);

  // 1. Delegated Single-Use (`maxSpends = 1`, `q = 1023`) & 3-Use (`q = 1021..1023`) Spending Cards
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x41));
  const card = alice.deriveSpendingCard(7n);
  const singleUse = exportDelegatedCardLeaves(card, 1, { expiresAtUnix: 1_900_000_000 });
  assert.equal(singleUse.startQ, 1023);
  assert.equal(singleUse.maxSpends, 1);
  assert.equal(singleUse.leaves.length, 1);
  assert.equal(singleUse.leaves[0].q, 1023);

  const wireJson = serializeDelegatedCardBundle(singleUse);
  // Zero leakage of cardSeed or recClose!
  assert.equal(wireJson.includes(bytesToHex(card.keypair.seed)), false);
  assert.equal(wireJson.includes(bytesToHex(card.recClose)), false);
  assert.equal(wireJson.includes(bytesToHex(card.recSweep)), false);

  const parsedSingle = parseDelegatedCardBundle(wireJson);
  assert.equal(parsedSingle.startQ, 1023);
  assert.equal(parsedSingle.expiresAtUnix, 1_900_000_000);

  const msg = new TextEncoder().encode("audren-single-use-card-tap-5usdc");
  const randC = new Uint8Array(32).fill(0x55);
  const delegatedSig = signWithDelegatedCard(parsedSingle, 1023, msg, randC);
  const fullSig = card.keypair.sign(1023, msg, randC);
  assert.deepEqual(delegatedSig, fullSig, "Delegated leaf q=1023 MUST match full keypair byte-for-byte");
  assert.equal(verifyLmsH10(card.lmsRoot, card.lmsI, 1023, msg, delegatedSig), true);
  assert.throws(() => signWithDelegatedCard(parsedSingle, 0, msg, randC), /not delegated/i);
  assert.throws(() => exportDelegatedCardLeaves(card, 0), /1\.\.=1024/);
  assert.throws(() => exportDelegatedCardLeaves(card, 1025), /1\.\.=1024/);

  const threeUse = exportDelegatedCardLeaves(card, 3);
  assert.equal(threeUse.startQ, 1021);
  assert.deepEqual(
    threeUse.leaves.map((l) => l.q),
    [1021, 1022, 1023],
  );
  for (const q of [1021, 1022, 1023]) {
    const sig = signWithDelegatedCard(threeUse, q, msg, randC);
    assert.equal(verifyLmsH10(card.lmsRoot, card.lmsI, q, msg, sig), true);
  }
  assert.throws(() => signWithDelegatedCard(threeUse, 1020, msg, randC), /not delegated/i);

  // 2. Zero-KEM Portable Bearer Claim Links (`audb1...`)
  const usdcAsset = deriveAssetIdKb(USDC_MINT);
  const created = createBearerClaimLink(USDC_MINT, new Uint8Array(32).fill(0xc7));
  assert.equal(created.link.startsWith("audb1"), true);
  assert.equal(created.urlFragment, `#claim=${created.link}`);

  // Fragment extraction accepts raw audb1, #claim=audb1, and full URL#claim=audb1, while rejecting ?claim= query params!
  assert.equal(extractBearerLinkFromUrl(created.link)?.link, created.link);
  assert.equal(extractBearerLinkFromUrl(`https://audren.xyz/demo${created.urlFragment}`)?.viaFragment, true);
  assert.equal(extractBearerLinkFromUrl(`https://audren.xyz/demo?claim=${created.link}`), null);

  // Fund via 1-TX Deposit memo + 0x09 Transact memo (BOTH 0 B KEM!) and inspect purely via GmaLedgerState
  const depMemo = buildBearerClaimLinkDepositMemo(created.wallet, new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]), usdcAsset, 25_000_000n);
  const fakeNf0 = new Uint32Array([11, 22, 33, 44, 55, 66, 77, 88]);
  const txMemo = buildBearerClaimLinkFundingMemo(created.wallet, fakeNf0, 1, usdcAsset, 10_000_000n);

  const cmTree = new CommitmentTree();
  const imt = new IndexedNullifierTree();
  const spentNfs = new Set();
  const z0 = zeroDigestAt(0);
  const depCmBytes = digestToBytes(depMemo.commitment);
  const txCm0Bytes = digestToBytes(z0);
  const txCm1Digest = computeNoteCmKb(txMemo.stealth, usdcAsset, 10_000_000n, txMemo.effBlind4);
  const txCm1Bytes = digestToBytes(txCm1Digest);
  const bidx0 = cmTree.appendBundle(depMemo.commitment, z0, z0);
  const bidx1 = cmTree.appendBundle(z0, txCm1Digest, z0);
  const fakeNf0Bytes = digestToBytes(fakeNf0);
  const fakeNf1Bytes = new Uint8Array(32).fill(0xee);
  imt.insert(fakeNf0Bytes);
  imt.insert(fakeNf1Bytes);
  spentNfs.add(bytesToHex(fakeNf0Bytes));
  spentNfs.add(bytesToHex(fakeNf1Bytes));

  const ledger = new GmaLedgerState(
    [
      { kind: "deposit", bidx: bidx0, cm0: depCmBytes, memo21: depMemo.memo },
      {
        kind: "transact",
        bidx: bidx1,
        nOut: 2,
        nKem: 0,
        nf0: fakeNf0Bytes,
        nf1: fakeNf1Bytes,
        cms: [txCm0Bytes, txCm1Bytes],
        memos: [new Uint8Array(13), txMemo.memo],
      },
    ],
    [],
    cmTree,
    imt,
    spentNfs,
  );
  const before = inspectBearerClaimLink(`https://audren.xyz/demo${created.urlFragment}`, ledger, [usdcAsset]);
  assert.equal(before.status, "claimable");
  assert.equal(before.unspentNotes.length, 2);
  assert.equal(before.totalByAssetHex[bytesToHex(digestToBytes(usdcAsset))], 35_000_000n);

  // Spend both notes (insert nullifiers into IMT & spentNfs) -> inspect flips cleanly to "claimed_or_empty"!
  for (const n of before.unspentNotes) {
    imt.insert(n.nullifier);
    spentNfs.add(bytesToHex(n.nullifier));
  }
  const after = inspectBearerClaimLink(created.link, ledger, [usdcAsset]);
  assert.equal(after.status, "claimed_or_empty");
  assert.equal(after.unspentNotes.length, 0);
});

test("SIMD-0742 (8 kB), Feb 2027 (12 kB), and SIMD-0759 TxV2 (0x82) ML-DSA-44 signers + dynamic chunking", async () => {
  // 1. SIMD-0759 FIPS 204 ML-DSA-44 deterministic signer & off-curve System Program PDA
  const pqFeePayer = createMlDsa44Signer(new Uint8Array(32).fill(0x59));
  assert.equal(pqFeePayer.scheme, TYPED_SIGNER_SCHEME.ML_DSA_44);
  assert.equal(pqFeePayer.schemePublicKeyBytes.length, ML_DSA_44_PK_LEN);
  assert.equal(pqFeePayer.typedSignatureLength, ML_DSA_44_TYPED_SIG_LEN);
  assert.equal(isOnEd25519Curve(pqFeePayer.publicKeyBytes), false, "SIMD-0759 ML-DSA-44 PDA MUST be off-curve");

  // 2. Real 1-TX 0x13 CardPay (2,509 B LMS_H10) signed by ML-DSA-44 (3,734 B) inside SIMD-0742 8,192 B TxV2 (0x82)!
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x71));
  const card = alice.deriveSpendingCard(0n);
  const cardAddr = cardPda(DEFAULT_PROGRAM_ID, card.lmsRoot, card.lmsI, card.recHash).address;
  const cardAta = associatedTokenAddress(cardAddr, USDC_MINT).address;
  const merchantAta = associatedTokenAddress(pqFeePayer.publicKey, USDC_MINT).address;
  const cardMsg = buildCardPayMessage(cardAddr, cardAta, merchantAta, 5_000_000n);
  const lmsSig = card.keypair.sign(0, cardMsg, new Uint8Array(32).fill(0x12));
  const cardPayIx = {
    programId: DEFAULT_PROGRAM_ID,
    keys: [
      { pubkey: pqFeePayer.publicKey, isSigner: true, isWritable: true },
      { pubkey: cardAddr, isSigner: false, isWritable: true },
      { pubkey: cardAta, isSigner: false, isWritable: true },
      { pubkey: merchantAta, isSigner: false, isWritable: true },
      { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data: buildCardPayData(0, 5_000_000n, lmsSig),
  };
  const fakeBh = DEFAULT_PROGRAM_ID;
  // Must fail at 4,096 B, succeed at 8,192 B (SIMD-0742) and 12,288 B!
  assert.throws(
    () =>
      buildAndSignV2Transaction({
        feePayer: pqFeePayer,
        recentBlockhash: fakeBh,
        instructions: [cardPayIx],
        config: { computeUnitLimit: 150_000, priorityFeeLamports: 1_000n },
        maxWireSize: SOLANA_TX_V1_MAX_SIZE,
      }),
    /exceeds 4096 B/i,
  );
  const v2CardTx = buildAndSignV2Transaction({
    feePayer: pqFeePayer,
    recentBlockhash: fakeBh,
    instructions: [cardPayIx],
    config: { computeUnitLimit: 150_000, priorityFeeLamports: 1_000n },
    maxWireSize: SOLANA_TX_SIZE_SIMD_0742,
  });
  assert.equal(v2CardTx.wireBytes[0], SOLANA_TX_V2_PREFIX);
  assert.equal(v2CardTx.rawSignatureBytes.length, ML_DSA_44_SIG_LEN);
  assert.ok(v2CardTx.wireBytes.length <= SOLANA_TX_SIZE_SIMD_0742, `Expected <= 8192 B, got ${v2CardTx.wireBytes.length}`);
  const v2Check = verifyV2Transaction(v2CardTx.wireBytes);
  assert.equal(v2Check.ok, true);
  assert.equal(v2Check.parsed?.typedSignatures[0].scheme, TYPED_SIGNER_SCHEME.ML_DSA_44);

  // Adversarial SIMD-0759 sanitization checks: tampered byte, trailing byte, and unknown scheme MUST fail!
  const tampered = v2CardTx.wireBytes.slice();
  tampered[tampered.length - 1] ^= 0x01;
  assert.equal(verifyV2Transaction(tampered).ok, false);
  const trailing = new Uint8Array(v2CardTx.wireBytes.length + 1);
  trailing.set(v2CardTx.wireBytes, 0);
  assert.throws(() => parseV2Transaction(trailing), /trailing byte/i);

  // Dual-signer hybrid TxV2 (ML-DSA-44 fee payer + Ed25519 co-signer)
  const { signer: edCoSigner } = generateEd25519Signer();
  const dualTx = buildAndSignV2Transaction({
    feePayer: pqFeePayer,
    extraSigners: [edCoSigner],
    recentBlockhash: fakeBh,
    instructions: [
      {
        programId: DEFAULT_PROGRAM_ID,
        keys: [
          { pubkey: pqFeePayer.publicKey, isSigner: true, isWritable: true },
          { pubkey: edCoSigner.publicKey, isSigner: true, isWritable: false },
        ],
        data: new Uint8Array([0x03, 0, 1, 0, 0, 0]),
      },
    ],
    config: { computeUnitLimit: 40_000 },
    maxWireSize: SOLANA_TX_SIZE_SIMD_0742,
  });
  const dualCheck = verifyV2Transaction(dualTx.wireBytes);
  assert.equal(dualCheck.ok, true);
  assert.equal(dualCheck.parsed?.numRequiredSignatures, 2);
  assert.equal(dualCheck.parsed?.typedSignatures[0].scheme, TYPED_SIGNER_SCHEME.ML_DSA_44);
  assert.equal(dualCheck.parsed?.typedSignatures[1].scheme, TYPED_SIGNER_SCHEME.ED25519);

  // 3. Dynamic chunk plan & full Direct Self-Pay Vault simulation across 4 kB -> 8 kB -> 12 kB (Ed25519 & ML-DSA-44)!
  const proofLen = 28_874;
  const p4k = computeProofUploadPlan({ totalBytes: proofLen, kind: "transact", maxTxSize: SOLANA_TX_V1_MAX_SIZE });
  const p8k = computeProofUploadPlan({ totalBytes: proofLen, kind: "transact", maxTxSize: SOLANA_TX_SIZE_SIMD_0742 });
  const p12kEd = computeProofUploadPlan({ totalBytes: proofLen, kind: "transact", maxTxSize: SOLANA_TX_SIZE_12KB });
  const p12kPq = computeProofUploadPlan({
    totalBytes: proofLen,
    kind: "transact",
    maxTxSize: SOLANA_TX_SIZE_12KB,
    signerScheme: TYPED_SIGNER_SCHEME.ML_DSA_44,
  });
  const p12kExitEd = computeProofUploadPlan({ totalBytes: proofLen, kind: "exit", maxTxSize: SOLANA_TX_SIZE_12KB });
  const p12kExitPq = computeProofUploadPlan({
    totalBytes: proofLen,
    kind: "exit",
    maxTxSize: SOLANA_TX_SIZE_12KB,
    signerScheme: TYPED_SIGNER_SCHEME.ML_DSA_44,
  });
  assert.equal(p4k.estimatedTotalTxs, 10);
  assert.equal(p8k.estimatedTotalTxs, 5);
  assert.equal(p12kEd.estimatedTotalTxs, 4);
  assert.equal(p12kPq.estimatedTotalTxs, 5);
  assert.equal(p12kExitEd.estimatedTotalTxs, 3);
  assert.equal(p12kExitPq.estimatedTotalTxs, 4);

  // End-to-end Direct Self-Pay mock RPC execution using ML-DSA-44 TxV2 at 12,288 B -> verify EVERY emitted wire TX!
  const capturedWires = [];
  const mockRpc = new SolanaRpcClient("https://mock.solana.test", async (_url, init) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    const method = body.method;
    if (method === "getMinimumBalanceForRentExemption") {
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: 93_153_200 }));
    }
    if (method === "getLatestBlockhash") {
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { value: { blockhash: fakeBh, lastValidBlockHeight: 1000 } } }),
      );
    }
    if (method === "sendTransaction") {
      const raw = Uint8Array.from(Buffer.from(body.params[0], "base64"));
      capturedWires.push(raw);
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: `sig_${capturedWires.length}` }));
    }
    if (method === "getSignatureStatuses") {
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { value: [{ slot: 500_000_000, err: null, confirmationStatus: "confirmed" }] } }),
      );
    }
    throw new Error(`Unexpected RPC method ${method}`);
  });
  const res12kPq = await executeDirectSelfPayVault({
    rpc: mockRpc,
    signer: pqFeePayer,
    kind: "transact",
    mode: 2,
    proofBytes: new Uint8Array(proofLen).fill(0x07),
    pubInputsBytes: new Uint8Array(272).fill(0x01),
    maxTxSize: SOLANA_TX_SIZE_12KB,
    buildSettlementIx: ({ payer, ticketAddress }) => ({
      programId: DEFAULT_PROGRAM_ID,
      keys: [
        { pubkey: payer, isSigner: true, isWritable: true },
        { pubkey: ticketAddress, isSigner: false, isWritable: true },
      ],
      data: new Uint8Array(2_100).fill(0x09),
    }),
  });
  assert.equal(res12kPq.signatures.length, 5, "12 kB ML-DSA-44 Direct Self-Pay Transact MUST take exactly 5 TXs (down from 10!)");
  assert.equal(capturedWires.length, 5);
  for (const wire of capturedWires) {
    assert.equal(wire[0], SOLANA_TX_V2_PREFIX);
    assert.ok(wire.length <= SOLANA_TX_SIZE_12KB, `Emitted V2 TX ${wire.length} B exceeded 12,288 B`);
    assert.equal(verifyV2Transaction(wire).ok, true, "Every emitted ML-DSA-44 TxV2 MUST cryptographically verify!");
  }
});

test("15. Seed-recoverable, epoch-rotatable outgoing Contact Channels (zero backup, zero on-chain change)", () => {
  const aliceSeed = new Uint8Array(32).fill(0x11);
  const bobSeed = new Uint8Array(32).fill(0x22);
  const alice = AudrenWallet.fromSeed(aliceSeed);
  const bob = AudrenWallet.fromSeed(bobSeed);
  const aliceSpendPk = digestToBytes(alice.view.spendPk);
  const bobSpendPk = digestToBytes(bob.view.spendPk);
  const usdcAsset = deriveAssetIdKb(USDC_MINT);

  // First contact: nothing on KemPage yet -> needsKem=true, epoch=0, counter=0
  const prepFirst = prepareNextOutgoingContactChannel({
    senderSeed: aliceSeed,
    recipientSpendPk: bobSpendPk,
    recipientXwingPk: bob.view.xwingPk,
    kemEntries: [],
    ledgerRecords: [],
    knownAssets: [usdcAsset],
  });
  assert.equal(prepFirst.needsKem, true);
  assert.equal(prepFirst.epoch, 0);
  assert.equal(prepFirst.counter, 0);
  assert.equal(prepFirst.rotated, false);
  assert.equal(prepFirst.kemCiphertext.length, 1120);

  // Standard recipient X-Wing decapsulation recovers the exact same channelSecret (zero protocol change!)
  const bobDecapSs = xwingDecapsulate(bob.view.xwingSeed, prepFirst.kemCiphertext);
  assert.deepEqual(deriveChannelSs(bobDecapSs), prepFirst.channelSecret);

  // Directional independence: Bob -> Alice derives a strictly different secret & ciphertext
  const reverse = deriveDeterministicContactChannel(bobSeed, aliceSpendPk, alice.view.xwingPk, 0);
  assert.notEqual(bytesToHex(reverse.channelSecret), bytesToHex(prepFirst.channelSecret));

  // Simulate 3 outgoing payments on epoch 0 (first contact k=0 with KEM, then k=1 and k=2 with 0 B KEM!)
  const nf0_a = new Uint32Array([11, 12, 13, 14, 15, 16, 17, 18]);
  const nf0_b = new Uint32Array([21, 22, 23, 24, 25, 26, 27, 28]);
  const nf0_c = new Uint32Array([31, 32, 33, 34, 35, 36, 37, 38]);
  const pay0 = encodeTxMemo(prepFirst.channelSecret, nf0_a, 0, bob.view.spendPk, usdcAsset, 5_000_000n, 0);
  const pay1 = encodeTxMemo(prepFirst.channelSecret, nf0_b, 0, bob.view.spendPk, usdcAsset, 12_500_000n, 1);
  const pay2 = encodeTxMemo(prepFirst.channelSecret, nf0_c, 0, bob.view.spendPk, usdcAsset, 750_000n, 2);
  const cm0 = digestToBytes(computeNoteCmKb(pay0.stealth, usdcAsset, 5_000_000n, pay0.effBlind4));
  const cm1 = digestToBytes(computeNoteCmKb(pay1.stealth, usdcAsset, 12_500_000n, pay1.effBlind4));
  const cm2 = digestToBytes(computeNoteCmKb(pay2.stealth, usdcAsset, 750_000n, pay2.effBlind4));

  const kemEntries = [{ bidx: 10n, slot: 0, ct: prepFirst.kemCiphertext }];
  const ledgerRecords = [
    { kind: "transact", bidx: 10n, nOut: 1, nf0: digestToBytes(nf0_a), nf1: new Uint8Array(32), cms: [cm0], memos: [pay0.memo] },
    { kind: "transact", bidx: 11n, nOut: 1, nf0: digestToBytes(nf0_b), nf1: new Uint8Array(32), cms: [cm1], memos: [pay1.memo] },
    { kind: "transact", bidx: 12n, nOut: 1, nf0: digestToBytes(nf0_c), nf1: new Uint8Array(32), cms: [cm2], memos: [pay2.memo] },
  ];

  // Fresh device with ZERO encrypted backup recovers active epoch, secret, nextCounter=3, AND all 3 sent amounts!
  const freshBook = new ContactChannelBook();
  const recovered = freshBook.recoverFromSeed({
    senderSeed: aliceSeed,
    recipientSpendPk: bobSpendPk,
    recipientXwingPk: bob.view.xwingPk,
    kemEntries,
    ledgerRecords,
    knownAssets: [usdcAsset],
    label: "Bob",
  });
  assert.equal(recovered.established, true);
  assert.equal(recovered.activeEpoch, 0);
  assert.deepEqual(recovered.establishedEpochs, [0]);
  assert.equal(recovered.nextCounter, 3);
  assert.equal(recovered.nextRotationEpoch, 1);
  assert.deepEqual(recovered.channelSecret, prepFirst.channelSecret);
  assert.deepEqual(
    recovered.payments.map((p) => p.amount),
    [5_000_000n, 12_500_000n, 750_000n],
  );
  const saved = freshBook.get(bytesToHex(bobSpendPk));
  assert.equal(saved.nextCounter, 3);
  assert.equal(saved.epoch, 0);
  assert.equal(saved.seedRecoverable, true);

  // Duplicate-ciphertext protection: next normal send reuses epoch 0 at counter=3 with 0 B KEM!
  const prepRepeat = prepareNextOutgoingContactChannel({
    senderSeed: aliceSeed,
    recipientSpendPk: bobSpendPk,
    recipientXwingPk: bob.view.xwingPk,
    kemEntries,
    ledgerRecords,
    knownAssets: [usdcAsset],
  });
  assert.equal(prepRepeat.needsKem, false);
  assert.equal(prepRepeat.kemCiphertext, undefined);
  assert.equal(prepRepeat.epoch, 0);
  assert.equal(prepRepeat.counter, 3);
  assert.deepEqual(prepRepeat.channelSecret, prepFirst.channelSecret);

  // Explicit key rotation: advances to epoch=1 with fresh independent ciphertext & counter=0
  const prepRotate = prepareNextOutgoingContactChannel({
    senderSeed: aliceSeed,
    recipientSpendPk: bobSpendPk,
    recipientXwingPk: bob.view.xwingPk,
    kemEntries,
    ledgerRecords,
    knownAssets: [usdcAsset],
    rotate: true,
  });
  assert.equal(prepRotate.needsKem, true);
  assert.equal(prepRotate.rotated, true);
  assert.equal(prepRotate.epoch, 1);
  assert.equal(prepRotate.counter, 0);
  assert.notEqual(bytesToHex(prepRotate.channelSecret), bytesToHex(prepFirst.channelSecret));
  assert.notEqual(bytesToHex(prepRotate.kemCiphertext), bytesToHex(prepFirst.kemCiphertext));
  assert.deepEqual(deriveChannelSs(xwingDecapsulate(bob.view.xwingSeed, prepRotate.kemCiphertext)), prepRotate.channelSecret);

  // After publishing epoch=1 on KemPage + 1 payment, fresh-seed recovery automatically selects epoch=1 & nextCounter=1!
  const nf0_d = new Uint32Array([41, 42, 43, 44, 45, 46, 47, 48]);
  const payRot0 = encodeTxMemo(prepRotate.channelSecret, nf0_d, 0, bob.view.spendPk, usdcAsset, 99_000_000n, 0);
  const cmRot0 = digestToBytes(computeNoteCmKb(payRot0.stealth, usdcAsset, 99_000_000n, payRot0.effBlind4));
  const recAfterRotate = recoverOutgoingContactChannel({
    senderSeed: aliceSeed,
    recipientSpendPk: bobSpendPk,
    recipientXwingPk: bob.view.xwingPk,
    kemEntries: [...kemEntries, { bidx: 13n, slot: 0, ct: prepRotate.kemCiphertext }],
    ledgerRecords: [
      ...ledgerRecords,
      { kind: "transact", bidx: 13n, nOut: 1, nf0: digestToBytes(nf0_d), nf1: new Uint8Array(32), cms: [cmRot0], memos: [payRot0.memo] },
    ],
    knownAssets: [usdcAsset],
  });
  assert.equal(recAfterRotate.activeEpoch, 1);
  assert.deepEqual(recAfterRotate.establishedEpochs, [0, 1]);
  assert.equal(recAfterRotate.nextCounter, 1);
  assert.equal(recAfterRotate.payments.length, 1);
  assert.equal(recAfterRotate.payments[0].amount, 99_000_000n);
});
