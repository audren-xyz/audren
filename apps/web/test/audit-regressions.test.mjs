import assert from "node:assert/strict";
import test from "node:test";
import {
  ASSET_KIND,
  CARD_FLAGS,
  DEFAULT_PROGRAM_ID,
  SOLANA_TX_V1_MAX_SIZE,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT,
  WSOL_MINT,
  compileV1Message,
  createBearerClaimLink,
  deriveAssetId,
  generateEd25519Signer,
  ixCardPay,
  ixCardReclaim,
  ixFinishResumableSpend,
  ixOpenDefiEscrow,
  ixSpendMasp,
  ixStartResumableSpend,
  ixWriteProofChunk,
  planProofChunks,
  proofBufPda,
  serializeV1Transaction,
  zeroDigest,
} from "@audren-xyz/sdk";

test("H1: Direct Self-Pay proof chunking (3,600 B / 0 inline) stays strictly <= 4,096 B V1 across all proof suites", () => {
  const { signer: burner } = generateEd25519Signer();
  const recentBlockhash = "11111111111111111111111111111111";
  for (const proofLen of [15_039, 15_103, 18_293]) {
    const proof = new Uint8Array(proofLen).fill(0xab);
    const plan = planProofChunks(proof, 3_600, 0);
    assert.equal(plan.inlineTail.length, 0);
    const bufTotalLen = proof.length - plan.inlineTail.length;
    assert.equal(bufTotalLen, proofLen);
    let totalUploaded = 0;
    for (const ch of plan.chunks) {
      totalUploaded += ch.data.length;
      const ix = ixWriteProofChunk({
        programId: DEFAULT_PROGRAM_ID,
        authority: burner.publicKey,
        nonce: 123456n,
        offset: ch.offset,
        totalLen: bufTotalLen,
        chunk: ch.data,
      });
      const compiled = compileV1Message({
        feePayer: burner.publicKey,
        recentBlockhash,
        instructions: [ix],
        config: { computeUnitLimit: 100_000, priorityFeeLamports: 1_000n },
      });
      const wire = serializeV1Transaction(compiled, [new Uint8Array(64)]);
      assert.ok(
        wire.length <= SOLANA_TX_V1_MAX_SIZE,
        `Chunk wire ${wire.length} B exceeded ${SOLANA_TX_V1_MAX_SIZE} B for proofLen=${proofLen}`,
      );
    }
    assert.equal(totalUploaded, proofLen);
  }
});

test("H4 + H5 + H6 + Bearer: 1-in Spend/OpenDefiEscrow & 2-in Resumable Spend build cleanly, V1 SPL CardPay fits <= 4,096 B, T22 CardReclaim sets writable mint, Bearer links take 32-byte mint", () => {
  const { signer: payer } = generateEd25519Signer();
  const { signer: other } = generateEd25519Signer();
  const buf = proofBufPda(DEFAULT_PROGRAM_ID, payer.publicKey, 1n).address;
  const nf1 = new Uint8Array(32).fill(1);
  const nf2 = new Uint8Array(32).fill(2);
  const imtWit = new Uint8Array(72); // actD = 0 valid header

  // H4: 1-in zero-conjecture SpendMasp builds cleanly
  const spend1 = ixSpendMasp({
    programId: DEFAULT_PROGRAM_ID,
    payer: payer.publicKey,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    targetSeq: 10,
    liveNextSeq: 10,
    liveNfCount: 5,
    nf1,
    imtWit1: imtWit,
    pubAmount: 100_000n,
    relayerFee: 0n,
    assetKind: ASSET_KIND.SPL_TOKEN,
    assetId: deriveAssetId(USDC_MINT),
    mint: USDC_MINT,
    tokenProg: SPL_TOKEN_PROGRAM_ID,
    recipient: other.publicKey,
    proofBuf: { address: buf, autoClose: true },
    proofInline: new Uint8Array(0),
  });
  assert.ok(spend1.data.length > 0 && spend1.keys.length >= 10);

  // H4b: 2-in zero-conjecture Resumable Spend (`0x13` -> `0x14`) builds cleanly
  const start2 = ixStartResumableSpend({
    programId: DEFAULT_PROGRAM_ID,
    payer: payer.publicKey,
    epoch: 0,
    suiteId: SUITE_2IN_UNION,
    pstateNonce: 1n,
    targetSeq: 10,
    nf1,
    nf2,
    pubAmount: 100_000n,
    relayerFee: 0n,
    assetId: deriveAssetId(USDC_MINT),
    recipient: other.publicKey,
    proofBuf: buf,
  });
  const fin2 = ixFinishResumableSpend({
    programId: DEFAULT_PROGRAM_ID,
    payer: payer.publicKey,
    epoch: 0,
    suiteId: SUITE_2IN_UNION,
    proofState: start2.proofStateAddress,
    proofBuf: buf,
    autoCloseProof: true,
    liveNextSeq: 10,
    liveNfCount: 5,
    nf1,
    imtWit1: imtWit,
    nf2: { nf: nf2, imtWit },
    pubAmount: 100_000n,
    relayerFee: 0n,
    assetKind: ASSET_KIND.SPL_TOKEN,
    assetId: deriveAssetId(USDC_MINT),
    mint: USDC_MINT,
    tokenProg: SPL_TOKEN_PROGRAM_ID,
    recipient: other.publicKey,
  });
  assert.ok(start2.instruction.data.length > 0 && fin2.data.length > 0 && fin2.keys.length >= 12);

  // H4c: 1-in zero-conjecture OpenDefiEscrow builds cleanly
  const open1 = ixOpenDefiEscrow({
    programId: DEFAULT_PROGRAM_ID,
    payer: payer.publicKey,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    targetSeq: 10,
    liveNextSeq: 10,
    liveNfCount: 5,
    nf1,
    imtWit1: imtWit,
    swapInAmount: 100_000n,
    relayerFee: 0n,
    minOut: 50_000n,
    expirySlot: 500_000_000n,
    refundLeftover: true,
    nRouter: 4,
    srcAssetId: deriveAssetId(USDC_MINT),
    srcMint: USDC_MINT,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: other.publicKey,
    escrowDstAta: other.publicKey,
    dstAssetId: deriveAssetId(WSOL_MINT),
    routerProg: other.publicKey,
    routerIxHash: new Uint8Array(32).fill(3),
    routerAccsHash: new Uint8Array(32).fill(4),
    recBundle: new Uint8Array(146).fill(5),
    proofBuf: { address: buf, autoClose: true },
    proofInline: new Uint8Array(0),
  });
  assert.ok(open1.data.length > 0 && open1.keys.length >= 12);
  void zeroDigest;

  // H5: Direct SPL CardPay compiled as Tx v1 (0x81) fits well below 4,096 B
  const payIx = ixCardPay({
    programId: DEFAULT_PROGRAM_ID,
    payer: payer.publicKey,
    cardPda: other.publicKey,
    assetKind: ASSET_KIND.SPL_TOKEN,
    cardAta: other.publicKey,
    mint: USDC_MINT,
    tokenProg: SPL_TOKEN_PROGRAM_ID,
    recipient: other.publicKey,
    flags: CARD_FLAGS.BIND_PAYER,
    leafIdx: 0,
    amount: 5_000_000n,
    fee: 0n,
    expirySlot: 500_000_000n,
    proof: new Uint8Array(896),
  });
  const payV1 = compileV1Message({
    feePayer: payer.publicKey,
    recentBlockhash: "11111111111111111111111111111111",
    instructions: [payIx],
    config: { computeUnitLimit: 140_000, priorityFeeLamports: 1_000n },
  });
  const payWire = serializeV1Transaction(payV1, [new Uint8Array(64)]);
  assert.ok(payWire.length <= SOLANA_TX_V1_MAX_SIZE, `CardPay V1 ${payWire.length} B > 4,096 B`);

  // H6: Token-2022 CardReclaim defaults mint to writable (required for withheld transfer fees)
  const reclaimT22 = ixCardReclaim({
    programId: DEFAULT_PROGRAM_ID,
    payer: payer.publicKey,
    cardPda: other.publicKey,
    assetKind: ASSET_KIND.TOKEN_2022,
    cardAta: other.publicKey,
    mint: USDC_MINT,
    tokenProg: TOKEN_2022_PROGRAM_ID,
    reclaimDest: other.publicKey,
    coldSig: new Uint8Array(576),
  });
  const mintMeta = reclaimT22.keys.find((k) => k.pubkey === USDC_MINT);
  assert.ok(mintMeta && mintMeta.isWritable, "Token-2022 CardReclaim mint must default to writable");

  // Bearer claim link accepts both Native SOL pseudo-mint and SPL mint cleanly
  const bSol = createBearerClaimLink("11111111111111111111111111111111");
  const bUsdc = createBearerClaimLink(USDC_MINT);
  assert.ok(bSol.link.startsWith("audb1") && bUsdc.link.startsWith("audb1"));
});
