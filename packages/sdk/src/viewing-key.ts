/**
 * Full viewing keys that prove themselves (`audfvk1…`).
 *
 * With a full viewing key one reads a vault: what came in, what is left and what was spent. The part that tells what was spent
 * (`nk`) is a secret nobody else can check, so a holder could write another one into the key, and spent notes would look
 * unspent. That is why the string carries a proof that `nk` and `ownerPk` belong to one spend key.
 *
 * The proof does not cover the keys that open the notes. A holder who hands out wrong ones hides notes, so what a verified key
 * shows is real, but it may not be everything.
 */

import { decodeFvk, encodeFvk } from "./address.js";
import { DEFAULT_PROGRAM_ID, SUITE_1IN_UNION } from "./constants.js";
import { concatBytes, deriveNativeSolAssetId, digestFromSeed, sha256Slices, U64_MAX, utf8 } from "./pda.js";
import { digestEqual, digestToBytes, hashNoteU64, hashNullifier, hashPk } from "./poseidon2.js";
import type { AudrenWasmProver, WasmMode3ProveRequest, WasmMode3ProveResult, WasmMode3VerifyRequest } from "./prover-entry.js";
import { RedundantForestClient } from "./trees.js";
import { FullViewingKey, type AudrenIdentity } from "./xwing.js";

/** No pool ever has this epoch, so the proof about the made-up note can never pass for one about real funds. */
const FVK_PROOF_EPOCH = 0xffff_ffff;
const FVK_PROOF_SCOPE = 2;
const FVK_NOTE_AMOUNT = 1n;

export type ViewingKeyErrorCode =
  /** The text is not an `audfvk1…` key, or a character of it is missing or wrong. */
  | "NOT_A_VIEWING_KEY"
  /** The key does not belong to the vault it names. */
  | "PROOF_INVALID";

export class ViewingKeyError extends Error {
  readonly code: ViewingKeyErrorCode;

  constructor(code: ViewingKeyErrorCode, message: string) {
    super(message);
    this.name = "ViewingKeyError";
    this.code = code;
  }
}

/** The statement both sides rebuild from the key alone: one made-up note of the vault, alone in a made-up pool. */
function fvkStatement(fvk: FullViewingKey) {
  const assetId = deriveNativeSolAssetId();
  const rho = digestFromSeed("AUDR-FVK-RHO|", concatBytes(digestToBytes(fvk.ownerPk), digestToBytes(fvk.nk)));
  const forest = new RedundantForestClient();
  const pos = forest.append(hashNoteU64(fvk.ownerPk, rho, FVK_NOTE_AMOUNT, assetId));
  const statement = {
    suiteId: SUITE_1IN_UNION,
    programId: DEFAULT_PROGRAM_ID,
    epoch: FVK_PROOF_EPOCH,
    forestRoots: forest.forestRoots(),
    forestBasePos: forest.forestBasePos(),
    minThreshold: FVK_NOTE_AMOUNT,
    expiresAtSlot: U64_MAX,
    verifierId: sha256Slices(utf8("AUDR-FVK-VERIFIER|")),
    scopeId: FVK_PROOF_SCOPE,
    verifierChallenge: sha256Slices(utf8("AUDR-FVK-PROOF|"), fvk.toBytes()),
  } satisfies Omit<WasmMode3ProveRequest, "in1">;
  return { statement, forest, pos, rho, assetId, nf1: digestToBytes(hashNullifier(fvk.nk, rho, pos)) };
}

/**
 * Writes the wallet's full viewing key as `audfvk1…`, with the proof that it is this wallet's. Takes as long as one spend
 * proof, and is the same text every time. Whoever gets it sees every note, past and future, for good: it cannot be taken back.
 */
export async function proveFvk(
  prover: { proveMode3(req: WasmMode3ProveRequest): WasmMode3ProveResult | Promise<WasmMode3ProveResult> },
  identity: AudrenIdentity,
): Promise<string> {
  const { spendSk, fvk } = identity;
  if (!digestEqual(hashPk(spendSk, fvk.nk), fvk.ownerPk)) {
    throw new Error("This wallet's keys do not belong together, so no viewing key can be made from them.");
  }
  const { statement, forest, pos, rho, assetId } = fvkStatement(fvk);
  const { remCm, proofBytes } = await prover.proveMode3({
    ...statement,
    in1: forest.witnessFor(spendSk, fvk.nk, rho, FVK_NOTE_AMOUNT, assetId, pos),
    seed: sha256Slices(utf8("AUDR-FVK-RNG|"), digestToBytes(spendSk), fvk.toBytes()),
  });
  return encodeFvk(fvk.toBytes(), { remCm, proofBytes });
}

/** Reads a full viewing key somebody gave you. Throws a `ViewingKeyError` unless its proof holds. */
export function verifyFvk(prover: Pick<AudrenWasmProver, "verifyMode3">, text: string): FullViewingKey {
  const decoded = decodeFvk(text.trim());
  let fvk: FullViewingKey | null = null;
  try {
    fvk = decoded && FullViewingKey.fromBytes(decoded.fvkBytes);
  } catch {
    // Reported below, like any other text that is not a key.
  }
  if (!decoded || !fvk) {
    throw new ViewingKeyError(
      "NOT_A_VIEWING_KEY",
      "This is not a full viewing key. It starts with audfvk1 and is several thousand characters long: copy all of it, or ask for it again as a file.",
    );
  }
  const { statement, nf1, assetId } = fvkStatement(fvk);
  const request: WasmMode3VerifyRequest = {
    ...statement,
    nf1,
    remCm: decoded.proof.remCm,
    assetId,
    currentSlot: 0n,
    proofBytes: decoded.proof.proofBytes,
  };
  if (prover.verifyMode3(request) !== true) {
    throw new ViewingKeyError(
      "PROOF_INVALID",
      "This viewing key does not belong to the vault it names, so nothing it shows can be trusted. Ask its owner to export it again.",
    );
  }
  return fvk;
}
