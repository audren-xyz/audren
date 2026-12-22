import { bytesToHex, digestToBytes, recoverOutgoingContactChannel, type AudrenLedgerState, type AudrenWallet, type ContactChannel, type ContactChannelBook, type DigestKb } from "@audren-xyz/sdk";

/**
 * The channel a payment to this recipient can use, or `null` when it has to be a first contact. The
 * recipient learns a channel's key from the first message sent on it, and looks for payments only a
 * limited number of rotations past the last one that arrived. So a channel is used only when this pool
 * holds its first message, and a saved one only when it is no further along than the pool shows:
 * a payment on any other could be read by nobody.
 */
export function usableChannel(p: {
  book: ContactChannelBook;
  wallet: AudrenWallet;
  recipientOwnerPk: DigestKb;
  recipientXwingPk: Uint8Array;
  ledger: AudrenLedgerState;
  scope: { cluster: string; programId: string; epoch: number };
}): ContactChannel | null {
  const found = recoverOutgoingContactChannel(p.wallet.masterSeed, p.recipientOwnerPk, p.recipientXwingPk, p.ledger, p.scope);
  if (!found?.firstContactNote) return null;
  const saved = p.book.getChannel(bytesToHex(digestToBytes(p.recipientOwnerPk)));
  if (!saved || saved.rotEpoch > found.channel.rotEpoch) return found.channel;
  const base = found.baseChannel.clone();
  while (base.rotEpoch < saved.rotEpoch) base.rotate();
  return bytesToHex(base.exportChannelKey()) === bytesToHex(saved.exportChannelKey()) ? saved : found.channel;
}
