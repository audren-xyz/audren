/**
 * What a payment receipt gives away besides its payment. It carries the owner key that received the payment. For a
 * payment and for a SOL or SPL deposit that is the vault's own key, which never changes and which public deposits
 * publish with their amounts. A Token-2022 deposit goes to a one-time key (see `shieldNote`), so its receipt links
 * nothing, and a check of the recipient against the vault's address reports another key.
 */
export const RECEIPT_LINK_NOTE =
  "It names the vault that received the payment, so whoever holds it can recognise that vault’s public deposits and other receipts. A Token-2022 deposit is different: its receipt names a one-time key, so it cannot confirm your address as the recipient.";
