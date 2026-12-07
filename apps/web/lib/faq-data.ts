export type CategoryId = 'all' | 'privacy' | 'swaps' | 'crypto' | 'custody'

interface FaqItem {
  id: string
  category: Exclude<CategoryId, 'all'>
  catLabel: string
  q: string
  a: string
}

export const FAQS: readonly FaqItem[] = [
  {
    id: 'boundaries',
    category: 'privacy',
    catLabel: 'Privacy',
    q: 'What does Audren hide, and what stays public?',
    a: 'In a private transfer, observers cannot see which notes you spent, who receives, which token, or how much. Some things stay public by design: a deposit shows the depositing wallet, token, and amount; a withdrawal shows the destination, token, and amount; a DeFi call shows the external program, tokens, and routed amounts; and every transaction shows its fee payer and timing. If you pay fees from your own wallet instead of through a gateway, your wallet appears as the fee payer. Audren hides which earlier note in the shared pool funded a spend.',
  },
  {
    id: 'wallets-speed',
    category: 'privacy',
    catLabel: 'Getting started',
    q: 'Which Solana wallets work with Audren, and how fast does it feel?',
    a: 'Audren works directly in your browser with Phantom, Solflare, Backpack, and any Wallet Standard Solana wallet, and you can try private transfers and balance proofs on Devnet with zero wallet required at /demo/?mode=sandbox. Generating a zero-knowledge proof takes about 2–3 seconds on your device, transactions settle at normal Solana confirmation speed, and Audren charges zero protocol fee (you only pay Solana network fees/rent and any optional Gateway fee).',
  },
  {
    id: 'holdings-proof',
    category: 'privacy',
    catLabel: 'Privacy & Proofs',
    q: 'Can I prove I hold a token (with exact amount hidden) or at least X amount (like ≥ 20 SOL or ≥ 10,000 USDC) without revealing my exact balance?',
    a: 'Yes. With Mode 3 live zero-knowledge proofs of holdings, you can prove in seconds that you currently hold a specific token (without revealing how much) or at least a minimum threshold (like ≥ 20 SOL for a VIP tier or ≥ 10,000 USDC for an OTC counterparty), with zero on-chain transaction, zero Solana transaction fees, and zero risk to your funds. Anyone can verify the proof in ~30 ms right in a browser or server (no WASM required) plus one Solana RPC check confirming your funds are still unspent. You can combine multiple per-token proofs for a multi-asset portfolio, or try ready-made sample proofs with no wallet at /demo/?mode=verify. Honest privacy note: because live verification checks Solana to make sure the backing note has not already been spent, the verifier sees that note’s spend mark and can tell if that specific note is spent later; make a quick private transfer to yourself afterward if you want to isolate future spends.',
  },
  {
    id: 'tvl',
    category: 'privacy',
    catLabel: 'Privacy',
    q: 'How large is my anonymity set? Does a big pool or high TVL guarantee anonymity?',
    a: 'No. Your anonymity set is the real notes in the pool that could plausibly be yours, not the tree’s capacity (4^20, about 1.1 trillion leaves) or the pool’s TVL. The pool is young, so that set is small today; the live note count is at audren.xyz/api/pool. Private transfers default to one uniform shape (2 nullifiers, 3 outputs, random append lane) so 1-input and 2-input spends look alike. Opt-in economy mode (omit_nf1) saves rent but shows a 1-input spend, and a transaction holding several merges is recognizable as a consolidation. Timing, public entry and exit amounts, and IP or RPC metadata can still narrow the set. More independent activity helps; TVL alone does not.',
  },
  {
    id: 'solscan',
    category: 'privacy',
    catLabel: 'Privacy',
    q: 'What appears on Solscan for a private transfer?',
    a: 'Solscan shows only sealed encrypted outputs, spend marks, a tiny 192-byte proof, and whoever paid the Solana network fee. The sender (when using a Gateway), recipient, token, and amount are hidden. Keep in mind that any Gateway you choose sees your IP and transaction timing, and a fee-charging Gateway learns which token it quotes a fee for (never your transfer amount). When a Gateway offers free or subscription billing, the wallet skips fee quotes completely so even the token mint stays private.',
  },
  {
    id: 'relayer-down',
    category: 'privacy',
    catLabel: 'Privacy',
    q: 'What if a Gateway is down, or I want to transact without one?',
    a: 'Gateways are 100% optional and never required to access your funds. You can always (1) submit directly from Phantom, Solflare, or Backpack (your wallet appears as fee payer), (2) fund a disposable burner wallet once so later spends pay fees directly with no Gateway, or (3) switch to any open third-party Gateway or deploy your own in minutes at /gateways/. Pool roots update inline and new storage pages open automatically, so zero background operators can ever stall your withdrawals.',
  },
  {
    id: 'authority',
    category: 'custody',
    catLabel: 'Custody, setup & audits',
    q: 'What can the pool authority and the upgrade authority do?',
    a: 'Today both roles are held by one operator key (3WzAUV…67bV; full address on the Terms page), not a multisig. Neither authority can spend your notes under the deployed program. The pool authority (or delegated PoolGuardian, escalation-only) can engage a soft pause (PAUSE_SOFT = 1), which blocks deposits, private transfers, partial withdrawals, and ExecViaEscrow while full withdrawals (output_mask == 0, read-only GlobalRootHistory, including WSOL unwrap; the app drops its padding note while paused, still bounded by any configured per-mint VaultGuard cap) and page openings keep working. Under a cryptographic emergency, the authority, PoolGuardian, or permissionless TripSoundnessCanary (Tag 9) can engage a hard freeze (PAUSE_HARD_FREEZE = 2), halting all outflows including full exits; per-mint VaultGuard token-bucket caps also bound single-window outflows. Because GlobalRootHistory updates inline with zero idle wall-clock expiry and root_epoch_interval is immutable after initialization, no authority can delay full exits during normal operation or soft pauses. The authority can update on-chain rent-fee charge caps within fixed bounds (the program still caps actual charges at deterministic SysvarRent), activate lanes, configure PoolGuardian/VaultGuard, transfer authority in two steps (auto-invalidating any prior PoolGuardian via authority_epoch), or renounce it (only while unpaused). The program upgrade authority is stronger: it can replace the program code, including its custody logic. It stays mutable during pre-audit releases; any decision to revoke it will be announced separately. You can check the deployed build hash on the Terms page.',
  },
  {
    id: 'pause-mpc',
    category: 'custody',
    catLabel: 'Custody, setup & audits',
    q: 'Is Audren audited, and how was the trusted setup run?',
    a: 'Audren has no independent third-party audit yet. Its Groth16 setup has two phases. Phase 1 reuses the Hermez Perpetual Powers of Tau (powersOfTau28_hez_final_15.ptau: 54 public contributions plus a beacon). Phase 2, specific to Audren’s circuit, so far has two contributions generated by the Audren release environment, sealed with a public drand Quicknet and Solana Mainnet beacon (ceremony/transcript.json). A beacon adds no secrecy, so until independent contributors join, Phase-2 soundness relies on Audren having discarded its contribution secrets; a leaked secret would allow forged proofs. Anyone can verify the transcript and contribute (ceremony/README.md); a new contribution produces a new verifying key, which protects the live pool only after a program upgrade adopts it.',
  },
  {
    id: 'signing',
    category: 'custody',
    catLabel: 'Custody, setup & audits',
    q: 'Is it safe to sign the Audren vault message?',
    a: 'Only on audren.xyz or a copy you host yourself. When you unlock with a Solana wallet (Phantom, Solflare, or Backpack), the signature over the Audren Vault Key Derivation message becomes your Audren key. The message names the cluster and your wallet but not the website, so any site that gets you to sign the same text can derive the same keys and spend your private notes.',
  },
  {
    id: 'payment-memos',
    category: 'privacy',
    catLabel: 'Privacy',
    q: 'Can I attach private payment notes or merchant invoice references?',
    a: 'Yes. Every shielded deposit or private transfer carries an optional 14-byte encrypted payment memo (payment_id, UTF-8 text like "INV-1042" or "Split dinner", or 0x plus up to 28 even hex digits) encrypted end-to-end inside the static on-chain 106-byte memo with zero extra on-chain cost. Ordinary Solana SPL Memo transactions publish every memo in plaintext on Solscan; Audren on-chain memos stay invisible to everyone except sender and receiver (note: sharing a payment link audren:<aud1...>?paymentId=INV-1042 carries paymentId in cleartext inside the off-chain URI query, while the on-chain memo encrypts it). Merchants can publish one static aud1… address (or isolate a dedicated Merchant HD sub-account from their seed), generate unique per-order payment links, and reconcile paid orders automatically with a read-only Mode 2 FullViewingKey without exposing revenue or linking customers on-chain. Crucially, Mode 1 single-payment receipts prove the exact token and amount without exposing your private payment_id memo text.',
  },
  {
    id: 'bearer-notes',
    category: 'privacy',
    catLabel: 'Privacy',
    q: 'Can I send a private payment link to someone who does not have an Audren address, wallet, or SOL yet?',
    a: 'Yes. With audren-bearer/v1 portable bearer notes (audb1..., available across TypeScript @audren-xyz/sdk v1.7.2+, Rust, Swift, and Kotlin with zero on-chain changes), a sender funds a single shielded note of a supported SPL or transferable Token-2022 token using a fresh 256-bit secret and shares a compact #fragment-only claim link (audren:claim#audb1... or https://<app>/claim#audb1...). The Bech32m payload holds the version, network, confirmed pool/lane/leaf locator, and raw 32-byte spending secret; keeping it strictly in the URL #fragment prevents HTTP requests, server logs, and Referer headers from receiving it (query or path placement is rejected fail-closed), though messaging providers and claim-page JavaScript can still read a pasted URL, so send over an end-to-end encrypted channel and treat the link like cash. Static on-chain bearer memos use post-quantum symmetric nk-keyed ChaCha20-Poly1305 (confidentiality independent of recipient X25519 ECDH), inspection uses deterministic decoy batches and owner-aware NullifierPDA existence checks, and zero-SOL claiming works through a compatible Gateway whose policy sponsors the claim or accepts the note mint (or via ExecViaEscrow with EXEC_FLAG_FEE_ON_OUTPUT when an executable swap route covers operator fees). Honest privacy boundary: because the sender holds the bearer secret and nullifier, they can observe the claim transaction and its output commitments on-chain: unshielding directly to a public Solana wallet reveals the destination and amount to the sender, whereas claiming into a shielded aud1... vault hides the recipient address and isolates subsequent spends under fresh keys.',
  },
  {
    id: 'recovery',
    category: 'custody',
    catLabel: 'Custody, setup & audits',
    q: 'How do I recover my funds?',
    a: 'Your shielded notes live permanently on Solana; recovering simply means re-deriving your keys and rescanning over ordinary RPC (no server ever stores your notes or keys). If you unlocked with a Solana wallet (Phantom, Solflare, or Backpack), your Solana wallet IS your recovery: closing the browser tab, clearing browser data, or switching devices never loses your funds. Reconnect the same wallet on the same network (Mainnet or Devnet) and sign the unlock message to restore automatically (first-time setup automatically runs a two-signature determinism check before unlocking). Exporting an encrypted backup file (PBKDF2-SHA256 with 600,000 iterations + AES-256-GCM) is optional for wallet-connected users, and recommended for faster birthday-slot rescans, switching wallets, or future post-quantum wallet upgrades. Only the optional standalone local vault (no-wallet mode) generates a random in-memory seed with no connected wallet; in that no-wallet mode you must download an encrypted backup file or save its 64-hex recovery seed before depositing, because closing the tab clears memory (Mainnet enforces a backup check before allowing deposits).',
  },
  {
    id: 'solvency',
    category: 'custody',
    catLabel: 'Custody, setup & audits',
    q: 'Do public vault balances prove solvency?',
    a: 'No. Anyone can inspect the WSOL and SPL vault accounts, but they show assets held, not every private liability. The circuit’s conservation and range checks and the program’s net-receipt accounting enforce the rules on-chain, but only under the circuit, implementation, and trusted-setup assumptions above, and they are not a substitute for an independent audit.',
  },
  {
    id: 'compliance',
    category: 'custody',
    catLabel: 'Custody, setup & audits',
    q: 'How do single-payment receipts (Mode 1) and read-only viewing keys (Mode 2) work?',
    a: 'A single-payment receipt (Mode 1 SelectiveDisclosureProof) proves one chosen payment on Solana (token, amount, and pool commitment) with zero keys shared while the rest of your vault stays hidden. It proves the payment happened, though not whether it is still unspent. A read-only viewing key (Mode 2 FullViewingKey) lets an accountant, auditor, or watch-only wallet view your incoming and outgoing history with zero ability to spend; once shared it cannot be revoked. To prove live unspent holdings without sharing your exact balance or history, use Mode 3 live zero-knowledge proofs of holdings (see the Privacy tab or /demo/?mode=verify).',
  },
  {
    id: 'dex',
    category: 'swaps',
    catLabel: 'DeFi & tokens',
    q: 'Which DeFi apps work privately with Audren?',
    a: 'You can swap tokens and earn yield directly from your private balance in one transaction on live Solana DeFi. The Web Vault and SDKs automatically race six top Solana DEX aggregators (Jupiter, DFlow, OKX, Titan, Bedrock, and bloXroute) to reach Raydium, Orca, Meteora, JitoSOL, and JLP, and include native 1-click Kamino Lending (USDC ⇄ cUSDC) and Kamino Prime USDC Yield Vault support on Mainnet. Under the hood, Audren’s permissionless ExecViaEscrow instruction works with any compatible SOL, SPL, or Token-2022 Solana program (including lossless partial-fill refunds and zero-output repayments), checks escrow integrity before and after the call, enforces your minimum output floor, and reshields the exact net proceeds straight back into your private vault.',
  },
  {
    id: 'defi-sessions',
    category: 'swaps',
    catLabel: 'DeFi & tokens',
    q: 'How do session wallets work for borrowing or perps?',
    a: 'Protocols that require a persistent public account (borrowing, perp margin, or concentrated LP) use disposable session wallets derived cleanly from your vault seed. You fund a brand-new 0-SOL session wallet in one private SOL withdrawal, interact normally with any Solana app, and sweep 100% of remaining SOL back into the pool with zero dust left behind. Keep in mind that session wallets are pseudonymous rather than private: the funding exit, positions opened, and sweep back are public and linked through that session address.',
  },
  {
    id: 'tokens',
    category: 'swaps',
    catLabel: 'DeFi & tokens',
    q: 'Which tokens work, and which carry extra risk?',
    a: 'Native SOL (held as WSOL), classic SPL tokens, and transferable Token-2022 tokens share one pool with no Audren wrapper token. Deposits credit the amount the vault actually received, so fee-on-transfer tokens are safe, and transfer-hook accounts are sanitized before any CPI. One caveat matters for every holder: all deposits of a token sit in one shared vault account, and Audren does not block mints whose issuer keeps a freeze authority (USDC has one), a permanent delegate, a pausable mint, or an upgradable transfer hook. If an issuer uses those powers on the vault, every Audren holder of that token is affected at once. Non-transferable tokens cannot move, and fee-on-transfer tokens deliver less than the requested amount on withdrawal.',
  },
  {
    id: 'scanning',
    category: 'crypto',
    catLabel: 'Proofs, sync & costs',
    q: 'How does a wallet find its payments without an indexer?',
    a: 'Your device reads the pool’s pages directly with ordinary Solana RPC getMultipleAccounts. It downloads full 10,240 B MemoPages (96 encrypted memos each), checks each memo’s 2-byte view tag, decrypts only the matches, and re-hashes every decrypted note against the commitment on-chain so a forged memo cannot add balance. It then streams NullifierPages to see which of its notes were spent. In the default strict mode, full pages hide which memo is yours, and on large catch-ups the tree page you need is fetched inside a deterministic wallet-keyed Rendezvous (HRW) decoy-padded batch of 16 pages (or every sealed page, while fewer than 16 exist). Local storage stays small (~1.28 MB at 10M notes) and is encrypted in IndexedDB under nk-v2 AES-256-GCM, though a cold sync from the beginning downloads every memo and nullifier page; a birthday slot skips pages older than your wallet. Opt-in fast mode reads only the first 3,328 B of each page on catch-ups over 25 pages, at the cost of revealing which pages matched to the RPC. In the web app, those RPC requests pass through the audren.xyz worker.',
  },
  {
    id: 'spendability-rent',
    category: 'crypto',
    catLabel: 'Proofs, sync & costs',
    q: 'When does a new note become spendable, and what does each spend cost in rent?',
    a: 'Immediately upon confirmation (target ~150ms under Alpenglow), with zero external root-update wait, zero cranks, and zero crank fees. Every note-appending Deposit, Transact, and ExecViaEscrow updates the pool’s inline GlobalRootHistory (AUD1RT01, 10,216 B PDA) in the same instruction. Its dual ring holds a 128-entry recent slot_ring (retaining 64–128 active slots / ~13.8s–27.5s under saturation, since same_slot_bumped allows up to two advances per slot) for instant spends plus an 89-entry stable epoch_ring (2,816–2,848 active slots, ~9.4–10.2 min at ~200–215 ms target slots or ~18.8–19.0 min at 400 ms slots under saturation) with zero idle wall-clock expiry. Clients read GlobalRootHistory at finalized commitment first (falling back to confirmed only for brand-new notes), while page scanning uses confirmed commitment. Each spend also pays permanent rent: 0-byte NullifierPDAs plus amortized page rent (auto-prepended idempotent OpenPage draws from LaneRentVault), roughly 0.0007 SOL for a 1-nullifier full exit up to about 0.0036 SOL for a default 2-nullifier, 3-output transfer at current Mainnet rent. The program reads SysvarRent live, so the cost follows Solana’s rent.',
  },
  {
    id: 'costs',
    category: 'crypto',
    catLabel: 'Proofs, sync & costs',
    q: 'What does using Audren cost?',
    a: 'The protocol charges no fee of its own. Every transaction pays Solana’s base transaction fee and priority fee, and every spend pays permanent rent for its nullifier and note accounts (see the rent answer above); a native SOL deposit with DEPOSIT_FLAG_FEE_FROM_AMOUNT must exceed the per-note rent fee of about 0.0007 SOL (standard deposits without that flag pay note rent from the depositor’s SOL balance alongside any amount). Gateways are 100% optional: you can self-pay directly, use a funded one-time burner wallet (funded externally or via a one-time funding tx) for subsequent zero-gateway spends, or pick any Gateway operator. Each operator sets its own rules and fee schedule, and the wallet shows the live quote before you sign. Audren’s hosted Mainnet Gateway publishes its live policy at gateway.audren.xyz/v1/info: private transfers can be sponsored within per-IP rate limits inside a 0.05 SOL daily sponsorship budget, while self-paying withdrawals and ExecViaEscrow DeFi calls settle operator tolls and Solana fee/rent reimbursement natively from the input or output token (capped by the operator’s maxFeeBps). DEX swap routes add their own price impact.',
  },
  {
    id: 'single-tx',
    category: 'crypto',
    catLabel: 'Proofs, sync & costs',
    q: 'Does every Audren action fit in one transaction?',
    a: 'Audren uses one frozen 17,861-constraint circuit (3.93 MB proving key) that produces a 192-byte BN254 Groth16 proof on your device, in a browser Web Worker or a native SDK. Solana verifies it with its native alt_bn128 syscalls in ~116k–121k CU (full exit with read-only roots, zero global write-lock contention across 100M CU blocks, 165k budget), ~145k–217k CU (withdraw, 255k budget), or ~205k CU (2-in/3-out private transfer with inline root update, 235k budget). Inside Solana’s 100M CU blocks (where the per-writable-account lock ceiling on GlobalRootHistory remains 12M CU/slot), a single pool sustains ~51–58 private transfers/slot (estimated ~237–270 TPS at ~215ms target Alpenglow slots) or ~160–222 deposits/slot (estimated ~744–1,033 TPS at ~215ms target Alpenglow slots), while 0-output full exits lock GlobalRootHistory read-only. Through a Gateway or Transaction v1 direct client (4,096 B with inline compute budget), every instruction settles in one transaction with no multi-step proof upload, including multi-hop ExecViaEscrow routes and up to 4 parallel 2 → 1 merges across distinct lanes via direct Transaction v1 self-pay or on Gateways with FVK, free, or offchain batch-private support (hosted hybrid Gateways without an FVK limit relayed private merges to single-instruction mode). Direct browser-wallet submission uses v0 (1,232 B), where padded 2-nullifier or multi-hop swap routes and merge batches need a Gateway or Transaction v1 direct client.',
  },
  {
    id: 'scaling',
    category: 'crypto',
    catLabel: 'Proofs, sync & costs',
    q: 'How do append lanes scale capacity and rollovers without changing the circuit?',
    a: 'The frozen 4-ary depth-20 tree reserves 16 lane slots: two top levels over 16 depth-18 lane trees. Every note-appending write (Deposit, Transact with outputs, and ExecViaEscrow) write-locks the single GlobalRootHistory PDA (accounts[2]) for instant inline root updates, so single-pool write throughput follows Solana’s 12M CU/slot per-account ceiling inside 100M CU blocks (~51–58 private transfers/slot or estimated ~237–270 TPS; ~160–222 deposits/slot or estimated ~744–1,033 TPS at ~215ms target Alpenglow slots). Pools launch with 4 active lanes and expand monotonically to 8 or 16 via InitLane with no circuit change, no new ceremony, and no migration of existing notes: more lanes scale global tree capacity to 4^20 (1.099T notes), isolate per-lane page rollovers (enabling 4-merge Tx v1 batches across distinct lanes), and parallelize read-only Full Exits (output_mask == 0, which lock GlobalRootHistory read-only across 100M CU blocks). Nullifiers are pool-wide, so a note cannot be spent twice through different lanes.',
  },
  {
    id: 'quantum-readiness',
    category: 'crypto',
    catLabel: 'Quantum readiness & security',
    q: 'Is Audren quantum-resistant? How is the protocol prepared for quantum computers?',
    a: 'Audren is not fully post-quantum yet, and we draw an exact line between what is already quantum-safe today and what still relies on classical cryptography. Already hash-based, symmetric, hybrid PQ, or zero-knowledge today: (1) all note spend authority, stealth owners, commitments, nullifiers, and the 4-ary Depth-20 Merkle tree (Poseidon and HKDF-SHA256, with zero elliptic-curve spend keys); (2) Audren (v1.6.0+) static self-owned deposit/change memos and v1.7.2+ static audren-bearer/v1 (audb1...) portable bearer memos (nk-keyed ChaCha20-Poly1305 symmetric memos whose confidentiality is independent of recipient X25519 ECDH; dynamic swap outputs and partial-fill refunds use nk-derived XOR masks stamped on-chain, and #audb1 links require an E2EE off-chain channel); (3) strict-mode Rendezvous HRW RPC decoys (keyed on nk), browser IndexedDB persistence (nk-v2 AES-256-GCM), and portable encrypted vault backups (PBKDF2-SHA256 600k + AES-256-GCM); (4) TLS 1.3 minimum across audren.xyz, www.audren.xyz, gateway.audren.xyz, and devnet-gateway.audren.xyz with hybrid post-quantum X25519MLKEM768 (RFC 10024) preferred for supporting clients (classical X25519 fallback permitted for legacy TLS 1.3 clients; TLS 1.2 kRSA disabled, Always Use HTTPS enabled, served over Let’s Encrypt YE2 P-384 CA chain via Workers Routes clearing Chrome’s March 15, 2027 P-256 CA distrust deadline); and (5) Groth16 proof privacy itself, which satisfies formal zero-knowledge relative to public transaction fields assuming fresh unpredictable 32-byte CSPRNG proving randomness (expanded via ChaCha20 for 128-bit post-quantum seed security) so past 192-byte proofs reveal no witness secrets beyond the public statement. Still classical today: BN254 Groth16 proof soundness (Transact, ExecViaEscrow, bearer claims, and Mode 3 holdings proofs), third-party recipient X25519 ECDH memos (breaking X25519 exposes third-party memo plaintext plus derived tweak/blinding, never spend authority or static self-memos), automated Cloudflare edge leaf keys (90-day ECDSA P-256 until Cloudflare rolls out P-384 or Merkle Tree Certificates), and Solana L1 Ed25519 signatures. To protect funds before a practical post-quantum proof system exists on Solana, Audren (since v1.6.0) enforces 7 active Mainnet per-mint VaultGuard rolling outflow caps on configured mints, an escalation-only PoolGuardian, 1-tx PAUSE_HARD_FREEZE (halting all outflows), and a permissionless TripSoundnessCanary (Tag 9) that anyone can trip with a forged BN254 proof over a hash-derived sentinel with no known witness. Because every note’s ownership and Merkle tree leaf are 100% hash-based, given an authenticated pre-break snapshot, its spent nullifier set, and available collateral at freeze, honest depositors can prove ownership of unspent leaves under a future post-quantum proof system (such as STARKs) to migrate into Audren v2. Read the continuously reviewed Post-Quantum Security & Cryptographic Response Guide (docs/CRYPTOGRAPHIC_RESPONSE.md on GitHub) for full details and primary-source updates.',
  },
  {
    id: 'quantum-user-action',
    category: 'custody',
    catLabel: 'Custody, setup & audits',
    q: 'What should I do today to stay prepared for post-quantum wallet migrations?',
    a: 'Export an encrypted portable vault backup (PBKDF2-SHA256 600,000 iterations + AES-256-GCM) right after unlocking your vault, especially if you derived keys by signing with Phantom, Solflare, or Backpack: that keeps recovery intact even if Solana wallets later change or deprecate Ed25519 signMessage during Solana’s native Recovery Keys rollout (targeted March 31, 2027 for ML-DSA-44 FIPS 204, SLH-DSA-128s FIPS 205, and Falcon-512). Since v1.6.0, your own static deposits and change automatically use post-quantum symmetric nk-keyed ChaCha20-Poly1305 self-memos, dynamic swap outputs and partial-fill refunds use nk-derived XOR masks stamped on-chain, and your local IndexedDB cache uses nk-v2 encryption. Sweep idle deterministic DeFi session wallets back into the shielded pool via a zero-dust native SOL deposit rather than leaving long-lived Ed25519 session keys funded. If you run your own Audren Gateway, keep TLS 1.3 minimum with X25519MLKEM768 preferred for supporting clients (classical X25519 fallback permitted for legacy TLS 1.3 clients) over a non-P-256 CA chain (avoid P-256 intermediate CAs like Google WE1 ahead of Chrome’s March 15, 2027 cutoff by routing Cloudflare Workers via Workers Routes over Let’s Encrypt Universal SSL), and use AUTH_MODE="apikey" (SHA-256) rather than pinning P-256 or EdDSA under a 256-bit ECC advisory. Finally, Audren intentionally keeps its program upgrade authority mutable while Pool #0 verifies BN254 Groth16 proofs (planned for multisig plus Solana PQ Recovery Keys when live) so an emergency freeze or post-quantum v2 migration remains possible.',
  },
]

export const CATEGORIES: readonly { id: CategoryId; label: string }[] = [
  { id: 'all', label: `All questions (${FAQS.length})` },
  { id: 'privacy', label: 'Privacy' },
  { id: 'custody', label: 'Custody, setup & audits' },
  { id: 'swaps', label: 'DeFi & tokens' },
  { id: 'crypto', label: 'Proofs, sync & costs' },
]
