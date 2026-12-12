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
    a: 'Audren works directly in your browser with Phantom, Solflare, Backpack, and any Wallet Standard Solana wallet, and you can try private transfers and balance proofs on Devnet with zero wallet required at /demo/?mode=sandbox. Generating a zero-knowledge proof takes about 4 seconds on your device, transactions settle at normal Solana confirmation speed, and Audren charges zero protocol fee (you only pay Solana network fees/rent and any optional Gateway fee).',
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
    a: 'No. Your anonymity set is the real notes in the pool that could plausibly be yours, not the unified H = 26 forest’s capacity (100.66M bundles) or the pool’s TVL. The pool is young, so that set is small today; the live bundle count is at audren.xyz/api/pool. Private transfers default to 2 input nullifiers (so 1-input and 2-input spends look alike unless opt-in economy mode omit_nf1 is enabled), while the instruction output mask and memo count reflect active outputs (1 output for an exact fee-free spend, 2 with change or a shielded fee, up to 3 with both). X-Wing capsule count (0/1/2) is visible unless opting into constant-shape dummy capsule padding, and multi-merge transactions are recognizable as consolidations. Timing, public entry and exit amounts, and IP or RPC metadata can still narrow the set. More independent activity helps; TVL alone does not.',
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
    a: 'Today both roles are held by one operator key (3WzAUV…67bV; full address on the Terms page), planned for hardware / PQ PDA multisig plus Solana Q1 2027 PQ Key Registry (Native Recovery Keys). Under the currently deployed program, neither authority can spend your notes; however, because the Solana BPF Upgradeable Loader upgrade authority is currently a mutable single key (not timelocked by Solana’s loader), that key could replace the program binary directly until migrated to a multisig or made immutable. Pool #0 governance itself obeys selective on-chain timelocks (PoolState.timelock_delay_slots): the pool authority or delegated PoolGuardian (pause escalation 0 -> 1 -> 2 and timelock-queue cancellation; auto-revoked on AcceptAuthority) can engage a soft pause (PAUSE_SOFT = 1) or hard freeze (PAUSE_HARD_FREEZE = 2) immediately, while unpausing, loosening VaultGuard outflow caps, rotating verifying keys (UpdatePool RotateVk after a program upgrade embeds the new VK slot), or transferring authority obeys the timelock delay. Anyone presenting a forged BLS12-381 proof over the provably unsatisfiable audren/pq1/canary statement can permissionlessly trigger TripSoundnessCanary (0x18) to engage PAUSE_HARD_FREEZE immediately. Full exits (output_mask == 0, read-only GlobalRootHistory, including WSOL unwrap) stay open during PAUSE_SOFT for notes within the mint’s VaultGuard max_single_tx ceiling (so governance never renounces authority while finite caps remain active). The program upgrade authority remains mutable during pre-audit releases and while Pool #0 verifies interim classical BLS12-381 proofs so emergency response and rehearsed future STARK cutover remain possible.',
  },
  {
    id: 'pause-mpc',
    category: 'custody',
    catLabel: 'Custody, setup & audits',
    q: 'Is Audren audited, and how was the trusted setup run?',
    a: 'Audren has no independent third-party audit yet. Its BLS12-381 Groth16 setup has two phases. Phase 1 reuses the Zcash Powers of Tau (phase1radix2m15: 87 public contributions plus Bitcoin beacon #88). Phase 2, specific to Audren’s 27,166-R1CS circuit, has three contributions generated inside Audren’s release environment with explicit zeroization, sealed with an authenticated drand Quicknet BLS12-381 beacon (#34658371) and Solana Mainnet slot 479205145 blockhash plus 2^20 SHA-256 delay iterations (ceremony/transcript.json). A beacon adds no secrecy, so until independent contributors join a community ceremony and UpdatePool(RotateVk) adopts the resulting verifying key in place (without creating a new pool or forcing user exits), Phase-2 soundness relies on Audren having discarded its contribution secrets.',
  },
  {
    id: 'signing',
    category: 'custody',
    catLabel: 'Custody, setup & audits',
    q: 'Is it safe to sign the Audren vault message?',
    a: 'Only on audren.xyz or a copy you host yourself. When you unlock with a Solana wallet (Phantom, Solflare, or Backpack), the signature over the Audren Vault Key Derivation message (which binds your selected cluster and Solana wallet address so you can also recover across self-hosted mirrors) becomes your Audren key. Any phishing site that tricks you into signing that identical text can derive the same keys and spend your private notes. For significant balances, prefer a standalone random-seed local vault with an exported encrypted backup rather than wallet-signature derivation.',
  },
  {
    id: 'payment-memos',
    category: 'privacy',
    catLabel: 'Privacy',
    q: 'Can I attach private payment notes or merchant invoice references?',
    a: 'Yes. Every shielded deposit or private transfer carries an optional 14-byte encrypted payment memo (payment_id, UTF-8 text like "INV-1042" or "Split dinner", or 0x plus up to 28 even hex digits) encrypted end-to-end inside the static on-chain 106-byte memo with zero extra on-chain cost. Ordinary Solana SPL Memo transactions publish every memo in plaintext on Solscan; Audren on-chain memos stay invisible to everyone except sender and receiver (note: sharing a payment link audren:<aud1...>?memo=INV-1042 carries memo in cleartext inside the off-chain URI query, while the on-chain memo encrypts it). Merchants can publish one static aud1… address (or isolate a dedicated Merchant HD sub-account from their seed), generate unique per-order payment links, and reconcile paid orders automatically with a read-only Mode 2 FullViewingKey without exposing revenue or linking customers on-chain. Crucially, Mode 1 single-payment receipts prove the exact token and amount without exposing your private payment_id memo text.',
  },
  {
    id: 'bearer-notes',
    category: 'privacy',
    catLabel: 'Privacy',
    q: 'Can I send a private payment link to someone who does not have an Audren address, wallet, or SOL yet?',
    a: 'Yes. With audren-bearer/v2 portable bearer notes (audb1..., available across TypeScript @audren-xyz/sdk, Rust, Swift, and Kotlin), a sender funds a single shielded note of a supported SPL or transferable Token-2022 token using a fresh 256-bit secret and shares a compact #fragment-only claim link (audren:claim#audb1... or https://<app>/claim#audb1...). The Bech32m payload holds the version, network, confirmed pool/bundle/slot locator, and raw 32-byte spending secret; keeping it strictly in the URL #fragment prevents HTTP requests, server logs, and Referer headers from receiving it (query or path placement is rejected fail-closed), though messaging providers and claim-page JavaScript can still read a pasted URL, so send over an end-to-end encrypted channel and treat the link like cash. Static on-chain bearer memos use post-quantum symmetric nk-keyed ChaCha20-Poly1305 with zero X-Wing capsule rent overhead, inspection uses deterministic decoy batches and owner-aware NullifierPDA existence checks, and zero-SOL claiming works through a compatible Gateway whose policy sponsors the claim or accepts the note mint (or via ExecViaEscrow with EXEC_FLAG_FEE_ON_OUTPUT). Honest privacy boundary: because the sender holds the bearer secret and nullifier, they can observe the claim transaction and its output commitments on-chain: unshielding directly to a public Solana wallet reveals the destination and amount to the sender, whereas claiming into a shielded audpq1.../aud1... vault hides the recipient address and isolates subsequent spends under fresh keys.',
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
    a: 'Audren’s permissionless ExecViaEscrow (0x15) instruction works with any compatible SOL, SPL, or Token-2022 Solana program (including lossless partial-fill refunds and zero-output repayments), checks escrow integrity before and after the call, enforces your minimum output floor, and reshields the exact net proceeds straight back into your private vault (and Solana programs can CPI inbound via #![no_std] audren-cpi). Reference Mainnet integrations in the Web Vault and SDKs race six Solana DEX aggregators (Jupiter, DFlow, OKX, Titan, Bedrock, and bloXroute) to reach Raydium, Orca, Meteora, JitoSOL, and JLP, and include native 1-click Kamino Lending (USDC ⇄ cUSDC) and Kamino Prime USDC Yield Vault support.',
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
    a: 'Native SOL (held as WSOL), classic SPL tokens, and transferable Token-2022 tokens share one pool with no Audren wrapper token. Deposits credit the amount the vault actually received, so fee-on-transfer tokens are safe, transfer-hook accounts are sanitized before any CPI, and Token-2022 mints with a permanent delegate are rejected on-chain. One caveat matters for every holder: all deposits of a token sit in one shared vault account, and Audren does not block mints whose issuer keeps a freeze authority (USDC has one), a pausable mint, or an upgradable transfer hook. If an issuer uses those powers on the vault, every Audren holder of that token is affected at once. Non-transferable tokens cannot move, and fee-on-transfer tokens deliver less than the requested amount on withdrawal.',
  },
  {
    id: 'scanning',
    category: 'crypto',
    catLabel: 'Proofs, sync & costs',
    q: 'How does a wallet find its payments without an indexer?',
    a: 'Your device reads the pool’s pages directly with ordinary Solana RPC getMultipleAccounts. It downloads full 9,824 B MemoPages (80 encrypted memos plus 16 B MemoMeta each), checks each memo’s 2-byte view tag across both nk self-memos and hybrid PQ X-Wing KEM capsules (10,144 B KemEnvelopePages), decrypts only the matches, and re-hashes every decrypted note against the on-chain BundlePage/SiblingPage commitment so a forged memo cannot add balance. It then streams NullifierPages (9,664 B, 600 prefixes) to see which of its notes were spent. In the default strict mode, every referenced KemEnvelopePage, SiblingPage, and BundlePage fetch is padded with fresh per-sync CSPRNG Rendezvous (HRW) decoys (not recomputable by the RPC and free of per-wallet nk session fingerprints; note that repeated re-fetches of the same historical page across multiple syncs remain subject to multi-sync intersection unless cached locally or routed through your own RPC). Local storage stays compact and is encrypted in IndexedDB under nk-pq1 AES-256-GCM, though a cold sync from the beginning downloads every memo and nullifier page; a birthday slot skips pages older than your wallet. Opt-in fast mode skips decoy padding on trusted/self-hosted RPCs. In the web app, those RPC requests pass through the audren.xyz worker.',
  },
  {
    id: 'spendability-rent',
    category: 'crypto',
    catLabel: 'Proofs, sync & costs',
    q: 'When does a new note become spendable, and what does each spend cost in rent?',
    a: 'Immediately upon confirmation, with zero external root-update wait, zero cranks, and zero crank fees. Every note-appending Deposit (0x12), Transact (0x14), and ExecViaEscrow (0x15) updates the pool’s inline GlobalRootHistory (AUDQRT01, 10,144 B PDA) in the same instruction. Its dual ring holds a 104-entry recent slot_ring for instant spends plus a 44-entry stable epoch_ring (with immutable root_epoch_interval = 64 slots on Pool #0 and zero idle wall-clock expiry). Clients read GlobalRootHistory at finalized commitment first (falling back to confirmed only for brand-new notes), while page scanning uses confirmed commitment. Each spend also pays permanent rent for 0-byte NullifierPDAs plus amortized page rent (auto-prepended idempotent OpenPage draws from RentVault across all 6 page kinds; third-party X-Wing capsules add KemEnvelopePage rent). The program reads SysvarRent live, so costs follow Solana’s rent.',
  },
  {
    id: 'costs',
    category: 'crypto',
    catLabel: 'Proofs, sync & costs',
    q: 'What does using Audren cost?',
    a: 'The protocol charges no fee of its own. Every transaction pays Solana’s base transaction fee and priority fee, and every spend pays permanent rent for its nullifier and note accounts (see the rent answer above); a native SOL deposit with DEPOSIT_FLAG_FEE_FROM_AMOUNT must exceed the per-note rent fee (currently ~0.00091 SOL live SysvarRent capped at 0.0015 SOL on Pool #0, or ~0.00385 SOL live / 0.0075 SOL cap when attaching a 1,120 B X-Wing capsule; standard deposits without that flag pay note rent from the depositor’s SOL balance alongside any amount). Gateways are 100% optional: you can self-pay directly, use a funded one-time burner wallet (funded externally or via a one-time funding tx) for subsequent zero-gateway spends, or pick any Gateway operator. Each operator sets its own rules and fee schedule, and the wallet shows the live quote before you sign. Audren’s hosted Mainnet Gateway publishes its live policy at gateway.audren.xyz/v1/info: private transfers can be sponsored within per-IP rate limits inside a 0.05 SOL daily sponsorship budget (automatically falling back to self-paying at the flat cost floor once quota is reached), while self-paying withdrawals and ExecViaEscrow DeFi calls settle operator tolls and Solana fee/rent reimbursement natively from the input or output token (capped by the operator’s maxFeeBps, or uncapped flat-floor fallback when maxFeeBps is null). DEX swap routes add their own price impact.',
  },
  {
    id: 'single-tx',
    category: 'crypto',
    catLabel: 'Proofs, sync & costs',
    q: 'Does every Audren action fit in one transaction?',
    a: 'Yes for standard single-instruction flows when up to two unspent notes cover the requested amount (larger sets of notes may need a separate consolidation transaction first). Audren uses one frozen 27,166-constraint BLS12-381 Groth16 circuit (8.11 MB compressed / 16.21 MB uncompressed proving key) that produces a 192-byte proof on your device in a browser Web Worker or native SDK. Solana verifies it natively with BLS12-381 syscalls in ~123k to 147k CU (full exit with read-only roots, 200k budget), ~144k CU (0-merge) or ~372k to 402k CU steady-state 1-merge (private transfer with up to 2 X-Wing 1,120 B capsules, 680k budget), ~386k to 394k CU steady-state (withdraw with change/unwrap, 720k budget), or ~643k CU steady-state mock base + router CPI <= 1.4M CU (ExecViaEscrow; live Mainnet Jupiter/Kamino txs consume ~498k to 764k CU). Standard flows (including 2-capsule X-Wing private transfers with up to 4 simultaneous OpenPage rollovers, and multi-hop ExecViaEscrow routes) fit inside a single Solana Transaction v1 (0x81, 4,096 B, up to 64 static accounts inline with zero Address Lookup Tables) with no multi-step proof upload. Two extreme edge combinations exceed 4,096 B (2-capsule X-Wing unwrap + 4 simultaneous rollovers at 4,106 B, and 2 paid X-Wing cm2 consolidation merges in one tx at 4,182 B); wallets automatically pre-open rollover pages or run 1 paid merge per transaction for those cases.',
  },
  {
    id: 'scaling',
    category: 'crypto',
    catLabel: 'Proofs, sync & costs',
    q: 'Why does Audren use a unified H = 26 Regular Redundant Binary Forest?',
    a: 'Because every note-appending write already write-locks GlobalRootHistory inline for instant spendability, one unified H = 26 Regular Redundant Binary Forest (52 uncompressed peaks, 100,663,295 bundle capacity) updated via incremental BLS12-381 A_global MSMs plus a parallel 4-ary depth-14 SHA-256 migration frontier keeps state minimal and page management simple. Full exits (output_mask == 0) stay completely read-only on GlobalRootHistory, and in-place RotateVk (0x17 action 9) completes in ~554k CU.',
  },
  {
    id: 'quantum-readiness',
    category: 'crypto',
    catLabel: 'Quantum readiness & security',
    q: 'Is Audren quantum-resistant? How is the protocol prepared for quantum computers?',
    a: 'Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. Already hash-based, symmetric, hybrid PQ, or zero-knowledge today: (1) all note ownership, stealth owners, commitments, nullifiers, and the unified H = 26 forest plus parallel 4-ary SHA-256 mirror (HorizenLabs Poseidon2 and HKDF-SHA256, zero elliptic-curve spend keys); (2) 1-tx hybrid post-quantum X-Wing (ML-KEM-768 FIPS 203 + X25519 + SHA3-256) third-party recipient memos stored in KemEnvelopePage (full zero-RPC audpq1... addresses or compact aud1... addresses via RegisterKemKey 0x13); (3) static self-owned deposit/change memos and audren-bearer/v2 (audb1...) portable bearer memos (nk-keyed ChaCha20-Poly1305; dynamic swap outputs and partial-fill refunds use nk-derived XOR masks stamped on-chain); (4) strict-mode per-sync CSPRNG Rendezvous HRW RPC decoys, browser IndexedDB persistence (nk-pq1 AES-256-GCM), and portable encrypted vault backups (PBKDF2-SHA256 600k + AES-256-GCM); (5) TLS 1.3 minimum across audren.xyz, www.audren.xyz, gateway.audren.xyz, and devnet-gateway.audren.xyz with hybrid post-quantum X25519MLKEM768 (RFC 10024) preferred for supporting clients (classical X25519 fallback for non-PQ clients) over Let’s Encrypt YE2 P-384 CA chains clearing the February 23, 2027 (Windows) and March 15, 2027 (Chrome & Edge) P-256 CA distrust deadlines; and (6) Groth16 proof privacy itself (formal zero-knowledge with fresh CSPRNG proving randomness). Still classical today: interim BLS12-381 Groth16 proof soundness (Transact, ExecViaEscrow, bearer claims, and Mode 3 holdings proofs), automated Cloudflare edge leaf keys (90-day ECDSA P-256 until Cloudflare rolls out P-384 or Merkle Tree Certificates), and Solana L1 Ed25519 signatures. Audren treats BLS12-381 strictly as an interim curve protected by per-mint VaultGuard rolling outflow caps, escalation-only PoolGuardian, selective on-chain timelocks, tested in-place RotateVk, 1-tx PAUSE_HARD_FREEZE, permissionless provably unsatisfiable TripSoundnessCanary (0x18), and pause-exempt ArchiveRoot (0x19) SHA-256 checkpoints enabling future STARK cutover. Read docs/CRYPTOGRAPHIC_RESPONSE.md on GitHub for full details.',
  },
  {
    id: 'quantum-user-action',
    category: 'custody',
    catLabel: 'Custody, setup & audits',
    q: 'What should I do today to stay prepared for post-quantum wallet migrations?',
    a: 'Register your X-Wing KEM public key once via RegisterKemKey (0x13) if you share compact aud1... addresses (or share your zero-RPC full audpq1... address directly), and export an encrypted portable vault backup (PBKDF2-SHA256 600,000 iterations + AES-256-GCM) right after unlocking your vault, especially if you derived keys by signing with Phantom, Solflare, or Backpack: that keeps recovery intact even if Solana wallets later change or deprecate Ed25519 signMessage during Solana’s PQ asset-security / Native Recovery Keys rollout (targeted March 31, 2027; larger 8,192 B Transaction v1 under SIMD-0742 and typed PQ signers under draft SIMD-0759 are separate proposals without activation dates). Third-party memos automatically use 1-tx hybrid PQ X-Wing, self-owned memos use nk-keyed ChaCha20-Poly1305, dynamic swap outputs/refunds use nk-derived XOR masks, and local IndexedDB caches use nk-pq1 encryption. Sweep idle deterministic DeFi session wallets back into the shielded pool via a zero-dust native SOL deposit. If you run your own Audren Gateway, keep TLS 1.3 minimum with X25519MLKEM768 preferred over a non-P-256 CA chain (Workers Routes over Let’s Encrypt Universal SSL), and use AUTH_MODE="apikey" (SHA-256) under 256-bit ECC advisories. Finally, Audren intentionally keeps its BPF Loader program upgrade authority mutable (currently direct operator keypair, planned for hardware / PQ PDA multisig; Pool #0 admin governance itself enforces selective on-chain timelocks) while Pool #0 verifies interim classical BLS12-381 proofs so emergency freeze and rehearsed future STARK cutover remain possible.',
  },
]

export const CATEGORIES: readonly { id: CategoryId; label: string }[] = [
  { id: 'all', label: `All questions (${FAQS.length})` },
  { id: 'privacy', label: 'Privacy' },
  { id: 'custody', label: 'Custody, setup & audits' },
  { id: 'swaps', label: 'DeFi & tokens' },
  { id: 'crypto', label: 'Proofs, sync & costs' },
]
