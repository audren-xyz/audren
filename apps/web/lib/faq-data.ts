export type CategoryId = 'all' | 'privacy' | 'swaps' | 'crypto' | 'custody'

export interface FaqItem {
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
    q: 'Can I prove I hold a hidden asset or at least X amount (like ≥ 20 SOL or ≥ 10,000 USDC) without revealing my exact balance?',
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
    a: 'A default private Transact (Tag 5) shows the GlobalRootHistory ring index it proves against, a randomly chosen append lane, 2 nullifiers, 3 opaque 32-byte commitments, 3 encrypted 106-byte memos, the 192-byte proof, and the fee payer. The sender, recipient, token, and amount are not shown. The relayer you use is not blind: it sees your IP address and transaction metadata, and on a fee-charging relayer the fee quote names the token (never the transfer amount) while checking any fee note owed to it. Whenever a Gateway advertises free/offchain billing or no shielded FVK on /v1/info, the wallet skips /v1/fee-quote on private transfers so even the token mint is not sent.',
  },
  {
    id: 'relayer-down',
    category: 'privacy',
    catLabel: 'Privacy',
    q: 'What if a Gateway is down, or I want to transact without one?',
    a: 'Gateways are 100% optional and completely replaceable. You have two zero-gateway paths plus any Gateway operator: (1) submit directly with your own wallet as fee payer (Direct Self-Pay), which shows your wallet as fee payer on-chain, (2) fund a one-time burner wallet via WITHDRAW_FLAG_UNWRAP_WSOL or an external SOL source (note that the initial funding withdrawal itself needs a funded fee payer, after which the burner signs and pays Solana transaction fees, priority fees, and rent directly via RPC with zero gateway involvement), or (3) point the wallet at any audren-gateway/v1 operator or clone and deploy your own from github.com/audren-xyz/gateway (or configure one visually at /gateways/). GlobalRootHistory updates inline on every deposit and spend, and wallets auto-prepend idempotent OpenPage instructions, so zero external cranks are required. Direct browser wallet signing uses Solana’s smaller v0 format (1,232 B), while Gateways and Transaction v1 clients submit 4,096 B transactions for large multi-hop swap routes or multi-merge batches.',
  },
  {
    id: 'authority',
    category: 'custody',
    catLabel: 'Custody, setup & audits',
    q: 'What can the pool authority and the upgrade authority do?',
    a: 'Today both roles are held by one operator key (3WzAUV…67bV; full address on the Terms page), not a multisig. Neither authority can spend your notes under the deployed program. The pool authority can pause the pool, which blocks deposits, private transfers, partial withdrawals, and ExecViaEscrow; full withdrawals (output_mask == 0, read-only GlobalRootHistory, including WSOL unwrap; the app drops its padding note while paused) and page openings keep working. Because GlobalRootHistory updates inline with zero idle wall-clock expiry and root_epoch_interval is immutable after initialization, no authority can delay or block full exits. The authority can update on-chain rent-fee charge caps within fixed bounds (the program still caps actual charges at deterministic SysvarRent), activate lanes, transfer authority in two steps, or renounce it (only while unpaused). The program upgrade authority is stronger: it can replace the program code, including its custody logic. It stays mutable during pre-audit releases; any decision to revoke it will be announced separately. You can check the deployed build hash on the Terms page.',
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
    a: 'Only on audren.xyz or a copy you host yourself. When you unlock with a browser wallet, the signature over the Audren Vault Key Derivation message becomes your Audren key. The message names the cluster and your wallet but not the website, so any site that gets you to sign the same text can derive the same keys and spend your private notes.',
  },
  {
    id: 'recovery',
    category: 'custody',
    catLabel: 'Custody, setup & audits',
    q: 'How do I recover my funds?',
    a: 'Your notes live on-chain; recovering means re-deriving your keys and rescanning. A vault unlocked with a browser wallet is re-derived by signing the same Audren message with the same wallet on the same cluster (Devnet and Mainnet keys differ). A vault created in the browser is recoverable from its encrypted backup file and passphrase (PBKDF2-SHA256 with 600,000 iterations, then AES-256-GCM) or from its 64-hex recovery seed; the seed is never stored in the browser. Wallet-derived keys are SHA-256 of that signature, so they only come back if your wallet signs the same message identically every time: unlock twice and compare your aud1… address before depositing, and export an encrypted backup right after unlocking. Wallet-derived vaults rescan the whole pool; a browser vault rescans from its birthday slot. Download a browser vault’s backup before depositing, because closing the tab without it loses the keys. Rescanning uses ordinary RPC; no server stores your notes or keys.',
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
    a: 'A single-payment receipt (Mode 1 SelectiveDisclosureProof) proves one chosen payment on Solana (token, amount, and pool commitment) with zero keys shared while the rest of your vault stays hidden. It proves the payment happened, though not whether it is still unspent. A read-only viewing key (Mode 2 FullViewingKey) lets an accountant, auditor, or watch-only wallet view your incoming and outgoing history with zero ability to spend; once shared it cannot be revoked. To prove live unspent holdings without sharing your exact balance or history, use Mode 3 above.',
  },
  {
    id: 'dex',
    category: 'swaps',
    catLabel: 'DeFi & tokens',
    q: 'Which DeFi protocols work with ExecViaEscrow (Tag 6)?',
    a: 'Swap routing is decoupled from Gateways and powered uniformly by AudrenSwapRouter (/api/swap/* in the web app) across five Solana DEX aggregators: Jupiter, DFlow, OKX, Titan, and Bedrock (plus custom adapters), with automatic best-price racing and PDA-CPI excluded-venue filtering for both Direct Self-Pay and Gateway v1 swaps. Those aggregators reach AMMs such as Raydium, Orca, and Meteora, discrete-lot CLOBs, and LSTs (such as JitoSOL) or JLP. The instruction itself is completely permissionless and protocol-neutral: any wallet, frontend, or raw client can build Tag 6 ExecViaEscrow directly from the open binary wire spec and Groth16 circuit without needing an Audren SDK (our 4-language SDKs simply make integration easier). ExecViaEscrow supports Native SOL input/output legs (EXEC_FLAG_NATIVE_SOL_IN / EXEC_EXT_FLAG_NATIVE_SOL_OUT), lossless partial-fill refund notes on CLOBs (EXEC_FLAG_REFUND_LEFTOVER / AUD1RFD1), zero-output actions such as repayments or burns (EXEC_FLAG_ZERO_OUTPUT), separate Token-2022 TransferHook accounts (EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS), and same-mint flows. Kamino Lending supply/redeem (KLend2g3c…, USDC ⇄ cUSDC with zero-signer refreshReserve) and Kamino Yield Vault deposit/withdraw (KvauGMsp…, Prime USDC shares) are both live in the Web Vault (/demo/ DeFi (Kamino) tab) and verified on Mainnet via Tag 6. The program binds the router program, every router account, the minimum output, and the gateway fee into ctx_hash, checks that the escrow accounts were not altered, and reshields exactly what arrived (~165k–238k CU base / 285k budget, leaving >1.11M CU for the route).',
  },
  {
    id: 'defi-sessions',
    category: 'swaps',
    catLabel: 'DeFi & tokens',
    q: 'How do session wallets work for borrowing or perps?',
    a: 'Protocols that keep a per-user account (borrowing, perp margin, concentrated LP) need a persistent signer, so the SDKs derive deterministic session wallets (B_0, B_1…) from your seed via HKDF-SHA256("audren/v1/defi_session"). You fund a 0-SOL session wallet with one relayed withdrawal that unwraps WSOL to SOL atomically (WITHDRAW_FLAG_UNWRAP_WSOL), use it in public, then sweep the rest back with a Deposit (DEPOSIT_FLAG_NATIVE_SOL | DEPOSIT_FLAG_FEE_FROM_AMOUNT) that leaves no dust. These wallets are pseudonymous, not private: the funding withdrawal, every position, and the sweep are public and linked through the session wallet, and amounts and timing can tie them back to your pool activity.',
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
    a: 'The protocol charges no fee of its own. Every transaction pays Solana’s base transaction fee and priority fee, and every spend pays permanent rent for its nullifier and note accounts (see the rent answer above); a native SOL deposit with DEPOSIT_FLAG_FEE_FROM_AMOUNT must exceed the per-note rent fee of about 0.0007 SOL (standard deposits without that flag pay note rent from the depositor’s SOL balance alongside any amount). Gateways are 100% optional: you can self-pay directly, use a funded one-time burner wallet (funded externally or via a one-time funding tx) for subsequent zero-gateway spends, or pick any Gateway operator. Each operator sets its own rules and fee schedule, and the wallet shows the live quote before you sign. Audren’s hosted Mainnet endpoints publish their live policies at gateway.audren.xyz/v1/info and relay.audren.xyz/v1/info: private transfers can be sponsored within per-IP rate limits inside a 0.05 SOL daily sponsorship budget, while self-paying withdrawals and ExecViaEscrow DeFi calls settle operator tolls and Solana fee/rent reimbursement natively from the input or output token (capped by the operator’s maxFeeBps). DEX swap routes add their own price impact.',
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
]

export const CATEGORIES: readonly { id: CategoryId; label: string }[] = [
  { id: 'all', label: `All questions (${FAQS.length})` },
  { id: 'privacy', label: 'Privacy' },
  { id: 'custody', label: 'Custody, setup & audits' },
  { id: 'swaps', label: 'DeFi & tokens' },
  { id: 'crypto', label: 'Proofs, sync & costs' },
]
