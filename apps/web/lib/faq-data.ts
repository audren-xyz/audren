import { BASE_FEE_SOL, GATEWAY_EXAMPLE } from "./payment-example";
import { RECEIPT_LINK_NOTE } from "./receipt-scope";

interface FaqEntry {
  id: string;
  category: string;
  q: string;
  a: string;
}

export const FAQ_ENTRIES: readonly FaqEntry[] = [
  {
    id: "what-is-audren",
    category: "Basics",
    q: "What is Audren in plain English?",
    a: "Audren is an open-source private payments protocol built natively on Solana. From one recovery seed, you get a Shielded Vault for savings, private transfers, shareable Claim Links, and composable Solana DeFi; Everyday Spending Cards for fast single-transaction checkout from a separate pocket balance; and Proof Permissions to prove a minimum balance without sharing your wallet or permanent keys.",
  },
  {
    id: "costs",
    category: "Costs",
    q: "How much does a payment actually cost?",
    a: `On ${GATEWAY_EXAMPLE.date}, gateway.audren.xyz quoted about ${GATEWAY_EXAMPLE.firstFee} USDC to pay Bob the first time and ${GATEWAY_EXAMPLE.repeatFee} USDC to pay him again. To send Bob 30 USDC, Alice would have spent about ${GATEWAY_EXAMPLE.firstTotal} USDC or ${GATEWAY_EXAMPLE.repeatTotal} USDC in total.\n\nBoth quotes assumed that Alice spends one private note and gets change back. The first payment sets up an encrypted connection with Bob. Alice can pay less when she reuses it. Neither quote included rent for extra storage on Solana. A different gateway or extra notes can also change the fee. Enter the amount and recipient in Private Send to see your quote before you confirm.\n\nYou can also pay Solana directly in SOL. The base fee is ${BASE_FEE_SOL} SOL per signature. A payment can require several transactions, priority fees or rent. Unused SOL from a temporary advance is returned. A sponsor may cover fees. A Spending Card purchase uses one network transaction. Token issuers can charge extra on deposits, withdrawals and swaps.`,
  },
  {
    id: "withdrawal-fees",
    category: "Costs",
    q: "What does it cost to withdraw to a public wallet?",
    a: "In Withdraw, enter the amount and destination. Check Recipient net to see what the wallet will receive. The preview shows any gateway fee and how much change stays private. If you withdraw a whole note, the gateway fee can come out of the payout.\n\nThe quote depends on the notes you spend and whether the recipient needs a token account. If you submit directly, you pay network fees in SOL. The destination and withdrawal amount are public.",
  },
  {
    id: "direct-fees",
    category: "Costs",
    q: "What do I pay if I submit directly?",
    a: `You pay Solana in SOL. The base fee is ${BASE_FEE_SOL} SOL per signature. One private payment can take several transactions. Priority fees and rent can add to your total. The app returns any unused SOL from a temporary advance. Check the quote before confirming.\n\nOn a direct send, your wallet appears publicly as the fee payer. The recipient and payment amount stay private.`,
  },
  {
    id: "sponsored",
    category: "Costs",
    q: "Who pays for a sponsored payment?",
    a: "A sponsor covers the gateway fee. If the gateway offers full sponsorship, sending Bob 30 USDC costs Alice 30 USDC. Check the quote in Private Send before confirming. A gateway may instead charge a token fee.\n\nThe gateway submits the payment. Its address and the time are public. A sponsored payment has no public token fee to reveal which asset Alice sent.",
  },
  {
    id: "tx-view-keys",
    category: "Permissions",
    q: "How do I show one payment to an auditor or accountant without exposing my whole wallet?",
    a: `In Permissions, choose Share receipts. Select one payment and share its view key (audtx1…) or verification link privately. For several payments, export an Audit Bundle. Your accountant can open the link or paste the key or bundle into Check a receipt without connecting a wallet.\n\nThe check matches the amount and token against Solana, even after the funds are spent. To check the recipient, enter the expected address too. An invoice reference is a label supplied by the sender. Solana does not verify it.\n\nThe receipt does not show your balance or your private payments. ${RECEIPT_LINK_NOTE} It does not prove who paid. The RPC provider can see your IP address, the time and the requested page and token. Continuous view keys (audivk1… for incoming payments or audfvk1… for vault history) reveal more over time. An audfvk1… key carries a proof that it shows which of the notes it lists are spent. Its balance is a lower bound, because the holder can keep notes out of it. Neither kind of key grants spending access.`,
  },
  {
    id: "permissions",
    category: "Permissions",
    q: "How do Proof Permissions control expiration, recurring checks, and revocation?",
    a: "Audren separates three choices: snapshot time (live or historical Solana state), proof expiration (for example, valid for 5 minutes and single-use), and permission duration (one-time, scheduled, daily for 30 days, limited checks, or ongoing until revoked). Each check binds the recipient, purpose, dates, and snapshot into a fresh zero-knowledge proof with zero Solana transactions. Verifiers check timestamps, expiry, and unspent state directly against Solana with no gateway required. Revoking takes effect where it is recorded: your wallet stops answering new requests as soon as you revoke, and a verifier stops accepting proofs once it records the revocation. A proof someone already copied remains mathematically verifiable against its original snapshot—which is why Audren never shares a permanent viewing key for temporary checks.",
  },
  {
    id: "receiving",
    category: "Basics",
    q: "How do others find my receiving address, and can I change it later?",
    a: "Your vault has a full address (audpq1…) that works without any registration. You can also publish a receiving address for your Solana wallet once. Your wallet signs the entry, and others can then pay your aud1… address or your plain Solana address. Before a wallet pays a Solana address, it checks that signature. An aud1… address names the right keys itself. So nobody who relays the entry can swap in other keys.\n\nThe entry is public and permanent: anyone can see that this Solana address uses Audren. The keys in it cannot be changed. You can revoke the entry, and that is final for this Solana address. Payments to your full address keep working.",
  },
  {
    id: "recovery",
    category: "Recovery",
    q: "If I lose my phone or close my browser, can I recover my money?",
    a: "Before adding funds, open Seed & backup in your wallet. Store your recovery seed securely offline. Never share it. Your 32-byte recovery seed alone restores your spendable Vault balances, DeFi swap outputs, unclaimed seed-derived Claim Links, spent marks, and Spending Card reclaim rights directly from Solana with no indexer required (sweeping unused Card funds back to your wallet takes a single Solana transaction). Every Card has a random number, and the seed finds it again on Solana. An encrypted wallet backup additionally preserves your saved contacts, Claim Links made from a random seed or more than 100 numbers after the last funded one, and saved Spending Card counters. To prevent one-time signature reuse across devices, restored Spending Cards are reclaim-only: sweep their remaining funds immediately (zero wait) and open a fresh Card on the restored device.",
  },
  {
    id: "gateways",
    category: "Gateways",
    q: "Do I have to use Audren's SDK or Gateway? Can a Gateway steal my funds?",
    a: "No. Audren is a neutral, permissionless Solana protocol. You can submit directly with your own Solana wallet (Direct Self-Pay), build raw Solana transactions from our published IDLs with no SDK, or use any independent Gateway. Gateways are non-custodial and cannot steal funds or change a recipient: your zero-knowledge proof cryptographically locks every recipient, output amount, memo, and fee before submission, so Solana rejects any tampered relay. When paying a gateway fee in a token, the fee token, fee amount, and gateway account are public on Solana; sponsored (0-fee) relays and Direct Self-Pay avoid that public fee leg.",
  },
  {
    id: "defi",
    category: "DeFi",
    q: "How do private swaps and DeFi integrations work?",
    a: "Audren is a composable Solana primitive: it moves only the amount you want to use through a temporary one-time escrow into any compatible Solana program—such as any DEX aggregator (the app defaults to Auto across configured providers, with Jupiter ready out of the box alongside selectable bloXroute public testing, plus operator-keyed Titan, DFlow, OKX, Bedrock, or custom routers in the SDK), lending markets (including Kamino and Jupiter Lend SDK integration examples), or your own contract—enforces your minimum output on-chain, handles Token-2022 transfer fees cleanly on direct escrow routes, and automatically shields the proceeds (and any leftover partial fill) back into a private note recoverable from your seed. If a two-step swap does not go through, you can cancel it at any time and the input returns to your vault. After its deadline, anyone can send that refund, and it still goes only to you. The pool does not reveal which note funded the action or owns the output, though the escrow account, target program, token pair, traded amounts, timing, and fee payer are public on Solana and can still create correlation risks.",
  },
  {
    id: "quantum",
    category: "Security",
    q: "How does Audren approach post-quantum security and trusted setups?",
    a: "Classical elliptic-curve zero-knowledge pools rely on pairings vulnerable to future quantum computers and require multi-megabyte setup proving keys. Audren uses hash-based zero-knowledge proofs with no trusted setup and no proving-key download for the Vault, hash-based one-time signatures (a 1,024-tap WOTS+ Merkle tree across SOL, SPL, and Token-2022) for Spending Cards, and hybrid post-quantum X-Wing encryption for first-contact messages. Solana's outer transaction envelopes still use Ed25519 today; draft Solana proposals (such as SIMD-0759) aim to add native ML-DSA-44 signers over time. See the technical architecture page for the full primitive matrix.",
  },
  {
    id: "pause",
    category: "Safety",
    q: "What happens if the pool enters an emergency pause?",
    a: "Audren has two pause levels. The guardian can only trigger an immediate soft pause; it cannot unpause or change a cap. During a soft pause, new deposits, private transfers, DeFi swaps, and re-shielded Card swaps (0x12 with CARD_FLAG_RE_SHIELD) stop while full whole-note public withdrawals within each token's outflow caps remain open. A note larger than its token's per-withdrawal cap cannot be withdrawn whole until the pause ends. Only the pool authority can trigger an immediate hard pause (which halts all pool spends, including exits), and unpausing or changing pool parameters requires completing the governance timelock. Already-funded Everyday Spending Card taps (0x0F), plain public-output Card swaps (0x12), cold-seed reclaims (0x11), swap cancellations and refunds (0x0E mode=2 and mode=1), checkpoint pins (0x16), and off-chain receipts/balance proofs continue working independently.",
  },
] as const;
