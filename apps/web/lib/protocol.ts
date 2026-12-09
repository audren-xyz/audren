/**
 * Verified on-chain deployment register, static well-known Solana token metadata,
 * measured compute units, circuit provenance, and open-source repository links for Audren v2.
 *
 * Cross-checked automatically by `idl/verify-idl.py` against `program/Cargo.toml`,
 * `idl/security.json`, `docs/DEPLOYMENTS.md`, and `spec/test-vectors.json`.
 */

import { CLASSIC_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, WSOL_MINT } from './audren-crypto'

// Audren v2 uses Solana Transaction v1 (`0x81`, 4,096 B wire ceiling) which carries up to 64
// static accounts inline with ZERO Address Lookup Tables. Legacy v1 ALTs (`CJgLKw3F...` /
// `7bwvhuVs...`) are append-only and still contain retired v1 Pool #0 PDAs, so they are NEVER
// loaded by v2 transactions.

export const AUDREN = {
  version: '2.0.0',
  sdkVersion: '2.0.1',
  // Live npm package version currently published on npmjs.com (can trail `sdkVersion` on main before publish).
  publishedSdkVersion: '2.0.1',
  protocolVersion: 2,
  releaseTag: 'v2.0.0',
  // Verified on Solana Mainnet at commit 92dac860c69c (OtterSec remote attestation).
  deployedReleaseTag: 'v2.0.0',
  deployedReleaseUrl: 'https://github.com/audren-xyz/audren/releases/tag/v2.0.0',
  // BPF Loader v3 program upgrade authority (no native BPF timelock) and Pool #0 governance authority
  // (Pool #0 admin transitions use selective on-chain timelocks; planned hardware multisig + Q1 2027 Solana PQ Recovery Keys).
  operatorAuthority: '3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV',
  // Dedicated pause-only PoolGuardian signer (distinct from operatorAuthority; escalation 0 -> 1 -> 2 only).
  guardianPubkey: 'LGTbuMZfJGmLxQ1bTKRhNQ2QzwqcKZgAqKEyhGAgtA2',
  verifiedCommit: '92dac860c69c33acc36a5ca159749d59fa2877d6',
  circuitConstraints: 27_166,
  proofBytes: 192,
  programId: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3',
  programData: 'Gj4hW4KuMTNR9YTPmixRPsNcMNwRvYTXdksxLgoGRiVM',
  pool0Pda: 'haGLF1kLnLNZ2Km2GMVDWvqAgJUf8r36aKxMiiPegPH',
  rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
  treePda: '5ruVXDhuhbnZTeRFYcQKCEvaD6vCvmDqYQavZjfNGFFz',
  rentVaultPda: 'GoMg1s9FCPuybetsGzbhQDdtDPQkV3MXhxHDA1ve2Mhq',
  vaultAuthPda: 'L4q7Lav7xFgpVH6Tr2LhLAD1nGpcLBagUgmzGHVWH3P',
  guardianPda: 'FfgzoZDVPiVBAxU24wouZMbY6sMqK1eCaWU5z9KLY9Ye',
  idlPda: '5QoLwK1C3NpUXjsHEV14RsQE65MaaiT9WxGvoTyxBPsn',
  securityPda: 'GU7K3e7p8zUHoKQuQ1fidi9atxQc3UN1e3Q1Xomzs2Lj',
  otterVerifyPda: 'FUQpuou8R4iDA5iMVTZiCB6X8uMdWdhSXxgo85Viv4Qt',
  elfBytes: 303_792,
  sourceElfBytes: 303_792,
  elfSha256: 'd16b022a27dae5fc2ee3683fd71f2201708d6f88ef778f538ec15cf319d557d2',
  executableHash: 'a5eb26d4351727f308f4655a4b8b178ad7fd55ba7cb01c73aec954623b8f6bbd',
  pkCompressedSha256: '1ce92006cbe487e55395b194f409496e98abc9f4faf5e7935b31ffcb7747b3f6',
  pkUncompressedSha256: '4a4eb5d81f9d5fef7e02afdbbb14f18be4e2c314cc64723753a2b90a82a0bf09',
  wasmSha256: 'b40616d40ad0c1da20fe466fcdfeff2faa7de3797778bc856ed1e5401e828072',
  securityEmail: 'security@audren.xyz',
  githubOrg: 'https://github.com/audren-xyz',
  githubCore: 'https://github.com/audren-xyz/audren',
  githubGateway: 'https://github.com/audren-xyz/gateway',
  cloudflareDeployGatewayUrl:
    'https://deploy.workers.cloudflare.com/?url=https://github.com/audren-xyz/gateway/tree/main/cloudflare',
  githubRelease: 'https://github.com/audren-xyz/audren/releases/tag/v2.0.0',
  githubExamples: 'https://github.com/audren-xyz/examples',
  cryptoResponseUrl: 'https://github.com/audren-xyz/audren/blob/main/docs/CRYPTOGRAPHIC_RESPONSE.md',
  osecVerifyStatusUrl: 'https://verify.osec.io/status/AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3',
  gatewayUrl: 'https://gateway.audren.xyz',
  devnetGatewayUrl: 'https://devnet-gateway.audren.xyz',
  mainnetRelayer: 'H2JcTKgrP5Hqj7v2hTuz5u6Tt1VB8yrznotT62hhp3vY',
  mainnet: {
    // Live Audren v2.0.0 Solana Mainnet receipts (finalized Dec 9, 2026).
    slot: '479,478,184',
    deployTx: '42m9f5Assx1rpNuD1A7YdpDMmmzD6iKJWgdhLwaUDBFcobdn74s6L7yJy1db2qrz4hPEd6J1TJtYQhtHkoaSaLcJ',
    initPoolTx: '3HkJxpPqUWYEEbrToAdwperkvBGbf3bvvDQkM3SNzMh7A3zFXoUhbm8cYskqm9Ex1qLmyin9eBbgCP2KgxUfcDwa',
    initRootHistoryTx: '3HkJxpPqUWYEEbrToAdwperkvBGbf3bvvDQkM3SNzMh7A3zFXoUhbm8cYskqm9Ex1qLmyin9eBbgCP2KgxUfcDwa',
    initGuardsSlot: '479,478,231',
    initGuardsTx: '3hGFBEp4ZWuhdfQ9pDFu3HyFmXTdyspiygvgjmrSjpQ1D3HEGh4djAK5FSq3As2hGDNkPBU985fTG72wmPbDZ3Ub',
    vaultGuards: [
      {
        symbol: 'SOL (WSOL)',
        mint: WSOL_MINT,
        pda: '5Na4LKkxVAoa2Kaj7AdvxvqrYeX7e3SNkB3DtyKDdZNm',
        windowCap: '500 SOL',
        singleTxCap: '100 SOL',
        windowSlots: 216_000,
      },
      {
        symbol: 'USDC',
        mint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
        pda: '76pSvw6WNQ6eGNg3i64PN6xFtvPrbsoaY85atH2c1Hpj',
        windowCap: '100,000 USDC',
        singleTxCap: '25,000 USDC',
        windowSlots: 216_000,
      },
      {
        symbol: 'USDT',
        mint: 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB',
        pda: 'F4g9xC6LnoT4ZuUvmBWWibXnWJHRoBko7KMhd87zg11f',
        windowCap: '100,000 USDT',
        singleTxCap: '25,000 USDT',
        windowSlots: 216_000,
      },
      {
        symbol: 'PYUSD',
        mint: '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo',
        pda: '4ryJwyAuSAn5VfHe3yBN3iDHT7HFU5Dd9CsXCqWAQ9if',
        windowCap: '100,000 PYUSD',
        singleTxCap: '25,000 PYUSD',
        windowSlots: 216_000,
      },
      {
        symbol: 'EURC',
        mint: 'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr',
        pda: '7ybsNdTwXskfsNqHUqh4xUGr7UETm3uTRrePwxL3wDRK',
        windowCap: '100,000 EURC',
        singleTxCap: '25,000 EURC',
        windowSlots: 216_000,
      },
      {
        symbol: 'JitoSOL',
        mint: 'J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn',
        pda: '2MBfK6vX5GNg7ccDFauVrcxq1R6eVmGy91CH7rbTbyyH',
        windowCap: '500 JitoSOL',
        singleTxCap: '100 JitoSOL',
        windowSlots: 216_000,
      },
      {
        symbol: 'JLP',
        mint: '27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4',
        pda: 'Cx3o8wmXR5vDSxctCudst92EtqsdLzqifmsCFAiWz681',
        windowCap: '25,000 JLP',
        singleTxCap: '5,000 JLP',
        windowSlots: 216_000,
      },
    ],
    depositTx: '3AvZuUNeo2WJn7TBoz8p6a2e5s3ZyURNqwbk6v9SbR8VQACuN7Fe1Ge7KampkujZNTizHUM3ByavGDsnSjMUD3HN',
    transferTx: '2nokrRN66KxKkLjv2tPxfdpnY3sJHhYTU6JvXmaEB3hxxDNwMHfrczshkSDZZgwR3Ch3XMSPsoE7fqY8cFyYRwfg',
    swapTx: '2NDZwvx1uNxhCSYJSZQiodXSWEcaVY6NxPkBDZreDdrcdPtxSXks9PRfSPsKXZFPPHnPNxTMHMrdkkpng2cHj9y6',
    dflowSwapTx: '22NM7tGVsvU78mcWvMqRhxLU8vUuGzpAwaF4XFCvhHa4KPnYz5xqJceLqpQzZLcAP8X7Ypb45774mMPF4D84hLTm',
    lstSwapTx: '44U2GhtPtWT1Z1D9ynMfC2bvfTqte89sHr1K6eLPNMSfXpqcvKVvyAumE1JXdmoS383fZNrPrbEJeUtKSG58gyuX',
    lstUnwindTx: '2aUmfHvrMnioZKReuWGaaRCgvKDxzVPubsR1S2KkkAqq3BMhczvJDVK9BxY32FW2N7H4gDT2dfzCw9HPBs2NWKee',
    jlpSwapTx: '5x5WEQEppNed3EurWLcLABJ7KY9Ugb3o9GVrUxZsHu7Cmfpz7vxt5NdfPF2JDvUP1p4oMwzqPhijLdjxsTwpgaTt',
    jlpUnwindTx: '4VPnUut1CSooEUUFCiEErdBJQzWkekasAMAPcreRcWZEvTEDVfBdHAfkzcJv1ayKaU1Nr6ApTtvb5P9zzweNk6KN',
    lendingSupplyTx: '4CWAS6AexKHc8ZnBDtKXx2teBcfpMA57RkymdRTpxottrF7bVwgTozVwAGpYhUCp9ordizZGZkRe8JtnLXXcUU1J',
    lendingRedeemTx: '5LUiEAPLuouee5jFF2hcdgH4BhLYXS57SxQJr1JP43ScH3JnsHxiBzGJBjdtuqJWy9RiBNgmAXvu9vATRG3Jr1ZD',
    vaultDepositTx: '58owZkFXkZ8a2jG2Ntv3fWYMMnwvpFbyHa5ro3hchNokLj4Ee6kYrjce9ixMJx1vLiKTYDQ84U7Ly1HM61TzvTHh',
    vaultWithdrawTx: '3PsDrm3vabFByqtaxmvBxcefYZwj6s1hGxTNNwzgmFgoMP2PiGR35vvp69jzvV6DoN5KdoHVV3ZQX6yMpsvTvuaq',
    sessionFundTx: '5M9PcjyJjQR8RBk13YhSqZkFoKtRXiVn9E5bGUaAm23QRPmribb3KoVuCQAehF4TKn44YQUULAERXd8oWnYTrZ5v',
    sessionSweepTx: 'SQgWxMmLYHbDGAk2hcTWcHNhQBXxXLUaZ2qjo3P3SyNdFMNfZV1URu2omgCLUmnxf4AJc4aLGsA4HryBkX1Z5Ns',
    withdrawTx: '5atwJpUiy2qXoBw2tfqKMYFkEhudwWotZPUkyV3zDZyUVpqskJaV2m6FBoAQmvGXrsMbqqcjeo6GPtNkJMk2jkmC',
    archiveRootTx: '281jXS8dfCDZhXaQmn8xkVAftGu1xtHgYBiWrpShHtCfGMc9VHbaTTXippy5XZFK4qB1egTx6J2PJxqRgQfKjNnq',
    registerKemKeyTx: '4rbkijSam7HbuT7nYSitABh4pvw1Z2U71yxofBRwHFNcsHYMAQuBuvXtVPfsr5QiRM3teQ3XVzo7jzCJK9PtzToZ',
  },
  devnet: {
    slot: '531,250,144',
    deployTx: 'M6bRcsB1WyFTUzhm1cRBdgDTBzoTCtnvuLuEuTxEnE9kLWSj369dP3N83PEBBCXcNVWMrqMKCM7TXTSq5HBm1aJ',
    initRootHistoryTx: '5dZ1v6skqEwmbBGUppoUGAkh92rucv7VPj3uujGLUZmGHFvCsJTQTHKDxBgUbsyhvYpx5YxfRRa3B7K8mZXD8PnZ',
    initGuardsSlot: '531,242,750',
    initGuardsTx: '4GvSapKnDuGvH1EDZF6CsQjP8eUxamjwZ7uitRwAeJDauop8FHcEknP5QQXY6Cgd4BpLzyWRoFVmEC18c7zFkwKk',
    vaultGuards: [
      {
        symbol: 'SOL (WSOL)',
        mint: WSOL_MINT,
        pda: '5Na4LKkxVAoa2Kaj7AdvxvqrYeX7e3SNkB3DtyKDdZNm',
        windowCap: '500 SOL',
        singleTxCap: '100 SOL',
        windowSlots: 216_000,
      },
      {
        symbol: 'USDC (Devnet)',
        mint: '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU',
        pda: '2eSDGM4nGSfuiG3Bpq2nrWxLKgn89kso5diF8S4JXRP5',
        windowCap: '100,000 USDC',
        singleTxCap: '25,000 USDC',
        windowSlots: 216_000,
      },
    ],
    transferTx: '5d4TdtCAKGicbga2arzhJtevSr4TwRXKgVtumNN9hcjgYeFGCJ8aPRqL6LGWhVN4RbQUUoQyFBf4SBFmRPvprk5',
    withdrawTx: '3PFpCnpNKBjziZLhWoMEtYBVM8sHrEWkp9cXAmo1QeFr2SMUcyBpQJ64mHiSHUUPydgka3cBo5WcSYFm5yatAD1Z',
  },
} as const

// Audren v2 requires zero Address Lookup Tables (Solana Transaction v1 0x81 carries up to 64
// static accounts inline). Returning an empty map guarantees small v0 transactions never reference
// retired v1 lookup tables and forces Worker screening to verify any external ALT live on-chain.
export function getPool0LookupTable(_cluster: 'mainnet' | 'devnet'): Record<string, string[]> {
  void _cluster
  return {}
}

interface StaticTokenMeta {
  symbol: string
  name: string
  decimals: number
  tokenProgram: string
}

/**
 * Bundled static metadata for common Solana mints so shielded vault balances render
 * locally with zero `/api/tokens/resolve` requests that could reveal held shielded mints.
 *
 * WSOL (`So1111...1112`) is displayed transparently as `SOL` across the shielded vault.
 */
export const WELL_KNOWN_TOKENS: Record<string, StaticTokenMeta> = {
  [WSOL_MINT]: {
    symbol: 'SOL',
    name: 'Solana',
    decimals: 9,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v: {
    symbol: 'USDC',
    name: 'USD Coin',
    decimals: 6,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU': {
    symbol: 'USDC',
    name: 'USD Coin (Devnet)',
    decimals: 6,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB: {
    symbol: 'USDT',
    name: 'Tether USD',
    decimals: 6,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN: {
    symbol: 'JUP',
    name: 'Jupiter',
    decimals: 6,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn: {
    symbol: 'JitoSOL',
    name: 'Jito Staked SOL',
    decimals: 9,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So: {
    symbol: 'mSOL',
    name: 'Marinade Staked SOL',
    decimals: 9,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  bSo13r4TkiE4KumL71LsHTPpL2euBYLFx6h9HP3piy1: {
    symbol: 'bSOL',
    name: 'BlazeStake Staked SOL',
    decimals: 9,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  jupSoLaHXQiZZTSfEWMTRRgpnyFm8f6sZdosWBjx93v: {
    symbol: 'JupSOL',
    name: 'Jupiter Staked SOL',
    decimals: 9,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263: {
    symbol: 'BONK',
    name: 'Bonk',
    decimals: 5,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  '3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh': {
    symbol: 'WBTC',
    name: 'Wrapped Bitcoin',
    decimals: 8,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  cbbtcf3aa214zXHbiAZQwf4122FBYbraNdFqgw4iMij: {
    symbol: 'cbBTC',
    name: 'Coinbase Wrapped BTC',
    decimals: 8,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  '7vfCXTUXx5WJV5JADk17DUJ4ksgau7utNKj4b963voxs': {
    symbol: 'WETH',
    name: 'Wrapped Ether',
    decimals: 8,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo': {
    symbol: 'PYUSD',
    name: 'PayPal USD',
    decimals: 6,
    tokenProgram: TOKEN_2022_PROGRAM_ID,
  },
  HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr: {
    symbol: 'EURC',
    name: 'Euro Coin',
    decimals: 6,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  USDSwr9ApdHk5bvJKMjzff41FfuX8bSxdKcR81vTwcA: {
    symbol: 'USDS',
    name: 'USDS',
    decimals: 6,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm: {
    symbol: 'WIF',
    name: 'dogwifhat',
    decimals: 6,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  HZ1JovNiVvGrGNiiYvEozEVgZ58xaU3RKwX8eACQBCt3: {
    symbol: 'PYTH',
    name: 'Pyth Network',
    decimals: 6,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  '4k3Dyjzvzp8eMZWUXbBCjEvwSkkk59S5iCNLY3QrkX6R': {
    symbol: 'RAY',
    name: 'Raydium',
    decimals: 6,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  orcaEKTdK7LKz57vaAYr9QeNsVEPfiu6QeMU1kektZE: {
    symbol: 'ORCA',
    name: 'Orca',
    decimals: 6,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  rndrizKT3MK1iimdxRdWabcF7Zg7AR5T4nud4EkHBof: {
    symbol: 'RENDER',
    name: 'Render Token',
    decimals: 8,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  '27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4': {
    symbol: 'JLP',
    name: 'Jupiter Perps LP',
    decimals: 6,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  B8V6WVjPxW1UGwVDfxH2d2r8SyT4cqn7dQRK6XneVa7D: {
    symbol: 'cUSDC',
    name: 'Kamino Lending USDC Collateral',
    decimals: 6,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  FFC3xZPuie63y2iq7WFz8JQg9Dxa5E1kn8FDQpE3GJ31: {
    symbol: 'kPrimeUSDC',
    name: 'Kamino Prime USDC Vault Shares',
    decimals: 6,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
  jtojtomepa8beP8AuQc6eXt5FriJwfFMwQx2v2f9mCL: {
    symbol: 'JTO',
    name: 'Jito',
    decimals: 9,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  },
}

export function solscanAddress(addr: string, cluster: 'mainnet' | 'devnet' = 'mainnet') {
  return cluster === 'devnet'
    ? `https://solscan.io/account/${addr}?cluster=devnet`
    : `https://solscan.io/account/${addr}`
}

export function solscanTx(sig: string, cluster: 'mainnet' | 'devnet' = 'mainnet') {
  return cluster === 'devnet'
    ? `https://solscan.io/tx/${sig}?cluster=devnet`
    : `https://solscan.io/tx/${sig}`
}

export function explorerAddress(
  addr: string,
  tab?: 'verified-build' | 'security' | 'idl',
  cluster: 'mainnet' | 'devnet' = 'mainnet',
) {
  const path = tab ? `${addr}/${tab}` : addr
  return cluster === 'devnet'
    ? `https://explorer.solana.com/address/${path}?cluster=devnet`
    : `https://explorer.solana.com/address/${path}`
}

export function shortHash(value: string, head = 8, tail = 6) {
  if (value.length <= head + tail + 2) return value
  return `${value.slice(0, head)}…${value.slice(-tail)}`
}

export const MEASURED_CU_ROWS = [
  {
    ix: 'InitPool (Tag 0x10)',
    cu: 48_117,
    maxCu: 48_117,
    budgetCu: 85_000,
    note: 'Authority-signed v2 pool bootstrap (payer/authority separated) · creates PoolState (256 B), TreeState (4,816 B, unified H = 26 forest + 4-ary SHA-256 mirror), GlobalRootHistory (10,144 B), RentVault, and seq-0 pages',
  },
  {
    ix: 'OpenPage (Tag 0x11)',
    cu: 14_200,
    maxCu: 18_500,
    budgetCu: 35_000,
    note: 'Idempotent page pre-allocation across all 6 page kinds (Bundle, Sibling, Subroot, Memo, KemEnvelope, Nullifier) · RentVault subsidized · zero background cranks',
  },
  {
    ix: 'RegisterKemKey (Tag 0x13)',
    cu: 12_400,
    maxCu: 15_000,
    budgetCu: 25_000,
    note: 'Permissionless, pause-exempt on-chain registration of a 1,216 B X-Wing public key (ML-KEM-768 + X25519) into a 1,248 B KemKeyRegistry PDA enabling compact 64 B aud1... short addresses',
  },
  {
    ix: 'Deposit · SOL & SPL / Token-2022 (Tag 0x12)',
    cu: 243_246,
    maxCu: 380_000,
    budgetCu: 520_000,
    note: 'Unified native SOL (SyncNative WSOL) and SPL / Token-2022 net delta solvency + Poseidon2(t=3) + incremental BLS12-381 A_global update + optional 1,120 B X-Wing capsule (Token-2022 Hook budget 620k) · 0 ZK proof',
  },
  {
    ix: 'Transact Full Exit · RO roots (Tag 0x14)',
    cu: 123_298,
    maxCu: 124_129,
    budgetCu: 200_000,
    note: '0-output full exit with read-only GlobalRootHistory (zero global write-lock contention) · 192 B BLS12-381 Groth16 via SIMD-0388 · atomic WSOL unwrap · bypasses PAUSE_SOFT (halted under PAUSE_HARD_FREEZE)',
  },
  {
    ix: 'Transact Private Transfer (Tag 0x14)',
    cu: 143_780,
    maxCu: 520_000,
    budgetCu: 680_000,
    note: 'Unified H = 26 Regular Redundant Binary Forest (100.66M bundles) · 2-in/3-out hidden asset & amount + BLS12-381 Groth16 + up to 2 X-Wing 1,120 B capsules in a single Transaction v1 (<= 4,096 B)',
  },
  {
    ix: 'Transact Withdraw / Unwrap (Tag 0x14)',
    cu: 185_000,
    maxCu: 590_000,
    budgetCu: 720_000,
    note: '1in/1out to 2in/3out SPL or WSOL unwrap + distinct fee recipient + inline GlobalRootHistory update · Token-2022 + Hook budget 800k CU',
  },
  {
    ix: 'ExecViaEscrow + Fee-on-Output (Tag 0x15)',
    cu: 210_000,
    maxCu: 620_000,
    budgetCu: 720_000,
    note: 'Protocol-neutral Native SOL / SPL / Token-2022 CPI via 16 sharded escrows + BLS12-381 Groth16 + VaultGuard outflow cap + 72 B AUDQDYN1 output & AUDQRFD1 partial-fill refund memos · 720k base + router CPI (<= 1.4M CU)',
  },
  {
    ix: 'UpdatePool RotateVk (Tag 0x17)',
    cu: 554_058,
    maxCu: 554_058,
    budgetCu: 600_000,
    note: 'Timelocked in-place verifying-key rotation (re-accumulates A_global across all 52 live + 52 stable peaks under the new VK without migrating user notes or opening a new pool)',
  },
  {
    ix: 'TripSoundnessCanary (Tag 0x18)',
    cu: 112_000,
    maxCu: 145_000,
    budgetCu: 200_000,
    note: 'Permissionless cryptographic BLS12-381 circuit breaker · anyone presenting a valid Groth16 proof for the provably unsatisfiable audren/pq1/canary public input immediately sets PAUSE_HARD_FREEZE (2) even if authority was renounced',
  },
  {
    ix: 'ArchiveRoot (Tag 0x19)',
    cu: 12_500,
    maxCu: 16_000,
    budgetCu: 35_000,
    note: 'Permissionless, pause-exempt archival of any live GlobalRootHistory entry into a permanent 128 B RootCheckpoint PDA (AUDQCP01) storing both BLS12-381 a_global (48 B) and STARK-ready sha256_root (32 B)',
  },
] as const
