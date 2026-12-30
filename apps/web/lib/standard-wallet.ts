/**
 * The Wallet Standard interface of the connected wallet extension. It takes the transaction as bytes and the network by
 * name. The older `window.phantom.solana` takes an object made by a JavaScript library instead: Phantom fails on a version
 * 1 transaction handed over that way, after the user approved it, and is never told which network it is for.
 */

interface StandardAccount {
  readonly address: string;
}
interface SignTransactionFeature {
  readonly supportedTransactionVersions: readonly ("legacy" | number)[];
  signTransaction(input: { account: StandardAccount; transaction: Uint8Array; chain: string }): Promise<readonly { signedTransaction: Uint8Array }[]>;
}
interface StandardWallet {
  readonly name: string;
  readonly accounts: readonly StandardAccount[];
  readonly features: Readonly<Record<string, unknown>>;
}

export interface StandardSigner {
  /** Whether the wallet says it signs Solana transaction version 1. */
  readonly signsV1: boolean;
  sign(wire: Uint8Array): Promise<Uint8Array>;
}

function registeredWallets(page: EventTarget): StandardWallet[] {
  const found: StandardWallet[] = [];
  const register = (...wallets: StandardWallet[]) => {
    found.push(...wallets);
    return () => {};
  };
  // Every extension answers this event by calling `register` at once.
  page.dispatchEvent(new CustomEvent("wallet-standard:app-ready", { detail: Object.freeze({ register }) }));
  return found;
}

/**
 * The signer of `address` in the wallet called `walletName`, or `null` when that wallet does not offer one, and the older
 * interface has to do. Another wallet that holds the same address is never asked in its place.
 */
export function standardSigner(
  walletName: string,
  address: string,
  cluster: "mainnet-beta" | "devnet",
  page: EventTarget = window,
): StandardSigner | null {
  for (const wallet of registeredWallets(page)) {
    const account = wallet.name === walletName ? wallet.accounts.find((a) => a.address === address) : undefined;
    const feature = wallet.features["solana:signTransaction"] as SignTransactionFeature | undefined;
    if (!account || !feature) continue;
    return {
      signsV1: feature.supportedTransactionVersions.includes(1),
      async sign(wire) {
        const [signed] = await feature.signTransaction({
          account,
          transaction: wire,
          chain: cluster === "mainnet-beta" ? "solana:mainnet" : "solana:devnet",
        });
        return new Uint8Array(signed.signedTransaction);
      },
    };
  }
  return null;
}
