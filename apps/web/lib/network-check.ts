import { SolanaRpcClient, bytesEqual, clusterId, type SolanaRpcClientOptions } from "@audren-xyz/sdk";

/** Raised when the RPC endpoint is connected to another Solana network than the one selected on the page. */
export class WrongNetworkError extends Error {
  constructor(cluster: string) {
    super(
      `The Solana RPC endpoint for ${cluster === "devnet" ? "Devnet" : "Mainnet"} is connected to another network, so the wallet does not use it. Nothing was sent and your funds are safe. Whoever runs this site has to set an endpoint of the right network.`,
    );
    this.name = "WrongNetworkError";
  }
}

/**
 * The wallet's RPC client. Before anything else it asks the endpoint for its genesis hash, and it reads and sends
 * nothing unless that is the selected network. A request that fails says nothing, so the next call asks again.
 */
export class NetworkRpcClient extends SolanaRpcClient {
  private checked: Promise<void> | null = null;

  constructor(rpcUrl: string, private readonly cluster: string, opts?: SolanaRpcClientOptions) {
    super(rpcUrl, opts);
  }

  override async call<T>(method: string, params: unknown[], opts?: { retryUntilMs?: number }): Promise<T> {
    this.checked ??= this.checkNetwork().catch((err: unknown) => {
      if (!(err instanceof WrongNetworkError)) this.checked = null;
      throw err;
    });
    await this.checked;
    return super.call<T>(method, params, opts);
  }

  private async checkNetwork(): Promise<void> {
    const genesis = await super.call<unknown>("getGenesisHash", []);
    let id: Uint8Array;
    try {
      id = clusterId(String(genesis));
    } catch {
      throw new WrongNetworkError(this.cluster);
    }
    if (!bytesEqual(id, clusterId(this.cluster))) throw new WrongNetworkError(this.cluster);
  }
}
