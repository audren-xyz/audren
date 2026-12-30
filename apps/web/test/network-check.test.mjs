import assert from "node:assert/strict";
import test from "node:test";
import { CLUSTER_ID_DEVNET, CLUSTER_ID_MAINNET } from "@audren-xyz/sdk";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { NetworkRpcClient, WrongNetworkError } = await loadLib("network-check");

/** An endpoint of a network with this genesis hash. `genesis` may throw. */
function endpoint(genesis) {
  const asked = [];
  const fetch = async (_url, init) => {
    const { id, method } = JSON.parse(init.body);
    asked.push(method);
    const result = method === "getGenesisHash" ? genesis() : method === "getSlot" ? 5 : null;
    return new Response(JSON.stringify({ jsonrpc: "2.0", id, result }), { status: 200, headers: { "content-type": "application/json" } });
  };
  return { asked, client: (cluster) => new NetworkRpcClient("https://rpc.example", cluster, { fetch }) };
}

test("An endpoint of the selected network is asked once for its genesis hash, before anything else", async () => {
  for (const [cluster, id] of [["devnet", CLUSTER_ID_DEVNET], ["mainnet-beta", CLUSTER_ID_MAINNET]]) {
    const { asked, client } = endpoint(() => id);
    const rpc = client(cluster);
    assert.deepEqual(await Promise.all([rpc.getSlot("confirmed"), rpc.getSlot("confirmed")]), [5, 5]);
    await rpc.getSlot("confirmed");
    assert.deepEqual(asked, ["getGenesisHash", "getSlot", "getSlot", "getSlot"]);
  }
});

test("An endpoint of another network, or one that gives no genesis hash, is read and written nothing", async () => {
  for (const [cluster, id] of [["devnet", CLUSTER_ID_MAINNET], ["mainnet-beta", CLUSTER_ID_DEVNET], ["devnet", "not a hash"], ["devnet", null]]) {
    const { asked, client } = endpoint(() => id);
    const rpc = client(cluster);
    for (let i = 0; i < 2; i++) {
      await assert.rejects(rpc.getSlot("confirmed"), (e) => {
        assert.ok(e instanceof WrongNetworkError, String(e));
        assert.match(e.message, cluster === "devnet" ? /for Devnet is connected to another network/ : /for Mainnet is connected to another network/);
        assert.match(e.message, /Nothing was sent/);
        return true;
      });
    }
    await assert.rejects(rpc.sendRawTransaction(new Uint8Array(100)), WrongNetworkError);
    assert.deepEqual(asked, ["getGenesisHash"]);
  }
});

test("A failed answer to the network question refuses nothing for good", async () => {
  let down = true;
  const { client } = endpoint(() => {
    if (down) throw new TypeError("offline");
    return CLUSTER_ID_DEVNET;
  });
  const rpc = client("devnet");
  await assert.rejects(rpc.getSlot("confirmed"), (e) => !(e instanceof WrongNetworkError));
  down = false;
  assert.equal(await rpc.getSlot("confirmed"), 5);
});

test("The wallet has no other way to Solana than the client that checks the network", () => {
  for (const file of ["components/DemoExperience.tsx", "components/demo/DemoDisclosureViews.tsx", "components/demo/DemoPermissionsView.tsx"]) {
    assert.doesNotMatch(readSource(file), /new SolanaRpcClient\(/, file);
  }
  assert.match(readSource("components/DemoExperience.tsx"), /new NetworkRpcClient\(/);
});
