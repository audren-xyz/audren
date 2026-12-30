import {
  ASSET_KIND,
  ASSET_VAULT_SIZE,
  MAGIC,
  POOL_CFG_AUTH_VERSION_OFF,
  POOL_CFG_AUTH_VERSION_V1,
  POOL_CFG_CLUSTER_ID_OFF,
  POOL_CONFIG_SIZE,
  SPL_TOKEN_PROGRAM_ID,
  base58Decode,
  clusterId,
  deriveAssetId,
} from "@audren-xyz/sdk";

/** The settings account of an Audren pool without memos, which says for which network it was made. */
export function poolConfigData(cluster) {
  const d = new Uint8Array(POOL_CONFIG_SIZE);
  d.set(new TextEncoder().encode(MAGIC.CFG));
  d[POOL_CFG_AUTH_VERSION_OFF] = POOL_CFG_AUTH_VERSION_V1;
  d.set(clusterId(cluster), POOL_CFG_CLUSTER_ID_OFF);
  return d;
}

/** An AssetVault account of an SPL token as the program stores it (`parseAssetVault`). */
export function assetVaultData({ mint, decimals = 6, attempt = 0, attester, tokenProgram = SPL_TOKEN_PROGRAM_ID }) {
  const d = new Uint8Array(ASSET_VAULT_SIZE);
  d.set(new TextEncoder().encode(MAGIC.VAULT));
  const [a, b] = deriveAssetId(mint, decimals, attempt);
  const view = new DataView(d.buffer);
  view.setUint32(12, a, true);
  view.setUint32(16, b, true);
  d[20] = ASSET_KIND.SPL_TOKEN;
  d[21] = decimals;
  d[27] = attempt;
  d.set(base58Decode(mint), 32);
  d.set(base58Decode(tokenProgram), 64);
  if (attester) d.set(base58Decode(attester), 208);
  return d;
}
