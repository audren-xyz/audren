import { ASSET_KIND, ASSET_VAULT_SIZE, MAGIC, SPL_TOKEN_PROGRAM_ID, base58Decode, deriveAssetId } from "@audren-xyz/sdk";

/** An AssetVault account of an SPL token as the program stores it (`parseAssetVault`). */
export function assetVaultData({ mint, decimals = 6, attempt = 0, attester }) {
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
  d.set(base58Decode(SPL_TOKEN_PROGRAM_ID), 64);
  if (attester) d.set(base58Decode(attester), 208);
  return d;
}
