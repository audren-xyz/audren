import nextVitals from "eslint-config-next/core-web-vitals";

/**
 * Structural rules for the wallet. Each one names the single module that is allowed to do a thing, and
 * is written against the thing itself (a property name, an import, a host name), not against the names
 * the current code happens to give its variables. What a rule of this kind cannot express is covered by
 * behaviour tests instead: that a gateway quote reaches the wallet with the SDK's fee refusal switched
 * off and that gateway amounts have one parser (`test/gateway-fee.test.mjs`), and that the gateway
 * request follows the stored record (`test/settlement.test.mjs`).
 */
const STORAGE_NAMES = "localStorage|sessionStorage|indexedDB";
const browserStorageGlobals = ["localStorage", "sessionStorage", "indexedDB"].map((name) => ({
  name,
  message: "Wallet data is stored only through lib/vault-storage.ts (getVaultStorage / getRecordStore).",
}));
/** `window.localStorage`, `globalThis.localStorage`, `self["indexedDB"]`, and a destructured `{ localStorage }`. */
const browserStorageAccess = [
  `MemberExpression[property.name=/^(${STORAGE_NAMES})$/]`,
  `MemberExpression[computed=true][property.value=/^(${STORAGE_NAMES})$/]`,
  `ObjectPattern > Property[key.name=/^(${STORAGE_NAMES})$/]`,
].map((selector) => ({ selector, message: "Wallet data is stored only through lib/vault-storage.ts." }));

/** Any use of the SDK's ledger sync, whatever the object it is reached through is called. */
const ledgerSync = [
  "MemberExpression[property.name='syncFromRpc']",
  "MemberExpression[computed=true][property.value='syncFromRpc']",
  "ObjectPattern > Property[key.name='syncFromRpc']",
].map((selector) => ({
  selector,
  message: "Sync the ledger through syncLedgerAboveFloor (lib/ledger-floor.ts) so a stale RPC answer is refused.",
}));

/** Handing a proof or a tap to a gateway. */
const gatewayRelayCall = [
  "MemberExpression[property.name=/^(relayVault|relayCard)$/]",
  "MemberExpression[computed=true][property.value=/^(relayVault|relayCard)$/]",
  "ObjectPattern > Property[key.name=/^(relayVault|relayCard)$/]",
].map((selector) => ({
  selector,
  message: "Proofs and taps reach a gateway only through sendSpendThroughGateway / sendTapThroughGateway (lib/settlement.ts), after their record is stored.",
}));

/** A Solscan address written out anywhere: as a literal, in a template, or as one piece of a concatenation. */
const explorerHost = ["Literal[value=/solscan\\.io/]", "TemplateElement[value.raw=/solscan\\.io/]"].map((selector) => ({
  selector,
  message: "Build Solscan links with lib/explorer.ts (untrusted values) or solscanAccountHref in lib/protocol.ts (protocol constants).",
}));

const sdkImports = {
  programErrorText: {
    name: "@audren-xyz/sdk",
    importNames: ["describeAudrenError"],
    message: "Explain errors with explainOperationError (lib/gateway-url.ts): gateway text is never read as a program error.",
  },
  gatewayClient: {
    name: "@audren-xyz/sdk",
    importNames: ["AudrenGatewayClient"],
    message: "Talk to a gateway through WalletGateway (lib/gateway-fee.ts): it judges fees itself and cannot relay.",
  },
  otherLedgerSync: {
    name: "@audren-xyz/sdk",
    importNames: ["syncLedgerFromGateway"],
    message: "Sync the ledger through syncLedgerAboveFloor (lib/ledger-floor.ts).",
  },
};
const relayHandle = {
  group: ["**/gateway-fee", "@/lib/gateway-fee"],
  importNames: ["gatewayRelay"],
  message: "Only lib/settlement.ts may obtain a gateway's relay calls.",
};

const restrictedImports = (paths, patterns = [relayHandle]) => ["error", { paths, patterns }];
const restrictedSyntax = (...groups) => ["error", ...groups.flat()];

const walletFiles = ["components/**/*.{ts,tsx}", "app/**/*.{ts,tsx}", "lib/**/*.ts"];

const config = [
  ...nextVitals,
  {
    ignores: [".next/**", "out/**", "dist/**", "dist-worker/**", "public/wasm/**"],
  },
  {
    files: walletFiles,
    rules: {
      "no-restricted-globals": ["error", ...browserStorageGlobals],
      "no-restricted-imports": restrictedImports(Object.values(sdkImports)),
      "no-restricted-syntax": restrictedSyntax(browserStorageAccess, ledgerSync, gatewayRelayCall, explorerHost),
    },
  },
  {
    // The one module that touches browser storage and the device key store.
    files: ["lib/vault-storage.ts"],
    rules: {
      "no-restricted-globals": "off",
      "no-restricted-syntax": restrictedSyntax(ledgerSync, gatewayRelayCall, explorerHost),
    },
  },
  {
    // The one module that runs the SDK's ledger sync.
    files: ["lib/ledger-floor.ts"],
    rules: { "no-restricted-syntax": restrictedSyntax(browserStorageAccess, gatewayRelayCall, explorerHost) },
  },
  {
    // The one module that turns an error into text.
    files: ["lib/gateway-url.ts"],
    rules: { "no-restricted-imports": restrictedImports([sdkImports.gatewayClient, sdkImports.otherLedgerSync]) },
  },
  {
    // The one module that holds a gateway client.
    files: ["lib/gateway-fee.ts"],
    rules: { "no-restricted-imports": restrictedImports([sdkImports.programErrorText, sdkImports.otherLedgerSync]) },
  },
  {
    // The one module that hands a proof or a tap to a gateway.
    files: ["lib/settlement.ts"],
    rules: {
      "no-restricted-imports": restrictedImports(Object.values(sdkImports), []),
      "no-restricted-syntax": restrictedSyntax(browserStorageAccess, ledgerSync, explorerHost),
    },
  },
  {
    // The two modules that write explorer addresses.
    files: ["lib/explorer.ts", "lib/protocol.ts"],
    rules: { "no-restricted-syntax": restrictedSyntax(browserStorageAccess, ledgerSync, gatewayRelayCall) },
  },
];

export default config;
