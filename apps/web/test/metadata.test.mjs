import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { DEFAULT_PROGRAM_ID, checkpointRingPda, maspPoolPda, poolConfigPda, rootHistPda } from "@audren-xyz/sdk";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");
const pubDir = path.join(webDir, "public");
const repoRoot = path.resolve(webDir, "../..");

test("llms.txt and llms-full.txt match crates/audren-core, the package versions, all 23 opcodes and all 43 errors", () => {
  const llms = fs.readFileSync(path.join(pubDir, "llms.txt"), "utf8");
  const llmsFull = fs.readFileSync(path.join(pubDir, "llms-full.txt"), "utf8");
  const sdkPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, "packages/sdk/package.json"), "utf8"));
  const idl = JSON.parse(fs.readFileSync(path.join(repoRoot, "idl/audren.anchor.json"), "utf8"));
  const coreSrc = fs.readFileSync(path.join(repoRoot, "crates/audren-core/src/lib.rs"), "utf8");

  const gatewayPackages = (text) => [...new Set(text.match(/@audren-xyz\/gateway-(?:core|conformance)@\d+\.\d+\.\d+/g))].sort();
  assert.equal(gatewayPackages(llmsFull).length, 2, "one version of each gateway package");
  assert.deepEqual(gatewayPackages(llms), gatewayPackages(llmsFull), "both files name the same gateway package versions");
  const [conformance] = gatewayPackages(llmsFull);
  for (const file of ["README.md", "AGENTS.md"]) {
    assert.deepEqual(gatewayPackages(fs.readFileSync(path.join(repoRoot, file), "utf8")), gatewayPackages(llmsFull), file);
  }
  assert.deepEqual(gatewayPackages(fs.readFileSync(path.join(repoRoot, ".github/workflows/verify-production.yml"), "utf8")), [conformance]);
  const register = fs.readFileSync(path.join(repoRoot, "docs/DEPLOYMENTS.md"), "utf8");
  assert.deepEqual(
    [...register.matchAll(/`(@audren-xyz\/gateway-(?:core|conformance))` \| `(\d+\.\d+\.\d+)`/g)].map((m) => `${m[1]}@${m[2]}`).sort(),
    gatewayPackages(llmsFull),
  );

  // 1. Canonical identities & published versions present in both llms.txt and llms-full.txt
  for (const [name, text] of [
    ["llms.txt", llms],
    ["llms-full.txt", llmsFull],
  ]) {
    assert.ok(text.includes(DEFAULT_PROGRAM_ID), `${name} missing Program ID`);
    for (const [account, pda] of [["MaspPool", maspPoolPda], ["PoolConfig", poolConfigPda], ["CheckpointRing", checkpointRingPda]]) {
      assert.ok(text.includes(pda(DEFAULT_PROGRAM_ID, 0).address), `${name} missing Epoch 0 ${account} PDA`);
    }
    assert.ok(text.includes(`@audren-xyz/sdk@${sdkPkg.version}`), `${name} must match packages/sdk version ${sdkPkg.version}`);
    assert.match(text, /https:\/\/gateway\.audren\.xyz/, `${name} missing Mainnet Gateway URL`);
    assert.match(text, /https:\/\/devnet-gateway\.audren\.xyz/, `${name} missing Devnet Gateway URL`);
  }

  assert.ok(llmsFull.includes(rootHistPda(DEFAULT_PROGRAM_ID, 0).address), "llms-full.txt missing Epoch 0 RootHistory PDA");

  // 2. Canonical WASM digest & DECS soundness framing present in both llms.txt and llms-full.txt
  assert.match(llms, /5d7666e20a3f3e61334d135e5287f12a271f3d9c989d64b0d572e0261fccaa3f/);
  assert.match(llmsFull, /5d7666e20a3f3e61334d135e5287f12a271f3d9c989d64b0d572e0261fccaa3f/);
  assert.doesNotMatch(llmsFull, /136\.99|EVERY interactive & batching event is >= 128\.10/);
  assert.match(llmsFull, /133\.60 b/);
  assert.match(llmsFull, /127\.47 b/);
  assert.match(llmsFull, /125\.99 b/);
  assert.match(llmsFull, /126\.07 b/);
  const protocolSrc = fs.readFileSync(path.join(webDir, "lib/protocol.ts"), "utf8");
  assert.doesNotMatch(protocolSrc, /136\.99/);
  assert.match(protocolSrc, /133\.60 b/);
  assert.match(protocolSrc, /127\.47 b/);
  assert.match(protocolSrc, /125\.99 b/);
  assert.match(protocolSrc, /126\.07 b/);
  assert.ok(protocolSrc.includes(maspPoolPda(DEFAULT_PROGRAM_ID, 0).address), "lib/protocol.ts missing Epoch 0 MaspPool PDA");

  // 3. Every single one of the 23 instructions (0x01..=0x17) appears in llms-full.txt
  for (let tag = 0x01; tag <= 0x17; tag++) {
    const hex = `0x${tag.toString(16).toUpperCase().padStart(2, "0")}`;
    assert.ok(llmsFull.includes(`\`${hex}\``), `llms-full.txt missing instruction tag ${hex}`);
  }

  // 4. Every single one of the 43 AudrenError codes from Anchor IDL appears in llms-full.txt
  assert.equal(idl.errors.length, 43);
  for (const err of idl.errors) {
    assert.ok(llmsFull.includes(`\`${err.code}\``), `llms-full.txt missing error code ${err.code} (${err.name})`);
    assert.ok(llmsFull.includes(`\`${err.name}\``), `llms-full.txt missing error name ${err.name}`);
  }

  // 5. All 19 canonical PDA seeds & 16 account magics from crates/audren-core appear in llms-full.txt
  const seeds = [...coreSrc.matchAll(/pub const SEED_[A-Z0-9_]+:\s*&\[u8\]\s*=\s*b"([^"]+)";/g)].map((m) => m[1]);
  assert.equal(seeds.length, 19);
  for (const seed of seeds) {
    assert.ok(llmsFull.includes(seed), `llms-full.txt missing PDA seed ${seed}`);
  }
  const magics = [...coreSrc.matchAll(/pub const MAGIC_[A-Z0-9_]+:\s*\[u8;\s*8\]\s*=\s*\*b"([^"]+)";/g)].map((m) => m[1]);
  assert.equal(magics.length, 16);
  for (const magic of magics) {
    assert.ok(llmsFull.includes(magic), `llms-full.txt missing account magic ${magic}`);
  }

  // 6. Agent integration playbook, zero-SDK offsets, adaptive sizing, and fail-closed guardrails present in llms-full.txt
  for (const heading of [
    "## 6. End-to-End Integration Playbook",
    "## 7. Zero-SDK Raw Solana Account Offsets",
    "## 8. Adaptive Solana TX Sizing",
    "## 9. Critical Integrator Guardrails",
  ]) {
    assert.ok(llmsFull.includes(heading), `llms-full.txt missing section ${heading}`);
  }
});

test("Public metadata assets (OG image, icons, manifest, robots, security.txt) are valid and exact dimensions", () => {
  const ogBuf = fs.readFileSync(path.join(pubDir, "og-image.png"));
  assert.equal(ogBuf.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", "og-image.png must be a valid PNG");
  assert.equal(ogBuf.readUInt32BE(16), 1200, "og-image.png width must be 1200");
  assert.equal(ogBuf.readUInt32BE(20), 630, "og-image.png height must be 630");

  const appleBuf = fs.readFileSync(path.join(pubDir, "apple-touch-icon.png"));
  assert.equal(appleBuf.readUInt32BE(16), 180);
  assert.equal(appleBuf.readUInt32BE(20), 180);

  const icon512Buf = fs.readFileSync(path.join(pubDir, "icon-512.png"));
  assert.equal(icon512Buf.readUInt32BE(16), 512);
  assert.equal(icon512Buf.readUInt32BE(20), 512);

  const manifest = JSON.parse(fs.readFileSync(path.join(pubDir, "manifest.webmanifest"), "utf8"));
  assert.equal(manifest.short_name, "Audren");
  assert.equal(manifest.start_url, "/demo/");
  assert.ok(Array.isArray(manifest.icons) && manifest.icons.length >= 3);

  const robots = fs.readFileSync(path.join(pubDir, "robots.txt"), "utf8");
  assert.match(robots, /Sitemap: https:\/\/audren\.xyz\/sitemap\.xml/);
  assert.match(robots, /https:\/\/audren\.xyz\/llms\.txt/);
  assert.match(robots, /https:\/\/audren\.xyz\/llms-full\.txt/);

  const sec = fs.readFileSync(path.join(pubDir, ".well-known/security.txt"), "utf8");
  assert.match(sec, /github\.com\/audren-xyz\/audren\/security\/advisories/);
  assert.match(sec, /mailto:security@audren\.xyz/);
});

test("Pages show no version badge, and every Program ID they show can be copied and opened on Solscan", () => {
  const uiFiles = [
    "components/SiteHeader.tsx",
    "components/SiteFooter.tsx",
    "components/LandingExperience.tsx",
    "components/ArchitectureExperience.tsx",
    "components/DevelopersExperience.tsx",
    "app/architecture/page.tsx",
    "app/terms/page.tsx",
  ];
  for (const rel of uiFiles) {
    const src = fs.readFileSync(path.join(webDir, rel), "utf8");
    assert.doesNotMatch(src, /\bv\d+\.\d+\.\d+\b|v\{AUDREN\.version\}/, `${rel} must not render release version badge copy`);
  }
  for (const rel of [
    "components/SiteFooter.tsx",
    "components/ArchitectureExperience.tsx",
    "components/DevelopersExperience.tsx",
    "app/terms/page.tsx",
  ]) {
    const src = fs.readFileSync(path.join(webDir, rel), "utf8");
    assert.match(src, /CopyableId/, `${rel} must render Program ID / hashes with CopyableId`);
    assert.match(src, /solscanAccountHref/, `${rel} must link Program ID directly to Solscan`);
  }
});
