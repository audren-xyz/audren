import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");
const pubDir = path.join(webDir, "public");
const repoRoot = path.resolve(webDir, "../..");

test("llms.txt and llms-full.txt stay 100% synced with crates/audren-core, package versions, and all 22 opcodes / 25 errors", () => {
  const llms = fs.readFileSync(path.join(pubDir, "llms.txt"), "utf8");
  const llmsFull = fs.readFileSync(path.join(pubDir, "llms-full.txt"), "utf8");
  const sdkPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, "packages/sdk/package.json"), "utf8"));
  const idl = JSON.parse(fs.readFileSync(path.join(repoRoot, "idl/audren.anchor.json"), "utf8"));
  const coreSrc = fs.readFileSync(path.join(repoRoot, "crates/audren-core/src/lib.rs"), "utf8");

  // 1. Canonical identities & published versions present in both llms.txt and llms-full.txt
  for (const [name, text] of [
    ["llms.txt", llms],
    ["llms-full.txt", llmsFull],
  ]) {
    assert.match(text, /AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De/, `${name} missing Program ID`);
    assert.match(text, /ETJYyxHDQyVCd36p5XY2BNmVmYhXjivEPjAFSrY47W3a/, `${name} missing Pool #0 PDA`);
    assert.ok(text.includes(`@audren-xyz/sdk@${sdkPkg.version}`), `${name} must match packages/sdk version ${sdkPkg.version}`);
    assert.match(text, /https:\/\/gateway\.audren\.xyz/, `${name} missing Mainnet Gateway URL`);
    assert.match(text, /https:\/\/devnet-gateway\.audren\.xyz/, `${name} missing Devnet Gateway URL`);
  }

  // 2. Exact binary digests & verifiable build pins in llms-full.txt
  assert.match(llmsFull, /ca65d4e21c015a9177b859d5c474004ec4f68592783980c4091eb8cdf23dc072/);
  assert.match(llmsFull, /a4c22d59c87d652f9f8257f0e932bda14063df7ae3436317fe284934f91eb9d6/);
  assert.match(llmsFull, /3681140beaefb771737c60e4e77e5b83b68e2823/);
  assert.match(llmsFull, /d53072282e3e94d2d1027bdef8683be7ebb41c15be80b127ee1c19e10962a999/);

  // 3. Every single one of the 22 instructions (0x01..=0x16) appears in llms-full.txt
  for (let tag = 0x01; tag <= 0x16; tag++) {
    const hex = `0x${tag.toString(16).toUpperCase().padStart(2, "0")}`;
    assert.ok(llmsFull.includes(`\`${hex}\``), `llms-full.txt missing instruction tag ${hex}`);
  }

  // 4. Every single one of the 25 AudrenError codes from Anchor IDL appears in llms-full.txt
  assert.equal(idl.errors.length, 25);
  for (const err of idl.errors) {
    assert.ok(llmsFull.includes(`\`${err.code}\``), `llms-full.txt missing error code ${err.code} (${err.name})`);
    assert.ok(llmsFull.includes(`\`${err.name}\``), `llms-full.txt missing error name ${err.name}`);
  }

  // 5. All 12 canonical PDA seeds & 9 account magics from crates/audren-core appear in llms-full.txt
  const seeds = [...coreSrc.matchAll(/pub const SEED_[A-Z0-9_]+: &\[u8\] = b"([^"]+)";/g)].map((m) => m[1]);
  assert.equal(seeds.length, 12);
  for (const seed of seeds) {
    assert.ok(llmsFull.includes(seed), `llms-full.txt missing PDA seed ${seed}`);
  }
  const magics = [...coreSrc.matchAll(/pub const MAGIC_[A-Z0-9_]+: \[u8; 8\] = \*b"([^"]+)";/g)].map((m) => m[1]);
  assert.equal(magics.length, 9);
  for (const magic of magics) {
    assert.ok(llmsFull.includes(magic), `llms-full.txt missing account magic ${magic}`);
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
