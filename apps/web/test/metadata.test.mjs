import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");
const pubDir = path.join(webDir, "public");
const repoRoot = path.resolve(webDir, "../..");

test("llms.txt and llms-full.txt stay 100% synced with crates/audren-core, package versions, and all 18 opcodes / 36 errors", () => {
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
    assert.match(text, /CH7EJdXX9hrBkBqCBHFsaswQinEutTQeToddgZdgjNYi/, `${name} missing Epoch 0 MaspPool PDA`);
    assert.match(text, /FX3LH2bRXi7f33fzs4feWbq7N1r8F6FeYu8eowFbeGHM/, `${name} missing Epoch 0 PoolConfig PDA`);
    assert.ok(text.includes(`@audren-xyz/sdk@${sdkPkg.version}`), `${name} must match packages/sdk version ${sdkPkg.version}`);
    assert.match(text, /https:\/\/gateway\.audren\.xyz/, `${name} missing Mainnet Gateway URL`);
    assert.match(text, /https:\/\/devnet-gateway\.audren\.xyz/, `${name} missing Devnet Gateway URL`);
  }

  // 2. Canonical WASM digest present in both llms.txt and llms-full.txt
  assert.match(llms, /8b640d4c41634dfb6a87e5cd03db518af62955ddde538ea8fcf4b369cabe427c/);
  assert.match(llmsFull, /8b640d4c41634dfb6a87e5cd03db518af62955ddde538ea8fcf4b369cabe427c/);

  // 3. Every single one of the 18 instructions (0x01..=0x12) appears in llms-full.txt
  for (let tag = 0x01; tag <= 0x12; tag++) {
    const hex = `0x${tag.toString(16).toUpperCase().padStart(2, "0")}`;
    assert.ok(llmsFull.includes(`\`${hex}\``), `llms-full.txt missing instruction tag ${hex}`);
  }

  // 4. Every single one of the 36 AudrenError codes from Anchor IDL appears in llms-full.txt
  assert.equal(idl.errors.length, 36);
  for (const err of idl.errors) {
    assert.ok(llmsFull.includes(`\`${err.code}\``), `llms-full.txt missing error code ${err.code} (${err.name})`);
    assert.ok(llmsFull.includes(`\`${err.name}\``), `llms-full.txt missing error name ${err.name}`);
  }

  // 5. All 17 canonical PDA seeds & 14 account magics from crates/audren-core appear in llms-full.txt
  const seeds = [...coreSrc.matchAll(/pub const SEED_[A-Z0-9_]+:\s*&\[u8\]\s*=\s*b"([^"]+)";/g)].map((m) => m[1]);
  assert.equal(seeds.length, 17);
  for (const seed of seeds) {
    assert.ok(llmsFull.includes(seed), `llms-full.txt missing PDA seed ${seed}`);
  }
  const magics = [...coreSrc.matchAll(/pub const MAGIC_[A-Z0-9_]+:\s*\[u8;\s*8\]\s*=\s*\*b"([^"]+)";/g)].map((m) => m[1]);
  assert.equal(magics.length, 14);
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
