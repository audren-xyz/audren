// The examples in README.md and docs/INTEGRATION_GUIDE.md are typechecked against the built SDK exactly as printed, so
// that a renamed function or option cannot stay behind in them.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const IMPORT = /^import \{([\s\S]*?)\} from "([^"]+)";\n/gm;

/** All `ts` blocks of a document as one module, the way a reader pastes them: imports first, each name once. */
function moduleOf(markdown) {
  const blocks = [...markdown.matchAll(/^```ts\n([\s\S]*?)^```$/gm)].map((m) => m[1]);
  const imports = new Map();
  for (const [, names, from] of blocks.join("").matchAll(IMPORT)) {
    for (const name of names.split(",").map((n) => n.trim()).filter(Boolean)) imports.set(name, from);
  }
  const code = blocks.join("\n").replace(IMPORT, "");
  assert.doesNotMatch(code, /^import /m, "write imports as `import { … } from \"…\";`");
  for (const name of imports.keys()) assert.match(code, new RegExp(`\\b${name.replace("type ", "")}\\b`), `${name} is imported and never used`);
  return [...imports].map(([name, from]) => `import { ${name} } from "${from}";\n`).join("") + code + "\nexport {};\n";
}

// Only the SDK is checked: the packages below are not among its dependencies.
const OTHERS = `
declare module "@solana/kit";
declare module "@solana/web3.js";
declare module "node:fs" {
  export function existsSync(path: string): boolean;
  export function readFileSync(path: string | URL): Uint8Array;
  export function readFileSync(path: string | URL, encoding: "utf8"): string;
  export function writeFileSync(path: string, data: string, options: { flush: boolean }): void;
}
declare const process: { env: Record<string, string | undefined> };
declare const Buffer: any;
`;

for (const [name, path] of [["README.md", "README.md"], ["the integration guide", "../../docs/INTEGRATION_GUIDE.md"]]) {
  test(`the examples of ${name} typecheck as printed`, (t) => {
    const dir = mkdtempSync(join(tmpdir(), "audren-guide-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    writeFileSync(join(dir, "package.json"), '{ "type": "module" }');
    writeFileSync(join(dir, "others.d.ts"), OTHERS);
    writeFileSync(join(dir, "guide.ts"), moduleOf(readFileSync(join(root, path), "utf8")));
    writeFileSync(join(dir, "tsconfig.json"), JSON.stringify({
      compilerOptions: {
        target: "ES2023", module: "NodeNext", lib: ["ES2023", "DOM", "DOM.Iterable"], types: [], strict: true, skipLibCheck: true, noEmit: true,
        paths: { "@audren-xyz/sdk": [join(root, "dist/index.d.ts")] },
      },
      files: ["others.d.ts", "guide.ts"],
    }));
    try {
      execFileSync(join(root, "node_modules/.bin/tsc"), ["-p", dir], { encoding: "utf8", stdio: "pipe" });
    } catch (error) {
      assert.fail(`${error.stdout}${error.stderr}`);
    }
  });
}
