import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const outDir = path.join(root, "dist", "test-lib-modules");

function compile(name, seen) {
  if (seen.has(name)) return;
  seen.add(name);
  const source = fs.readFileSync(path.join(root, "lib", `${name}.ts`), "utf8");
  let { outputText } = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
    fileName: `${name}.ts`,
  });
  outputText = outputText.replace(/(from\s+["'])\.\/([\w-]+)(["'])/g, (_m, head, dep, tail) => {
    compile(dep, seen);
    return `${head}./${dep}.mjs${tail}`;
  });
  fs.mkdirSync(outDir, { recursive: true });
  const target = path.join(outDir, `${name}.mjs`);
  const tmp = `${target}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, outputText);
  fs.renameSync(tmp, target);
}

/**
 * Loads `lib/<name>.ts` (and the sibling lib modules it imports) as an ES module for a unit test.
 * Types are checked by `pnpm typecheck`; this only strips them.
 */
export async function loadLib(name) {
  compile(name, new Set());
  return import(pathToFileURL(path.join(outDir, `${name}.mjs`)).href);
}

/** Reads a source file of the web app relative to `apps/web`. */
export function readSource(rel) {
  return fs.readFileSync(path.join(root, rel), "utf8");
}

/** Minimal in-memory `Storage` for tests. */
export function memoryStorage() {
  const map = new Map();
  return {
    map,
    get length() {
      return map.size;
    },
    key(i) {
      return Array.from(map.keys())[i] ?? null;
    },
    getItem(k) {
      return map.has(k) ? map.get(k) : null;
    },
    setItem(k, v) {
      map.set(k, String(v));
    },
    removeItem(k) {
      map.delete(k);
    },
    clear() {
      map.clear();
    },
  };
}
