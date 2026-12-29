/** A Solana error or field name: one word, at most 40 characters (the longest today has 37). */
const ERROR_NAME = /^[A-Za-z][A-Za-z0-9_]{0,39}$/;

const isName = (v: unknown): v is string => typeof v === "string" && ERROR_NAME.test(v);
const isCount = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

/** `[name, value]` of an object with exactly one member, the way Solana writes an error that carries a value. */
function singleMember(v: unknown): [string, unknown] | null {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return null;
  const members = Object.entries(v);
  return members.length === 1 && isName(members[0][0]) ? members[0] : null;
}

/**
 * The text to show for the `err` of a transaction status. An RPC can put any JSON there, so only the shapes
 * Solana itself uses are repeated: `"Name"`, `{"Name":n}`, `{"Name":{"field":n}}` and
 * `{"InstructionError":[n, "Name" | {"Name": n | "Name"}]}`. Anything else is replaced by a fixed text.
 */
export function describeTransactionError(err: unknown): string {
  const known = (): boolean => {
    if (isName(err)) return true;
    const outer = singleMember(err);
    if (!outer) return false;
    const [name, value] = outer;
    if (name !== "InstructionError") return isCount(value) || isCount(singleMember(value)?.[1]);
    if (!Array.isArray(value) || value.length !== 2 || !isCount(value[0])) return false;
    const inner = singleMember(value[1])?.[1];
    return isName(value[1]) || isCount(inner) || isName(inner);
  };
  return known() ? JSON.stringify(err) : "the RPC gave a reason that is not a Solana transaction error";
}
