/**
 * `@audren-xyz/sdk/idl` — Embedded Codama v1.8.0 and Anchor v0.31+ IDLs for Audren (`PROTOCOL_VERSION = 1`).
 */

import codamaIdl from "../idl/audren.codama.json" with { type: "json" };
import anchorIdl from "../idl/audren.anchor.json" with { type: "json" };

export { codamaIdl, anchorIdl };
export const AUDREN_CODAMA_IDL = codamaIdl;
export const AUDREN_ANCHOR_IDL = anchorIdl;
