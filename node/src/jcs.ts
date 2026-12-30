import { Buffer } from "node:buffer";

/**
 * RFC 8785 (JCS) bytes of a tool call's arguments (CS §39.7).
 *
 * On the `ext_authz` route, and wherever per-call PoP is required, a request
 * body must be exactly these bytes, or the Assembler refuses the call:
 *
 *     const toolArguments = { query: "agents" };
 *     await agent.invoke({ ..., toolArguments, body: canonicalJson(toolArguments) });
 *
 * Throws a `TypeError` for a value JSON cannot carry: NaN, infinity, a lone
 * surrogate, or `undefined`.
 */
export function canonicalJson(toolArguments: unknown): Buffer {
  // The replacer runs before JSON.stringify turns NaN and infinity into null.
  const json: string | undefined = JSON.stringify(toolArguments, (_key, value) => {
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new TypeError("toolArguments must not contain NaN or infinity");
    }
    return value;
  });
  if (json === undefined) {
    throw new TypeError("toolArguments is not a JSON value");
  }
  return Buffer.from(encode(JSON.parse(json)), "utf8");
}

function encode(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map(encode).join(",")}]`;
  }
  if (typeof value === "object" && value !== null) {
    const object = value as Record<string, unknown>;
    // sort() compares UTF-16 code units, the order RFC 8785 requires.
    const members = Object.keys(object)
      .sort()
      .map((key) => `${encode(key)}:${encode(object[key])}`);
    return `{${members.join(",")}}`;
  }
  // With the `u` flag a surrogate pair is one character, so this finds lone ones.
  if (typeof value === "string" && /\p{Surrogate}/u.test(value)) {
    throw new TypeError("toolArguments must not contain a lone surrogate");
  }
  return JSON.stringify(value);
}
