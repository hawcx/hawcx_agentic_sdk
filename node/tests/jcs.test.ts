/** Request bodies are the RFC 8785 (JCS) form of `toolArguments` (CS §39.7). */

import * as fs from "node:fs";
import * as path from "node:path";

import { describe, expect, it } from "vitest";

import { canonicalJson } from "../src";

const root = path.join(__dirname, "..");
const vectors = JSON.parse(
  fs.readFileSync(path.join(root, "../python/tests/fixtures/jcs_vectors.json"), "utf8"),
) as { name: string; input: string; canonical: string }[];

describe("canonicalJson", () => {
  it.each(vectors)("$name", ({ input, canonical }) => {
    expect(canonicalJson(JSON.parse(input)).toString("utf8")).toBe(canonical);
  });

  it.each([
    ["NaN", { a: NaN }],
    ["infinity", [Infinity]],
    ["undefined", undefined],
    ["a lone surrogate value", { a: "\ud800" }],
    ["a lone surrogate key", { "\udfff": 1 }],
    ["a bigint", 1n],
  ])("refuses %s", (_name, value) => {
    expect(() => canonicalJson(value)).toThrow(TypeError);
  });

  it("does not depend on key order, at any depth", () => {
    let seed = 1;
    const random = (n: number): number => {
      seed = (seed * 48271) % 2147483647;
      return seed % n;
    };
    const alphabet = ["a", "B", "é", "\u{10000}", "\ue000", '"', "\\", "\n", "1"];
    const word = (): string =>
      Array.from({ length: random(4) }, () => alphabet[random(alphabet.length)]).join("");
    const reverse = (v: unknown): unknown =>
      typeof v !== "object" || v === null
        ? v
        : Array.isArray(v)
          ? v.map(reverse)
          : Object.fromEntries(Object.entries(v).reverse().map(([k, x]) => [k, reverse(x)]));
    const value = (depth: number): unknown => {
      const kind = random(depth > 0 ? 5 : 3);
      if (kind === 0) return word();
      if (kind === 1) return (random(2000) - 1000) / 8;
      if (kind === 2) return null;
      const items = Array.from({ length: random(5) }, () => value(depth - 1));
      return kind === 3 ? items : Object.fromEntries(items.map((x) => [word(), x]));
    };
    for (let i = 0; i < 2000; i++) {
      const v = value(4);
      const encoded = canonicalJson(v);
      expect(canonicalJson(reverse(v)).equals(encoded)).toBe(true);
      expect(JSON.parse(encoded.toString("utf8"))).toEqual(v);
    }
  });
});

describe("published examples", () => {
  it.each(["README.md", "src/index.ts", "examples/minimal.ts"])(
    "%s sends the canonical body",
    (file) => {
      const source = fs.readFileSync(path.join(root, file), "utf8");
      const bodies = source.match(/^[ *]*body: .*$/gm) ?? [];
      expect(bodies).toHaveLength(1);
      expect(bodies[0]).toMatch(/ body: canonicalJson\(toolArguments\),$/);
      expect(source).toMatch(/^[ *]*toolArguments,$/m);
    },
  );
});
