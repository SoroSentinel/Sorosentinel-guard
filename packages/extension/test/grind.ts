import { StrKey } from "@stellar/stellar-sdk/base";

/**
 * Builds a valid address that shares the first characters of `target` and its
 * last `suffix` characters, the way an address poisoner grinds one. Copied from
 * the CLI's test helper so the extension test exercises the same attack shape
 * (packages/cli/test/grind.ts).
 */
export function grindLookalike(target: string, suffix = 3): string {
  const base = Uint8Array.from(StrKey.decodeEd25519PublicKey(target));
  const want = target.slice(-suffix);
  for (let i = 1; i < 5_000_000; i++) {
    const k = Uint8Array.from(base);
    k[12] = i & 0xff;
    k[13] = (i >> 8) & 0xff;
    k[14] = (i >> 16) & 0xff;
    const a = StrKey.encodeEd25519PublicKey(k);
    if (a !== target && a.endsWith(want)) return a;
  }
  throw new Error("no lookalike found");
}
