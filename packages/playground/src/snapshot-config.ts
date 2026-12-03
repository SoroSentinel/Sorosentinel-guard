/**
 * The Intel snapshot the playground may use, if any.
 *
 * Null until both of these exist:
 *  - Intel has published its snapshot signing key and `key_id`
 *    (BUILD_PLAN_SOLID S1 step 3), so the page has something to pin; and
 *  - the snapshot is served from an origin a browser may read: the file must be
 *    on a host that sends `Access-Control-Allow-Origin`. GitHub release assets
 *    (G3) do not, so page script cannot read them; a GitHub Pages copy can.
 *
 * Setting this to a value requires updating `connect-src` in
 * `static/index.html` to exactly that origin; `test/text.test.ts` fails unless
 * the two agree and nothing else is allowed.
 */

export interface PlaygroundSnapshot {
  /** https URL of `snapshot-<network>-latest.json` on a CORS-enabled host. */
  readonly url: string;
  /** Key id the file is signed with; must match the file's `key_id`. */
  readonly keyId: string;
  /** Public key as 64 hex characters. Never the private key. */
  readonly keyHex: string;
}

export const PLAYGROUND_SNAPSHOT: PlaygroundSnapshot | null = null;

const KEY_ID = /^[a-z0-9-]{1,64}$/;
const HEX = /^[0-9a-fA-F]{64}$/;

/** True only for a complete, well-formed configuration; anything else stays disabled. */
export function isConfigured(config: PlaygroundSnapshot | null): config is PlaygroundSnapshot {
  return config !== null && config.url.startsWith("https://") && KEY_ID.test(config.keyId) && HEX.test(config.keyHex);
}

export function pinsFor(config: PlaygroundSnapshot): Record<string, Uint8Array> {
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bytes[i] = Number.parseInt(config.keyHex.slice(i * 2, i * 2 + 2), 16);
  return { [config.keyId]: bytes };
}
