import { CliError, EXIT, expectXdr } from "./check.ts";
import { classify } from "./input.ts";
import { networkName } from "./network.ts";
import { LINK } from "./text.ts";

/**
 * "Check in SoroSentinel" links: a URL to the web playground that repeats a
 * check when opened. The transaction goes in the fragment (after `#`), which
 * browsers never send to a server. The format matches the playground's
 * `decodeShare`: `#tx=<envelope or web+stellar link>&network=<name>`.
 *
 * Only an envelope or a SEP-7 link is ever put in a URL. JSON input is reduced
 * to its envelope, so other fields in the JSON never leave the machine. A
 * secret key, an address, a hash or anything else is refused with the same
 * error `check` gives.
 */

export const PLAYGROUND_URL = "https://sorosentinel.github.io/Sorosentinel-guard/";
export const LINK_NETWORKS = ["public", "testnet", "futurenet", "standalone"] as const;
export type LinkNetwork = (typeof LINK_NETWORKS)[number];
/** The playground refuses fragments longer than this (`MAX_SHARE_LENGTH`). */
export const MAX_LINK_FRAGMENT = 400_000;

export interface LinkOptions {
  /** A network name; omitted means the input's own passphrase, else the playground's default. */
  readonly network?: string | undefined;
  readonly fromArgs?: boolean;
  readonly base?: string;
}

export function checkUrl(input: string, options: LinkOptions = {}): string {
  const classified = expectXdr(classify(input), options.fromArgs ?? false);
  const network = linkNetwork(options.network, classified.networkPassphrase);
  const tx = classified.source === "sep7" ? input.trim() : classified.base64;
  const params = new URLSearchParams({ tx });
  if (network !== null) params.set("network", network);
  const fragment = `#${params.toString()}`;
  if (fragment.length > MAX_LINK_FRAGMENT) {
    throw new CliError(EXIT.usage, "link_too_long", LINK.tooLong(fragment.length, MAX_LINK_FRAGMENT));
  }
  return `${options.base ?? PLAYGROUND_URL}${fragment}`;
}

function linkNetwork(flag: string | undefined, passphrase: string | null): LinkNetwork | null {
  if (flag !== undefined) {
    const name = flag.trim().toLowerCase();
    const known = LINK_NETWORKS.find((n) => n === name);
    if (known === undefined) throw new CliError(EXIT.usage, "link_network", LINK.badNetwork);
    return known;
  }
  if (passphrase === null) return null;
  const name = networkName(passphrase);
  const known = LINK_NETWORKS.find((n) => n === name);
  // A custom passphrase can't be expressed in a link; refuse rather than let the page assume public.
  if (known === undefined) throw new CliError(EXIT.usage, "link_network", LINK.customNetwork);
  return known;
}
