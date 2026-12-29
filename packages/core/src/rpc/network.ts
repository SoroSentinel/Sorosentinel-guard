import type { Api } from "@stellar/stellar-sdk/rpc";

import { callRpc, type RpcConfig } from "./transport.ts";

/** A `getNetwork` reply is a few short fields. */
const MAX_NETWORK_RESPONSE_BYTES = 64 * 1024;

/**
 * Whether the endpoint reports, with `getNetwork`, the network the transaction
 * is signed for. The ledger and the simulations of any other network say
 * nothing about this transaction, so nothing an endpoint returns may be used
 * without it. Sends nothing about the transaction. Never throws; no usable
 * answer is a no.
 */
export async function servesNetwork(rpc: RpcConfig, networkPassphrase: string): Promise<boolean> {
  const reply = await callRpc(rpc, "getNetwork", {}, MAX_NETWORK_RESPONSE_BYTES);
  return reply.ok && field(reply.result, "passphrase") === networkPassphrase;
}

// Checked against the SDK's response type so a rename fails at compile time.
function field<K extends keyof Api.GetNetworkResponse>(result: Record<string, unknown>, key: K): unknown {
  return Object.hasOwn(result, key) ? result[key] : undefined;
}
