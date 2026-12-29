# Example: check a transaction before your app signs it

Wallet providers such as Privy and Turnkey can sign a Stellar transaction as a
raw hash. A hash says nothing about what the transaction does, so the app has to
look before it asks for the signature.

`checkBeforeSigning` compares a transaction with a list your app writes: which
contracts and functions it calls, how much may leave the wallet and to whom, the
highest fee and the longest validity. Anything else is refused, including
anything it can't read. It runs in a browser or on a server, with no network
call and no key.

The function is one file:
[`packages/adapter-reference/src/signing-check.ts`](../../packages/adapter-reference/src/signing-check.ts).

## Run the demo

Run `pnpm install` at the repo root first. You need Node 23.6 or newer.

```sh
node examples/signing-check/demo.mts
```

## Use it

```ts
const rules = {
  networkPassphrase: Networks.TESTNET,
  wallet: userAddress,
  calls: { [LENDING_POOL]: ["deposit", "withdraw"] },
  transfers: { [USDC_CONTRACT]: { max: 500_0000000n, to: [LENDING_POOL] } }, // 500 USDC
  maxFee: 2_000_000n, // 0.2 XLM
  maxSeconds: 300,
};

const check = checkBeforeSigning(unsignedXdr, rules, new Date());
if (!check.matchesRules) throw new Error(check.refusals.map((r) => r.code).join(", "));

// Privy in the browser; on a server, send the same hash to raw_sign.
const { signature } = await signRawHash({
  address: userAddress,
  chainType: "stellar",
  hash: `0x${check.hashToSign}`,
});
```

- Sign `hashToSign`, never a hash that arrived with the transaction. It is
  computed from the bytes that were checked.
- Keep the rules in your code or server settings, never in the request.
- On a server, check there too. A check that runs only in the browser doesn't
  protect a signing route that accepts any transaction.
- `refusals` are codes for your logs, not text for users.

## What it doesn't do

- A match means the transaction does only what your list allows. It says nothing
  about how the listed contracts behave.
- It reads amounts only from standard token `transfer(from, to, amount)` calls.
  Other arguments of a listed function are not checked. If you list `approve` in
  `calls`, its amount isn't limited.
- A token allowance the user gave earlier can still be spent by a listed
  contract, and doesn't appear in the transaction.
- Classic payments, fee bumps, sponsored setups with a second account, smart
  contract wallets and signing a single authorization entry are refused or not
  covered.
- `@sorosentinel/guard-core` isn't on npm yet, so for now this runs only inside
  this repository.
