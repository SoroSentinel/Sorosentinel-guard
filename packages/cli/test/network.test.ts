import { Networks } from "@stellar/stellar-sdk/base";
import { describe, expect, it } from "vitest";

import { networkName, passphraseFor, resolveNetwork } from "../src/network.ts";

describe("passphraseFor", () => {
  it.each([
    ["public", Networks.PUBLIC],
    ["mainnet", Networks.PUBLIC],
    ["pubnet", Networks.PUBLIC],
    ["PUBLIC", Networks.PUBLIC],
    ["  MainNet  ", Networks.PUBLIC],
    ["testnet", Networks.TESTNET],
    ["TESTNET", Networks.TESTNET],
    ["futurenet", Networks.FUTURENET],
    ["standalone", Networks.STANDALONE],
    ["local", Networks.STANDALONE],
    [Networks.PUBLIC, Networks.PUBLIC],
    [Networks.TESTNET, Networks.TESTNET],
    [Networks.FUTURENET, Networks.FUTURENET],
    [Networks.STANDALONE, Networks.STANDALONE],
    [Networks.SANDBOX, Networks.SANDBOX],
    ["My Custom Network ; 2026", "My Custom Network ; 2026"],
    ["private-chain;v1", "private-chain;v1"],
    ["  Custom Space Network  ", "Custom Space Network"],
  ] as const)("accepts %j -> %j", (input, expected) => {
    expect(passphraseFor(input)).toBe(expected);
  });

  it.each([
    "",
    "   ",
    "\t\n",
    "moonnet",
    " moonnet ",
    "sandbox",
    "devnet",
    "main",
    "test",
  ] as const)("rejects unknown or empty network %j", (input) => {
    expect(passphraseFor(input)).toBeNull();
  });
});

describe("networkName", () => {
  it.each([
    [Networks.PUBLIC, "public"],
    [Networks.TESTNET, "testnet"],
    [Networks.FUTURENET, "futurenet"],
    [Networks.STANDALONE, "standalone"],
    [Networks.SANDBOX, "sandbox"],
    ["My Custom Network ; 2026", "custom network"],
    ["", "custom network"],
  ] as const)("maps %j -> %j", (passphrase, expected) => {
    expect(networkName(passphrase)).toBe(expected);
  });
});

describe("resolveNetwork", () => {
  it.each([
    ["public", Networks.PUBLIC],
    ["mainnet", Networks.PUBLIC],
    ["pubnet", Networks.PUBLIC],
    ["testnet", Networks.TESTNET],
    ["futurenet", Networks.FUTURENET],
    ["standalone", Networks.STANDALONE],
    ["local", Networks.STANDALONE],
    ["My Custom Network ; 2026", "My Custom Network ; 2026"],
  ] as const)("resolves --network %j with source flag", (flag, expected) => {
    expect(resolveNetwork(flag, null, undefined)).toEqual({
      ok: true,
      passphrase: expected,
      source: "flag",
    });
  });

  it("allows matching flag and input passphrase", () => {
    expect(resolveNetwork("mainnet", Networks.PUBLIC, undefined)).toEqual({
      ok: true,
      passphrase: Networks.PUBLIC,
      source: "flag",
    });
  });

  it("reports conflict when flag disagrees with input passphrase", () => {
    expect(resolveNetwork("testnet", Networks.PUBLIC, undefined)).toEqual({
      ok: false,
      error: "conflict",
      flag: "testnet",
      input: "public",
    });
    expect(resolveNetwork("My Custom Network ; 2026", Networks.PUBLIC, undefined)).toEqual({
      ok: false,
      error: "conflict",
      flag: "custom network",
      input: "public",
    });
  });

  it.each(["", "   ", "moonnet", " moonnet "])("rejects invalid or empty flag %j", (flag) => {
    expect(resolveNetwork(flag, null, undefined)).toEqual({
      ok: false,
      error: "unknown_name",
      value: flag,
    });
  });

  it("uses input passphrase before env and default", () => {
    expect(resolveNetwork(undefined, Networks.TESTNET, "public")).toEqual({
      ok: true,
      passphrase: Networks.TESTNET,
      source: "input",
    });
  });

  it("uses env when flag and input are absent, ignoring blank env", () => {
    expect(resolveNetwork(undefined, null, "testnet")).toEqual({
      ok: true,
      passphrase: Networks.TESTNET,
      source: "env",
    });
    expect(resolveNetwork(undefined, null, "   ")).toEqual({
      ok: true,
      passphrase: Networks.PUBLIC,
      source: "default",
    });
    expect(resolveNetwork(undefined, null, "moonnet")).toEqual({
      ok: false,
      error: "unknown_name",
      value: "moonnet",
    });
  });

  it("defaults to public when nothing is provided", () => {
    expect(resolveNetwork(undefined, null, undefined)).toEqual({
      ok: true,
      passphrase: Networks.PUBLIC,
      source: "default",
    });
  });
});
