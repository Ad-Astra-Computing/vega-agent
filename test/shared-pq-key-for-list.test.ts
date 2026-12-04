import { describe, it, expect, vi } from "vitest";
import { generateKeyPair } from "../src/nix/signing.js";
import { masterMlDsaKey, formatMlDsaPublicKey, parseMlDsaPublicKey, mlDsaKeyName } from "../src/nix/mldsa.js";

const pinned = vi.hoisted(() => ({ value: null as unknown }));
vi.mock("../cli/keys.js", () => ({
  trustedKeys: async () => new Map(),
  trustedKeySets: async () => ({ ed25519: new Map(), mlDsa65: new Map() }),
  pickTrustedKey: () => null,
  pickTrustedMlDsaKey: () => pinned.value,
}));

const { sharedPqKeyForList } = await import("../cli/commands/verify.js");

const pqFor = (name: string) => parseMlDsaPublicKey(formatMlDsaPublicKey(masterMlDsaKey(generateKeyPair(name).secret)));
const shared = pqFor("vega-cache-1");
const tenant = pqFor("vega-someone-repo-1");

/**
 * Which ML-DSA key may speak for the global revocation list. Like the Ed25519
 * key it must come from the user: a key the cache served would let a hostile
 * origin authenticate its own empty list.
 */
describe("sharedPqKeyForList", () => {
  it("names the shared ML-DSA key by the same rule the signer uses", () => {
    expect(shared.name).toBe(mlDsaKeyName("vega-cache-1"));
  });

  it("prefers the pinned key, whatever the flag says", async () => {
    pinned.value = shared;
    expect(await sharedPqKeyForList(tenant, "vega-someone-repo-mldsa65-1:x")).toBe(shared);
  });

  it("accepts a typed flag only when the verifying key IS the shared ML-DSA key", async () => {
    pinned.value = null;
    expect(await sharedPqKeyForList(shared, "vega-cache-mldsa65-1:abc")).toBe(shared);
    expect(await sharedPqKeyForList(tenant, "vega-someone-repo-mldsa65-1:abc")).toBeNull();
  });

  it("rejects an empty or absent flag", async () => {
    pinned.value = null;
    expect(await sharedPqKeyForList(shared, "")).toBeNull();
    expect(await sharedPqKeyForList(shared, undefined)).toBeNull();
    expect(await sharedPqKeyForList(undefined, "x")).toBeNull();
  });
});
