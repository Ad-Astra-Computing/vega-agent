import { describe, it, expect } from "vitest";
import { generateKeyPair, formatPublicKey, derivePublicKey } from "../src/nix/signing.js";
import { masterMlDsaKey, formatMlDsaPublicKey } from "../src/nix/mldsa.js";
import { parseTrustedKeys, pickTrustedMlDsaKey } from "./keys.js";

const master = generateKeyPair("vega-cache-1").secret;
const ed = formatPublicKey(derivePublicKey(master));
const pq = formatMlDsaPublicKey(masterMlDsaKey(master));

describe("parseTrustedKeys", () => {
  it("sorts Ed25519 and ML-DSA keys by type and ignores everything else", () => {
    const sets = parseTrustedKeys(`cache.nixos.org-1:garbage ${ed}  ${pq} notakey bad:!!`);
    expect([...sets.ed25519.keys()]).toEqual(["vega-cache-1"]);
    expect([...sets.mlDsa65.keys()]).toEqual(["vega-cache-mldsa65-1"]);
  });

  it("never reads an ML-DSA key as an Ed25519 key or the reverse", () => {
    expect(parseTrustedKeys(pq).ed25519.size).toBe(0);
    expect(parseTrustedKeys(ed).mlDsa65.size).toBe(0);
  });
});

describe("pickTrustedMlDsaKey", () => {
  it("matches on a signature name and returns null otherwise", () => {
    const { mlDsa65 } = parseTrustedKeys(pq);
    expect(pickTrustedMlDsaKey(mlDsa65, ["x-1", "vega-cache-mldsa65-1"])?.name).toBe("vega-cache-mldsa65-1");
    expect(pickTrustedMlDsaKey(mlDsa65, ["vega-cache-1"])).toBeNull();
  });
});
