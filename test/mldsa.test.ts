import { describe, it, expect } from "vitest";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { generateKeyPair, signNarInfo, deriveTenantKey, formatSecretKey } from "../src/nix/signing.js";
import {
  deriveMlDsaKey,
  mlDsaKeyName,
  mlDsaPublicKeyBytes,
  formatMlDsaPublicKey,
  parseMlDsaPublicKey,
  signMlDsa,
  verifyMlDsa,
  signNarInfoMlDsa,
  verifyNarInfoMlDsa,
  MLDSA65_SPKI_PREFIX,
} from "../src/nix/mldsa.js";
import { parseNarInfo } from "../src/nix/narinfo.js";
import { fingerprint } from "../src/nix/fingerprint.js";
import { readFileSync } from "node:fs";

const RUBY = parseNarInfo(readFileSync(new URL("./fixtures/ruby-2.7.3.narinfo", import.meta.url), "utf8"));
const master = generateKeyPair("vega-cache.dev-1").secret;
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");

describe("ML-DSA key names", () => {
  it("puts the parameter set before the version suffix", () => {
    expect(mlDsaKeyName("vega-cache.dev-1")).toBe("vega-cache.dev-mldsa65-1");
    expect(mlDsaKeyName("vega-12345-1")).toBe("vega-12345-mldsa65-1");
  });
  it("appends the marker when there is no numeric suffix", () => {
    expect(mlDsaKeyName("plain")).toBe("plain-mldsa65");
  });
  it("never yields the Ed25519 name, so one narinfo never has two lines under one key id", () => {
    expect(mlDsaKeyName("vega-cache.dev-1")).not.toBe("vega-cache.dev-1");
  });
});

describe("deriveMlDsaKey", () => {
  it("is deterministic", () => {
    expect(hex(deriveMlDsaKey(master, "cache").seed)).toBe(hex(deriveMlDsaKey(master, "cache").seed));
  });
  it("differs per domain and per master", () => {
    const other = generateKeyPair("vega-cache.dev-1").secret;
    const a = hex(deriveMlDsaKey(master, "cache").seed);
    expect(hex(deriveMlDsaKey(master, "tenant:42").seed)).not.toBe(a);
    expect(hex(deriveMlDsaKey(master, "tenant:43").seed)).not.toBe(hex(deriveMlDsaKey(master, "tenant:42").seed));
    expect(hex(deriveMlDsaKey(other, "cache").seed)).not.toBe(a);
  });
  it("is independent of every Ed25519 derivation from the same master", () => {
    const ml = hex(deriveMlDsaKey(master, "tenant:42").seed);
    expect(ml).not.toBe(hex(master.seed));
    expect(ml).not.toBe(hex(deriveTenantKey(master, "42").seed));
  });
  it("encodes the domain unambiguously", () => {
    // A hash of seed||tag||domain alone would make ("a", "bc") and ("ab", "c")
    // collide if the domain were ever built from two parts.
    expect(hex(deriveMlDsaKey(master, "ab").seed)).not.toBe(hex(deriveMlDsaKey(master, "a").seed));
    expect(hex(deriveMlDsaKey(master, "").seed)).not.toBe(hex(deriveMlDsaKey(master, "\0").seed));
  });
  it("yields a 32-byte seed and a name carrying the parameter set", () => {
    const k = deriveMlDsaKey(master, "cache");
    expect(k.seed.length).toBe(32);
    expect(k.name).toBe("vega-cache.dev-mldsa65-1");
  });
  it("matches a pinned vector, so a library or encoding change cannot go unnoticed", () => {
    const fixed = { name: "k-1", seed: new Uint8Array(32).fill(7) };
    const k = deriveMlDsaKey(fixed, "cache");
    expect(hex(k.seed)).toBe(PINNED_SEED);
    expect(hex(sha256(mlDsaPublicKeyBytes(k)))).toBe(PINNED_PK_SHA256);
  });
});

describe("public key text", () => {
  const key = deriveMlDsaKey(master, "cache");
  it("is name:base64 of a DER SubjectPublicKeyInfo", () => {
    const text = formatMlDsaPublicKey(key);
    const [name, b64] = [text.slice(0, text.indexOf(":")), text.slice(text.indexOf(":") + 1)];
    expect(name).toBe(key.name);
    const der = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    expect(der.length).toBe(22 + 1952);
    expect(hex(der.slice(0, 22))).toBe(hex(MLDSA65_SPKI_PREFIX));
    expect(hex(der.slice(0, 10))).toBe("308207b2300b06096086");
    expect(hex(der.slice(22))).toBe(hex(mlDsaPublicKeyBytes(key)));
  });
  it("round-trips", () => {
    const p = parseMlDsaPublicKey(formatMlDsaPublicKey(key));
    expect(p.name).toBe(key.name);
    expect(hex(p.key)).toBe(hex(mlDsaPublicKeyBytes(key)));
  });
  it("rejects a raw key, a wrong prefix and a wrong length", () => {
    const raw = `${key.name}:${btoa(String.fromCharCode(...mlDsaPublicKeyBytes(key)))}`;
    expect(() => parseMlDsaPublicKey(raw)).toThrow();
    const der = Uint8Array.from(atob(formatMlDsaPublicKey(key).split(":")[1]!), (c) => c.charCodeAt(0));
    const bad = der.slice();
    bad[10] = bad[10]! ^ 1;
    expect(() => parseMlDsaPublicKey(`${key.name}:${btoa(String.fromCharCode(...bad))}`)).toThrow();
    expect(() => parseMlDsaPublicKey(`${key.name}:${btoa(String.fromCharCode(...der.slice(0, -1)))}`)).toThrow();
    expect(() => parseMlDsaPublicKey("nocolon")).toThrow();
  });
});

describe("signing and verifying", () => {
  const key = deriveMlDsaKey(master, "cache");
  const pk = parseMlDsaPublicKey(formatMlDsaPublicKey(key));

  it("verifies a narinfo signature over the same fingerprint the Ed25519 signature covers", () => {
    const sig = signNarInfoMlDsa(RUBY, key);
    expect(sig.startsWith(`${key.name}:`)).toBe(true);
    expect(atob(sig.slice(key.name.length + 1)).length).toBe(3309);
    expect(verifyNarInfoMlDsa(RUBY, sig, pk)).toBe(true);
  });
  it("rejects a changed narinfo field", () => {
    const sig = signNarInfoMlDsa(RUBY, key);
    expect(verifyNarInfoMlDsa({ ...RUBY, narSize: RUBY.narSize + 1 }, sig, pk)).toBe(false);
    expect(verifyNarInfoMlDsa({ ...RUBY, references: [...RUBY.references, "x"] }, sig, pk)).toBe(false);
  });
  it("rejects another key, another name and a damaged signature without throwing", () => {
    const sig = signNarInfoMlDsa(RUBY, key);
    const other = parseMlDsaPublicKey(formatMlDsaPublicKey(deriveMlDsaKey(master, "tenant:1")));
    expect(verifyNarInfoMlDsa(RUBY, sig, other)).toBe(false);
    expect(verifyNarInfoMlDsa(RUBY, sig, { ...pk, name: "renamed-mldsa65-1" })).toBe(false);
    expect(verifyNarInfoMlDsa(RUBY, `${key.name}:${btoa("short")}`, pk)).toBe(false);
    expect(verifyNarInfoMlDsa(RUBY, `${key.name}:!!!`, pk)).toBe(false);
    expect(verifyNarInfoMlDsa(RUBY, "nocolon", pk)).toBe(false);
    const raw = Uint8Array.from(atob(sig.slice(key.name.length + 1)), (c) => c.charCodeAt(0));
    raw[100] = raw[100]! ^ 1;
    expect(verifyNarInfoMlDsa(RUBY, `${key.name}:${btoa(String.fromCharCode(...raw))}`, pk)).toBe(false);
  });
  it("is pure ML-DSA with the empty context, which Determinate Nix verifies", () => {
    const sig = signNarInfoMlDsa(RUBY, key);
    const raw = Uint8Array.from(atob(sig.slice(key.name.length + 1)), (c) => c.charCodeAt(0));
    const msg = new TextEncoder().encode(fingerprint(RUBY));
    const pkRaw = mlDsaPublicKeyBytes(key);
    expect(ml_dsa65.verify(raw, msg, pkRaw)).toBe(true);
    expect(ml_dsa65.verify(raw, msg, pkRaw, { context: new Uint8Array([1]) })).toBe(false);
  });
  it("signs arbitrary bytes under the same key for log and revocation signatures", () => {
    const m = new TextEncoder().encode("vega-sth:v1:3:abcd:1");
    const sig = signMlDsa(key, m);
    expect(verifyMlDsa(pk, m, sig)).toBe(true);
    expect(verifyMlDsa(pk, new TextEncoder().encode("vega-sth:v1:4:abcd:1"), sig)).toBe(false);
  });
  it("leaves the Ed25519 signature untouched", () => {
    const ed = signNarInfo(RUBY, master);
    expect(ed.startsWith(`${master.name}:`)).toBe(true);
    expect(atob(ed.slice(master.name.length + 1)).length).toBe(64);
    expect(formatSecretKey(master).startsWith(master.name)).toBe(true);
  });
});

const PINNED_SEED = "f6c623529e5df8746122435e412d98ffece4fda33eca8cd3e4fdac5feb5a3c05";
const PINNED_PK_SHA256 = "77136841936fdb3ed6e53cb209c44120dcfa9e92b9040e6c6b12cabefb2adbfb";
