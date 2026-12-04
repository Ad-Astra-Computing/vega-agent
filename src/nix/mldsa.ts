/**
 * ML-DSA-65 (FIPS 204) signatures for narinfo and other signed Vega payloads.
 *
 * A narinfo carries this signature as a second `Sig:` line beside the Ed25519
 * one. The key is derived from the same master seed as every other Vega key, so
 * there is no new secret. Signing is pure ML-DSA with the empty context string,
 * which is what Determinate Nix verifies for its `ml-dsa-65` key type; HashML-DSA
 * or a non-empty context would produce signatures that client rejects.
 */
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha2.js";
import type { NarInfo, NixSecretKey, StorePath } from "./types.js";
import { fingerprint, STORE_DIR } from "./fingerprint.js";
import { deriveTenantKey } from "./signing.js";

const utf8 = new TextEncoder();

export const MLDSA65_PUBLIC_KEY_BYTES = 1952;
export const MLDSA65_SIGNATURE_BYTES = 3309;

/**
 * DER header of a SubjectPublicKeyInfo for ML-DSA-65: SEQUENCE { SEQUENCE { OID
 * 2.16.840.1.101.3.4.3.18 }, BIT STRING (0 unused bits) }. Determinate Nix takes
 * its public keys as the base64 of this structure, not of the raw key.
 */
export const MLDSA65_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1,
  0x00,
]);

export interface MlDsaSecretKey {
  name: string;
  /** The 32-byte FIPS 204 key-generation seed. */
  seed: Uint8Array;
}

export interface MlDsaPublicKey {
  name: string;
  key: Uint8Array;
}

function toBase64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function fromBase64(b64: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) throw new Error("invalid base64");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** `vega-cache.dev-1` becomes `vega-cache.dev-mldsa65-1`; a name without a numeric suffix gains the marker at the end. */
export function mlDsaKeyName(edName: string): string {
  const m = /^(.*)-(\d+)$/.exec(edName);
  return m === null ? `${edName}-mldsa65` : `${m[1]}-mldsa65-${m[2]}`;
}

/**
 * The ML-DSA key for one signing identity. `domain` names the identity (`cache`
 * for the master key, `tenant:<id>` for a tenant). It is length-prefixed so no
 * two domains hash the same bytes, whatever characters they contain. The master
 * seed has 256 bits of entropy, so a domain-separated hash is a sound derivation.
 */
export function deriveMlDsaKey(master: NixSecretKey, domain: string, name = master.name): MlDsaSecretKey {
  const tag = utf8.encode("vega-mldsa65-key-v1");
  const dom = utf8.encode(domain);
  const material = new Uint8Array(master.seed.length + tag.length + 1 + 4 + dom.length);
  let o = 0;
  material.set(master.seed, o);
  o += master.seed.length;
  material.set(tag, o);
  o += tag.length;
  material[o++] = 0;
  new DataView(material.buffer).setUint32(o, dom.length, false);
  o += 4;
  material.set(dom, o);
  return { name: mlDsaKeyName(name), seed: sha256(material) };
}

/** The ML-DSA counterpart of the master (globally trusted) narinfo key. */
export function masterMlDsaKey(master: NixSecretKey): MlDsaSecretKey {
  return deriveMlDsaKey(master, "cache");
}

/** The ML-DSA counterpart of {@link deriveTenantKey}; it takes the Ed25519 key's name so the two stay paired. */
export function tenantMlDsaKey(master: NixSecretKey, tenant: string): MlDsaSecretKey {
  return deriveMlDsaKey(master, `tenant:${tenant}`, deriveTenantKey(master, tenant).name);
}

const keypairs = new Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }>();
const KEYPAIR_CACHE_LIMIT = 256;

function keypair(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } {
  const id = toBase64(seed);
  let kp = keypairs.get(id);
  if (kp === undefined) {
    kp = ml_dsa65.keygen(seed);
    if (keypairs.size >= KEYPAIR_CACHE_LIMIT) keypairs.clear();
    keypairs.set(id, kp);
  }
  return kp;
}

export function mlDsaPublicKeyBytes(key: MlDsaSecretKey): Uint8Array {
  return keypair(key.seed).publicKey;
}

/** `name:base64(DER SubjectPublicKeyInfo)`, the form Determinate Nix reads. */
export function formatMlDsaPublicKey(key: MlDsaSecretKey): string {
  const raw = mlDsaPublicKeyBytes(key);
  const der = new Uint8Array(MLDSA65_SPKI_PREFIX.length + raw.length);
  der.set(MLDSA65_SPKI_PREFIX, 0);
  der.set(raw, MLDSA65_SPKI_PREFIX.length);
  return `${key.name}:${toBase64(der)}`;
}

export function parseMlDsaPublicKey(text: string): MlDsaPublicKey {
  const idx = text.indexOf(":");
  if (idx <= 0 || idx === text.length - 1) throw new Error("malformed ML-DSA public key: expected `<name>:<base64>`");
  const der = fromBase64(text.slice(idx + 1));
  if (der.length !== MLDSA65_SPKI_PREFIX.length + MLDSA65_PUBLIC_KEY_BYTES) throw new Error("ML-DSA-65 public key has the wrong length");
  for (let i = 0; i < MLDSA65_SPKI_PREFIX.length; i++) {
    if (der[i] !== MLDSA65_SPKI_PREFIX[i]) throw new Error("not an ML-DSA-65 SubjectPublicKeyInfo");
  }
  return { name: text.slice(0, idx), key: der.slice(MLDSA65_SPKI_PREFIX.length) };
}

/** Sign raw bytes; the result is `<name>:<base64(signature)>`. */
export function signMlDsa(key: MlDsaSecretKey, message: Uint8Array): string {
  const sig = ml_dsa65.sign(message, keypair(key.seed).secretKey);
  return `${key.name}:${toBase64(sig)}`;
}

/** False, never an exception, for any malformed or mismatched signature. */
export function verifyMlDsa(pk: MlDsaPublicKey, message: Uint8Array, sig: string): boolean {
  const idx = sig.indexOf(":");
  if (idx <= 0 || sig.slice(0, idx) !== pk.name) return false;
  let bytes: Uint8Array;
  try {
    bytes = fromBase64(sig.slice(idx + 1));
  } catch {
    return false;
  }
  if (bytes.length !== MLDSA65_SIGNATURE_BYTES) return false;
  try {
    return ml_dsa65.verify(bytes, message, pk.key);
  } catch {
    return false;
  }
}

/** The narinfo `Sig:` value; it covers the bytes the Ed25519 signature covers. */
export function signNarInfoMlDsa(info: NarInfo, key: MlDsaSecretKey, storeDir: StorePath = STORE_DIR): string {
  return signMlDsa(key, utf8.encode(fingerprint(info, storeDir)));
}

export function verifyNarInfoMlDsa(info: NarInfo, sig: string, pk: MlDsaPublicKey, storeDir: StorePath = STORE_DIR): boolean {
  return verifyMlDsa(pk, utf8.encode(fingerprint(info, storeDir)), sig);
}
