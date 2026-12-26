/**
 * Pure verification core for `vega verify`. Everything here is portable and
 * network-injectable (takes a `Fetcher`) so it can be unit-tested without a live
 * cache. The command layer (commands/verify.ts) adds Node-only steps: resolving
 * the trusted key and re-deriving the NAR hash by downloading the archive.
 *
 * With an ML-DSA-65 key (the post-quantum signature, docs/specs/0010) the same
 * checks also run under that key. The key is trusted exactly like the Ed25519
 * one: from the user's configuration or a flag, never from the cache.
 *
 * What "verify" proves, using only primitives Vega already ships:
 *   1. the cache's signature on the narinfo is valid under a key you trust,
 *   2. the signed tree head (STH) is validly signed under that key,
 *   3. a promotion leaf binding this exact build is in the log, and
 *   4. that leaf is included in the signed tree (RFC 9162 inclusion proof).
 * The bytes are checked separately by the caller (verifyNarHash).
 */

import { fingerprint } from "../src/nix/fingerprint.js";
import { verifyNarInfo, verifyBytes } from "../src/nix/signing.js";
import { leafHash, verifyInclusion } from "../src/transparency/merkle.js";
import { mlDsaKeyName, verifyMlDsa, verifyNarInfoMlDsa, type MlDsaPublicKey } from "../src/nix/mldsa.js";
import type { NarInfo, NixPublicKey } from "../src/nix/types.js";

/** A minimal response shape so tests can supply an in-memory fetcher. */
export interface FetchResult {
  ok: boolean;
  status: number;
  text(): Promise<string>;
  json(): Promise<unknown>;
}
export type Fetcher = (path: string) => Promise<FetchResult>;

/**
 * Wrap a fetcher so a TRANSIENT server error (HTTP 5xx) or a thrown network
 * error is retried with exponential backoff, while 2xx/3xx/4xx are returned
 * as-is (a 404 "not found" or 4xx is a real answer, never retried). This makes
 * verification resilient to a transient cache error (for example a momentary
 * Durable Object error on a heavily-written endpoint) instead of failing the
 * whole check on one 500. Idempotent GETs only, so retrying is safe. `sleep` is
 * injectable for tests.
 */
export function withRetry(
  inner: Fetcher,
  opts: { tries?: number; baseMs?: number; sleep?: (ms: number) => Promise<void> } = {},
): Fetcher {
  const tries = Math.max(1, opts.tries ?? 3);
  const baseMs = opts.baseMs ?? 150;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  return async (path) => {
    let lastErr: unknown;
    for (let i = 0; i < tries; i++) {
      try {
        const res = await inner(path);
        if (res.status >= 500 && res.status <= 599 && i < tries - 1) {
          await sleep(baseMs * 2 ** i);
          continue;
        }
        return res;
      } catch (e) {
        // A compressed response (CVE-2026-111497) is a deliberate refusal, not
        // a transient failure: this stays a name check, not an import, so this
        // module keeps no dependency on the Node-only mitigation that throws
        // it.
        if (e instanceof Error && e.name === "CompressedResponseError") throw e;
        lastErr = e;
        if (i >= tries - 1) throw e;
        await sleep(baseMs * 2 ** i);
      }
    }
    throw lastErr;
  };
}

export interface Sth {
  size: number;
  rootHash: string;
  timestamp: number;
  signature?: string;
  /** The ML-DSA-65 cosignature; present once the deployment advertises its key. */
  signatureMlDsa65?: string;
}

export interface InclusionProof {
  index: number;
  size: number;
  leafHashHex: string;
  rootHex: string;
  proofHex: string[];
}

/** The JSON leaf the worker appends when it promotes a build (write.ts). */
export interface PromotionLeaf {
  v: number;
  event: string;
  storePath: string;
  fingerprint?: string;
  narHash?: string;
  at: number;
}

const utf8 = new TextEncoder();

/** Hard cap on how many log entries to scan when no explicit bound is given, so
 * a hostile cache cannot drive an unbounded GET loop via a huge `sth.size`. */
export const MAX_SCAN_DEFAULT = 10000;

/** Extract the 32-char store-path hash from a path, basename, hash, or
 * `<hash>.narinfo`. Pure: returns null on anything that isn't a valid hash, so
 * both the CLI (which turns null into a teaching error) and the MCP server
 * (which returns a structured error) can share it. */
export function parseStorePathHash(arg: string): string | null {
  const noSuffix = arg.replace(/\.narinfo$/, "");
  const base = noSuffix.includes("/") ? noSuffix.slice(noSuffix.lastIndexOf("/") + 1) : noSuffix;
  const hash = base.split("-")[0] ?? "";
  return /^[0-9a-z]{32}$/.test(hash) ? hash : null;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex)) {
    throw new Error(`invalid hex: ${hex.slice(0, 16)}`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

export function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

/** The exact message the worker signs into an STH (app.ts /log/sth). */
export function sthMessage(sth: Sth): Uint8Array {
  return utf8.encode(`vega-sth:v1:${sth.size}:${sth.rootHash}:${sth.timestamp}`);
}

/** Verify the STH is validly signed under `pk`. False if unsigned or invalid. */
export function verifySth(pk: NixPublicKey, sth: Sth): boolean {
  return sth.signature !== undefined && verifyBytes(pk, sthMessage(sth), sth.signature);
}

/** Verify the ML-DSA cosignature of the STH: missing, valid or invalid. */
export function pqSthState(pk: MlDsaPublicKey, sth: Sth): "ok" | "missing" | "invalid" {
  if (typeof sth.signatureMlDsa65 !== "string") return "missing";
  return verifyMlDsa(pk, sthMessage(sth), sth.signatureMlDsa65) ? "ok" : "invalid";
}

function pqNarInfoState(pk: MlDsaPublicKey, info: NarInfo): "ok" | "missing" | "invalid" {
  const own = info.sigs.filter((sig) => sig.slice(0, sig.indexOf(":")) === pk.name);
  if (own.length === 0) return "missing";
  return own.some((sig) => verifyNarInfoMlDsa(info, sig, pk)) ? "ok" : "invalid";
}

export function parseLeaf(data: string): PromotionLeaf | null {
  try {
    const o = JSON.parse(data) as PromotionLeaf;
    if (typeof o.storePath === "string" && typeof o.event === "string") return o;
    return null;
  } catch {
    return null;
  }
}

/**
 * A promotion leaf binds this build iff it is a promotion event for the same
 * store path, the same NAR hash, and the same fingerprint the narinfo would
 * produce. Checking the fingerprint (storePath + narHash + narSize + refs)
 * means a forged leaf cannot claim a build it does not match.
 */
export function leafBindsNarInfo(leaf: PromotionLeaf, info: NarInfo): boolean {
  return (
    leaf.event === "promotion" &&
    leaf.storePath === info.storePath &&
    leaf.narHash === info.narHash &&
    leaf.fingerprint === fingerprint(info)
  );
}

/**
 * Recompute the leaf hash from the raw entry bytes and verify it is included in
 * the tree whose root the STH signed. We deliberately verify against the SIGNED
 * `sth.rootHash`, never the proof's self-reported `rootHex`.
 */
export function verifyLeafInclusion(
  entryData: string,
  proof: InclusionProof,
  sth: Sth,
): { leafHashOk: boolean; inclusionOk: boolean } {
  const computed = leafHash(utf8.encode(entryData));
  const leafHashOk = bytesToHex(computed) === proof.leafHashHex;
  const inclusionOk =
    proof.size === sth.size &&
    verifyInclusion(computed, proof.index, sth.size, proof.proofHex.map(hexToBytes), hexToBytes(sth.rootHash));
  return { leafHashOk, inclusionOk };
}

export type PqState = "ok" | "missing" | "invalid";

export interface VerifyResult {
  storePath: string;
  narHash: string;
  signature: { ok: boolean; keyName: string; scope: "shared" | "scoped" | "upstream" };
  /**
   * Whether Vega has withdrawn this binding.
   *
   * A signature and a log proof say the binding was made and recorded. Neither
   * says it still stands. Without this, `verify` reported a clean pass on a path
   * Vega had revoked, which is the one answer a verifier must never give.
   *
   * `revoked: null` means the status could not be established (the list was
   * unreachable, unsigned, or its signature did not verify). That is reported,
   * never treated as "not revoked": a cache that withholds the list would
   * otherwise be indistinguishable from one with nothing to hide.
   */
  revocation: { revoked: boolean | null; reason?: string; at?: number; note?: string };
  transparency: {
    found: boolean;
    index: number | null;
    sthVerified: boolean;
    leafHashOk: boolean;
    inclusionOk: boolean;
    bindingOk: boolean;
    /** How the leaf was located: the cache's lookup by store-path hash, or the bounded scan. */
    via: "lookup" | "scan";
    scanned: number;
    note?: string;
  };
  /** Present when an ML-DSA key was supplied. `sth` is "not-applicable" outside the shared tier. */
  pq?: { keyName: string; narinfo: PqState; sth: PqState | "not-applicable"; required: boolean };
}

export interface VerifyOptions {
  fetcher: Fetcher;
  revocation: RevocationAuthority;
  /** The single, already-fetched narinfo snapshot to verify (used for the
   * signature, the log binding, and by the caller for the NAR bytes too, so
   * every check is against the same document). */
  info: NarInfo;
  /** The Ed25519 key the user trusts (from nix.conf or a flag, never the cache). */
  publicKey?: NixPublicKey;
  /** The ML-DSA-65 key the user trusts. Without `publicKey` it is the only key, and every check runs under it. */
  pqKey?: MlDsaPublicKey;
  /** Fail unless the ML-DSA signature on the narinfo and the tree head are present and valid. */
  requirePq?: boolean;
  /** The shared/global key name; a match means a globally-trusted binding. */
  sharedKeyName: string;
  /** Upper bound on how many log entries to scan when locating the leaf. */
  maxScan?: number;
}

async function getJson(fetcher: Fetcher, path: string): Promise<unknown> {
  const res = await fetcher(path);
  if (!res.ok) throw new Error(`GET ${path} -> ${res.status}`);
  return res.json();
}

/**
 * Run the signature + transparency-log checks. Throws only on a missing narinfo
 * (nothing to verify); every other failure is reported as a false flag in the
 * result so the caller can render a complete verdict.
 */

/**
 * How old a signed revocation list may be before it stops counting as an answer.
 *
 * The signature proves origin, not recency, so without a bound an attacker who
 * captured the endpoint before a revocation could replay it for ever. Generous
 * enough to absorb clock skew and a cache in front of the origin, short enough
 * that suppressing a revocation means continuously replaying rather than
 * keeping one artifact.
 */
const REVOCATION_MAX_AGE_MS = 6 * 60 * 60 * 1000;

/**
 * Who to ask about revocation, and with what authority.
 *
 * REQUIRED on {@link VerifyOptions}, and that is the whole point. This started
 * as two optional fields, so a new call site type-checked while silently
 * degrading to "status unknown", and three separate consumers shipped answering
 * about revoked builds as though nothing had been withdrawn. A required field
 * makes a new consumer fail to compile until it decides, and `sharedKey: null`
 * makes "we cannot ask" an explicit, greppable choice rather than an omission.
 *
 * Build it with `revocationAuthority()` rather than by hand: the list is global,
 * so the fetcher has to be rooted at the cache ORIGIN, and a tenant-scoped base
 * would 404 it and report every build as unknown.
 */
export interface RevocationAuthority {
  /** Rooted at the cache ORIGIN, never a tenant or view scope. */
  fetcher: Fetcher;
  /** The user's pinned shared key, or null when they have pinned none. */
  sharedKey: NixPublicKey | null;
  /**
   * The pinned shared ML-DSA key, which checks the list's cosignature. Optional
   * so a consumer that does not support ML-DSA stays on Ed25519. With no
   * `sharedKey`, this key alone authenticates the list.
   */
  pq?: { key: MlDsaPublicKey; required: boolean } | null;
}

/** A revocation as the control plane publishes it. */
interface RevocationEntry {
  hash: string;
  storePath: string;
  fingerprint?: string;
  reason: string;
  at: number;
}

/**
 * Ask whether this binding has been withdrawn.
 *
 * The list is signed over a domain-separated payload with the same key that
 * signs the tree head, so a cache cannot INVENT a revocation: that needs the
 * key. What it can do is refuse to answer, which is why an unreachable or
 * unverified list returns null rather than false.
 *
 * Replay and truncation are why `at` and `total` are inside the signature rather
 * than beside it. Without `at` an older honestly-signed list verifies for ever,
 * so the signature over the empty list would be a permanent "nothing is
 * revoked" answer to anyone who captured it; without `total` a list the server
 * capped still verifies while the entries that fell off read as clean. Both are
 * checked below, so suppressing a revocation now costs continuous replay inside
 * the freshness window rather than one pre-captured artifact.
 *
 * The residue is the client's own clock: a machine running behind extends that
 * window by its own error, which no server-side field can fix.
 *
 * Not fatal to call on a scoped or upstream path. The list covers shared
 * bindings, so those simply are not in it, and asking costs one request.
 */
async function checkRevoked(
  fetcher: Fetcher,
  publicKey: NixPublicKey | null,
  pq: RevocationAuthority["pq"],
  storePath: string,
): Promise<VerifyResult["revocation"]> {
  let body: { revocations?: unknown; signature?: unknown; signatureMlDsa65?: unknown; at?: unknown; total?: unknown };
  try {
    body = (await getJson(fetcher, "/api/revocations")) as typeof body;
  } catch {
    return { revoked: null, note: "revocation list unreachable" };
  }
  const list = body.revocations;
  if (!Array.isArray(list)) return { revoked: null, note: "revocation list malformed" };
  if (publicKey !== null && (typeof body.signature !== "string" || body.signature === "")) {
    return { revoked: null, note: "revocation list is unsigned" };
  }
  const at = typeof body.at === "number" ? body.at : NaN;
  const total = typeof body.total === "number" ? body.total : NaN;
  if (!Number.isFinite(at) || !Number.isFinite(total)) {
    return { revoked: null, note: "revocation list carries no freshness or total" };
  }
  // Re-serialize exactly what the control plane signed. JSON.parse preserves key
  // order and JSON.stringify re-emits it, so a list that round-trips unchanged
  // reproduces the signed bytes.
  const msg = new TextEncoder().encode(`vega-revocations:v2:${at}:${total}:${JSON.stringify(list)}`);
  if (publicKey !== null && !verifyBytes(publicKey, msg, body.signature as string)) {
    return { revoked: null, note: "revocation list signature did not verify" };
  }
  if (pq) {
    const cosig = typeof body.signatureMlDsa65 === "string" ? body.signatureMlDsa65 : "";
    if (cosig === "") {
      if (publicKey === null || pq.required) return { revoked: null, note: "revocation list has no ML-DSA cosignature" };
    } else if (!verifyMlDsa(pq.key, msg, cosig)) {
      return { revoked: null, note: "revocation list ML-DSA cosignature did not verify" };
    }
  }
  // A validly-signed answer can still be the wrong answer. Stale means it may
  // predate the revocation being looked for; truncated means the entry may be
  // one the cap dropped. Neither is "not revoked".
  const ageMs = Date.now() - at;
  if (ageMs > REVOCATION_MAX_AGE_MS) {
    return { revoked: null, note: `revocation list is stale (${Math.round(ageMs / 3600_000)}h old)` };
  }
  if (total !== list.length) {
    return { revoked: null, note: `revocation list is truncated (${list.length} of ${total})` };
  }
  const hit = (list as RevocationEntry[]).find(
    (e) => e && typeof e === "object" && e.storePath === storePath,
  );
  if (hit === undefined) return { revoked: false };
  return { revoked: true, ...(hit.reason ? { reason: hit.reason } : {}), ...(hit.at ? { at: hit.at } : {}) };
}

/**
 * Ask the cache which leaves mention this store path (GET /log/lookup/<hash>).
 *
 * The answer is a hint and is treated as untrusted: a candidate counts only if
 * its index lies inside the signed tree and its data binds this narinfo, and
 * the caller still recomputes the leaf hash and checks inclusion against the
 * signed root. A lying cache can therefore make a build fail, never pass, which
 * is no more than withholding /log/entry could already do.
 *
 * Returns the first binding candidate, null when the cache answered and none
 * binds, or undefined when the route is absent or its answer is malformed.
 */
async function lookupLeaf(
  fetcher: Fetcher,
  info: NarInfo,
  size: number,
): Promise<{ index: number; data: string } | null | undefined> {
  const hash = info.storePath.slice("/nix/store/".length, "/nix/store/".length + 32);
  let body: unknown;
  try {
    const res = await fetcher(`/log/lookup/${hash}`);
    if (!res.ok) return undefined;
    body = await res.json();
  } catch {
    return undefined;
  }
  const entries = (body as { entries?: unknown } | null)?.entries;
  if (!Array.isArray(entries)) return undefined;
  for (const e of entries) {
    if (e === null || typeof e !== "object") continue;
    const { index, data } = e as { index?: unknown; data?: unknown };
    if (!Number.isInteger(index) || (index as number) < 0 || (index as number) >= size) continue;
    if (typeof data !== "string") continue;
    const leaf = parseLeaf(data);
    if (leaf && leafBindsNarInfo(leaf, info)) return { index: index as number, data };
  }
  return null;
}

/**
 * Walk the log NEWEST-first for a cache without the lookup route. A promotion
 * leaf is appended at the end, so an oldest-first walk would never reach recent
 * promotions once the log outgrows the cap. The walk is bounded by an explicit
 * cap or MAX_SCAN_DEFAULT, never by the cache's self-reported size alone (a
 * hostile cache could claim a huge size).
 */
async function scanForLeaf(
  fetcher: Fetcher,
  info: NarInfo,
  size: number,
  maxScan: number | undefined,
  progress: { scanned: number },
): Promise<{ index: number; data: string } | null> {
  const cap = maxScan !== undefined && maxScan > 0 ? Math.floor(maxScan) : MAX_SCAN_DEFAULT;
  const limit = Math.min(cap, size);
  for (let n = 0; n < limit; n++) {
    const i = size - 1 - n;
    progress.scanned = n + 1;
    const entry = (await getJson(fetcher, `/log/entry/${i}`)) as { index: number; data: string };
    const leaf = parseLeaf(entry.data);
    if (leaf && leafBindsNarInfo(leaf, info)) return { index: i, data: entry.data };
  }
  return null;
}

export async function verifyBuild(opts: VerifyOptions): Promise<VerifyResult> {
  const { fetcher, info, publicKey, pqKey, sharedKeyName } = opts;
  if (publicKey === undefined && pqKey === undefined) throw new Error("verifyBuild needs a trusted key");
  const pqOnly = publicKey === undefined;
  const required = opts.requirePq === true || pqOnly;

  // 1. Signature: accept iff some Sig validates under the trusted key. The key
  // name classifies the binding: the global shared key, a scoped Vega key
  // (vega-<owner>/<tenant>/<view>-1), or an upstream mirror key (e.g.
  // cache.nixos.org-1) for a path Vega only proxies.
  const keyName = publicKey?.name ?? pqKey!.name;
  const pqNarinfo = pqKey === undefined ? undefined : pqNarInfoState(pqKey, info);
  const sigOk = publicKey !== undefined ? info.sigs.some((sig) => verifyNarInfo(info, sig, publicKey)) : pqNarinfo === "ok";
  const scope: "shared" | "scoped" | "upstream" =
    keyName === sharedKeyName || keyName === mlDsaKeyName(sharedKeyName)
      ? "shared"
      : keyName.startsWith("vega-")
        ? "scoped"
        : "upstream";

  const result: VerifyResult = {
    storePath: info.storePath,
    narHash: info.narHash,
    signature: { ok: sigOk, keyName, scope },
    transparency: {
      found: false,
      index: null,
      sthVerified: false,
      leafHashOk: false,
      inclusionOk: false,
      bindingOk: false,
      via: "scan",
      scanned: 0,
    },
    revocation: { revoked: null },
  };

  // Before anything about the log. A withdrawn binding is withdrawn whatever
  // tier it sits in, and the scoped/upstream return below would otherwise skip
  // the question entirely.
  const revKey = opts.revocation.sharedKey;
  const revPq = opts.revocation.pq ?? null;
  result.revocation =
    revKey === null && revPq === null
      ? { revoked: null, note: "no pinned shared key to authenticate the revocation list" }
      : await checkRevoked(opts.revocation.fetcher, revKey, revPq, info.storePath);

  // Only the shared tier is promoted into the global transparency log; scoped
  // Vega bindings and upstream mirrors are signature-only by design.
  if (scope !== "shared") {
    if (pqKey !== undefined) result.pq = { keyName: pqKey.name, narinfo: pqNarinfo!, sth: "not-applicable", required };
    result.transparency.note =
      scope === "upstream"
        ? `mirrored upstream (signed by ${keyName}); not a Vega trust statement`
        : "scoped binding: signature-only, not in the global transparency log";
    return result;
  }

  // 2. Signed tree head.
  const sth = (await getJson(fetcher, "/log/sth")) as Sth;
  const pqSth = pqKey === undefined ? undefined : pqSthState(pqKey, sth);
  if (pqKey !== undefined) result.pq = { keyName: pqKey.name, narinfo: pqNarinfo!, sth: pqSth!, required };
  result.transparency.sthVerified = publicKey !== undefined ? verifySth(publicKey, sth) : pqSth === "ok";

  // 3. Locate the promotion leaf for this exact build. The cache's lookup by
  // store-path hash comes first; a cache that predates it gets the bounded scan.
  const size = Number.isFinite(sth.size) && sth.size > 0 ? Math.floor(sth.size) : 0;
  const lookup = await lookupLeaf(fetcher, info, size);
  let found: { index: number; data: string } | null;
  if (lookup !== undefined) {
    result.transparency.via = "lookup";
    found = lookup;
  } else {
    found = await scanForLeaf(fetcher, info, size, opts.maxScan, result.transparency);
  }
  if (found === null) {
    const limit = result.transparency.scanned;
    result.transparency.note =
      result.transparency.via === "scan" && limit < sth.size
        ? `no matching promotion leaf in the most recent ${limit} of ${sth.size} entries`
        : `no promotion leaf for this build in the log (${sth.size} entries)`;
    return result;
  }
  const { index, data: entryData } = found;
  result.transparency.found = true;
  result.transparency.index = index;
  result.transparency.bindingOk = true; // leafBindsNarInfo already held to get here

  // 4. Inclusion proof against the signed root.
  const proof = (await getJson(fetcher, `/log/proof/inclusion/${index}`)) as InclusionProof;
  const { leafHashOk, inclusionOk } = verifyLeafInclusion(entryData, proof, sth);
  result.transparency.leafHashOk = leafHashOk;
  result.transparency.inclusionOk = inclusionOk;
  return result;
}

/**
 * The ML-DSA part of a verdict. A signature that is present under a trusted key
 * and wrong is a failure even when ML-DSA is optional; absence only fails when
 * it is required. True when no ML-DSA key was supplied.
 */
export function pqAcceptable(r: VerifyResult): boolean {
  if (r.pq === undefined) return true;
  if (r.pq.narinfo === "invalid" || r.pq.sth === "invalid") return false;
  return !r.pq.required || (r.pq.narinfo === "ok" && (r.pq.sth === "ok" || r.pq.sth === "not-applicable"));
}

/** Every check that must hold for a fully-verified shared build. */
export function fullyVerified(r: VerifyResult): boolean {
  return (
    pqAcceptable(r) &&
    r.signature.ok &&
    r.signature.scope === "shared" &&
    // Strictly false, never merely "not true": a binding whose revocation
    // status could not be established has not been fully verified, and saying
    // otherwise is how a cache that withholds the list gets treated as clean.
    r.revocation.revoked === false &&
    r.transparency.found &&
    r.transparency.sthVerified &&
    r.transparency.leafHashOk &&
    r.transparency.inclusionOk &&
    r.transparency.bindingOk
  );
}
