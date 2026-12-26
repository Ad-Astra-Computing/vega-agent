import { describe, it, expect } from "vitest";
import { generateKeyPair, derivePublicKey, signNarInfo, signBytes } from "../src/nix/signing.js";
import { formatNarInfo } from "../src/nix/narinfo.js";
import { fingerprint } from "../src/nix/fingerprint.js";
import { leafHash, merkleRoot, inclusionProof } from "../src/transparency/merkle.js";
import type { NarInfo } from "../src/nix/types.js";
import { masterMlDsaKey, parseMlDsaPublicKey, formatMlDsaPublicKey, signNarInfoMlDsa, signMlDsa } from "../src/nix/mldsa.js";
import {
  verifyBuild,
  fullyVerified,
  pqAcceptable,
  sthMessage,
  type Fetcher,
  type Sth,
  type InclusionProof,
} from "./verify-core.js";

const utf8 = new TextEncoder();
function hex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

// A fake build: a signed narinfo, a transparency log containing its promotion
// leaf among decoys, a signed tree head, and an inclusion proof. Everything is
// produced with the real primitives so the test exercises the genuine crypto.
function scenario(
  opts: {
    keyName?: string;
    tamper?: (f: Fixture) => void;
    revocations?: (f: Fixture) => unknown[];
    revCosign?: "good" | "bad";
    /** Serve /log/lookup/<hash>. Absent models a cache that predates the route. */
    lookup?: (f: Fixture) => unknown;
    /** Records every path the verifier requests. */
    requested?: string[];
  } = {},
) {
  const master = generateKeyPair(opts.keyName ?? "vega-cache-1").secret;
  const pub = derivePublicKey(master);

  const hashId = "abc123def456abc123def456abc123de";
  const info: NarInfo = {
    storePath: `/nix/store/${hashId}-hello-2.12.1`,
    url: "nar/00deadbeef.nar.zst",
    compression: "zstd",
    fileHash: "sha256:1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    fileSize: 4242,
    narHash: "sha256:0bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    narSize: 9001,
    references: [`${hashId}-hello-2.12.1`, "zzzlibc-2.39"],
    sigs: [],
  };
  const fp = fingerprint(info);
  info.sigs = [signNarInfo(info, master)];

  // Log: two decoys, then the real promotion leaf, then another decoy.
  const promotion = JSON.stringify({
    v: 1,
    event: "promotion",
    storePath: info.storePath,
    fingerprint: fp,
    narHash: info.narHash,
    agreedSince: 1000,
    at: 2000,
  });
  const leavesData = [
    JSON.stringify({ v: 1, event: "promotion", storePath: "/nix/store/other-a", fingerprint: "x", narHash: "y", at: 1 }),
    JSON.stringify({ v: 1, event: "revocation", storePath: "/nix/store/other-b", reason: "test", at: 2 }),
    promotion,
    JSON.stringify({ v: 1, event: "promotion", storePath: "/nix/store/other-c", fingerprint: "z", narHash: "w", at: 3 }),
  ];
  const promotionIndex = 2;

  const leafBytes = leavesData.map((d) => utf8.encode(d));
  const root = merkleRoot(leafBytes);
  const sth: Sth = { size: leavesData.length, rootHash: hex(root), timestamp: 5555 };
  sth.signature = signBytes(master, sthMessage(sth));

  const proof: InclusionProof = {
    index: promotionIndex,
    size: leavesData.length,
    leafHashHex: hex(leafHash(leafBytes[promotionIndex]!)),
    rootHex: hex(root),
    proofHex: inclusionProof(leafBytes, promotionIndex).map(hex),
  };

  const f: Fixture = { master, pub, info, hashId, leavesData, sth, proof, promotionIndex };
  opts.tamper?.(f);

  const narinfoText = formatNarInfo(f.info);
  const fetcher: Fetcher = async (path) => {
    opts.requested?.push(path);
    // A healthy cache answers the revocation list, signed the way the control
    // plane signs it. `revocations` lets a case publish a real revocation.
    const revList = opts.revocations ? opts.revocations(f) : [];
    const map: Record<string, unknown> = {
      [`/${f.hashId}.narinfo`]: narinfoText,
      "/log/sth": f.sth,
      [`/log/proof/inclusion/${f.proof.index}`]: f.proof,
      "/api/revocations": (() => {
        const at = Date.now();
        const msg = new TextEncoder().encode(
          `vega-revocations:v2:${at}:${revList.length}:${JSON.stringify(revList)}`,
        );
        const cosigned = opts.revCosign === undefined ? {} : {
          signatureMlDsa65: signMlDsa(
            masterMlDsaKey(master),
            opts.revCosign === "good" ? msg : new TextEncoder().encode(`${at}`),
          ),
        };
        return {
          v: 2,
          revocations: revList,
          total: revList.length,
          at,
          signature: signBytes(master, msg),
          ...cosigned,
        };
      })(),
    };
    f.leavesData.forEach((data, i) => {
      map[`/log/entry/${i}`] = { index: i, data };
    });
    if (opts.lookup) map[`/log/lookup/${f.hashId}`] = opts.lookup(f);
    const v = map[path];
    if (v === undefined) return { ok: false, status: 404, text: async () => "", json: async () => ({}) };
    return {
      ok: true,
      status: 200,
      text: async () => (typeof v === "string" ? v : JSON.stringify(v)),
      json: async () => v,
    };
  };
  return { fetcher, pub, master, sharedPub: pub, info: f, narinfoText };
}

interface Fixture {
  master: ReturnType<typeof generateKeyPair>["secret"];
  pub: ReturnType<typeof derivePublicKey>;
  info: NarInfo;
  hashId: string;
  leavesData: string[];
  sth: Sth;
  proof: InclusionProof;
  promotionIndex: number;
}

describe("verifyBuild", () => {
  it("fully verifies a genuine shared build (signature + STH + inclusion + binding)", async () => {
    const { fetcher, pub, sharedPub, info } = scenario();
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, sharedKeyName: "vega-cache-1" });
    expect(r.signature.ok).toBe(true);
    expect(r.signature.scope).toBe("shared");
    expect(r.transparency.sthVerified).toBe(true);
    expect(r.transparency.found).toBe(true);
    expect(r.transparency.index).toBe(2);
    expect(r.transparency.leafHashOk).toBe(true);
    expect(r.transparency.inclusionOk).toBe(true);
    expect(r.transparency.bindingOk).toBe(true);
    expect(fullyVerified(r)).toBe(true);
  });

  it("will not fully verify a binding Vega has revoked", async () => {
    // Signature and log proof both still hold: they say the binding was made and
    // recorded, not that it still stands. Reporting a clean pass here is the one
    // answer a verifier must never give.
    const { fetcher, pub, sharedPub, info } = scenario({
      revocations: (f) => [
        { hash: f.hashId, storePath: f.info.storePath, reason: "source withdrawn", at: 1_700_000_000_000 },
      ],
    });
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, sharedKeyName: "vega-cache-1" });
    expect(r.signature.ok).toBe(true);
    expect(r.transparency.found).toBe(true); // everything else is still good
    expect(r.revocation.revoked).toBe(true);
    expect(r.revocation.reason).toBe("source withdrawn");
    expect(fullyVerified(r)).toBe(false);
  });

  it("reports unknown, not clean, when the revocation list cannot be trusted", async () => {
    // A cache that withholds or forges the list must not be indistinguishable
    // from one with nothing to hide.
    const { fetcher, pub, sharedPub, info } = scenario();
    const noList: Fetcher = async (path) =>
      path === "/api/revocations"
        ? { ok: false, status: 503, text: async () => "", json: async () => ({}) }
        : fetcher(path);
    const r = await verifyBuild({ fetcher: noList, revocation: { fetcher: noList, sharedKey: sharedPub }, info: info.info, publicKey: pub, sharedKeyName: "vega-cache-1" });
    expect(r.revocation.revoked).toBeNull();
    expect(fullyVerified(r)).toBe(false);

    // A list whose signature does not verify is equally unusable.
    const forged: Fetcher = async (path) =>
      path === "/api/revocations"
        ? {
            ok: true,
            status: 200,
            text: async () => "",
            json: async () => ({
              v: 2,
              revocations: [],
              total: 0,
              at: Date.now(),
              signature: "vega-cache-1:AAAA",
            }),
          }
        : fetcher(path);
    const r2 = await verifyBuild({ fetcher: forged, revocation: { fetcher: forged, sharedKey: sharedPub }, info: info.info, publicKey: pub, sharedKeyName: "vega-cache-1" });
    expect(r2.revocation.revoked).toBeNull();
    expect(r2.revocation.note).toMatch(/signature/);
    expect(fullyVerified(r2)).toBe(false);
  });

  it("treats a stale or truncated list as unknown, not as clean", async () => {
    // A valid signature proves origin, not recency or completeness. A capture
    // taken before a revocation still verifies for ever, and a list the server
    // capped still verifies while missing the entries that fell off. Either can
    // be the wrong answer, which is worse than no answer.
    const { fetcher, pub, sharedPub, master, info } = scenario();
    const stale: Fetcher = async (path) =>
      path === "/api/revocations"
        ? {
            ok: true,
            status: 200,
            text: async () => "",
            json: async () => {
              const at = Date.now() - 48 * 60 * 60 * 1000; // two days old
              return {
                v: 2,
                revocations: [],
                total: 0,
                at,
                signature: signBytes(
                  master,
                  new TextEncoder().encode(`vega-revocations:v2:${at}:0:[]`),
                ),
              };
            },
          }
        : fetcher(path);
    const r = await verifyBuild({ fetcher: stale, revocation: { fetcher: stale, sharedKey: sharedPub }, info: info.info, publicKey: pub, sharedKeyName: "vega-cache-1" });
    expect(r.revocation.revoked).toBeNull();
    expect(r.revocation.note).toMatch(/stale/);

    const truncated: Fetcher = async (path) =>
      path === "/api/revocations"
        ? {
            ok: true,
            status: 200,
            text: async () => "",
            json: async () => {
              const at = Date.now();
              return {
                v: 2,
                revocations: [],
                total: 7, // the server holds seven; it served none of them
                at,
                signature: signBytes(
                  master,
                  new TextEncoder().encode(`vega-revocations:v2:${at}:7:[]`),
                ),
              };
            },
          }
        : fetcher(path);
    const r2 = await verifyBuild({ fetcher: truncated, revocation: { fetcher: truncated, sharedKey: sharedPub }, info: info.info, publicKey: pub, sharedKeyName: "vega-cache-1" });
    expect(r2.revocation.revoked).toBeNull();
    expect(r2.revocation.note).toMatch(/truncated/);
  });

  it("asks the ORIGIN for the list, not the scope being verified", async () => {
    // The production motivation for a separate authority fetcher: verifying a
    // tenant path roots the main fetcher at /tenant/<owner>/<repo>, where the
    // global list does not exist. Every earlier fixture served the list on the
    // main fetcher, so this could regress and the whole suite would pass.
    const { fetcher, pub, sharedPub, info } = scenario();
    const scoped: Fetcher = async (path) =>
      path === "/api/revocations"
        ? { ok: false, status: 404, text: async () => "", json: async () => ({}) }
        : fetcher(path);
    // Asking through the scope: the list 404s and the status is unknown.
    const bad = await verifyBuild({
      fetcher: scoped,
      revocation: { fetcher: scoped, sharedKey: sharedPub },
      info: info.info,
      publicKey: pub,
      sharedKeyName: "vega-cache-1",
    });
    expect(bad.revocation.revoked).toBeNull();
    // Asking the origin, while the build itself is still fetched through the
    // scope: answered.
    const good = await verifyBuild({
      fetcher: scoped,
      revocation: { fetcher, sharedKey: sharedPub },
      info: info.info,
      publicKey: pub,
      sharedKeyName: "vega-cache-1",
    });
    expect(good.revocation.revoked).toBe(false);
  });

  it("rejects when verified against the wrong trusted key", async () => {
    const { fetcher, sharedPub, info } = scenario();
    const wrong = generateKeyPair("vega-cache-1").public; // same name, different key
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: wrong, sharedKeyName: "vega-cache-1" });
    expect(r.signature.ok).toBe(false);
    expect(r.transparency.sthVerified).toBe(false);
    expect(fullyVerified(r)).toBe(false);
  });

  it("flags a tampered STH signature", async () => {
    const { fetcher, pub, sharedPub, info } = scenario({
      tamper: (f) => {
        f.sth.timestamp = 9999; // signature no longer matches the message
      },
    });
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, sharedKeyName: "vega-cache-1" });
    expect(r.signature.ok).toBe(true);
    expect(r.transparency.sthVerified).toBe(false);
    expect(fullyVerified(r)).toBe(false);
  });

  it("does not find a leaf whose bound narHash differs from the narinfo", async () => {
    const { fetcher, pub, sharedPub, info } = scenario({
      tamper: (f) => {
        // Repoint the promotion leaf at a different narHash; binding must fail.
        const leaf = JSON.parse(f.leavesData[f.promotionIndex]!);
        leaf.narHash = "sha256:tampered";
        f.leavesData[f.promotionIndex] = JSON.stringify(leaf);
      },
    });
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, sharedKeyName: "vega-cache-1" });
    // The leaf no longer binds, so it is not accepted and inclusion is not claimed.
    expect(r.transparency.found).toBe(false);
    expect(r.transparency.inclusionOk).toBe(false);
    expect(fullyVerified(r)).toBe(false);
  });

  it("rejects a forged inclusion proof against the signed root", async () => {
    const { fetcher, pub, sharedPub, info } = scenario({
      tamper: (f) => {
        f.proof.proofHex = f.proof.proofHex.map((h) => h.replace(/./, (c) => (c === "0" ? "1" : "0")));
      },
    });
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, sharedKeyName: "vega-cache-1" });
    expect(r.transparency.found).toBe(true);
    expect(r.transparency.inclusionOk).toBe(false);
    expect(fullyVerified(r)).toBe(false);
  });

  it("treats a scoped (non-shared) binding as signature-only", async () => {
    const { fetcher, pub, sharedPub, info } = scenario({ keyName: "vega-owner-42-1" });
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, sharedKeyName: "vega-cache-1" });
    expect(r.signature.ok).toBe(true);
    expect(r.signature.scope).toBe("scoped");
    expect(r.transparency.found).toBe(false);
    expect(r.transparency.note).toMatch(/scoped/);
    expect(fullyVerified(r)).toBe(false);
  });

  it("classifies a non-Vega key as an upstream mirror, not a Vega binding", async () => {
    const { fetcher, pub, sharedPub, info } = scenario({ keyName: "cache.nixos.org-1" });
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, sharedKeyName: "vega-cache-1" });
    expect(r.signature.ok).toBe(true);
    expect(r.signature.scope).toBe("upstream");
    expect(r.transparency.note).toMatch(/mirrored upstream/);
    expect(fullyVerified(r)).toBe(false);
  });

  it("bounds the scan and reports when the leaf is beyond maxScan", async () => {
    const { fetcher, pub, sharedPub, info } = scenario();
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, sharedKeyName: "vega-cache-1", maxScan: 1 });
    expect(r.transparency.found).toBe(false);
    expect(r.transparency.scanned).toBe(1);
    expect(r.transparency.note).toMatch(/most recent 1 of/);
  });

  it("finds a recently promoted leaf even when the log is larger than maxScan (newest-first)", async () => {
    // The promotion leaf is at index 2 of 4; scanning newest-first with a cap of
    // 2 reaches indexes 3 then 2, so it is found. An oldest-first scan with the
    // same cap would stop at indexes 0,1 and wrongly report the build absent.
    const { fetcher, pub, sharedPub, info } = scenario();
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, sharedKeyName: "vega-cache-1", maxScan: 2 });
    expect(r.transparency.found).toBe(true);
    expect(r.transparency.index).toBe(2);
    expect(r.transparency.scanned).toBe(2);
  });
});

/** What a current cache answers: every leaf for the path, newest first. */
function honestLookup(f: Fixture): unknown {
  const entries = f.leavesData
    .map((data, index) => ({ index, data }))
    .filter((e) => e.data.includes(`/nix/store/${f.hashId}-`))
    .reverse();
  return { hash: f.hashId, entries };
}

describe("verifyBuild locating the leaf by lookup", () => {
  const run = (s: ReturnType<typeof scenario>, maxScan?: number) =>
    verifyBuild({
      fetcher: s.fetcher,
      revocation: { fetcher: s.fetcher, sharedKey: s.sharedPub },
      info: s.info.info,
      publicKey: s.pub,
      sharedKeyName: "vega-cache-1",
      ...(maxScan === undefined ? {} : { maxScan }),
    });

  it("finds a leaf older than the scan window without walking the log", async () => {
    // The production log holds far more entries than any scan can reach, so a
    // promotion from before the newest window has to be found by lookup.
    const requested: string[] = [];
    const s = scenario({ lookup: honestLookup, requested });
    const r = await run(s, 1);
    expect(r.transparency.found).toBe(true);
    expect(r.transparency.index).toBe(2);
    expect(r.transparency.via).toBe("lookup");
    expect(r.transparency.scanned).toBe(0);
    expect(fullyVerified(r)).toBe(true);
    expect(requested.filter((p) => p.startsWith("/log/entry/"))).toEqual([]);
  });

  it("does not pass a leaf the lookup forged, even when it binds the narinfo", async () => {
    // The lookup is untrusted. A cache that answers with a fabricated leaf for
    // the right index must fail on the inclusion proof against the signed root.
    const s = scenario({
      lookup: (f) => {
        const forged = JSON.parse(f.leavesData[f.promotionIndex]!);
        forged.agreedSince = 1;
        return { hash: f.hashId, entries: [{ index: f.promotionIndex, data: JSON.stringify(forged) }] };
      },
    });
    const r = await run(s);
    expect(r.transparency.found).toBe(true);
    expect(r.transparency.leafHashOk).toBe(false);
    expect(fullyVerified(r)).toBe(false);
  });

  it("skips candidates that do not bind and takes the first that does", async () => {
    const s = scenario({
      lookup: (f) => ({
        hash: f.hashId,
        entries: [
          { index: 3, data: f.leavesData[3] },
          { index: 1.5, data: f.leavesData[f.promotionIndex] },
          { index: -1, data: f.leavesData[f.promotionIndex] },
          { index: 99, data: f.leavesData[f.promotionIndex] },
          { index: f.promotionIndex, data: f.leavesData[f.promotionIndex] },
        ],
      }),
    });
    const r = await run(s);
    expect(r.transparency.index).toBe(2);
    expect(r.transparency.via).toBe("lookup");
    expect(fullyVerified(r)).toBe(true);
  });

  it("reports absence from an empty lookup without falling back to a scan", async () => {
    // A scan would cost one request per entry and the same cache serves both,
    // so it adds time without adding assurance.
    const requested: string[] = [];
    const s = scenario({ lookup: (f) => ({ hash: f.hashId, entries: [] }), requested });
    const r = await run(s);
    expect(r.transparency.found).toBe(false);
    expect(r.transparency.via).toBe("lookup");
    expect(r.transparency.note).toMatch(/no promotion leaf for this build in the log/);
    expect(requested.filter((p) => p.startsWith("/log/entry/"))).toEqual([]);
  });

  it("falls back to the bounded scan on a cache without the lookup route", async () => {
    const s = scenario();
    const r = await run(s);
    expect(r.transparency.found).toBe(true);
    expect(r.transparency.via).toBe("scan");
    expect(r.transparency.scanned).toBe(2);
  });

  it("falls back to the scan when the lookup answer is malformed", async () => {
    const s = scenario({ lookup: () => ({ entries: "nope" }) });
    const r = await run(s);
    expect(r.transparency.found).toBe(true);
    expect(r.transparency.via).toBe("scan");
  });
});

describe("verifyBuild with an ML-DSA key", () => {
  const SHARED = "vega-cache-1";
  const withPq = (opts: { narinfo?: boolean; sth?: boolean; tamper?: (f: Fixture) => void } = {}) => {
    const s = scenario({
      tamper: (f) => {
        const key = masterMlDsaKey(f.master);
        if (opts.narinfo !== false) f.info.sigs.push(signNarInfoMlDsa(f.info, key));
        if (opts.sth !== false) f.sth.signatureMlDsa65 = signMlDsa(key, sthMessage(f.sth));
        opts.tamper?.(f);
      },
    });
    const pq = parseMlDsaPublicKey(formatMlDsaPublicKey(masterMlDsaKey(s.info.master)));
    return { ...s, pq };
  };

  it("verifies the narinfo signature and the tree head cosignature beside Ed25519", async () => {
    const { fetcher, sharedPub, pub, info, pq } = withPq();
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, pqKey: pq, requirePq: true, sharedKeyName: SHARED });
    expect(r.pq).toEqual({ keyName: pq.name, narinfo: "ok", sth: "ok", required: true });
    expect(fullyVerified(r)).toBe(true);
  });

  it("verifies with the ML-DSA key alone, so an Ed25519 break does not matter", async () => {
    const { fetcher, sharedPub, info, pq } = withPq();
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, pqKey: pq, sharedKeyName: SHARED });
    expect(r.signature).toEqual({ ok: true, keyName: pq.name, scope: "shared" });
    expect(r.transparency.sthVerified).toBe(true);
    expect(r.pq?.required).toBe(true);
    expect(fullyVerified(r)).toBe(true);
  });

  it("does not accept an Ed25519 signature in place of the ML-DSA one when only ML-DSA is trusted", async () => {
    const { fetcher, sharedPub, info, pq } = withPq({ narinfo: false });
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, pqKey: pq, sharedKeyName: SHARED });
    expect(r.signature.ok).toBe(false);
    expect(r.pq?.narinfo).toBe("missing");
    expect(fullyVerified(r)).toBe(false);
  });

  it("fails --require-pq when the narinfo carries no ML-DSA signature", async () => {
    const { fetcher, sharedPub, pub, info, pq } = withPq({ narinfo: false });
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, pqKey: pq, requirePq: true, sharedKeyName: SHARED });
    expect(r.pq?.narinfo).toBe("missing");
    expect(fullyVerified(r)).toBe(false);
  });

  it("fails --require-pq when a stripped tree head lacks its cosignature", async () => {
    const { fetcher, sharedPub, pub, info, pq } = withPq({ sth: false });
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, pqKey: pq, requirePq: true, sharedKeyName: SHARED });
    expect(r.pq?.sth).toBe("missing");
    expect(fullyVerified(r)).toBe(false);
  });

  it("reports a missing ML-DSA signature without failing when it is not required", async () => {
    const { fetcher, sharedPub, pub, info, pq } = withPq({ narinfo: false, sth: false });
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, pqKey: pq, sharedKeyName: SHARED });
    expect(r.pq).toEqual({ keyName: pq.name, narinfo: "missing", sth: "missing", required: false });
    expect(fullyVerified(r)).toBe(true);
  });

  it("fails an ML-DSA signature that is present but wrong even when not required", async () => {
    const other = parseMlDsaPublicKey(formatMlDsaPublicKey({ ...masterMlDsaKey(generateKeyPair("vega-cache-1").secret) }));
    const { fetcher, sharedPub, pub, info } = withPq();
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, pqKey: other, sharedKeyName: SHARED });
    expect(r.pq?.narinfo).toBe("invalid");
    expect(r.pq?.sth).toBe("invalid");
    expect(fullyVerified(r)).toBe(false);
  });

  it("fails when the tree head cosignature does not match its message", async () => {
    const { fetcher, sharedPub, pub, info, pq } = withPq({
      tamper: (f) => {
        f.sth.signatureMlDsa65 = signMlDsa(masterMlDsaKey(f.master), sthMessage({ ...f.sth, size: f.sth.size + 1 }));
      },
    });
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, pqKey: pq, sharedKeyName: SHARED });
    expect(r.pq?.sth).toBe("invalid");
    expect(fullyVerified(r)).toBe(false);
  });

  it("leaves the result without a pq section when no ML-DSA key is given", async () => {
    const { fetcher, sharedPub, pub, info } = withPq();
    const r = await verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, publicKey: pub, sharedKeyName: SHARED });
    expect(r.pq).toBeUndefined();
    expect(fullyVerified(r)).toBe(true);
  });

  it("requires some key", async () => {
    const { fetcher, sharedPub, info } = withPq();
    await expect(verifyBuild({ fetcher, revocation: { fetcher, sharedKey: sharedPub }, info: info.info, sharedKeyName: SHARED })).rejects.toThrow(/key/);
  });
});

describe("pqAcceptable for a scoped tier", () => {
  it("lets a scoped build pass the ML-DSA check without a tree head, and fails a bad signature", async () => {
    const scoped = (bad: boolean) => {
      const s = scenario({
        keyName: "vega-owner-42-1",
        tamper: (f) => {
          const key = masterMlDsaKey(bad ? generateKeyPair("vega-owner-42-1").secret : f.master);
          f.info.sigs.push(signNarInfoMlDsa(f.info, key));
        },
      });
      const pq = parseMlDsaPublicKey(formatMlDsaPublicKey(masterMlDsaKey(s.info.master)));
      return verifyBuild({ fetcher: s.fetcher, revocation: { fetcher: s.fetcher, sharedKey: s.sharedPub }, info: s.info.info, publicKey: s.pub, pqKey: pq, requirePq: true, sharedKeyName: "vega-cache-1" });
    };
    const good = await scoped(false);
    expect(good.pq).toMatchObject({ narinfo: "ok", sth: "not-applicable", required: true });
    expect(pqAcceptable(good)).toBe(true);
    expect(pqAcceptable(await scoped(true))).toBe(false);
  });
});

describe("revocation list authenticated by the ML-DSA cosignature", () => {
  const authority = (s: ReturnType<typeof scenario>, o: { ed: boolean; required?: boolean }) => ({
    fetcher: s.fetcher,
    sharedKey: o.ed ? s.sharedPub : null,
    pq: {
      key: parseMlDsaPublicKey(formatMlDsaPublicKey(masterMlDsaKey(s.master))),
      required: o.required ?? false,
    },
  });
  const run = (s: ReturnType<typeof scenario>, revocation: ReturnType<typeof authority>, pqOnly = false) =>
    verifyBuild({
      fetcher: s.fetcher,
      revocation,
      info: s.info.info,
      ...(pqOnly ? {} : { publicKey: s.pub }),
      pqKey: revocation.pq.key,
      sharedKeyName: "vega-cache-1",
    });
  const withSig = (s: ReturnType<typeof scenario>) => {
    const k = masterMlDsaKey(s.master);
    s.info.info.sigs.push(signNarInfoMlDsa(s.info.info, k));
    return s;
  };
  const revoke = (f: Fixture) => [
    { hash: f.hashId, storePath: f.info.storePath, reason: "withdrawn", at: 9 },
  ];

  it("accepts a list whose cosignature verifies, beside the Ed25519 signature", async () => {
    const s = scenario({ revCosign: "good" });
    const r = await run(s, authority(s, { ed: true, required: true }));
    expect(r.revocation).toEqual({ revoked: false });
  });

  it("authenticates the list by the cosignature alone when no Ed25519 key is pinned", async () => {
    const s = withSig(scenario({ revCosign: "good", revocations: revoke }));
    const r = await run(s, authority(s, { ed: false }), true);
    expect(r.revocation).toMatchObject({ revoked: true, reason: "withdrawn" });
  });

  it("returns unknown when the only authenticator is absent", async () => {
    const s = withSig(scenario());
    const r = await run(s, authority(s, { ed: false }), true);
    expect(r.revocation).toEqual({ revoked: null, note: "revocation list has no ML-DSA cosignature" });
  });

  it("returns unknown when the cosignature is required and missing", async () => {
    const s = scenario();
    const r = await run(s, authority(s, { ed: true, required: true }));
    expect(r.revocation).toEqual({ revoked: null, note: "revocation list has no ML-DSA cosignature" });
  });

  it("lets Ed25519 alone authenticate when the cosignature is optional and missing", async () => {
    const s = scenario();
    const r = await run(s, authority(s, { ed: true }));
    expect(r.revocation).toEqual({ revoked: false });
  });

  it("returns unknown for a cosignature that does not match the list, even when Ed25519 verifies", async () => {
    const s = scenario({ revCosign: "bad" });
    const r = await run(s, authority(s, { ed: true }));
    expect(r.revocation).toEqual({ revoked: null, note: "revocation list ML-DSA cosignature did not verify" });
  });
});
