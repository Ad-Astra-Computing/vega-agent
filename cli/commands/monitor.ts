import type { Command } from "commander";
import pc from "picocolors";
import {
  ControlPlaneClient,
  HttpError,
  MULTIPART_THRESHOLD_BYTES,
  type UploadSessionSummary,
} from "../../src/agent/client.js";
import { requireCredential } from "../context.js";
import { parseStorePathHash } from "../verify-core.js";
import { parseReproStatus } from "../mcp/tools.js";
import { sanitizeForTerminal } from "./diagnose.js";
import { STAR, RESET, canAnimate, fg, fmtSize, info, warn, fail, star, jsonEvent } from "../ui.js";

/** Seconds between polls of the session listing. A part is at least 16 MiB, so
 * on most links one lands every few seconds: two keeps a bar moving part by part
 * without asking more often than anything can change, and one listing is a
 * single indexed read of the caller's own rows. */
export const DEFAULT_INTERVAL_SECONDS = 2;

/** How often output verdicts are re-read. A verdict moves when a reproduction
 * finishes, which takes minutes, and each read costs the control plane a
 * storage lookup, so these refresh on a slower clock than the sessions do. */
export const STATUS_REFRESH_MS = 10_000;

/** How long an ended session stays on the live view, so an upload is seen to
 * land or fail before it leaves rather than simply vanishing. */
export const RECENT_MS = 10 * 60 * 1000;

/** An open session with no part recorded for this long is drawn as idle. Long
 * enough for one part on a slow link, short enough to flag an agent that died. */
export const IDLE_MS = 2 * 60 * 1000;

/** Redraw period of the live view, independent of polling: the animation runs
 * between answers so the screen never looks frozen while a poll is in flight. */
const FRAME_MS = 80;

export const SESSION_STATES = ["open", "completing", "sweeping", "completed", "failed", "aborted"] as const;

const SESSION_ID = /^[0-9a-f]{32}$/;
// The control plane's own key shape (NAR_KEY in edge/src/http/write.ts), so the
// only thing a listing can put on the terminal is a key the server would accept.
const NAR_KEY = /^nar\/[A-Za-z0-9][A-Za-z0-9._-]{0,255}$/;
const STORE_NAME = /^[A-Za-z0-9+._?=-]{1,80}$/;

const count = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

/** Defensively parse the listing: a malformed row is dropped rather than drawn
 * half-formed, and a body without the server's clock is no listing at all. */
export function parseListing(body: unknown): { now: number; sessions: UploadSessionSummary[] } | null {
  if (typeof body !== "object" || body === null) return null;
  const o = body as Record<string, unknown>;
  if (!count(o.now) || !Array.isArray(o.sessions)) return null;
  const sessions: UploadSessionSummary[] = [];
  for (const raw of o.sessions) {
    if (typeof raw !== "object" || raw === null) continue;
    const r = raw as Record<string, unknown>;
    if (typeof r.sessionId !== "string" || !SESSION_ID.test(r.sessionId)) continue;
    if (typeof r.narKey !== "string" || !NAR_KEY.test(r.narKey)) continue;
    if (typeof r.status !== "string" || !(SESSION_STATES as readonly string[]).includes(r.status)) continue;
    if (!count(r.fileSize) || !count(r.partCount) || r.partCount < 1) continue;
    if (!count(r.createdAt) || !count(r.updatedAt) || !count(r.expiresAt)) continue;
    if (r.confirmed !== null && !(count(r.confirmed) && r.confirmed <= r.partCount)) continue;
    sessions.push({
      sessionId: r.sessionId,
      narKey: r.narKey,
      status: r.status as UploadSessionSummary["status"],
      fileSize: r.fileSize,
      partCount: r.partCount,
      confirmed: r.confirmed,
      createdAt: r.createdAt,
      updatedAt: r.updatedAt,
      expiresAt: r.expiresAt,
    });
  }
  return { now: o.now, sessions };
}

/** An output to follow: its hash, and the name to show for it. */
export interface Target {
  hash: string;
  name: string;
}

/** A store path, basename or bare hash. The name is the store path's own when
 * one was given, else the hash's first twelve characters. */
export function parseTarget(arg: string): Target | null {
  const hash = parseStorePathHash(arg);
  if (hash === null) return null;
  const base = arg.replace(/\.narinfo$/, "").split("/").pop() ?? "";
  const name = base.length > 33 && base[32] === "-" ? base.slice(33) : "";
  return { hash, name: STORE_NAME.test(name) ? name : hash.slice(0, 12) };
}

export type OutputStatus = ReturnType<typeof parseReproStatus>;

/** What one poll saw. When a poll fails, the last good state is carried and
 * `error` says why it is not fresh, so a renderer can say so without blanking. */
export interface Snapshot {
  /** Local clock when the poll finished. */
  at: number;
  /** The control plane's clock as of the listing; every age is measured on it. */
  serverNow: number;
  sessions: UploadSessionSummary[];
  /** Keyed by hash; a hash never answered yet is absent. */
  outputs: Map<string, OutputStatus>;
  error: string | null;
}

/** The two reads the monitor makes, as `ControlPlaneClient` provides them. */
export type MonitorSource = Pick<ControlPlaneClient, "uploadSessions" | "outputStatus">;

/** A refusal no amount of polling changes, ending the watch. */
export class MonitorRefused extends Error {
  constructor(
    message: string,
    readonly next: string[] = [],
  ) {
    super(message);
  }
}

/**
 * One poll: the listing every time, verdicts when `refreshOutputs` asks. This
 * is the only place the monitor reads the control plane, and every renderer is
 * fed from it, so the views can differ in presentation and never in what they
 * believe. A transient failure keeps the previous state; a refusal ends it.
 */
export async function poll(
  source: MonitorSource,
  targets: readonly Target[],
  prev: Snapshot | null,
  refreshOutputs: boolean,
  now: () => number = Date.now,
): Promise<Snapshot> {
  let sessions = prev?.sessions ?? [];
  let serverNow: number | null = null;
  let error: string | null = null;
  try {
    const listing = parseListing(await source.uploadSessions());
    if (listing === null) error = "the control plane returned a malformed session listing";
    else ({ now: serverNow, sessions } = listing);
  } catch (e) {
    if (e instanceof HttpError && e.status === 401) {
      throw new MonitorRefused("the control plane rejected this credential.", ["vega login"]);
    }
    if (e instanceof HttpError && e.status === 404) {
      throw new MonitorRefused("this control plane does not list upload sessions.", ["vega status"]);
    }
    error = sanitizeForTerminal(e instanceof Error ? e.message : String(e)).slice(0, 160);
  }
  const outputs = new Map(prev?.outputs ?? []);
  if (refreshOutputs) {
    await Promise.all(
      targets.map(async (t) => {
        try {
          outputs.set(t.hash, parseReproStatus(await source.outputStatus(t.hash)));
        } catch {
          // The last answer stands; a verdict does not regress for want of a reply.
        }
      }),
    );
  }
  const at = now();
  // Without a fresh listing the server's clock is extrapolated from the last
  // one, so ages keep counting through an outage instead of freezing.
  serverNow ??= prev === null ? at : prev.serverNow + (at - prev.at);
  return { at, serverNow, sessions, outputs, error };
}

export interface Renderer {
  update(s: Snapshot): void;
  stop(): void;
}

function sleepUnless(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const done = (): void => {
      clearTimeout(timer);
      signal.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal.addEventListener("abort", done, { once: true });
  });
}

/** Poll until `signal` aborts, handing every snapshot to `renderer`. */
export async function watch(
  source: MonitorSource,
  targets: readonly Target[],
  renderer: Renderer,
  opts: { intervalMs: number; signal: AbortSignal; sleep?: (ms: number, signal: AbortSignal) => Promise<void> },
): Promise<void> {
  const every = Math.max(1, Math.round(STATUS_REFRESH_MS / opts.intervalMs));
  const sleep = opts.sleep ?? sleepUnless;
  let prev: Snapshot | null = null;
  for (let tick = 0; !opts.signal.aborted; tick++) {
    prev = await poll(source, targets, prev, tick % every === 0);
    if (opts.signal.aborted) return;
    renderer.update(prev);
    await sleep(opts.intervalMs, opts.signal);
  }
}

export type MonitorEvent =
  | {
      event: "session";
      sessionId: string;
      narKey: string;
      status: UploadSessionSummary["status"];
      confirmed: number | null;
      partCount: number;
      fileSize: number;
    }
  | { event: "verdict"; hash: string; verdict: OutputStatus["status"]; agree: number; inSharedCache: boolean }
  | { event: "error"; message: string }
  | { event: "recovered" };

/** What changed between two snapshots, as events: a session when it first
 * appears or its state or confirmed parts move, a verdict when any of its
 * fields do, and a poll error when one starts or changes and when it clears. */
export function changes(prev: Snapshot | null, next: Snapshot): MonitorEvent[] {
  const out: MonitorEvent[] = [];
  if (next.error !== null && next.error !== prev?.error) out.push({ event: "error", message: next.error });
  if (next.error === null && prev?.error != null) out.push({ event: "recovered" });
  const before = new Map((prev?.sessions ?? []).map((s) => [s.sessionId, s]));
  for (const s of next.sessions) {
    const b = before.get(s.sessionId);
    if (b !== undefined && b.status === s.status && b.confirmed === s.confirmed) continue;
    const { sessionId, narKey, status, confirmed, partCount, fileSize } = s;
    out.push({ event: "session", sessionId, narKey, status, confirmed, partCount, fileSize });
  }
  for (const [hash, o] of next.outputs) {
    const b = prev?.outputs.get(hash);
    const same = b !== undefined && b.status === o.status && b.agreeCount === o.agreeCount;
    if (same && b.inSharedCache === o.inSharedCache) continue;
    out.push({ event: "verdict", hash, verdict: o.status, agree: o.agreeCount, inSharedCache: o.inSharedCache });
  }
  return out;
}

/** `--json`: one NDJSON line per change, never a redraw, for another program. */
export function jsonRenderer(emit: (e: MonitorEvent) => void = jsonEvent): Renderer {
  let prev: Snapshot | null = null;
  return {
    update(s) {
      for (const e of changes(prev, s)) emit(e);
      prev = s;
    },
    stop() {},
  };
}

// Mirrors the control plane's status page (edge/src/http/status.ts VERDICT), so a
// verdict reads here exactly as it does on /status/<hash>.
const VERDICT: Record<OutputStatus["status"], { label: string; sub: string }> = {
  reproducible: { label: "Reproducible", sub: "verified consensus" },
  diverged: { label: "Diverged", sub: "divergence detected" },
  uncorroborated: { label: "Building", sub: "awaiting corroboration" },
  mirrored: { label: "Mirrored", sub: "upstream proxy" },
  unknown: { label: "Not found", sub: "no record in Vega" },
};

/** `nar/<hash>.nar.zst` as its first twelve hash characters: enough to tell
 * sessions apart, the way a short commit id is. */
function shortKey(narKey: string): string {
  return `nar/${narKey.slice(4).split(".")[0]!.slice(0, 12)}`;
}

const plural = (n: number, word: string): string => `${n} ${word}${n === 1 ? "" : "s"}`;

/** A verdict's standing beyond its label: the status page's own subtitle and
 * its builder and cache figures. */
function verdictDetail(o: OutputStatus): string[] {
  return [VERDICT[o.status].sub, plural(o.agreeCount, "builder"), `cache ${o.inSharedCache ? "active" : "absent"}`];
}

/** Piped, CI or NO_COLOR: plain lines on change, a session's progress only at
 * each tenth of its parts, as `vega push` does when it cannot redraw. */
export function plainRenderer(targets: readonly Target[], write: (line: string) => void = info): Renderer {
  let prev: Snapshot | null = null;
  const printed = new Map<string, string>();
  const names = new Map(targets.map((t) => [t.hash, t.name]));
  return {
    update(s) {
      for (const e of changes(prev, s)) {
        if (e.event === "error") warn(`poll failed: ${e.message}; retrying`);
        else if (e.event === "recovered") write("  reconnected");
        else if (e.event === "verdict") {
          const o = { status: e.verdict, agreeCount: e.agree, inSharedCache: e.inSharedCache };
          const [sub, ...rest] = verdictDetail(o);
          write(`  ${names.get(e.hash) ?? e.hash}  ${VERDICT[e.verdict].label} (${sub}), ${rest.join(", ")}`);
        } else {
          const tenth = e.confirmed === null ? "" : String(Math.floor((10 * e.confirmed) / e.partCount));
          const mark = `${e.status}:${tenth}`;
          if (printed.get(e.sessionId) === mark) continue;
          const first = !printed.has(e.sessionId);
          printed.set(e.sessionId, mark);
          const parts =
            e.confirmed === null
              ? ""
              : `  ${e.confirmed}/${e.partCount} parts (${Math.floor((100 * e.confirmed) / e.partCount)}%)`;
          write(`  ${shortKey(e.narKey)}  ${e.status}${parts}${first ? `  ${fmtSize(e.fileSize)}` : ""}`);
        }
      }
      prev = s;
    },
    stop() {},
  };
}

/** A run of text and how to paint it. Widths are counted on the text alone,
 * which is what lets a line be clipped to the terminal before it is painted:
 * a wrapped line would throw off the cursor-up count every redraw relies on. */
interface Seg {
  text: string;
  paint?: (s: string) => string;
}

const ramp =
  (lvl: number) =>
  (s: string): string =>
    fg(Math.max(0, Math.min(3, lvl))) + s + RESET;

function clip(segs: Seg[], width: number): string {
  let room = width;
  let out = "";
  for (const g of segs) {
    if (room <= 0) break;
    const t = g.text.slice(0, room);
    room -= t.length;
    out += g.paint !== undefined ? g.paint(t) : t;
  }
  return out;
}

function duration(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m${String(s % 60).padStart(2, "0")}s`;
  return `${Math.floor(m / 60)}h${String(m % 60).padStart(2, "0")}m`;
}

const EIGHTHS = ["", "▏", "▎", "▍", "▌", "▋", "▊", "▉"];

/** How a bar's light moves. `flow` is a band of light running along the filled
 * part toward the leading edge, data arriving; `verify` sweeps the whole bar
 * while the control plane hashes the assembled object; `still` is a finished
 * upload; `dim` is one nothing is happening to. */
type BarMode = "flow" | "verify" | "still" | "dim";

function bar(frac: number, width: number, mode: BarMode, t: number): Seg[] {
  const cells = Math.max(0, Math.min(1, frac)) * width;
  const full = Math.floor(cells);
  const rem = full < width ? Math.floor((cells - full) * 8) : 0;
  const period = mode === "verify" ? 900 : 1600;
  const span = (mode === "verify" ? width : full) + 6;
  const centre = ((t % period) / period) * span - 3;
  const level = (i: number): number => {
    if (mode === "still") return 2;
    if (mode === "dim") return 0;
    const d = Math.abs(i - centre);
    return d < 1 ? 3 : d < 2.5 ? 2 : 1;
  };
  const segs: Seg[] = [];
  for (let i = 0; i < full; i++) segs.push({ text: "█", paint: ramp(level(i)) });
  if (rem > 0) {
    // The leading edge breathes on its own, so even a bar between parts reads as live.
    const pulse = mode === "flow" ? (Math.sin(t / 160) > 0 ? 3 : 2) : level(full);
    segs.push({ text: EIGHTHS[rem]!, paint: ramp(pulse) });
  }
  const track = width - full - (rem > 0 ? 1 : 0);
  if (track > 0) segs.push({ text: "░".repeat(track), paint: ramp(0) });
  return segs;
}

/** The Vega mark breathing along the ramp, slower than any bar. */
function breathing(t: number): number {
  return Math.round(2 + Math.sin((t / 1800) * 2 * Math.PI));
}

/** What the live view remembers between frames: the fraction each bar is
 * drawn at, easing toward the true one so a part landing glides rather than
 * jumps, and the first sighting of each session, which its rate is taken from. */
export interface ViewState {
  shown: Map<string, number>;
  first: Map<string, { confirmed: number; updatedAt: number }>;
}

export function newViewState(): ViewState {
  return { shown: new Map(), first: new Map() };
}

/** Bytes per second since the session was first seen, on the server's own
 * part-report times, or null until a part has landed while watching. */
export function rateOf(
  s: UploadSessionSummary,
  first: { confirmed: number; updatedAt: number } | undefined,
): number | null {
  if (first === undefined || s.confirmed === null || s.confirmed <= first.confirmed || s.updatedAt <= first.updatedAt) {
    return null;
  }
  return ((s.confirmed - first.confirmed) * (s.fileSize / s.partCount)) / ((s.updatedAt - first.updatedAt) / 1000);
}

/** Whether the live view still shows a session: anything in flight, and an
 * ended one for {@link RECENT_MS} after it ended. */
function onScreen(s: UploadSessionSummary, serverNow: number): boolean {
  if (s.status === "completing" || s.status === "sweeping") return true;
  if (s.status === "open") return s.expiresAt > serverNow || serverNow - s.expiresAt < RECENT_MS;
  return serverNow - s.updatedAt < RECENT_MS;
}

export interface FrameInput {
  snapshot: Snapshot | null;
  targets: readonly Target[];
  login: string;
  intervalMs: number;
  /** Local clock, for the animation and for extrapolating the server's. */
  t: number;
  columns: number;
  rows: number;
}

/** As many of `tokens` as fit in `room` columns, each whole, two spaces apart.
 * A figure cut in half reads as a different figure, so the least important
 * ones, last, are dropped instead. */
function fit(tokens: string[], room: number): string {
  let out = "";
  for (const tk of tokens) {
    const next = out === "" ? tk : `${out}  ${tk}`;
    if (next.length > room) break;
    out = next;
  }
  return out;
}

/** One session's line. `room` is the width left after the bar and percentage. */
function sessionRow(
  s: UploadSessionSummary,
  view: ViewState,
  serverNow: number,
  t: number,
  barW: number,
  room: number,
): Seg[] {
  const target = s.confirmed === null ? 0 : s.confirmed / s.partCount;
  const before = view.shown.get(s.sessionId) ?? target;
  const shown = Math.abs(target - before) < 0.001 ? target : before + (target - before) * 0.35;
  view.shown.set(s.sessionId, shown);
  const expired = s.status === "open" && s.expiresAt <= serverNow;
  const idle = s.status === "open" && !expired && serverNow - s.updatedAt > IDLE_MS;
  const pct = s.confirmed === null ? "" : `${Math.floor(100 * target)}%`;
  const name: Seg = { text: shortKey(s.narKey).padEnd(16) };
  const gap: Seg = { text: "  " };
  const ago = (ms: number): string => `${duration(serverNow - ms)} ago`;
  const head = (glyph: Seg): Seg[] => [{ text: "  " }, glyph, { text: " " }, name, gap];
  // A lead phrase in its own colour, then whichever figures still fit.
  const tail = (lead: string, paint: (s: string) => string, figures: string[]): Seg[] => [
    { text: lead, paint },
    { text: `  ${fit(figures, room - lead.length - 2)}`, paint: ramp(1) },
  ];
  const ended = (glyph: Seg, word: string, paint: (s: string) => string): Seg[] => [
    ...head(glyph),
    { text: word.padEnd(barW), paint },
    gap,
    { text: "    " },
    gap,
    { text: ago(s.updatedAt), paint: ramp(1) },
  ];
  const stalled = (note: string): Seg[] => [
    ...head({ text: "-", paint: ramp(0) }),
    ...bar(shown, barW, "dim", t),
    gap,
    { text: pct.padStart(4), paint: ramp(0) },
    gap,
    { text: note, paint: pc.yellow },
  ];

  switch (s.status) {
    case "completed":
      return [
        ...head({ text: STAR, paint: pc.green }),
        ...bar(1, barW, "still", t),
        gap,
        { text: "100%".padStart(4) },
        gap,
        ...tail(`landed ${ago(s.updatedAt)}`, pc.green, [
          fmtSize(s.fileSize),
          `took ${duration(s.updatedAt - s.createdAt)}`,
        ]),
      ];
    case "failed":
      return ended({ text: "x", paint: pc.red }, "failed", pc.red);
    case "aborted":
      return ended({ text: "-", paint: ramp(0) }, "aborted", pc.yellow);
    case "sweeping":
      return stalled("expired, being cleaned up");
    case "completing":
      return [
        ...head({ text: STAR, paint: ramp(breathing(t)) }),
        ...bar(1, barW, "verify", t),
        gap,
        { text: "100%".padStart(4) },
        gap,
        ...tail("verifying", ramp(3), [fmtSize(s.fileSize), duration(serverNow - s.createdAt)]),
      ];
    case "open": {
      if (expired) return stalled(`expired ${ago(s.expiresAt)}`);
      const rate = rateOf(s, view.first.get(s.sessionId));
      const left = s.fileSize - (s.confirmed ?? 0) * (s.fileSize / s.partCount);
      const figures = [
        `${s.confirmed ?? 0}/${s.partCount} parts`,
        fmtSize(s.fileSize),
        ...(rate !== null && !idle ? [`${fmtSize(rate)}/s`, `eta ${duration((left / rate) * 1000)}`] : []),
      ];
      return [
        ...head({ text: STAR, paint: ramp(idle ? 0 : breathing(t)) }),
        ...bar(shown, barW, idle ? "dim" : "flow", t),
        gap,
        { text: pct.padStart(4), paint: ramp(idle ? 1 : 3) },
        gap,
        ...(idle
          ? tail(`idle ${duration(serverNow - s.updatedAt)}`, pc.yellow, figures)
          : tail(duration(serverNow - s.createdAt).padStart(6), ramp(2), figures)),
      ];
    }
  }
}

const STEPS: OutputStatus["status"][] = ["unknown", "uncorroborated", "reproducible"];

/** A verdict as a three-stop track, no record, attested, promoted: stops
 * passed are lit, the current one breathes until it is promoted, and a
 * divergence takes the last stop. A mirrored path is outside the track. */
function track(o: OutputStatus | undefined, t: number): Seg[] {
  if (o === undefined || o.status === "mirrored") {
    return [{ text: "○───○───○", paint: ramp(0) }];
  }
  const at = o.status === "diverged" ? 2 : STEPS.indexOf(o.status);
  const segs: Seg[] = [];
  for (let i = 0; i < 3; i++) {
    if (i > 0) segs.push(i <= at ? { text: "━━━", paint: ramp(1) } : { text: "───", paint: ramp(0) });
    if (i < at) segs.push({ text: "●", paint: ramp(2) });
    else if (i > at) segs.push({ text: "○", paint: ramp(0) });
    else if (o.status === "diverged") segs.push({ text: "x", paint: pc.yellow });
    else if (o.status === "reproducible") segs.push({ text: STAR, paint: ramp(3) });
    else segs.push({ text: "●", paint: ramp(breathing(t) + 1) });
  }
  return segs;
}

/**
 * One frame of the live view, as lines that each fit the terminal's width and
 * together fit its height: a frame taller than the screen scrolls, and the
 * cursor-up redraw can then no longer reach its own first line. Pure but for
 * `view`, which carries the easing between frames.
 */
export function drawFrame(f: FrameInput, view: ViewState): string[] {
  const width = Math.max(20, f.columns - 1);
  const lines: Seg[][] = [];
  const snap = f.snapshot;
  const serverNow = snap === null ? 0 : snap.serverNow + (f.t - snap.at);
  const shown = snap === null ? [] : snap.sessions.filter((s) => onScreen(s, serverNow));
  const live = shown.filter((s) => s.status === "open" || s.status === "completing").length;

  lines.push([
    { text: "  " },
    { text: STAR, paint: ramp(breathing(f.t)) },
    { text: " Vega monitor", paint: (s) => "\x1b[1m" + fg(2) + s + RESET },
    { text: `  ${f.login}`, paint: ramp(1) },
    ...(snap === null ? [] : [{ text: `  ·  ${live} uploading`, paint: ramp(live > 0 ? 2 : 1) }]),
  ]);
  lines.push([]);

  const outputRows = f.targets.length > 0 ? f.targets.length + 2 : 0;
  const budget = Math.max(1, f.rows - 1 - 2 - 2 - outputRows);
  const barW = Math.max(10, Math.min(32, width - 34 - 30));
  if (snap === null) {
    lines.push([{ text: "  connecting", paint: ramp(breathing(f.t)) }]);
  } else if (shown.length === 0) {
    lines.push([{ text: "  No uploads in flight.", paint: ramp(2) }]);
    const floor = fmtSize(MULTIPART_THRESHOLD_BYTES);
    lines.push([{ text: `  A push opens a session here for each NAR of ${floor} or more.`, paint: ramp(1) }]);
  } else {
    const fits = shown.length <= budget ? shown : shown.slice(0, Math.max(0, budget - 1));
    for (const s of fits) lines.push(sessionRow(s, view, serverNow, f.t, barW, width - 30 - barW));
    if (fits.length < shown.length) lines.push([{ text: `  +${shown.length - fits.length} more`, paint: ramp(1) }]);
  }

  if (f.targets.length > 0) {
    lines.push([]);
    lines.push([{ text: "  outputs", paint: ramp(1) }]);
    for (const tg of f.targets) {
      const o = snap?.outputs.get(tg.hash);
      const v = o === undefined ? null : VERDICT[o.status];
      lines.push([
        { text: "  " },
        { text: tg.name.slice(0, 18).padEnd(18) },
        { text: "  " },
        ...track(o, f.t),
        { text: "  " },
        ...(o === undefined || v === null
          ? [{ text: "waiting for status", paint: ramp(1) }]
          : [
              { text: v.label, paint: o.status === "diverged" ? pc.yellow : ramp(o.status === "reproducible" ? 3 : 2) },
              { text: `  ${fit(verdictDetail(o), width - 33 - v.label.length - 2)}`, paint: ramp(1) },
            ]),
      ]);
    }
  }

  lines.push([]);
  const every = `every ${f.intervalMs / 1000}s`;
  lines.push(
    snap?.error != null
      ? [{ text: `  reconnecting: ${snap.error}`, paint: pc.yellow }]
      : [{ text: `  ${every}  ·  ctrl-c to stop`, paint: ramp(0) }],
  );
  return lines.map((l) => clip(l, width));
}

/**
 * The animated view: redrawn in place on its own frame clock with the raw
 * cursor-up and line-clear codes `brandIntro` uses, cursor hidden while it
 * runs and restored by `stop`, which also leaves the last frame on screen.
 */
export function liveRenderer(opts: {
  targets: readonly Target[];
  login: string;
  intervalMs: number;
  write?: (s: string) => void;
  columns?: () => number;
  rows?: () => number;
}): Renderer {
  const write = opts.write ?? ((s: string) => void process.stdout.write(s));
  const columns = opts.columns ?? (() => process.stdout.columns || 80);
  const rows = opts.rows ?? (() => process.stdout.rows || 24);
  const view = newViewState();
  let snapshot: Snapshot | null = null;
  let drawn = 0;
  const paint = (): void => {
    const { targets, login, intervalMs } = opts;
    const frame = { snapshot, targets, login, intervalMs, t: Date.now(), columns: columns(), rows: rows() };
    const lines = drawFrame(frame, view);
    write((drawn > 0 ? `\x1b[${drawn}A` : "") + lines.map((l) => `\r\x1b[2K${l}`).join("\n") + "\n\x1b[J");
    drawn = lines.length;
  };
  // A narrower terminal rewraps what is already drawn, so the line count the
  // next redraw climbs by is wrong; start again from a clear screen instead.
  const onResize = (): void => {
    write("\x1b[2J\x1b[H");
    drawn = 0;
  };
  write("\x1b[?25l");
  process.stdout.on("resize", onResize);
  const timer = setInterval(paint, FRAME_MS);
  paint();
  return {
    update(s) {
      for (const x of s.sessions) {
        if (x.status === "open" && x.confirmed !== null && !view.first.has(x.sessionId)) {
          view.first.set(x.sessionId, { confirmed: x.confirmed, updatedAt: x.updatedAt });
        }
      }
      snapshot = s;
      paint();
    },
    stop() {
      clearInterval(timer);
      process.stdout.off("resize", onResize);
      paint();
      write("\x1b[?25h" + RESET);
    },
  };
}

export function registerMonitor(program: Command): void {
  program
    .command("monitor [output...]")
    .description("Watch your uploads land and outputs move toward the shared cache")
    .option("--interval <seconds>", "seconds between polls", (v) => Number(v), DEFAULT_INTERVAL_SECONDS)
    .option("--json", "emit NDJSON events as sessions and verdicts change")
    .addHelpText(
      "after",
      "\nSessions are multipart uploads, opened for each NAR of 64 MiB or more.\n" +
        "Each output is a store path or hash; its verdict is the one /status/<hash> shows.\n\n" +
        "Examples:\n" +
        "  vega monitor\n" +
        "  vega monitor /nix/store/<hash>-my-package\n" +
        "  vega monitor --json\n",
    )
    .action(async (outputs: string[], opts: { interval: number; json?: boolean }) => {
      if (!Number.isFinite(opts.interval) || opts.interval < 1) fail("--interval must be at least 1 second.");
      const targets: Target[] = [];
      for (const arg of outputs) {
        const t = parseTarget(arg);
        if (t === null) fail(`not a store path or hash: ${sanitizeForTerminal(arg).slice(0, 80)}`);
        if (!targets.some((x) => x.hash === t.hash)) targets.push(t);
      }
      const cred = await requireCredential();
      const client = new ControlPlaneClient(cred.url, cred.credential);
      const intervalMs = Math.round(opts.interval * 1000);
      const login = sanitizeForTerminal(cred.login ?? "").slice(0, 40);
      let renderer: Renderer;
      if (opts.json) renderer = jsonRenderer();
      else if (canAnimate) renderer = liveRenderer({ targets, login, intervalMs });
      else {
        info(star(`Watching uploads for ${pc.bold(login)} every ${opts.interval}s`));
        renderer = plainRenderer(targets);
      }

      const ac = new AbortController();
      const onSig = (): void => {
        ac.abort();
        renderer.stop();
        process.exit(130);
      };
      process.once("SIGINT", onSig);
      process.once("SIGTERM", onSig);
      try {
        await watch(client, targets, renderer, { intervalMs, signal: ac.signal });
      } catch (e) {
        renderer.stop();
        if (e instanceof MonitorRefused) fail(e.message, e.next);
        throw e;
      } finally {
        process.removeListener("SIGINT", onSig);
        process.removeListener("SIGTERM", onSig);
      }
    });
}
