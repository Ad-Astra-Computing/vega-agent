import { describe, it, expect, vi, afterEach } from "vitest";
import { Command } from "commander";
import { ControlPlaneClient, HttpError, type UploadSessionSummary } from "../../src/agent/client.js";
import {
  changes,
  drawFrame,
  jsonRenderer,
  liveRenderer,
  MonitorRefused,
  newViewState,
  parseListing,
  parseTarget,
  plainRenderer,
  poll,
  rateOf,
  registerMonitor,
  STATUS_REFRESH_MS,
  watch,
  type MonitorSource,
  type Renderer,
  type Snapshot,
} from "./monitor.js";

const T0 = 1_700_000_000_000;
const HASH = "p4pclmv1gyja5kzc26npqpia1qqxrf0l";
const KEY = "nar/1x9kq3mz7c0a5kzc26npqpia1qqxrf0lp4pclmv1gyja5kzc.nar.zst";

function row(over: Partial<UploadSessionSummary> = {}): UploadSessionSummary {
  return {
    sessionId: "a".repeat(32),
    narKey: KEY,
    status: "open",
    fileSize: 40 * 1024 * 1024,
    partCount: 10,
    confirmed: 0,
    createdAt: T0,
    updatedAt: T0,
    expiresAt: T0 + 86_400_000,
    ...over,
  };
}

/** A control plane that answers from a script, one entry per poll, and logs
 * every read it is asked for. An entry that is an Error is thrown instead. */
function scripted(
  listings: (unknown | Error)[],
  verdicts: (unknown | Error)[] = [],
): MonitorSource & { calls: string[] } {
  const calls: string[] = [];
  let l = 0;
  let v = 0;
  const next = (xs: (unknown | Error)[], i: number): unknown => {
    const x = xs[Math.min(i, xs.length - 1)];
    if (x instanceof Error) throw x;
    return x;
  };
  return {
    calls,
    uploadSessions: async () => {
      calls.push("sessions");
      return next(listings, l++) as never;
    },
    outputStatus: async (hash: string) => {
      calls.push(`status ${hash}`);
      return next(verdicts, v++);
    },
  };
}

/** Run `watch` for exactly `ticks` polls, with no real waiting. */
async function run(source: MonitorSource, renderer: Renderer, ticks: number, intervalMs = 2000, hashes = [HASH]) {
  const ac = new AbortController();
  let seen = 0;
  const counted: Renderer = {
    update(s) {
      renderer.update(s);
      if (++seen >= ticks) ac.abort();
    },
    stop: () => renderer.stop(),
  };
  const targets = hashes.map((h) => parseTarget(h)!);
  await watch(source, targets, counted, { intervalMs, signal: ac.signal, sleep: async () => {} });
  renderer.stop();
}

const PROGRESS = [
  { now: T0, sessions: [row()] },
  { now: T0 + 2000, sessions: [row({ confirmed: 3, updatedAt: T0 + 1500 })] },
  { now: T0 + 4000, sessions: [row({ confirmed: 3, updatedAt: T0 + 1500 })] },
  { now: T0 + 6000, sessions: [row({ confirmed: 10, status: "completing", updatedAt: T0 + 5000 })] },
  { now: T0 + 8000, sessions: [row({ confirmed: 10, status: "completed", updatedAt: T0 + 7000 })] },
];
const BUILDING = { verdict: "uncorroborated", agree: 0, inSharedCache: false, tenants: ["acme/app"] };

afterEach(() => {
  vi.restoreAllMocks();
});

describe("vega monitor: registration", () => {
  it("registers with optional outputs, --json and --interval", () => {
    const program = new Command();
    registerMonitor(program);
    const cmd = program.commands.find((c) => c.name() === "monitor");
    expect(cmd).toBeDefined();
    expect(cmd!.registeredArguments.map((a) => [a.name(), a.variadic, a.required])).toEqual([["output", true, false]]);
    expect(cmd!.options.map((o) => o.long).sort()).toEqual(["--interval", "--json"]);
  });
});

describe("parseListing", () => {
  it("keeps a well-formed row exactly", () => {
    expect(parseListing({ now: T0, sessions: [row()] })).toEqual({ now: T0, sessions: [row()] });
  });

  it("drops a row that could put something other than a session on the terminal", () => {
    const bad = [
      row({ narKey: "nar/x\x1b[2J.nar" }),
      row({ sessionId: "../x" }),
      { ...row(), status: "pwned" },
      row({ confirmed: 11 }),
      row({ partCount: 0 }),
      row({ fileSize: -1 }),
      null,
    ];
    expect(parseListing({ now: T0, sessions: [...bad, row({ confirmed: null, status: "aborted" })] })?.sessions).toEqual([
      row({ confirmed: null, status: "aborted" }),
    ]);
  });

  it("is no listing at all without the server's clock or a session list", () => {
    expect(parseListing({ sessions: [] })).toBeNull();
    expect(parseListing({ now: T0 })).toBeNull();
    expect(parseListing("nope")).toBeNull();
  });
});

describe("parseTarget", () => {
  it("takes a store path's own name, and the hash's prefix for a bare hash", () => {
    expect(parseTarget(`/nix/store/${HASH}-hello-2.12.1`)).toEqual({ hash: HASH, name: "hello-2.12.1" });
    expect(parseTarget(HASH)).toEqual({ hash: HASH, name: HASH.slice(0, 12) });
    expect(parseTarget("not-a-hash")).toBeNull();
  });
});

describe("poll", () => {
  it("keeps the last good state through a transient failure, and says why it is stale", async () => {
    const source = scripted([{ now: T0, sessions: [row({ confirmed: 4 })] }, new Error("fetch failed\x1b[31m")]);
    const first = await poll(source, [], null, false, () => T0 + 10);
    const second = await poll(source, [], first, false, () => T0 + 2010);
    expect(second.sessions).toEqual(first.sessions);
    expect(second.error).toBe("fetch failed");
    // The server's clock keeps counting from the last listing.
    expect(second.serverNow).toBe(T0 + 2000);
  });

  it("ends the watch on a rejected credential or a control plane without the route", async () => {
    await expect(poll(scripted([new HttpError(401, "upload sessions failed: 401")]), [], null, false)).rejects.toMatchObject({
      constructor: MonitorRefused,
      next: ["vega login"],
    });
    await expect(poll(scripted([new HttpError(404, "upload sessions failed: 404")]), [], null, false)).rejects.toBeInstanceOf(
      MonitorRefused,
    );
  });

  it("reads verdicts only when asked, and keeps the last one when a read fails", async () => {
    const target = [parseTarget(HASH)!];
    const source = scripted([{ now: T0, sessions: [] }], [BUILDING, new Error("down")]);
    const a = await poll(source, target, null, true);
    const b = await poll(source, target, a, false);
    const c = await poll(source, target, b, true);
    expect(source.calls).toEqual(["sessions", `status ${HASH}`, "sessions", "sessions", `status ${HASH}`]);
    expect(c.outputs.get(HASH)).toEqual({ status: "uncorroborated", agreeCount: 0, inSharedCache: false });
  });
});

describe("vega monitor --json", () => {
  it("emits one well-formed NDJSON event per change, never a repeat of an unchanged state", async () => {
    const lines: string[] = [];
    vi.spyOn(process.stdout, "write").mockImplementation((chunk: string | Uint8Array) => {
      lines.push(String(chunk));
      return true;
    });
    await run(scripted(PROGRESS, [BUILDING]), jsonRenderer(), PROGRESS.length);
    vi.restoreAllMocks();
    const events = lines.join("").trimEnd().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(events).toEqual([
      { event: "session", sessionId: "a".repeat(32), narKey: KEY, status: "open", confirmed: 0, partCount: 10, fileSize: 40 * 1024 * 1024 },
      { event: "verdict", hash: HASH, verdict: "uncorroborated", agree: 0, inSharedCache: false },
      expect.objectContaining({ event: "session", status: "open", confirmed: 3 }),
      // The third poll changed nothing, so it says nothing.
      expect.objectContaining({ event: "session", status: "completing", confirmed: 10 }),
      expect.objectContaining({ event: "session", status: "completed", confirmed: 10 }),
    ]);
  });

  it("reports a poll error once when it starts and once when it clears", async () => {
    const events: unknown[] = [];
    const listing = { now: T0, sessions: [] };
    await run(scripted([listing, new Error("down"), new Error("down"), listing]), jsonRenderer((e) => events.push(e)), 4, 2000, []);
    expect(events).toEqual([{ event: "error", message: "down" }, { event: "recovered" }]);
  });
});

describe("vega monitor: one data path for every view", () => {
  it("makes the same reads, in the same order, whichever way it renders", async () => {
    const write = vi.fn();
    const views: [string, () => Renderer][] = [
      ["json", () => jsonRenderer(() => {})],
      ["plain", () => plainRenderer([parseTarget(HASH)!], () => {})],
      ["live", () => liveRenderer({ targets: [parseTarget(HASH)!], login: "alice", intervalMs: 2000, write, columns: () => 100, rows: () => 30 })],
    ];
    const logs: string[][] = [];
    for (const [, make] of views) {
      const source = scripted(PROGRESS, [BUILDING]);
      await run(source, make(), PROGRESS.length);
      logs.push(source.calls);
    }
    expect(logs[1]).toEqual(logs[0]);
    expect(logs[2]).toEqual(logs[0]);
    // Verdicts on their own slower clock: the first poll, then every
    // STATUS_REFRESH_MS of polls.
    const every = STATUS_REFRESH_MS / 2000;
    expect(logs[0]!.filter((c) => c.startsWith("status")).length).toBe(Math.ceil(PROGRESS.length / every));
    // The live view drew what the polls returned, and gave the cursor back.
    const out = write.mock.calls.map((c) => String(c[0])).join("");
    expect(out.startsWith("\x1b[?25l")).toBe(true);
    expect(out.endsWith("\x1b[?25h\x1b[0m")).toBe(true);
    expect(out).toContain("landed");
  });
});

describe("plain view", () => {
  it("reports progress at each tenth of the parts, not at every part", async () => {
    const out: string[] = [];
    const listings = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10].map((c, i) => ({
      now: T0 + i * 2000,
      sessions: [row({ partCount: 20, confirmed: c * 2 - (c > 0 ? 1 : 0), updatedAt: T0 + i * 2000 })],
    }));
    await run(scripted(listings), plainRenderer([], (l) => out.push(l)), listings.length, 2000, []);
    // 0, 1, 3, 5 ... 19 parts: 1 is still the first tenth, so it prints nothing.
    expect(out.length).toBe(listings.length - 1);
    expect(out[0]).toContain("0/20 parts (0%)");
    expect(out.at(-1)).toContain("19/20 parts (95%)");
  });
});

describe("live view frames", () => {
  const strip = (s: string): string => s.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "");
  const many: Snapshot = {
    at: T0,
    serverNow: T0,
    error: null,
    sessions: Array.from({ length: 30 }, (_, i) => row({ sessionId: i.toString(16).padStart(32, "0"), confirmed: i % 11 })),
    outputs: new Map([[HASH, { status: "reproducible", agreeCount: 2, inSharedCache: true }]]),
  };

  it("never draws a line wider than the terminal or a frame taller than it", () => {
    for (const [columns, rows] of [
      [40, 12],
      [80, 24],
      [200, 60],
    ] as const) {
      const lines = drawFrame(
        { snapshot: many, targets: [parseTarget(HASH)!], login: "alice", intervalMs: 2000, t: T0, columns, rows },
        newViewState(),
      );
      for (const l of lines) expect(strip(l).length).toBeLessThan(columns);
      expect(lines.length).toBeLessThan(rows);
      // What does not fit is counted rather than dropped silently.
      const more = lines.map(strip).find((l) => /\+\d+ more/.test(l));
      const drawn = lines.filter((l) => strip(l).includes("nar/")).length;
      expect(drawn + Number(more?.match(/\+(\d+)/)?.[1] ?? 0)).toBe(many.sessions.length);
      expect(more === undefined).toBe(rows >= 60);
    }
  });

  it("shows an ended session for a while, then lets it go", () => {
    const frame = (ago: number) =>
      drawFrame(
        {
          snapshot: { ...many, sessions: [row({ status: "completed", confirmed: 10, updatedAt: T0 - ago })] },
          targets: [],
          login: "alice",
          intervalMs: 2000,
          t: T0,
          columns: 100,
          rows: 30,
        },
        newViewState(),
      )
        .map(strip)
        .join("\n");
    expect(frame(60_000)).toContain("landed 1m00s ago");
    expect(frame(60 * 60_000)).toContain("No uploads in flight.");
  });

  it("takes an upload's rate from the server's part-report times", () => {
    const first = { confirmed: 2, updatedAt: T0 };
    const s = row({ confirmed: 6, updatedAt: T0 + 4000, fileSize: 10 * 4096, partCount: 10 });
    expect(rateOf(s, first)).toBe(4 * 4096 / 4);
    expect(rateOf(row({ confirmed: 2 }), first)).toBeNull();
  });
});

describe("ControlPlaneClient: the reads vega monitor polls", () => {
  it("lists sessions with the bearer, once, without spending a retry budget on a poll", async () => {
    const seen: [string, RequestInit | undefined][] = [];
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      seen.push([url, init]);
      return new Response("busy", { status: 503 });
    }) as typeof fetch;
    const client = new ControlPlaneClient("https://vega.test", "tok", fetchImpl, { sleep: async () => {} });
    await expect(client.uploadSessions()).rejects.toThrow("upload sessions failed: 503");
    expect(seen).toHaveLength(1);
    expect(seen[0]![0]).toBe("https://vega.test/api/cache/multipart/sessions");
    expect(seen[0]![1]?.method).toBe("GET");
    expect((seen[0]![1]?.headers as Record<string, string>).authorization).toBe("Bearer tok");
  });

  it("reads an output's public status without sending the credential", async () => {
    const seen: [string, RequestInit | undefined][] = [];
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      seen.push([url, init]);
      return Response.json(BUILDING);
    }) as typeof fetch;
    const client = new ControlPlaneClient("https://vega.test", "tok", fetchImpl);
    expect(await client.outputStatus(HASH)).toEqual(BUILDING);
    expect(seen[0]![0]).toBe(`https://vega.test/api/status/${HASH}`);
    expect(JSON.stringify(seen[0]![1]?.headers ?? {})).not.toContain("tok");
  });
});

describe("changes", () => {
  it("names a session the first time it is seen even when nothing about it moves later", () => {
    const s: Snapshot = { at: T0, serverNow: T0, error: null, sessions: [row()], outputs: new Map() };
    expect(changes(null, s)).toHaveLength(1);
    expect(changes(s, { ...s, at: T0 + 1 })).toEqual([]);
  });
});
