import { describe, it, expect, vi, afterEach } from "vitest";
import { scopeOf, scopeLabel } from "./trust.js";

class Exit extends Error {}

function exitsWith(run: () => unknown): string {
  const err = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
  vi.spyOn(process, "exit").mockImplementation((() => {
    throw new Exit();
  }) as never);
  try {
    run();
  } catch (e) {
    if (!(e instanceof Exit)) throw e;
    return String(err.mock.calls.map((c) => c[0]).join(""));
  }
  return "";
}

afterEach(() => vi.restoreAllMocks());

describe("scopeOf", () => {
  it("returns the widest scope only when no scope option is given", () => {
    expect(scopeOf({})).toEqual({ kind: "all" });
  });

  it("scopes to a package, a flake or an org", () => {
    expect(scopeOf({ package: "hello" })).toEqual({ kind: "package", name: "hello" });
    expect(scopeOf({ flake: "Alice/Repo" })).toEqual({ kind: "flake", name: "alice/repo" });
    expect(scopeOf({ org: "Alice" })).toEqual({ kind: "org", name: "alice" });
  });

  it("rejects an empty --package instead of widening it to every build", () => {
    // `--package "$VAR"` with VAR unset arrives as an empty string. Treating it
    // as absent would grant trust for all of a builder's output.
    expect(exitsWith(() => scopeOf({ package: "" }))).toMatch(/--package/);
  });

  it("rejects an empty --flake and an empty --org", () => {
    expect(exitsWith(() => scopeOf({ flake: "" }))).toMatch(/--flake/);
    expect(exitsWith(() => scopeOf({ org: "" }))).toMatch(/--org/);
  });

  it("counts an empty option as given when more than one is passed", () => {
    expect(exitsWith(() => scopeOf({ package: "", org: "alice" }))).toMatch(/at most one/);
  });
});

describe("scopeLabel", () => {
  it("never prints an escape sequence from a scope name served by the control plane", () => {
    for (const kind of ["package", "flake", "org"] as const) {
      const label = scopeLabel({ kind, name: "x\x1b[2J\x1b]0;t\x07y\u202e" }).replace(/\x1b\[[0-9;]*m/g, "");
      expect(label).not.toContain("\x1b");
      expect(label).not.toContain("\x07");
      expect(label).not.toContain("\u202e");
    }
  });
  it("keeps a scope name on one line so it cannot forge a trust list row", () => {
    expect(scopeLabel({ kind: "package", name: "safe\n  builder 999: all builds" })).not.toContain("\n");
  });
});
