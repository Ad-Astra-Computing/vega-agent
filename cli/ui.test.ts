import { describe, it, expect, afterEach } from "vitest";
import { canPrompt, confirm } from "./ui.js";

const original = { in: process.stdin.isTTY, out: process.stdout.isTTY };
const set = (input: boolean, output: boolean) => {
  Object.defineProperty(process.stdin, "isTTY", { value: input, configurable: true });
  Object.defineProperty(process.stdout, "isTTY", { value: output, configurable: true });
};

afterEach(() => set(Boolean(original.in), Boolean(original.out)));

describe("canPrompt", () => {
  it("needs a terminal on both input and output", () => {
    set(true, true);
    expect(canPrompt()).toBe(true);
    set(false, true);
    expect(canPrompt()).toBe(false);
    set(true, false);
    expect(canPrompt()).toBe(false);
  });
});

describe("confirm", () => {
  it("answers no without waiting when input is not a terminal", async () => {
    set(false, true);
    expect(await confirm("Continue?")).toBe(false);
  });
});
