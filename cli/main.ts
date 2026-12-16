#!/usr/bin/env node
// `vega` - the command line for the Vega verifiable binary cache.
//
// One entrypoint, real per-command help, output that adapts to TTY / CI / --json.
// Command logic lives in ./commands/*; rendering in ./ui.ts. The build AGENT that
// runs in CI is separate (../agent/main.ts); this is the human-facing tool.

import { Command } from "commander";
import { brandIntro } from "./ui.js";
import { VERSION } from "./version.js";
import { registerLogin } from "./commands/login.js";
import { registerFleet, registerWorker } from "./commands/worker.js";
import { registerBuilder } from "./commands/builder.js";
import { registerLogout } from "./commands/logout.js";
import { registerReport } from "./commands/report.js";
import { registerWhoami } from "./commands/whoami.js";
import { registerView } from "./commands/view.js";
import { registerDashboard } from "./commands/dashboard.js";
import { registerTrust } from "./commands/trust.js";
import { registerPush } from "./commands/push.js";
import { registerStatus } from "./commands/status.js";
import { registerDoctor } from "./commands/doctor.js";
import { registerVerify } from "./commands/verify.js";
import { registerDiff } from "./commands/diff.js";
import { registerGate } from "./commands/gate.js";
import { registerAssess } from "./commands/assess.js";
import { registerMcp } from "./commands/mcp.js";
import { registerInit } from "./commands/init.js";
import { registerDiagnose } from "./commands/diagnose.js";
import { registerMonitor } from "./commands/monitor.js";

const program = new Command();

program
  .name("vega")
  .description(
    "Verifiable Nix binary cache: reproducible builds, a public transparency\n" +
      "log, and scoped social trust.",
  )
  .version(VERSION, "-v, --version")
  .showHelpAfterError("(run `vega <command> --help` for details)")
  .configureHelp({ sortSubcommands: true })
  .addHelpText(
    "after",
    "\nExamples:\n" +
      "  vega init\n" +
      "  vega login\n" +
      "  vega push .#my-package\n" +
      "  vega monitor\n" +
      "  vega verify /nix/store/<hash>-hello-2.12.1\n" +
      "  vega diff .#my-package\n" +
      "  vega view --format nix-conf\n" +
      "  vega trust add github:alice --package hello\n",
  );

registerLogin(program);
registerLogout(program);
registerReport(program);
registerWhoami(program);
registerView(program);
registerDashboard(program);
registerTrust(program);
registerPush(program);
registerStatus(program);
registerDoctor(program);
registerVerify(program);
registerDiff(program);
registerGate(program);
registerAssess(program);
registerMcp(program);
registerInit(program);
registerDiagnose(program);
registerWorker(program);
registerFleet(program);
registerBuilder(program);
registerMonitor(program);

async function run(): Promise<void> {
  // Bare `vega` shows an animated brand splash, then help (not an error).
  if (process.argv.length <= 2) {
    await brandIntro();
    process.stdout.write("\n");
    program.outputHelp();
    return;
  }
  await program.parseAsync(process.argv);
}

run().catch((e: unknown) => {
  process.stderr.write(`error: ${e instanceof Error ? e.message : String(e)}\n`);
  process.exit(1);
});
