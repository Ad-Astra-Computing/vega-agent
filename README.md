<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/vega-logo-dark.svg">
    <img src=".github/assets/vega-logo-light.svg" alt="The Vega star" width="88" height="88">
  </picture>

  <h1>vega-agent</h1>

  <p><strong>Reproducible. Provable. Independent.</strong><br>
  The client side of Vega, a reproducible-build Nix binary cache.</p>

  <p>
    <a href="https://github.com/Ad-Astra-Computing/vega-agent/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/Ad-Astra-Computing/vega-agent?color=2a3a8a"></a>
    <a href="https://github.com/Ad-Astra-Computing/vega-agent/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Ad-Astra-Computing/vega-agent/actions/workflows/ci.yml/badge.svg"></a>
    <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-BSD--3--Clause-2a3a8a"></a>
    <a href="https://docs.vega-cache.dev"><img alt="Docs" src="https://img.shields.io/badge/docs-vega--cache.dev-2a3a8a"></a>
  </p>
</div>

This repository holds the agent that builds a flake and attests its outputs, and
the reproducer that rebuilds someone else's derivation to corroborate it.

Vega signs a build into its shared cache only after independent builders rebuild
the same derivation and produce the same output, and it records every
attestation in a public, append-only transparency log. The control plane that
enforces that is separate; it is documented at https://docs.vega-cache.dev. This
repository is public on purpose: the code that builds and attests should be
auditable by anyone who relies on the result.

- [The `vega` CLI](#the-vega-cli)
- [Layout](#layout)
- [Attesting your own builds](#attesting-your-own-builds)
- [Reproducing another build](#reproducing-another-build)
- [Security](#security)
- [Run with Nix](#run-with-nix)
- [Development](#development)
- [License](#license)

## The `vega` CLI

`vega` is the command line for the cache: enroll a machine, push your local
builds to your own namespace, and manage who your machines trust. Run it with
Nix, no clone needed:

```
nix run github:Ad-Astra-Computing/vega-agent#vega -- login
nix profile install github:Ad-Astra-Computing/vega-agent#vega   # or install it
```

Or add it to your flake, pinned to a release tag for repeatable builds:

```nix
inputs.vega.url = "github:Ad-Astra-Computing/vega-agent/v0.25.0";
# optional, to share this flake's nixpkgs:
#   inputs.vega.inputs.nixpkgs.follows = "nixpkgs";
```

Then put it on `PATH` via `vega.packages.${system}.default` (devShells,
`environment.systemPackages`, `home.packages`, ...) or run it with
`nix run vega#vega -- verify ...`.

Quickstart:

```
vega init                   # scaffold a CI workflow that caches this repo to Vega
vega login                  # enroll this machine (GitHub device flow)
vega push .#my-package      # build locally, upload novel paths to your namespace
vega monitor /nix/store/<h> # watch your uploads land and an output's verdict, live
vega verify /nix/store/<h>  # independently verify a build: signature + transparency log + NAR bytes
vega diff .#my-package      # rebuild locally and check reproducibility; explain any divergence
vega gate .#my-package      # gate CI on the dependency-closure delta vs a committed baseline
vega assess --added-paths - # gate a change's added store paths on their trust standing (read-only)
vega mcp                    # read-only MCP server for AI agents (verify, risk, reproduce, assess_change)
vega view                   # print the nix.conf substituter + keys for your view
vega trust add github:alice # trust a builder (scoped --package/--flake/--org, revocable)
vega diagnose               # which derivations block your candidates, and why
vega fleet status           # your workers and builders: version, update state, last report
vega worker status          # your reproduction workers only
vega builder enroll <label> # enrol a self-hosted builder so Vega can tell you when it stops
vega worker contact set <a> # email you when a reproduction worker stops or needs an update
vega status                 # auth + connectivity
vega doctor                 # diagnose nix / zstd / auth, and check for a newer release
vega report                 # compose a problem report and open a prefilled GitHub issue
```

`vega report` gathers what makes a report answerable, the same checks `vega
doctor` runs plus the agent version, the platform and the control plane, prints
the whole thing, and ends at a prefilled GitHub issue URL. Nothing is sent by the
command: you open the link, read it and edit it. It never includes the enrolled
login, your environment, any config file or logs, because that text is headed for
a public tracker and a build log can carry a presigned URL or a token fragment.
Add `--hash` for an output and its verdict, and `--error` to quote text yourself.

`vega verify` checks the cache's signature against a key you already trust, the
signed tree head, the build's RFC 9162 inclusion proof, and re-derives the NAR
hash: proof, not trust. It also asks whether Vega has since revoked the build:
a signature and a log proof say a binding was made and recorded, neither says it
still stands. A revoked build fails whatever tier it sits in. The revocation
list is signed, and carries the time it was produced and how many entries exist,
so a replayed or truncated answer is reported as unknown rather than as clean;
a list older than six hours counts as unknown, and so does one this cache will
not serve. Full verification does not pass on an unknown; the weaker tenant and
`--allow-signature-only` results, which ask for less to begin with, still do.

With `--pq-key '<name>:<base64>'`, or an ML-DSA-65 entry in `trusted-public-keys`,
`vega verify` also checks the post-quantum signature a cache publishes beside
the Ed25519 one: the narinfo signature, the tree head cosignature and the
revocation list cosignature. The key always comes from you, never from the
cache. A present signature that does not verify fails the build. `--require-pq`
also fails a build that carries none. With only an ML-DSA key and no Ed25519
key, every check runs under the ML-DSA key alone, which is the one setting that
holds against a forged Ed25519 signature. Stock Nix does not accept an ML-DSA
entry in `trusted-public-keys`, so keep that entry to a Nix that supports it.

`vega diff` rebuilds locally and tells you whether a
build is reproducible, naming the cause of any divergence. `vega gate` builds an
installable, diffs its dependency closure against a committed `vega-closure.lock`
baseline, and emits `allow`/`warn`/`deny`, exiting non-zero on `deny`, so CI can
gate on what a change adds to the dependency closure: new store paths warn, and
crossing your configured thresholds (added size or path count) denies. `vega
assess` takes the store paths a change adds (already resolved, e.g. piped from
`vega gate --json`) and rolls each path's proof-backed verdict up into one
`allow`/`warn`/`deny` for the whole change, with a per-path breakdown; it is
read-only and builds nothing. `vega mcp` exposes verification, the
`allow`/`warn`/`deny` risk gate, the read-only reproduction-status query, and the
change-level `assess_change` gate to coding agents over the Model Context
Protocol, so an agent can check a dependency before installing it.

Full command set: `init`, `login`, `logout`, `whoami`, `status`, `doctor`,
`report`, `push`, `monitor`, `verify`, `diff`, `gate`, `assess`, `mcp`, `trust`
(`add`/`remove`/`list`), `view`, `dashboard`; run `vega <command> --help` for
details.
The GitHub token from `login` is used once and never stored; only a short-lived
Vega credential is kept (`~/.config/vega/credential`, mode 0600), and the control
plane is required to be https. On an account an operator has separately granted
direct R2 write access to its own tenant bucket, `login` also saves that grant
once, the only time it is ever shown (`~/.config/vega/r2-grant.json`, mode
0600); `logout` does not remove it, and a lost one can only be reissued, never
re-shown.

## Layout

- `agent/` holds the Node CLIs and a composite GitHub Action.
  - `main.ts` builds an installable and attests its outputs.
  - `reproduce.ts` rebuilds a derivation from its provenance and attests the result.
  - `nix.ts` is the boundary that shells out to the `nix` CLI.
  - `verify.ts` re-derives a NAR hash to audit a published cache entry.
- `src/agent/` is the protocol and payload logic, with no I/O, covered by tests.
- `src/nix/` holds Nix wire-format helpers: narinfo, store paths, hashing.
- `.github/workflows/reproduce.yml` is the reusable reproduction workflow.

## Attesting your own builds

Run `vega init` to scaffold a complete, SHA-pinned `.github/workflows/vega-cache.yml`
(the same recipe lives at [`examples/vega-cache.yml`](examples/vega-cache.yml)), or
write it by hand. Call the composite action from a workflow that grants OIDC, and
pin every action to a commit SHA rather than a tag (a moved tag is a supply-chain
vector; a SHA is immutable).

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - uses: actions/checkout@<sha>
  - uses: Ad-Astra-Computing/vega-agent/agent@<sha>
    with:
      # github.workspace is the checkout root, so the build targets your repo's
      # own flake and the attestation can be reproduced. A bare `.#attr` would
      # resolve against the action, not your repo. A flake in a subdirectory works
      # too: `${{ github.workspace }}/sub#attr` is recorded as `?dir=sub` and
      # reproduced from that subdirectory.
      installable: "${{ github.workspace }}#packages.x86_64-linux.default"
      control-plane: https://vega-cache.dev
```

Useful action inputs:

- `skip-upstream: "true"`: upload only paths the upstream cache does not already
  serve (recommended for system closures).
- `reuse-cache: "true"`: substitute this repo's own prior Vega pushes before
  building, so heavy paths are not rebuilt every run. Keep it **off** for any job
  whose attestation feeds the shared tier (that build must stay independent of Vega).
- `build-timeout-minutes`: explicit per-build cap. Default `0` (disabled): the
  job's `timeout-minutes` is the only limit, so a long-but-progressing build is
  never killed.
- `extra-substituters` / `extra-trusted-public-keys`: pull heavy dependencies
  from a trusted upstream cache (e.g. a project's Cachix) instead of from source.
- `exclude`: store-path name globs to leave unpublished, comma-separated, e.g.
  `*.erofs`. Matched against the name after the hash, so a pattern survives a
  rebuild. Use it for output specific to this host that nobody else can
  substitute: a microVM disk image is gigabytes and changes whenever its guest
  config does. An excluded path is neither uploaded nor attested, so it counts
  toward no tier and anything referencing it leaves a consumer a dangling
  reference to build themselves. Every skip is logged with its size.
- `max-nar-bytes`: leave any path whose NAR exceeds this many bytes unpublished.
  A blunt guard against an accidental multi-gigabyte push; prefer `exclude` when
  you know what you are dropping.

A NAR of 64 MiB or more is uploaded in parts. A stalled or dropped connection
then costs the part in flight rather than the whole NAR, and a re-run of a job
that died mid-upload sends only the parts the control plane has recorded.
Nothing is kept on the runner for this: the control plane records each upload
under the identity that started it, and the same identity uploading the same NAR
picks that upload up again. If that upload ends under the agent (it expired, was
aborted, or another run with the same identity is completing it), the agent
waits for or restarts it rather than failing. NARs larger than R2's 4.995 GiB
single-PUT limit upload this way too, up to the control plane's multipart limit
(8 GiB by default). Against a control plane without multipart support the agent
uses a single PUT, as before.

Integrity of a multipart NAR does not come from R2. R2 checks each part only
against its MD5, which catches damage in transit but is not a cryptographic
binding, and keeps no SHA-256 for the assembled object. The control plane hashes
the assembled NAR with SHA-256 against the file hash before the upload counts
and refuses to accept it on a mismatch.

### Install the GitHub App

Attestation uses the workflow's OIDC token and does not require the GitHub App.
Install the [Vega GitHub App](https://github.com/apps/vega-cache) to get a **Vega**
check on each attested commit. The check reports what was cached and links to the
build status page.

## Reproducing another build

Run the reproduce workflow against a build's provenance: the flake reference, the
attribute, and the locked revision. It rebuilds on a fresh runner under this
repository's identity and attests the result. Agreement on the output is what
promotes it to the shared cache; a mismatch is recorded as a divergence.

Reproduction is meant to be distributed. Running every build in one repository
both queues the jobs behind a single concurrency pool and defeats the point:
independence comes from distinct builders. Run the reproducer in your own
repository, where it counts as a separate, independent corroboration.

## Security

The reproducer builds code it did not write. Before invoking nix, the agent
removes the GitHub OIDC request token from the environment, so the untrusted
build cannot mint a runner-identity token. Flakes evaluate in pure mode and
builds run in the nix sandbox, so the build cannot read the attestation
credential either. The control-plane URL is fixed in the workflow, not an input,
so a caller cannot redirect the token. A self-hosted reproducer must still use
ephemeral, per-job-isolated runners, never a long-lived host.

On the publishing side, the agent scans each build's own output for credentials
before upload and warns about anything it recognises. A cache entry is
content-addressed and append-only, so a key published once cannot be withdrawn.
Detection is by specific credential formats, never by measuring randomness,
because a NAR is full of high-entropy store-path hashes. A finding warns and the
upload continues, since a false positive that blocks a deploy teaches people to
switch the scan off. Set `secret-scan: false` in `vega.yaml` to disable it. See
[Caching your builds](https://docs.vega-cache.dev/caching#secret-scan).

## Run with Nix

```
nix run github:Ad-Astra-Computing/vega-agent            # the vega CLI (default)
nix run github:Ad-Astra-Computing/vega-agent#vega -- login
nix run github:Ad-Astra-Computing/vega-agent#attest      # build and attest (CI)
nix run github:Ad-Astra-Computing/vega-agent#reproduce   # reproduce and attest (CI)
nix develop                                              # a shell with node and zstd
```

The `attest` and `reproduce` apps read their inputs from the environment, the
same variables the GitHub Action and the reproduce workflow set.

## Development

```
npm install
npm run typecheck
npm test
```

## License

BSD 3-Clause; see [LICENSE](LICENSE). This repository began from the
open-sourced garnix CI codebase (Copyright garnix, Co.). New code is Copyright
Ad Astra Computing Inc.
