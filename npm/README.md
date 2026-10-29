# npm distribution setup

This directory prepares npm packages from prebuilt release artifacts and supplies
the build and publishing tools for `.github/workflows/npm-release.yml`.
The provisional scope is `@bald-linker`; set the repository variable `NPM_SCOPE`
or pass `--scope @your-scope` locally before the first release if needed. Scope
ownership and package availability have not been established.

Each frontend has its own launcher package and payloads for each selected host:

| Package (under the selected scope) | Command | Native payload |
| --- | --- | --- |
| `bald` | `bald` (all formats) | `bald` |
| `bald-elf` | `bald-elf` | `bald-elf` |
| `bald-macho` | `bald-macho` | `bald-macho` |
| `bald-pe` | `bald-pe` | `bald-pe` |
| `bald-wasm` | `bald-wasm` | `bald-wasm` and `bald-wasm-lto` |

For example, `@bald-linker/bald-elf` depends only on packages named
`@bald-linker/bald-elf-<platform>`, and never downloads the universal linker or
other frontends. Each launcher pins its payloads to its exact version. npm
selects payloads using `os`, `cpu`, and Linux `libc` metadata in optional dependencies. See the
[npm manifest reference](https://docs.npmjs.com/cli/configuring-npm/package-json/).
The launcher reports missing payloads, unsupported hosts, and version mismatches.
There are no dependencies for the packaging tools and no lifecycle scripts.

## Stage a release

Prepare a curated artifact tree (these directories describe hosts, not linker
output targets):

```text
artifacts/
  linux-x64-gnu/
    bald/
      bin/bald
    bald-elf/
      bin/bald-elf
    bald-macho/
      bin/bald-macho
    bald-pe/
      bin/bald-pe
    bald-wasm/
      bin/bald-wasm
      bin/bald-wasm-lto
```

Each frontend directory may also contain `lib/` (release libraries and helper
catalogs), `licenses/` (dependency license texts), and `NOTICE`. These stay local
to that frontend's payload; there is no shared payload dependency.

`platforms.cjs` also maps `linux-arm64-gnu`, `linux-x64-musl`,
`linux-arm64-musl`, `darwin-x64`, `darwin-arm64`, and `win32-x64` to Rust
targets. Linux musl payloads use `x86_64-unknown-linux-musl` and
`aarch64-unknown-linux-musl`; stage them in the same frontend layout under
`artifacts/linux-x64-musl/` and `artifacts/linux-arm64-musl/`.
The launcher uses Node.js's diagnostic report to distinguish glibc from musl;
payload manifests restrict installation to the matching libc.
Windows binaries use `.exe`. Platform mappings are
packaging support, not a claim that release builds have been validated there.
Additional DLLs in each `bin/` are preserved. Only include intended release files;
the entire `bin/`, `lib/`, and `licenses/` trees are copied, following symlinks.

Build all five frontend packages with matching features and version. For a
native host with the required LLVM SDK, the existing build entry point is:

```sh
scripts/build-release.sh -p bald -p bald-elf -p bald-macho -p bald-pe -p bald-wasm
```

Stage each resulting executable under its own frontend directory.
Ship the default LTO-enabled builds. `bald`, `bald-macho`, and `bald-pe` embed
Bald's LLVM helper; `bald-elf` uses the compiler's GNU LTO plugin. Packaging
requires the extra worker only for `bald-wasm`; the universal executable handles
Wasm in-process. No package adds the worker to a native-only frontend.
LLVM/GCC runtime requirements still apply. Build production artifacts with the
intended minimum glibc/macOS/Windows baseline and verify their runtime libraries
and third-party notices before release. This setup does not bundle LLVM.

Musl releases keep LTO enabled too. Build and validate them with a musl-native
LLVM/GCC runtime and shared-library loading enabled; a fully static musl binary
cannot load LTO plugins. Merely cross-compiling a static executable from a glibc
host does not establish LTO support. The release workflow builds and smoke-tests
musl natively inside Alpine containers on matching x64 and ARM64 runners.

Generate into a new output directory, selecting only platforms ready to ship:

```sh
node npm/prepare.cjs --version 1.0.0 \
  --artifacts artifacts --output target/npm \
  --platform linux-x64-gnu --platform linux-x64-musl --platform darwin-arm64
cd target/npm/bald-elf-linux-x64-gnu
npm pack --ignore-scripts
```

By default all five frontends are prepared. To prepare only selected frontends,
repeat `--package`, for example `--package bald-elf --package bald-pe`. Only the
selected frontends' artifact directories are required. Selection applies to each
listed platform.

Run `npm pack --ignore-scripts` in each generated package directory. Output
directories use `<frontend>-<platform>` for payloads and `<frontend>` for
launchers, for example `target/npm/bald-elf-linux-x64-gnu` and
`target/npm/bald-elf`. Inspect tarballs before publishing. Versions are explicit
SemVer values, including prereleases, without build metadata or a `v` prefix.
All selected platform payloads for a frontend and version must be available
before publishing its launcher package. Choose an appropriate npm dist-tag for
prereleases. The GitHub release workflow automates these steps as described below.

## Release through GitHub

Publishing a GitHub release starts **npm release** automatically. It builds and
attaches the release tarballs; **npm publication is disabled by default**. The
publish job runs only when the repository Actions variable `NPM_PUBLISH_ENABLED`
is exactly `true`. Leave it unset while preparing the distribution.
This workflow
is the explicitly authorized exception to the repository's manual-only rule;
the other workflows remain manual. The release workflow can also be started
manually with the tag of an existing published release.

1. Update the Cargo version of all five frontend crates to the release version.
2. Commit the release tooling and changes before creating the tag. The workflow
   checks out the tag, validates versions, and pins subsequent jobs to that commit.
3. Publish a GitHub release tagged `v1.0.0` or `1.0.0`. For a prerelease such as
   `v1.0.0-rc.1`, also mark the GitHub release as a prerelease.

The workflow builds all seven host variants with default LTO enabled, strips
debug information, collects dependency license texts, and stages each frontend
separately. GNU Linux uses Ubuntu 24.04, musl uses Alpine 3.22, macOS uses macOS
15, and Windows uses Windows Server 2025 with the MSYS2 CLANG64 shared LLVM SDK.
These are deliberate runtime baselines, not promises of older OS compatibility.
LLVM remains external; the build SDK supplies each executable's embedded helper.

Every build checks `--version` and `--help`, then links LLVM bitcode through the
universal, Wasm, Mach-O and PE frontends. Linux also links and runs host programs
through both ELF-capable commands using GCC LTO. A fresh helper cache verifies
that LLVM LTO uses the embedded helper without compiling one on demand. All
builds must pass before packaging or publishing starts.

The package job attaches 40 npm tarballs (35 payloads and five launchers), plus
`npm-release.json` containing SHA-512 integrity values, to the GitHub release.
When enabled, the publish job verifies those bytes and publishes every payload
before any launcher. Stable releases use `latest`; prereleases use `next`.

### npm account setup

Confirm ownership of the chosen scope and set `NPM_SCOPE` in repository Actions
variables if changing the default. For the initial publication, supply a granular
npm token with publishing access to that scope as the Actions secret `NPM_TOKEN`.
Package/account restrictions and token permissions must allow that publication.
Set `NPM_PUBLISH_ENABLED=true` only when ready to publish; no registry or
repository settings are changed by committing this tooling.

After bootstrapping, configure an
[npm trusted publisher](https://docs.npmjs.com/trusted-publishers/) for each of
the 40 packages: GitHub owner `kevinheavey`, repository `bald`, workflow filename
`npm-release.yml`, with direct `npm publish` allowed. Then remove `NPM_TOKEN` to
use OIDC. The workflow grants `id-token: write` only to the publishing job and
uses Node.js 24 with a compatible npm CLI. Public OIDC publications receive npm
provenance automatically.
Trusted publishing requires npm 11.5.1 or newer and Node.js 22.14.0 or newer.
Create the trusted publisher configuration just before the intended publication:
npm expires new configurations that do not publish successfully within two days.

If npm publication fails partway, rerun only the failed publishing job so it
reuses the same retained tarballs. The helper skips already published versions
only when their registry integrity matches exactly; conflicting contents and
registry authentication/network errors stop publication. Build outputs are
retained for seven days and tarballs for 30 days. GitHub release assets are never
overwritten automatically; rerunning the package job after attachment requires
resolving existing assets first. No workflow is dispatched by the setup itself.

## Validate locally

```sh
npm test --prefix npm
```

Tests stage fixture executables, pack real tarballs, install them offline with
scripts disabled, and exercise all five launchers in separate consumer projects,
arguments, output, exit codes, and version checks. They assert that each payload
contains only its own linker executables, native-only packages require no Wasm
worker, and companion libraries remain in their frontend's package. These tests
validate packaging, not native linker behavior or embedded LTO capability.
Tests also cover release version checks, package inventory integrity, publishing
order, real packing of all 40 packages, and resuming an interrupted publication.
The manual-only `npm package check` workflow runs the tests with Node.js 22 and
24 on Linux, macOS and Windows; it never publishes packages or starts native
builds. Cross-platform native builds and smoke tests run in `npm release`.

Local readiness check, 2026-10-29: all 14 tests passed on Linux x64 with Node.js
24.10.0 and npm 11.6.1. Ten real Linux glibc tarballs installed offline with
scripts disabled; all five installed launchers passed `--version` and `--help`.
The installed native payloads passed the LTO smoke suite above, including
embedded LLVM helpers and runnable GCC LTO executables. This used existing local
release executables, stripped of debug information, rather than a fresh native
build. License collection succeeded for all 65 external dependencies selected
from the current Linux Cargo metadata. Other hosts still require their native
release builds and smoke checks. No workflow or publication was started.
