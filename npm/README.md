# npm distribution setup

This directory prepares npm packages from prebuilt release artifacts for
`.github/workflows/npm-release.yml`. The provisional scope is `@bald-linker`
(not yet owned); set the repository variable `NPM_SCOPE` or pass
`--scope @your-scope`.

Each frontend has its own launcher package and payloads for each selected host:

| Package (under the selected scope) | Command | Native payload |
| --- | --- | --- |
| `bald` | `bald` (all formats) | `bald` |
| `bald-elf` | `bald-elf` | `bald-elf` |
| `bald-macho` | `bald-macho` | `bald-macho` |
| `bald-pe` | `bald-pe` | `bald-pe` |
| `bald-wasm` | `bald-wasm` | `bald-wasm` and `bald-wasm-lto` |

Each launcher depends only on its own `<package>-<platform>` payloads, pinned
to its exact version, selected by npm through `os`, `cpu` and `libc` metadata.
There are no lifecycle scripts.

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
The launcher uses Node.js's diagnostic report to distinguish glibc from musl.
Windows binaries use `.exe`. Platform mappings are not a claim that release
builds were validated there. The entire `bin/`, `lib/` and `licenses/` trees
are copied, following symlinks, so include only intended release files.

Build all five frontend packages with matching features and version. For a
native host with the required LLVM SDK, the existing build entry point is:

```sh
scripts/build-release.sh -p bald -p bald-elf -p bald-macho -p bald-pe -p bald-wasm
```

Ship the default LTO-enabled builds; only `bald-wasm` needs the extra
worker. This setup does not bundle LLVM. Build production artifacts on the
intended minimum glibc/macOS/Windows baseline.

Musl releases keep LTO too, so build them natively with a musl LLVM/GCC
runtime: a fully static musl binary cannot load LTO plugins, and
cross-compiling a static executable from a glibc host does not establish LTO
support. The release workflow builds musl inside Alpine containers.

Generate into a new output directory, selecting only platforms ready to ship:

```sh
node npm/prepare.cjs --version 1.0.0 \
  --artifacts artifacts --output target/npm \
  --platform linux-x64-gnu --platform linux-x64-musl --platform darwin-arm64
cd target/npm/bald-elf-linux-x64-gnu
npm pack --ignore-scripts
```

Repeat `--package` to prepare only selected frontends. Versions are SemVer
without build metadata or a `v` prefix. All of a frontend's payloads must be
published before its launcher.

## Release through GitHub

Publishing a GitHub release starts **npm release** automatically (the
authorized exception to the manual-only workflow rule). It builds and attaches
the tarballs; **npm publication runs only when the Actions variable
`NPM_PUBLISH_ENABLED` is exactly `true`**.

1. Update the Cargo version of all five frontend crates to the release version.
2. Commit the release tooling and changes before creating the tag. The workflow
   checks out the tag, validates versions, and pins subsequent jobs to that commit.
3. Publish a GitHub release tagged `v1.0.0` or `1.0.0`. For a prerelease such as
   `v1.0.0-rc.1`, also mark the GitHub release as a prerelease.

The workflow builds seven host variants (Ubuntu 24.04, Alpine 3.22, macOS 15,
Windows Server 2025 with MSYS2 CLANG64; deliberate baselines, not promises of
older OS compatibility), smoke-tests LTO on each, and attaches 40 tarballs
plus `npm-release.json` (SHA-512 integrity) to the release. Publishing
verifies those bytes and publishes payloads before launchers; stable releases
use `latest`, prereleases `next`.

### npm account setup

For the initial publication, supply a granular npm token with publishing
access to the scope as the Actions secret `NPM_TOKEN`.

After bootstrapping, configure an
[npm trusted publisher](https://docs.npmjs.com/trusted-publishers/) for each of
the 40 packages: GitHub owner `kevinheavey`, repository `bald`, workflow filename
`npm-release.yml`, with direct `npm publish` allowed. Then remove `NPM_TOKEN` to
use OIDC. The workflow grants `id-token: write` only to the publishing job and
uses Node.js 24. Trusted publishing requires npm 11.5.1 or newer and Node.js 22.14.0 or newer.
Create the trusted publisher configuration just before the intended publication:
npm expires new configurations that do not publish successfully within two days.

If publication fails partway, rerun only the failed publishing job so it
reuses the retained tarballs (kept 30 days); already published versions are
skipped only when their registry integrity matches exactly. Release assets
are never overwritten, so rerunning the package job requires removing them
first.

## Validate locally

```sh
npm test --prefix npm
```

The tests pack and install real tarballs offline with fixture executables;
they validate packaging, not native linker behavior or LTO.
