# npm distribution setup

This directory prepares npm packages from prebuilt release artifacts for
`.github/workflows/npm-release.yml`. Installer and platform packages share the
same scope, with `@bald-linker` as the default. Set the repository variable
`NPM_SCOPE` or pass `--scope @your-scope` to use another scope. Install the
default package with `npm install -g @bald-linker/bald` when npm permits its
install script. See the [install guide](INSTALL.md) for script approval and
direct platform installs.

Each frontend has its own installer package and payloads for each selected host:

| Installer package | Command | Native payload |
| --- | --- | --- |
| `@bald-linker/bald` | `bald` (all formats) | `bald` |
| `@bald-linker/bald-elf` | `bald-elf` | `bald-elf` |
| `@bald-linker/bald-macho` | `bald-macho` | `bald-macho` |
| `@bald-linker/bald-pe` | `bald-pe` | `bald-pe` |
| `@bald-linker/bald-wasm` | `bald-wasm` | `bald-wasm`, and `bald-wasm-lto` on glibc Linux |

Each installer depends on its own `@scope/<package>-<platform>` payloads, pinned
to its exact version. npm filters those through `os`, `cpu` and `libc` metadata.
The installer runs a `preinstall` script to stage the matching native executable
and its companion files before npm links the command. The installed command
does not start Node.js. Each platform package can also be installed directly
with `--ignore-scripts` and exposes the same native command.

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

`platforms.json` also maps `linux-arm64-gnu`, `linux-x64-musl`,
`linux-arm64-musl`, `darwin-x64`, `darwin-arm64`, `win32-x64`, and `win32-arm64` to Rust
targets. Linux musl payloads use `x86_64-unknown-linux-musl` and
`aarch64-unknown-linux-musl`; stage them in the same frontend layout under
`artifacts/linux-x64-musl/` and `artifacts/linux-arm64-musl/`.
The install script uses Node.js's diagnostic report to distinguish glibc from musl.
Windows binaries use `.exe`. Platform mappings are not a claim that release
builds were validated there. The entire `bin/`, `lib/` and `licenses/` trees
are copied, following symlinks, so include only intended release files.

Build the selected frontends with matching features and version. On a native host
with the required LLVM SDK, the release tool builds and stages the binaries
under `target/npm-artifacts`, collects dependency licenses, and checks LTO.
For example, on Apple Silicon:

```sh
cargo build --locked -p bald-npm-release
./target/debug/bald-npm-release build darwin-arm64
```

Set `NPM_RELEASE_PACKAGES=bald,bald-elf` to select those frontends for
`build`, `plan`, `verify`, `pack`, and `publish`. For `prepare`, pass
one `--package` per selected frontend.

Ship the default LTO-enabled builds; only `bald-wasm` needs the extra
worker. This setup does not bundle LLVM. Build production artifacts on the
intended minimum glibc/macOS/Windows baseline.

Musl releases keep LTO too, so build them natively with a musl LLVM/GCC
runtime: a fully static musl binary cannot load LTO plugins, and
cross-compiling a static executable from a glibc host does not establish LTO
support. The release workflow builds musl inside Alpine containers.

Generate into a new output directory, selecting only platforms ready to ship:

```sh
cargo run --locked -q -p bald-npm-release -- prepare --version 1.0.0 \
  --artifacts artifacts --output target/npm \
  --platform linux-x64-gnu --platform linux-x64-musl --platform darwin-arm64
cd target/npm/bald-elf-linux-x64-gnu
npm pack --ignore-scripts
```

Repeat `--package` to prepare only selected frontends. Versions are SemVer
without build metadata or a `v` prefix. All of a frontend's payloads must be
published before its installer package.

## Release through GitHub

Publishing a GitHub Release starts **npm release** automatically. The workflow
builds the tagged commit and selects the frontends whose Cargo versions match
the release tag. The umbrella `bald` version must match. Each selected package
ships to all eight hosts.

1. Update `bald` and the frontends you want to ship to the same release version
   and refresh `Cargo.lock`. For an ELF patch, for example, bump `bald` and
   `bald-elf` to `1.0.1` and leave the other frontend versions as they are.
2. Push that commit, then publish a GitHub Release tagged `v1.0.1` targeting it.
   You can create the tag in the GitHub Release form. For a prerelease such as
   `v1.0.1-rc.1`, also mark the GitHub Release as a prerelease.

The workflow builds eight host variants using Ubuntu 24.04, Alpine 3.22, macOS 15,
Windows Server 2025 with MSYS2 CLANG64, and Windows 11 on Arm with MSYS2 CLANGARM64.
It smoke-tests LTO on each and attaches nine tarballs per selected frontend
plus `npm-release.json` (SHA-512 integrity) to the release. **npm publication runs
only when the Actions variable `NPM_PUBLISH_ENABLED` is exactly `true`**.
Publishing verifies those bytes and publishes payloads before installer packages.
Stable releases use `latest` and prereleases use `next`.

For a rehearsal, run **npm release** manually with `verify_only` enabled and
leave `tag` blank. The run builds the selected branch and uploads CI artifacts.
You can also dispatch a release manually for an existing published tag. For
either manual mode, enter a `packages` list such as `bald,bald-elf`, or leave it
blank to select all five frontends.

### npm account setup

For the initial publication, supply a granular npm token as the Actions secret
`NPM_TOKEN`. The token needs publishing access to the selected npm scope.

After bootstrapping, configure an
[npm trusted publisher](https://docs.npmjs.com/trusted-publishers/) for each
installer and platform package you publish. Use GitHub owner `kevinheavey`,
repository `bald`, and workflow filename `npm-release.yml`, with direct
`npm publish` allowed. Then remove `NPM_TOKEN` to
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
cargo test --locked -p bald-npm-build -p bald-npm-release
npm test --prefix npm
```

The tests pack and install real tarballs offline with fixture executables;
they validate packaging, not native linker behavior or LTO.
