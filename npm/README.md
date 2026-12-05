# npm distribution setup

This directory prepares npm packages from prebuilt release artifacts for
`.github/workflows/npm-release.yml`. Installer and platform packages share the
same scope, with `@bald-linker` as the default. Set the repository variable
`NPM_SCOPE` or pass `--scope @your-scope` to use another scope. Install the
default package with `npm install -g @bald-linker/bald` when npm permits its
install script. See the [installation instructions](../README.md#npm) for
script approval. Install the matching platform package directly to use `--ignore-scripts`.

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

Build the selected frontends with the release features. On a native host
with the required LLVM SDK, the release tool builds and stages the binaries
under `target/npm-artifacts`, collects dependency licenses, and checks LTO.
For example, on Apple Silicon:

```sh
cargo build --locked -p bald-npm-release
./target/debug/bald-npm-release build darwin-arm64
```

Set `NPM_RELEASE_PACKAGES=bald,bald-elf` to select those frontends for
`build`, `plan`, `verify`, and `pack`.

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

Repeat `--package` to prepare only selected frontends at the version passed to
`--version`. To prepare frontends at different versions, use
`--versions '{"bald":"1.0.2","bald-elf":"2.0.0"}'` to supply both the selection
and each version. Versions are SemVer without build metadata or a `v` prefix.

## Release through GitHub

Publishing a GitHub Release starts **npm release** automatically. The workflow
builds the tagged commit and compares each frontend's Cargo version against the
published GitHub Release with the highest SemVer below the new tag. Versions
that increased are selected. The first release selects all five frontends.
Every release includes the umbrella `bald`, and its Cargo version determines
the GitHub tag. Each selected frontend ships its own version to all eight hosts.

1. Bump `bald` and the frontends you want to ship and refresh `Cargo.lock`.
   For an ELF-only breaking change, for example, bump `bald` to `1.0.2` and
   `bald-elf` to `2.0.0` and leave the other frontend versions as they are.
2. Push that commit, then publish a GitHub Release tagged `v1.0.2` targeting it.
   You can create the tag in the GitHub Release form. For a prerelease such as
   `v1.0.2-rc.1`, also mark the GitHub Release as a prerelease.

The workflow builds eight host variants using Ubuntu 24.04, Alpine 3.22, macOS 15,
Windows Server 2025 with MSYS2 CLANG64, and Windows 11 on Arm with MSYS2 CLANGARM64.
It smoke-tests LTO on each and attaches nine tarballs per selected frontend
plus `npm-release.json` (SHA-512 integrity) to the release. **npm publication runs
only when the Actions variable `NPM_PUBLISH_ENABLED` is exactly `true`**.
The eight native tarballs per frontend also serve Cargo Binstall. Their release
asset names use `<crate>-<rust-target>-v<crate-version>.tgz`, and Binstall
extracts the commands from `package/bin/`. They are available as soon as the
GitHub assets are attached, independently of npm publication.

Publishing verifies those bytes and publishes payloads before installer packages.
Each package uses its own version to determine the npm dist-tag. Stable package
versions use `latest` and prerelease package versions use `next`.

For a rehearsal, run **npm release** manually with `verify_only` enabled and
leave `tag` blank. The run builds the selected branch and uploads CI artifacts.
You can also dispatch a release manually for an existing published tag. Leave
`packages` blank to reuse the release's attached tarballs and package versions.
If the release has no inventory attached, enter a list such as `bald,bald-elf`
or leave it blank to select all five frontends. Rehearsals use the same list
and default to all five.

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

If attachment or publication fails partway, rerun the failed jobs to reuse the
retained tarballs (kept 30 days). The workflow skips GitHub assets and npm
versions whose checksums match the retained artifacts. It stops on a checksum
mismatch before writing to GitHub or npm in the affected job. Once the release
has its inventory and tarballs attached, you can rerun the workflow or dispatch
it for that tag to publish the same bytes. This also works after the CI
artifacts expire or after enabling npm publication later.

## Validate locally

```sh
cargo test --locked -p bald-npm-build -p bald-npm-release
npm test --prefix npm
```

The tests pack and install real tarballs offline with fixture executables;
they validate packaging, not native linker behavior or LTO.
