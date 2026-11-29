# Bald's private Rayon dependency

This directory vendors Rayon 1.12.0 from crates.io under its upstream
MIT/Apache-2.0 licenses. Rust sources are unchanged. `Cargo.toml.orig` records
the upstream manifest.
The package description marks this private fork as unsupported for external use.
Manifest lint settings silence unused-import and deprecation warnings from
unchanged upstream code on newer Rust compilers.

The package is named `bald-rayon` and its core dependency points directly to
`../rayon-core` (`bald-rayon-core`). The library names remain `rayon` and
`rayon_core`. This makes Bald's existing scheduling extensions available to
external library consumers without asking them for a Cargo patch. Private
package and `links` identities allow an embedding application's upstream Rayon
to coexist, with its own worker registry and global pool.

The manifest excludes upstream's `Cargo.toml.orig` and `.cargo_vcs_info.json`
from the published package, since Cargo reserves both names for files it writes.
