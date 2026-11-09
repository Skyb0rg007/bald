//! Round-34 audit of GNU default library search paths (LIBSEARCH).

use bald_elf_types::Arch;

/// Severity: wrong-output (low: a library installed only in the omitted
/// directory is not found by a bare `-l`).
///
/// Reference rule: the native x86-64 GNU ld (Ubuntu binutils 2.42 `/usr/bin/ld`
/// and 2.44 `x86_64-linux-gnu-ld.bfd`), `ld --verbose | grep SEARCH_DIR`, lists
/// `=/usr/local/lib/x86_64-linux-gnu`, `=/lib/x86_64-linux-gnu`,
/// `=/usr/lib/x86_64-linux-gnu`, `=/usr/lib/x86_64-linux-gnu64`,
/// `=/usr/local/lib64`, `=/lib64`, `=/usr/lib64`, `=/usr/local/lib`, `=/lib`,
/// `=/usr/lib`, `=/usr/x86_64-linux-gnu/lib64`, `=/usr/x86_64-linux-gnu/lib`.
/// bald omits the multiarch-plus-suffix directory `/usr/lib/x86_64-linux-gnu64`
/// (and, for `-m elf_i386` on the same host, GNU's
/// `/usr/lib/x86_64-linux-gnu32`, `/usr/lib/x86_64-linux-gnu` and
/// `/usr/x86_64-linux-gnu/lib32`).
///
/// Repro: `bald --verbose | grep SEARCH_DIR` vs `ld --verbose | grep SEARCH_DIR`;
/// `libz.a` placed only in `/usr/lib/x86_64-linux-gnu64` is found by `ld -lz`
/// and not by bald.
///
/// Offending code: `crates/bald-args-gnu-defaults/src/lib.rs` `search_paths`.
#[test]
fn a34_libsearch_01_x86_64_default_search_dirs_match_gnu_ld() {
    assert_eq!(
        bald_args_gnu_defaults::search_paths(Arch::X86_64, "="),
        [
            "=/usr/local/lib/x86_64-linux-gnu",
            "=/lib/x86_64-linux-gnu",
            "=/usr/lib/x86_64-linux-gnu",
            "=/usr/lib/x86_64-linux-gnu64",
            "=/usr/local/lib64",
            "=/lib64",
            "=/usr/lib64",
            "=/usr/local/lib",
            "=/lib",
            "=/usr/lib",
            "=/usr/x86_64-linux-gnu/lib64",
            "=/usr/x86_64-linux-gnu/lib",
        ]
    );
}
