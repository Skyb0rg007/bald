pub mod asm_links;
pub mod elf_image;
pub mod elf_symbols;
pub mod gcc_links;

use std::path::PathBuf;
use std::process::{Command, Output};

pub fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from)
}

/// The host's own GNU ld, as distinct from the pinned [`gnu_ld`]: the `ld` that
/// PATH selects, which most distributions install as `/usr/bin/ld`.
pub fn host_ld() -> PathBuf {
    std::env::var_os("PATH")
        .and_then(|path| std::env::split_paths(&path).map(|dir| dir.join("ld")).find(|ld| ld.is_file()))
        .unwrap_or_else(|| PathBuf::from("/usr/bin/ld"))
}

/// The GNU ld for PPC64 that `BALD_REFERENCE_PPC64_LD` names, if any.
pub fn reference_ppc64_ld() -> Option<PathBuf> {
    std::env::var_os("BALD_REFERENCE_PPC64_LD").filter(|path| !path.is_empty()).map(PathBuf::from)
}

/// The relocation grid's GNU binutils 2.44 (scripts/reloc-grid/fetch-binutils.sh):
/// `RELOC_GRID_BINUTILS`, else `binutils-2.44` under `RELOC_GRID_WORK` or the
/// temporary directory's `reloc-grid`.
pub fn reloc_grid_binutils() -> PathBuf {
    std::env::var_os("RELOC_GRID_BINUTILS").map_or_else(
        || {
            std::env::var_os("RELOC_GRID_WORK")
                .map_or_else(|| std::env::temp_dir().join("reloc-grid"), PathBuf::from)
                .join("binutils-2.44")
        },
        PathBuf::from,
    )
}

pub fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

pub fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

pub fn works(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).output().is_ok_and(|out| out.status.success())
}
