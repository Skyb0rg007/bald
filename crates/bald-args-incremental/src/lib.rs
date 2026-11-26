//! Whether a link takes the incremental layout when its command line does
//! not say.

use bald_args_common::IcfArg;
use bald_args_state::ParseState;

/// The incremental layout unless the command line asked for it or against
/// it: on, except for links that look like release builds or place sections
/// themselves. Release builds want the smallest output, which the layout's
/// slack and kept sections work against: `-O1` and above is what rustc passes
/// for them; `--gc-sections` is not, since rustc passes it to every build.
/// clang passes nothing like it for C and C++, except an LTO level for LTO
/// links (`-plugin-opt=O<n>`, `--lto-O<n>`): level 1 and above count too. A
/// `-T` script or a section address fixes where sections go, and the slack
/// would push them into each other or out of their memory regions. lld-link
/// command lines decide it in the PE driver. Without `allowed`, the default
/// is off everywhere.
pub fn finish(state: &mut ParseState<'_>, allowed: bool) {
    if state.elf_link.incremental_explicit || allowed && state.pe.lld_link {
        return;
    }
    state.elf_link.incremental = allowed
        && !(state.common.relocatable
            || state.common.strip_all
            || state.common.icf != IcfArg::None
            || state.macho.optimize > 0
            || lto_optimized(state)
            || state.script.explicit_script
            || !state.elf_layout.section_start.is_empty());
}

/// An LLVM LTO level of 1 or above: the last `O<n>` plugin option (which
/// `--lto-O<n>` adds too), or ld64's `--lto-O<n>`.
fn lto_optimized(state: &ParseState<'_>) -> bool {
    let level = |option: &str| match option {
        "O0" | "-O0" => Some(false),
        "O1" | "O2" | "O3" | "-O1" | "-O2" | "-O3" => Some(true),
        _ => None,
    };
    let last = |options: &[String]| options.iter().rev().find_map(|option| level(option));
    last(&state.elf_link.plugin_opts).or_else(|| last(&state.common.llvm_options)).unwrap_or(false)
}
