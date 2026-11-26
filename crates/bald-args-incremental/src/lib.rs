//! Whether a link takes the incremental layout when its command line does
//! not say.

use bald_args_common::IcfArg;
use bald_args_state::ParseState;

/// What a link knows besides its command line.
#[derive(Clone, Copy, Debug)]
pub struct Hints {
    /// Whether the layout may be the default at all (see
    /// `bald_env::default_incremental`).
    pub allowed: bool,
    /// The compiler driver that runs the link optimizes: GCC's `-O2` in
    /// `COLLECT_GCC_OPTIONS`, which reaches the linker as no option.
    pub compiler_optimized: bool,
}

/// A native link's [`Hints`]: the test switch, and a GCC driver's `-O`.
pub fn hints() -> Hints {
    let options = bald_env::get(bald_env::Var::CollectGccOptions);
    let compiler_optimized = (options.as_deref().and_then(std::ffi::OsStr::to_str))
        .and_then(bald_gcc_options::split)
        .is_some_and(|options| bald_gcc_options::optimized(&options));
    Hints { allowed: bald_env::default_incremental(), compiler_optimized }
}

impl Default for Hints {
    fn default() -> Self {
        Self { allowed: true, compiler_optimized: false }
    }
}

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
pub fn finish(state: &mut ParseState<'_>, hints: Hints) {
    let Hints { allowed, compiler_optimized } = hints;
    if state.elf_link.incremental_explicit || allowed && state.pe.lld_link {
        return;
    }
    state.elf_link.incremental = allowed
        && !(compiler_optimized
            || state.common.relocatable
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
