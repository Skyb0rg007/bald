//! Read-only warm-relink cache probes shared by linker backends.

use bald_args_common::{Input, InputKind};
use bald_fast_relink_cache::{
    fast_relink, fast_relink_with_routes, fast_relink_within, foreign_relink, null_relink, replace_relink,
};
use bald_fast_relink_plan::{FastRelinkMiss, FastVerdict, ForeignVerdict};
use bald_input_cache_state::{CacheRead, CacheRecorder};
use bald_layout_bin_names::is_crt_list_file;
use bald_script_sections::{Command, InputSpec, SecCommand, Sections};
use bald_script_sort_kind::FileSort;
use std::borrow::Cow;

pub fn direct_input_paths<'view, 'arg: 'view>(inputs: &'view [Input<'arg>]) -> impl Iterator<Item = &'arg str> + 'view {
    inputs.iter().filter_map(|input| match (&input.kind, input.direct) {
        (InputKind::File(Cow::Borrowed(path)), true) => Some(*path),
        _ => None,
    })
}

pub fn cached_fast_relink(cache: CacheRead<'_>, inputs: &[Input<'_>]) -> FastVerdict {
    fast_relink(cache, &|| direct_input_paths(inputs).collect())
}

/// Stop changed-input inspection on routes the current backend cannot consume.
pub fn cached_fast_relink_with_routes(
    cache: CacheRead<'_>,
    inputs: &[Input<'_>],
    allow_deferred_routes: bool,
) -> FastVerdict {
    fast_relink_with_routes(cache, &|| direct_input_paths(inputs).collect(), allow_deferred_routes)
}

/// [`cached_fast_relink_with_routes`] for changed inputs of `limit` bytes
/// at most.
pub fn cached_fast_relink_within(
    cache: CacheRead<'_>,
    inputs: &[Input<'_>],
    allow_deferred_routes: bool,
    limit: u64,
) -> FastVerdict {
    fast_relink_within(cache, &|| direct_input_paths(inputs).collect(), allow_deferred_routes, limit)
}

/// Prove unchanged inputs without constructing a patch after content drift.
pub fn cached_null_relink(cache: CacheRead<'_>, inputs: &[Input<'_>], changed: FastRelinkMiss) -> FastVerdict {
    null_relink(cache, &|| direct_input_paths(inputs).collect(), changed)
}

/// [`cached_fast_relink`] for a backend that patches its own output.
pub fn cached_foreign_relink(
    cache: CacheRead<'_>,
    inputs: &[Input<'_>],
    fixed_macho_inputs: Option<&dyn bald_fast_relink_plan::ResizeProof>,
) -> ForeignVerdict {
    foreign_relink(cache, &|| direct_input_paths(inputs).collect(), fixed_macho_inputs)
}

/// [`cached_foreign_relink`] for the ELF re-placing patch.
pub fn cached_replace_relink(cache: CacheRead<'_>, inputs: &[Input<'_>]) -> ForeignVerdict {
    replace_relink(cache, &|| direct_input_paths(inputs).collect())
}

/// Whether an ELF link's output depends on its direct inputs' names through
/// its options: a linker-script input spec naming files (or ordering by file
/// name), an `--exclude-libs` archive list, `--remap-inputs` globs, or a
/// `-b binary` input, whose symbols are named after its path. Such a link
/// must not take the positional-rename identity.
pub fn elf_input_names_matter(
    script: Option<&Sections>,
    exclude_libs: &[String],
    remap_inputs: &[(Vec<u8>, std::path::PathBuf, usize)],
    inputs: &[Input<'_>],
) -> bool {
    let named = |spec: &InputSpec| !spec.file.is_any() || !spec.exclude.is_empty() || spec.file_sort != FileSort::None;
    let script_names = script.is_some_and(|script| {
        script.commands().iter().any(|command| match command {
            Command::Discard(specs) => specs.iter().any(named),
            Command::Output(section) => section.body.iter().any(|command| match command {
                SecCommand::Input(spec) => named(spec),
                SecCommand::Assign(_) | SecCommand::Data(_) | SecCommand::Fill(_) => false,
            }),
            Command::Assign(_) | Command::Assert(..) => false,
        })
    });
    script_names
        || exclude_libs.iter().any(|name| name != "ALL")
        || !remap_inputs.is_empty()
        || inputs.iter().any(|input| input.binary)
}

/// Store no rename identity when an implicit linker script — one read as an
/// input file, so after the argument hashes were chosen — names files in its
/// SECTIONS (see [`elf_input_names_matter`]).
pub fn veto_rename_for_script(cache: CacheRecorder<'_>, script: Option<&Sections>) {
    if script.is_some() && elf_input_names_matter(script, &[], &[], &[]) {
        bald_input_cache_state::veto_rename(cache);
    }
}

/// Whether every direct input a cache hit renamed is one whose name cannot
/// reach the output: a relocatable ELF object or a regular archive. A shared
/// library without `DT_SONAME` is recorded in `DT_NEEDED` by the name it was
/// given, a thin archive finds its members beside itself, and a linker
/// script resolves its entries from its own directory, so a renamed one of
/// those (or anything unreadable) needs a full link. So does an object
/// renamed into or out of the crtbegin/crtend set, whose `.ctors`/`.dtors`
/// are routed by that name.
pub fn renames_are_name_free(verdict: &FastVerdict, root: Option<&std::path::Path>) -> bool {
    let rename = match verdict {
        FastVerdict::Null(plan) => plan.rename.as_ref(),
        FastVerdict::Patch(plan) => plan.cache.rename.as_ref(),
        FastVerdict::Full(_) => None,
    };
    rename.is_none_or(|rename| {
        rename.renamed.iter().all(|(old, path)| {
            if is_crt_list_file(old) || is_crt_list_file(path) {
                return false;
            }
            let mut head = [0u8; 18];
            std::fs::File::open(bald_chroot::resolve(root, std::path::Path::new(path)))
                .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut head))
                .is_ok_and(|()| {
                    let elf_rel = match head[5] {
                        1 => u16::from_le_bytes([head[16], head[17]]),
                        _ => u16::from_be_bytes([head[16], head[17]]),
                    } == 1;
                    head.starts_with(b"!<arch>\n") || (head.starts_with(b"\x7fELF") && elf_rel)
                })
        })
    })
}
