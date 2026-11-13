//! Which links the re-placing patch takes on, by their options alone.
//!
//! A full `--incremental` link asks this too. Where the re-placing patch
//! is to be had it lays code out as a plain link does; elsewhere each
//! `.text` section gets a slot to grow in, which is all the in-place patch
//! can do for an edit that changes a function's size.

use bald_args_elf::{Bsymbolic, LinkArgs, OutputKind};
use bald_elf_types::{Arch, SHT_X86_64_UNWIND};
use bald_input_types::FileRef;

/// Why no link with these options is re-placed, if none is.
pub fn refusal(args: &LinkArgs<'_, '_>) -> Option<&'static str> {
    let elf = args.elf;
    // A shared library whose own references bind through the loader, as
    // they do by default: `-Bsymbolic` and a dynamic list bind some of
    // them directly, which the image does not show.
    let shared = elf.output_kind == OutputKind::Shared;
    if shared && (elf.dynamic.bsymbolic != Bsymbolic::Off || elf.dynamic.dynamic_list.is_some()) {
        return Some("a shared library that binds symbolically is not re-placed");
    }
    if !matches!(elf.output_kind, OutputKind::Executable | OutputKind::Pie | OutputKind::Shared)
        || elf.script.script_sections.is_some()
        || !elf.dynamic.wrap.is_empty()
        || elf.optimization.emit_relocs
        || elf.layout.content.zero_to_bss
        || args.common.map_file.is_some()
    {
        return Some("its output kind, script or map is not re-placed");
    }
    // A patch moves no multiply-accumulate out of line.
    if elf.optimization.fix_cortex_a53_835769 {
        return Some("the Cortex-A53 erratum 835769 fix is not re-placed");
    }
    if elf.linking.retain_symbols.is_some() {
        return Some("re-placement requires an unfiltered global symbol table");
    }
    None
}

/// Whether an `--incremental` link of `files` for `arch` gives each
/// `.text` section a slot: where its edits cannot be re-placed. A patch
/// re-places only in an image with unwind tables, which no input without
/// an `.eh_frame` makes. Slots double the code of a debug build (Chrome's
/// 800 MB of it), and its link took 3.3 s where it takes 2.95 without; of
/// 109 edits replayed from the histories of three builds none was patched
/// within them.
pub fn slots(args: &LinkArgs<'_, '_>, arch: Arch, files: &[FileRef<'_>]) -> bool {
    let elf = args.elf;
    let unwinds = |file: &FileRef<'_>| {
        file.sections.iter().any(|section| {
            section.sh_type == SHT_X86_64_UNWIND && arch == Arch::X86_64 || file.section_name(section) == b".eh_frame"
        })
    };
    elf.linking.incremental
        && !elf.output_kind.is_relocatable()
        && elf.optimization.oformat.is_none()
        && (refusal(args).is_some()
            || !matches!(arch, Arch::X86_64 | Arch::Aarch64 | Arch::Riscv64)
            || !elf.layout.eh_frame_hdr
            || !files.iter().any(unwinds))
}
