//! `-r` (relocatable) output for Mach-O: merge the inputs into one MH_OBJECT.
//!
//! This is a different output mode, not a variation on the executable one.
//! Nothing is resolved: inputs are concatenated by (segment, section) name,
//! their relocations are KEPT and rewritten rather than applied, symbols are
//! merged into one table with undefined and common symbols left for the final
//! link, and the result is an `MH_OBJECT` with a single anonymous segment —
//! the same shape an assembler emits.
//!
//! Placement is per ATOM, not per section: `split_atoms` (`--icf`'s pass,
//! reused) cuts every input at its symbols first, so an atom IS a section by
//! the time anything here runs. That is what lets a weak definition which
//! loses the merge be left out entirely rather than carried along — six C++
//! translation units instantiating the same templates went from 2.81x ld64's
//! merged object to 1.12x, and a real 175-object C++ library (libLLVMSupport)
//! from 1.06x to 1.004x. Concatenating whole sections could not do it: with no
//! symbol left on them the duplicate bodies fused onto the atom before them,
//! so not even `-dead_strip` could remove them later.
//!
//! The one genuinely delicate part is what a relocation's field holds, which
//! differs by whether the relocation names a symbol or a section:
//!
//!   * `r_extern == 1` — the field is an ADDEND, independent of where anything
//!     lands. Only `r_symbolnum` needs remapping to the merged symbol table.
//!   * `r_extern == 0` — `r_symbolnum` is a 1-based SECTION index and the
//!     field holds the target's address in the input object's own address
//!     space. Concatenation moves that target, so the stored bytes have to
//!     move with it.
//!
//! For the second case the correction is uniform across every field shape that
//! stores a plain integer: `field += delta_target`, less `delta_self` when the
//! relocation is pc-relative (the pc moved too, and whatever bias the encoding
//! adds — x86-64's `SIGNED_1`/`_2`/`_4` differ here — cancels in the
//! subtraction). A `SUBTRACTOR` contributes with the opposite sign, so a pair
//! whose halves land in differently-shifted sections still nets out correctly.
//!
//! Field shapes that are NOT a plain integer — arm64's `PAGE21`/`PAGEOFF12`/
//! `BRANCH26`, where the value lives in instruction immediate bits — are
//! rejected rather than corrupted. Clang and rustc never emit those in
//! section-based form (a survey of 600 rustc objects found 1.36M section-based
//! relocations, every one of them a non-pc-relative `UNSIGNED`), because
//! `MH_SUBSECTIONS_VIA_SYMBOLS` output names its targets with symbols.
//!
//! What this deliberately does NOT do, neither of which changes what the
//! output means:
//!
//!   * `LC_LINKER_OPTIMIZATION_HINT` is dropped. LOHs are advisory: they let a
//!     final link collapse an adrp/add pair it can prove is in range, so
//!     losing them costs a little code quality and nothing else. bald does not
//!     consume them in any output mode.
//!   * `LC_DATA_IN_CODE` is dropped, which is again what the rest of bald does
//!     with it. On the two architectures bald targets it is always empty
//!     anyway: jump tables go in `__const` with relocations rather than inline
//!     in `__text`, and across 1200 libcrypto and libLLVMSupport objects every
//!     one of these commands had `datasize` 0.
//!
//! Identical C string literals ARE coalesced, which `S_CSTRING_LITERALS`
//! permits by definition. What is not coalesced is ordinary `__const` data:
//! ld64 folds some of it, but that needs proof nothing depends on two
//! constants having distinct addresses, and a partial object is exactly the
//! input a later link might take such a difference from.

mod layout;
mod reachability;
mod relocations;

use anyhow::{Result, bail};
use std::path::Path;

use bald_macho_core::Arch;
use bald_macho_input::MachoObject;
use bald_macho_rel_support::{OutputSpec, write_output};
use bald_macho_rel_symbols::{
    SymbolInputs, SymbolPlan, build as build_symbols, merge as merge_globals,
};

/// Write the merged relocatable object.
pub fn write(
    output: &Path,
    objects: &mut [MachoObject],
    platform_version: (u32, u32, u32),
) -> Result<()> {
    let arch = validate_arch(objects)?;
    bald_macho_atoms::split_atoms(objects);
    let objects: &[MachoObject] = objects;

    let mut merged_globals = merge_globals(objects)?;
    let live = reachability::plan(objects, arch, merged_globals.demoted());
    let mut layout = layout::plan(objects, &live)?;
    let SymbolPlan {
        strtab,
        syms,
        sym_map,
    } = build_symbols(SymbolInputs {
        objects,
        merged: &mut merged_globals,
        place: &layout.place,
        out: &layout.out,
        out_number: &layout.out_number,
        carve: &live.carved_records,
    });
    relocations::rewrite(
        objects,
        arch,
        &live,
        &layout.place,
        &mut layout.out,
        &layout.out_number,
        &sym_map,
    )?;
    write_output(OutputSpec {
        output,
        objects,
        arch,
        platform_version,
        out: &mut layout.out,
        order: &layout.order,
        max_align: layout.max_align,
        filesize: layout.filesize,
        vmsize: layout.vmsize,
        syms: &syms,
        strtab: &strtab,
    })
}

fn validate_arch(objects: &[MachoObject]) -> Result<Arch> {
    let arch = objects
        .first()
        .and_then(|object| Arch::from_cputype(object.cputype))
        .ok_or_else(|| anyhow::anyhow!("no inputs, or unsupported Mach-O architecture"))?;
    for object in objects {
        if Arch::from_cputype(object.cputype) != Some(arch) {
            bail!(
                "{}: mixed or unsupported architecture (cputype {:#x})",
                object.name,
                object.cputype
            );
        }
    }
    Ok(arch)
}
