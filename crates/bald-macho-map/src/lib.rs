use bald_macho_core::{Arch, MachoPlacements, OutSec};
use bald_macho_dylib::MachoDylib;
use bald_macho_ids::{AtomId, OutputSectionId};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, NameTable};
use std::path::Path;

pub struct MapInputs<'a> {
    pub output: &'a Path,
    pub arch: Arch,
    pub objects: &'a [MachoObject<'a>],
    pub dylibs: &'a [MachoDylib],
    pub out_secs: &'a [OutSec],
    pub sec_order: &'a [OutputSectionId],
    pub placements: &'a MachoPlacements,
    pub names: &'a NameTable,
    pub common_syms: &'a [(NameId, u64, u8)],
}

/// Render a link map in ld64's format: which inputs took part, where each
/// output section landed, and the address and size of every symbol.
///
/// Sizes come from the gap to the next symbol in the same output section,
/// which is what an atom occupies — there is no size field in a Mach-O symbol
/// table to read one from.
pub fn render_map(inputs: &MapInputs<'_>) -> String {
    let &MapInputs {
        output,
        arch,
        objects,
        dylibs,
        out_secs,
        sec_order,
        placements,
        names,
        common_syms,
    } = inputs;
    use std::fmt::Write;
    let mut m = String::new();
    let _ = writeln!(m, "# Path: {}", output.display());
    let _ = writeln!(
        m,
        "# Arch: {}",
        match arch {
            Arch::Arm64 => "arm64",
            Arch::X86_64 => "x86_64",
        }
    );
    // File 0 is everything the linker made up: stubs, the GOT, unwind tables.
    let _ = writeln!(m, "# Object files:");
    let _ = writeln!(m, "[  0] linker synthesized");
    for (i, o) in objects.iter().enumerate() {
        let _ = writeln!(m, "[{:3}] {}", i + 1, o.name);
    }
    for (i, d) in dylibs.iter().enumerate() {
        let _ = writeln!(m, "[{:3}] {}", objects.len() + i + 1, d.install_name);
    }

    let _ = writeln!(m, "# Sections:");
    let _ = writeln!(m, "# Address\tSize    \tSegment\tSection");
    for &si in sec_order {
        let s = &out_secs[si.index()];
        if s.size == 0 {
            continue;
        }
        let _ = writeln!(
            m,
            "{:#011x}\t{:#010x}\t{}\t{}",
            s.addr, s.size, s.segname, s.sectname
        );
    }

    // (address, output section, file index, name)
    let mut syms: Vec<(u64, OutputSectionId, usize, &[u8])> = Vec::new();
    for (oi, obj) in objects.iter().enumerate() {
        for (syi, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_defined_sect() {
                continue;
            }
            let name = obj.sym_name(sym);
            // Assembler temporaries (`ltmp0`, `L_.str`) are not places anyone
            // reads a map to find, and because they sit at the same address
            // as the real symbol they would take its SIZE — leaving every
            // function in the map reading 0. ld64 leaves them out too.
            if name.is_empty() || name.starts_with(b"l") || name.starts_with(b"L") {
                continue;
            }
            let isect = obj.sym_sect[syi].index();
            let (Some(sec), Some(pl)) = (
                obj.sections.get(isect),
                placements.get(AtomId::from_indices_unchecked(oi, isect)),
            ) else {
                continue;
            };
            let addr =
                out_secs[pl.out_sec.index()].addr + pl.offset + sym.n_value.wrapping_sub(sec.addr);
            syms.push((addr, pl.out_sec, oi + 1, name));
        }
    }
    for (name, addr, _) in common_syms {
        if let Some(si) = out_secs.iter().position(|s| s.sectname == "__common") {
            syms.push((
                *addr,
                OutputSectionId::from_usize_unchecked(si),
                0,
                &names[*name],
            ));
        }
    }
    syms.sort_unstable();
    let _ = writeln!(m, "# Symbols:");
    let _ = writeln!(m, "# Address\tSize    \tFile  Name");
    for k in 0..syms.len() {
        let (addr, osec, file, name) = syms[k];
        // The next symbol IN THE SAME output section bounds this one; the
        // section's end bounds the last of them.
        let end = syms
            .get(k + 1)
            .filter(|n| n.1 == osec)
            .map(|n| n.0)
            .unwrap_or(out_secs[osec.index()].addr + out_secs[osec.index()].size);
        let _ = writeln!(
            m,
            "{addr:#011x}\t{:#010x}\t[{file:3}] {}",
            end.saturating_sub(addr),
            String::from_utf8_lossy(name)
        );
    }
    m
}
