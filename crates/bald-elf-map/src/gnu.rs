//! GNU ld's map rows, consumed by firmware memory and image-size tools.
use crate::{MapLayout, contribution, extra_symbols, symbol_name, symtab_value, thunks};
use bald_elf_types::{EM_ARM, STT_FUNC, STT_GNU_IFUNC};
use bald_input_types::{FileRef, InputSectionId};
use bald_resolve_types::{Definition, Resolution};
use std::io::Write;

pub fn render(files: &[FileRef], resolution: &Resolution, layout: MapLayout<'_, '_>, demangle: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let elf32 = files.first().is_some_and(|file| file.elf32);
    let width = if elf32 { 10 } else { 18 };
    let _ = writeln!(out, "\nMemory Configuration\n");
    let _ = writeln!(out, "Name             Origin             Length             Attributes");
    for region in layout.regions {
        let attributes = layout.script.and_then(|script| {
            script.regions().iter().find(|decl| decl.name == region.name).and_then(|decl| decl.attributes)
        });
        let origin = format!("{:#0width$x}", region.origin);
        let length = format!("{:#0width$x}", region.length);
        let _ = write!(out, "{:<16} {origin:<18} {length:<18} ", region.name);
        if let Some(attributes) = attributes {
            let _ = write!(out, "{attributes}");
        }
        out.push(b'\n');
    }
    let origin = format!("{:#0width$x}", 0u64);
    let length = format!("{:#0width$x}", if elf32 { u64::from(u32::MAX) } else { u64::MAX });
    let _ = writeln!(out, "{:<16} {origin:<18} {length}", "*default*");
    let _ = writeln!(out, "\nLinker script and memory map\n");

    // Group inputs once. A map is cold, but large links should not rescan
    // every input for every output section merely to print their ownership.
    let mut inputs = vec![Vec::new(); layout.outsecs.len()];
    for (fi, placements) in layout.placements.iter().enumerate() {
        for (si, _) in placements.iter().enumerate() {
            let id = InputSectionId::from_usize_unchecked(fi, si);
            if let Some((section, _, _)) = contribution(files, layout, id) {
                inputs[section.index()].push(id);
            }
        }
    }
    let mut symbols = vec![Vec::new(); layout.outsecs.len()];
    for global in &resolution.globals {
        let Definition::Section(origin) = global.def else {
            continue;
        };
        let Some(section) = files[origin.file.index()].sym_real_section(origin.sym.index()) else {
            continue;
        };
        let id = InputSectionId::new(origin.file, section);
        let output = contribution(files, layout, id)
            .map(|v| v.0)
            .or_else(|| layout.placements[origin.file.index()][section.index()].out_sec.output_section());
        let Some(output) = output else { continue };
        let mut address = symtab_value(files, layout, global);
        if files[origin.file.index()].e_machine == EM_ARM
            && matches!(files[origin.file.index()].symbols[origin.sym.index()].sym_type(), STT_FUNC | STT_GNU_IFUNC)
        {
            // GNU maps name the code location, while ELF symbols and LLD's
            // maps retain the Thumb function-pointer bit. Data is unchanged.
            address &= !1;
        }
        symbols[output.index()].push((address, global.name()));
    }
    for list in &mut symbols {
        list.sort_unstable();
    }
    let extras = extra_symbols(files, resolution, layout, false);
    let thunks = thunks(layout);
    for &id in layout.order {
        let section = &layout.outsecs[id];
        let name = String::from_utf8_lossy(&section.name);
        if name.len() > 16 {
            let _ = writeln!(out, "{name}");
            let _ = write!(out, "{:16}", "");
        } else {
            let _ = write!(out, "{name:<16}");
        }
        let _ = write!(out, "{:#0width$x} {:#10x}", section.addr, section.size);
        if section.lma.get() != section.addr {
            let _ = write!(out, " load address {:#0width$x}", section.lma.get());
        }
        out.push(b'\n');
        for &input in &inputs[id.index()] {
            let fi = input.file().index();
            let si = input.section().index();
            let object = files[fi];
            let (_, offset, size) = contribution(files, layout, input).expect("grouped contribution");
            let name = String::from_utf8_lossy(object.section_name(&object.sections[si]));
            if name.len() > 14 {
                let _ = writeln!(out, " {name}");
                let _ = write!(out, "{:16}", "");
            } else {
                let _ = write!(out, " {name:<14} ");
            }
            let _ = write!(out, "{:#0width$x} {:#10x} ", section.addr + offset, size);
            object.origin.source(object.name).with_gnu_display_bytes(|name| out.extend_from_slice(name));
            out.push(b'\n');
        }
        for &(address, name) in &symbols[id.index()] {
            let _ = writeln!(
                out,
                "                {address:#0width$x}                {}",
                String::from_utf8_lossy(&symbol_name(name, demangle, false))
            );
        }
        for &(_, address, size) in thunks.iter().filter(|(owner, _, _)| *owner == id) {
            let _ = writeln!(out, " {:14} {address:#0width$x} {size:#10x} linker stubs", format!("{name}.stub"));
        }
        for extra in extras.iter().filter(|extra| extra.output == id) {
            let _ = writeln!(
                out,
                " {:14} {:#0width$x} {:#10x} <internal>",
                if extra.file.is_some() { "COMMON" } else { ".dynbss" },
                extra.value,
                extra.size
            );
            let _ = writeln!(
                out,
                "                {:#0width$x}                {}",
                extra.value,
                String::from_utf8_lossy(&symbol_name(extra.name, demangle, false))
            );
        }
        out.push(b'\n');
    }
    // Absolute symbols need not lie inside any output section (for example a
    // firmware's stack-top symbol names the end of its MEMORY region).
    for global in &resolution.globals {
        if matches!(global.def, Definition::Absolute { .. } | Definition::LinkerDefined) {
            let _ = writeln!(
                out,
                "                {:#0width$x}                {}",
                global.value.resolved_value(),
                String::from_utf8_lossy(&symbol_name(global.name(), demangle, false))
            );
        }
    }
    out
}
