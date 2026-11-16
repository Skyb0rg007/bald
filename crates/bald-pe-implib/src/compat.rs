//! GNU's compatibility import symbols must share the actual IAT slot.
use crate::descriptor::{Section, object};
use anyhow::{Result, bail};
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386, IMAGE_REL_AMD64_ADDR32NB,
    IMAGE_REL_AMD64_REL32, IMAGE_REL_ARM64_ADDR32NB, IMAGE_REL_ARM64_PAGEBASE_REL21, IMAGE_REL_ARM64_PAGEOFFSET_12L,
    IMAGE_REL_I386_DIR32, IMAGE_REL_I386_DIR32NB,
};
use bald_pe_write_types::ExportSymbol;
use std::collections::HashSet;

pub(super) fn members(
    machine: u16,
    dll: &[u8],
    exports: &[ExportSymbol],
    leading_underscore: bool,
    compat_symbols: bool,
) -> Result<crate::Members> {
    let (rva, wide) = match machine {
        IMAGE_FILE_MACHINE_AMD64 => (IMAGE_REL_AMD64_ADDR32NB, true),
        IMAGE_FILE_MACHINE_ARM64 => (IMAGE_REL_ARM64_ADDR32NB, true),
        IMAGE_FILE_MACHINE_I386 => (IMAGE_REL_I386_DIR32NB, false),
        _ => bail!("unsupported PE compatibility import-library machine {machine:#x}"),
    };
    anyhow::ensure!(!dll.contains(&0), "PE import-library DLL name contains a NUL byte");
    let mut members = Vec::new();
    let mut index = Vec::new();
    for (bytes, name) in crate::descriptor::members(machine, dll, true)? {
        index.push((name, members.len()));
        members.push(bytes);
    }
    let exported: HashSet<&[u8]> = exports.iter().filter(|s| !s.private).map(|s| s.name.as_slice()).collect();
    // Hints index the DLL's sorted name table, rather than its ordinal table.
    // PRIVATE exports remain in that table; NONAME exports do not.
    // The linker's export plan is already in name-table order. Count that
    // stream once; preserve unsorted/duplicate-name helper inputs too.
    let sorted = exports.is_sorted_by(|a, b| a.name < b.name);
    let mut named = Vec::new();
    if !sorted {
        named.extend(exports.iter().filter(|s| !s.noname).map(|s| s.name.as_slice()));
        named.sort_unstable();
    }
    let mut next_named = 0usize;
    let mut library = Vec::new();
    if machine == IMAGE_FILE_MACHINE_I386 {
        library.push(b'_');
    }
    library.extend(dll.iter().map(|&c| if c.is_ascii_alphanumeric() { c } else { b'_' }));
    let descriptor = crate::descriptor::gnu_descriptor_name(&library, machine);
    for export in exports {
        let table_index = next_named;
        next_named += usize::from(!export.noname);
        if export.private {
            continue;
        }
        let (name, kind) = bald_pe_implib_names::import_symbol(
            if leading_underscore { IMAGE_FILE_MACHINE_I386 } else { machine },
            export,
            &exported,
        );
        let import = export
            .import_name()
            .or_else(|| export.export_as())
            .unwrap_or_else(|| bald_pe_implib_names::renames::applied(kind, &name));
        anyhow::ensure!(!name.contains(&0) && !import.contains(&0), "PE import symbol contains a NUL byte");
        let imp = bstr::concat([b"__imp_".as_slice(), name.as_slice()]);
        // GNU's `___imp_` precedes the C name: i386's `_cfun` is `___imp_cfun`.
        let c_name = if leading_underscore { name.strip_prefix(b"_").unwrap_or(&name) } else { &name };
        let compat = bstr::concat([b"___imp_".as_slice(), c_name]);
        // Both exported pointer symbols name offset zero of .idata$5.
        let mut symbols = vec![(imp.as_slice(), 1, 2), (b".idata$6".as_slice(), 3, 3), (descriptor.as_slice(), 0, 2)];
        if compat_symbols {
            symbols.push((compat.as_slice(), 1, 2));
        }
        let mut slot = vec![0; if wide { 8 } else { 4 }];
        let relocs = if export.noname {
            let ordinal = u64::from(export.ordinal) | if wide { 1u64 << 63 } else { 1u64 << 31 };
            let width = slot.len();
            slot.copy_from_slice(&ordinal.to_le_bytes()[..width]);
            Vec::new()
        } else {
            vec![(0, 1, rva)]
        };
        let name_index = if export.noname {
            0
        } else if sorted {
            table_index
        } else {
            named.partition_point(|name| *name < export.name.as_slice())
        };
        let mut hint = u16::try_from(name_index)?.to_le_bytes().to_vec();
        hint.extend_from_slice(import);
        hint.push(0);
        if hint.len() % 2 != 0 {
            hint.push(0);
        }
        let data = 0xc0000040 | if wide { 0x00400000 } else { 0x00300000 };
        let mut sections = vec![
            Section { name: b".idata$5", data: slot.clone(), relocations: relocs.clone(), characteristics: data },
            Section { name: b".idata$4", data: slot, relocations: relocs, characteristics: data },
            Section { name: b".idata$6", data: hint, relocations: Vec::new(), characteristics: 0xc0200040 },
        ];
        // A relocation keeps the descriptor dependency alive through
        // strip --strip-unneeded, including for ordinal/data imports.
        sections.push(Section {
            name: b".idata$7",
            data: vec![0; 4],
            relocations: vec![(0, 2, rva)],
            characteristics: 0xc0300040,
        });
        if export.is_data && !export.noname {
            let marker = bstr::concat([b"__nm_".as_slice(), name.as_slice()]);
            symbols.push((import, 3, 2));
            symbols.last_mut().unwrap().0 = &marker;
            index.push((marker.clone(), members.len()));
            members.push(object(machine, &sections, &symbols)?);
            index.push((imp.clone(), members.len() - 1));
            if compat_symbols {
                index.push((compat.clone(), members.len() - 1));
            }
            continue;
        }
        if !export.is_data {
            let (code, relocations) = match machine {
                IMAGE_FILE_MACHINE_AMD64 => (vec![0xff, 0x25, 0, 0, 0, 0], vec![(2, 0, IMAGE_REL_AMD64_REL32)]),
                IMAGE_FILE_MACHINE_I386 => (vec![0xff, 0x25, 0, 0, 0, 0], vec![(2, 0, IMAGE_REL_I386_DIR32)]),
                _ => (
                    [0x90000010u32, 0xf9400210, 0xd61f0200].into_iter().flat_map(u32::to_le_bytes).collect(),
                    vec![(0, 0, IMAGE_REL_ARM64_PAGEBASE_REL21), (4, 0, IMAGE_REL_ARM64_PAGEOFFSET_12L)],
                ),
            };
            sections.push(Section { name: b".text\0\0\0", data: code, relocations, characteristics: 0x60300020 });
            symbols.push((name.as_slice(), 5, 2));
            index.push((name.to_vec(), members.len()));
        }
        index.push((imp.clone(), members.len()));
        if compat_symbols {
            index.push((compat.clone(), members.len()));
        }
        members.push(object(machine, &sections, &symbols)?);
    }
    Ok((members, index))
}
