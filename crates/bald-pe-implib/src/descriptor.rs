//! The long-format members an MSVC-style import library opens with: the
//! DLL's import descriptor, the descriptor table's terminator and the DLL's
//! lookup-table terminator, laid out as llvm-dlltool and lld-link /implib
//! write them. Linkers that import through objects (GNU ld turns each short
//! import into one that references `__IMPORT_DESCRIPTOR_<dll>`) need them.

use anyhow::Result;
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_AMD64_ADDR32NB, IMAGE_REL_ARM64_ADDR32NB,
    IMAGE_REL_I386_DIR32NB, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
    IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC,
};
use bald_error::implementation::integer_context as int_context;
use bstr::ByteSlice;

const IMAGE_SYM_CLASS_SECTION: u8 = 104;
const ALIGN_2: u32 = 0x0020_0000;
const ALIGN_4: u32 = 0x0030_0000;
const ALIGN_8: u32 = 0x0040_0000;
const DATA: u32 = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

pub(crate) struct Section<'a> {
    pub(crate) name: &'a [u8; 8],
    pub(crate) data: Vec<u8>,
    /// Offset, symbol index, type.
    pub(crate) relocations: Vec<(u32, u32, u16)>,
    pub(crate) characteristics: u32,
}

/// Name, section number (0 undefined), storage class.
type Symbol<'a> = (&'a [u8], i16, u8);

/// The three members and the symbols each defines, in archive order.
pub(crate) fn members(machine: u16, dll_name: &[u8], gnu: bool) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    // llvm's sys::path::stem: `nd.dll` is `nd`.
    let library = dll_name.rfind_byte(b'.').map_or(dll_name, |at| &dll_name[..at]);
    let mut gnu_library = Vec::new();
    if gnu && machine == bald_coff_types::IMAGE_FILE_MACHINE_I386 {
        gnu_library.push(b'_');
    }
    if gnu {
        gnu_library.extend(dll_name.iter().map(|&c| if c.is_ascii_alphanumeric() { c } else { b'_' }));
    }
    let library = if gnu { gnu_library.as_slice() } else { library };
    let descriptor = if gnu { gnu_descriptor_name(library, machine) } else { descriptor_name(library, false) };
    let null_descriptor = if gnu { b"_head_bald_null_iname".to_vec() } else { b"__NULL_IMPORT_DESCRIPTOR".to_vec() };
    let null_thunk = if gnu {
        bstr::concat([library, b"_iname".as_slice()])
    } else {
        bstr::concat([b"\x7f".as_slice(), library, b"_NULL_THUNK_DATA".as_slice()])
    };
    let wide = matches!(machine, IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64);
    let rva = match machine {
        IMAGE_FILE_MACHINE_AMD64 => IMAGE_REL_AMD64_ADDR32NB,
        IMAGE_FILE_MACHINE_ARM64 => IMAGE_REL_ARM64_ADDR32NB,
        _ => IMAGE_REL_I386_DIR32NB,
    };
    let mut name = dll_name.as_bytes().to_vec();
    name.push(0);
    // The descriptor's name, lookup-table and address-table RVAs.
    let anchor = |name| Section {
        name,
        data: Vec::new(),
        relocations: Vec::new(),
        characteristics: if wide { ALIGN_8 } else { ALIGN_4 } | DATA,
    };
    let head = if gnu {
        object(
            machine,
            &[
                Section {
                    name: b".idata$2",
                    data: vec![0; 20],
                    relocations: vec![(12, 2, rva), (0, 3, rva), (16, 4, rva)],
                    characteristics: ALIGN_4 | DATA,
                },
                anchor(b".idata$4"),
                anchor(b".idata$5"),
            ],
            &[
                (&descriptor, 1, IMAGE_SYM_CLASS_EXTERNAL),
                (b".idata$2", 1, IMAGE_SYM_CLASS_SECTION),
                (&null_thunk, 0, IMAGE_SYM_CLASS_EXTERNAL),
                (b".idata$4", 2, IMAGE_SYM_CLASS_STATIC),
                (b".idata$5", 3, IMAGE_SYM_CLASS_STATIC),
            ],
        )?
    } else {
        object(
            machine,
            &[
                Section {
                    name: b".idata$2",
                    data: vec![0; 20],
                    relocations: vec![(12, 2, rva), (0, 3, rva), (16, 4, rva)],
                    characteristics: ALIGN_4 | DATA,
                },
                Section {
                    name: b".idata$6",
                    data: std::mem::take(&mut name),
                    relocations: Vec::new(),
                    characteristics: ALIGN_2 | DATA,
                },
            ],
            &[
                (&descriptor, 1, IMAGE_SYM_CLASS_EXTERNAL),
                (b".idata$2", 1, IMAGE_SYM_CLASS_SECTION),
                (b".idata$6", 2, IMAGE_SYM_CLASS_STATIC),
                (b".idata$4", 0, IMAGE_SYM_CLASS_SECTION),
                (b".idata$5", 0, IMAGE_SYM_CLASS_SECTION),
                (&null_descriptor, 0, IMAGE_SYM_CLASS_EXTERNAL),
                (&null_thunk, 0, IMAGE_SYM_CLASS_EXTERNAL),
            ],
        )?
    };
    let terminator = object(
        machine,
        &[Section { name: b".idata$3", data: vec![0; 20], relocations: Vec::new(), characteristics: ALIGN_4 | DATA }],
        &[(&null_descriptor, 1, IMAGE_SYM_CLASS_EXTERNAL)],
    )?;
    let slot = |name| Section {
        name,
        data: vec![0; if wide { 8 } else { 4 }],
        relocations: Vec::new(),
        characteristics: if wide { ALIGN_8 } else { ALIGN_4 } | DATA,
    };
    let thunk = if gnu {
        object(
            machine,
            &[
                slot(b".idata$5"),
                slot(b".idata$4"),
                Section { name: b".idata$7", data: name, relocations: Vec::new(), characteristics: ALIGN_2 | DATA },
                Section {
                    name: b".idata$3",
                    data: vec![0; 20],
                    relocations: Vec::new(),
                    characteristics: ALIGN_4 | DATA,
                },
            ],
            &[(&null_thunk, 3, IMAGE_SYM_CLASS_EXTERNAL)],
        )?
    } else {
        object(machine, &[slot(b".idata$5"), slot(b".idata$4")], &[(&null_thunk, 1, IMAGE_SYM_CLASS_EXTERNAL)])?
    };
    Ok(vec![(head, descriptor), (terminator, null_descriptor), (thunk, null_thunk)])
}

/// A COFF object: header, section headers, each section's data and
/// relocations, the symbol table and the string table.
pub(crate) fn object(machine: u16, sections: &[Section<'_>], symbols: &[Symbol<'_>]) -> Result<Vec<u8>> {
    let wide = matches!(machine, IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64);
    let u32_of = |n: usize| u32::try_from(n).map_err(|e| int_context(e, "import descriptor exceeds u32"));
    let mut offset = 20 + 40 * sections.len();
    let mut placed = Vec::with_capacity(sections.len());
    for section in sections {
        let relocations = offset + section.data.len();
        placed.push((offset, relocations));
        offset = relocations + 10 * section.relocations.len();
    }
    let safe_seh = machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    let symbol_count = symbols.len() + usize::from(safe_seh);
    let mut out = Vec::with_capacity(offset + 18 * symbol_count + 64);
    // Append complete fixed-size COFF records so each record pays one
    // capacity check rather than one for every integer field.
    let mut header = [0; 20];
    header[..2].copy_from_slice(&machine.to_le_bytes());
    header[2..4].copy_from_slice(&u16::try_from(sections.len())?.to_le_bytes());
    header[8..12].copy_from_slice(&u32_of(offset)?.to_le_bytes());
    header[12..16].copy_from_slice(&u32_of(symbol_count)?.to_le_bytes());
    // LLVM leaves 64-bit import objects unflagged; 32-bit objects use 32BIT_MACHINE.
    header[18..20].copy_from_slice(&(if wide { 0u16 } else { 0x100 }).to_le_bytes());
    out.extend_from_slice(&header);
    for (section, &(data, relocations)) in sections.iter().zip(&placed) {
        let mut header = [0; 40];
        header[..8].copy_from_slice(section.name);
        header[16..20].copy_from_slice(&u32_of(section.data.len())?.to_le_bytes());
        header[20..24].copy_from_slice(&u32_of(data)?.to_le_bytes());
        let relocations = if section.relocations.is_empty() { 0 } else { relocations };
        header[24..28].copy_from_slice(&u32_of(relocations)?.to_le_bytes());
        header[32..34].copy_from_slice(&u16::try_from(section.relocations.len())?.to_le_bytes());
        header[36..40].copy_from_slice(&section.characteristics.to_le_bytes());
        out.extend_from_slice(&header);
    }
    for section in sections {
        out.extend_from_slice(&section.data);
        for &(at, symbol, kind) in &section.relocations {
            let mut record = [0; 10];
            record[..4].copy_from_slice(&at.to_le_bytes());
            record[4..8].copy_from_slice(&symbol.to_le_bytes());
            record[8..10].copy_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&record);
        }
    }
    let mut strings = Vec::new();
    for &(name, section, class) in symbols {
        let mut record = [0; 18];
        if name.len() <= 8 {
            record[..name.len()].copy_from_slice(name);
        } else {
            record[4..8].copy_from_slice(&u32_of(4 + strings.len())?.to_le_bytes());
            strings.extend_from_slice(name);
            strings.push(0);
        }
        if name.starts_with(b"__nm_") {
            record[8..12].copy_from_slice(&2u32.to_le_bytes());
        }
        record[12..14].copy_from_slice(&section.to_le_bytes());
        record[16] = class;
        out.extend_from_slice(&record);
    }
    if safe_seh {
        // Descriptors and import jumps cannot register exception handlers.
        let mut record = [0; 18];
        record[..8].copy_from_slice(b"@feat.00");
        record[8..12].copy_from_slice(&1u32.to_le_bytes());
        record[12..14].copy_from_slice(&(-1i16).to_le_bytes());
        record[16] = 3; // static absolute symbol
        out.extend_from_slice(&record);
    }
    out.extend_from_slice(&u32_of(4 + strings.len())?.to_le_bytes());
    out.extend_from_slice(&strings);
    Ok(out)
}

/// GNU's head symbol: `_head_` plus the DLL's symbol name, i386's leading
/// underscore going first (`__head_d_dll`, not `_head__d_dll`).
pub(crate) fn gnu_descriptor_name(library: &[u8], machine: u16) -> Vec<u8> {
    match library.strip_prefix(b"_").filter(|_| machine == bald_coff_types::IMAGE_FILE_MACHINE_I386) {
        Some(name) => bstr::concat([b"__head_".as_slice(), name]),
        None => descriptor_name(library, true),
    }
}

pub(crate) fn descriptor_name(library: &[u8], gnu: bool) -> Vec<u8> {
    bstr::concat([if gnu { b"_head_".as_slice() } else { b"__IMPORT_DESCRIPTOR_".as_slice() }, library])
}
