//! GNU default-script statement ordering shared by placement and fragments.
const STATEMENTS: &[&[u8]] = &[
    b".interp",
    b".note",
    b".hash",
    b".gnu.hash",
    b".dynsym",
    b".dynstr",
    b".gnu.version",
    b".gnu.version_d",
    b".gnu.version_r",
    b".rela.dyn",
    b".rel.dyn",
    b".rela.plt",
    b".rel.plt",
    b".relr.dyn",
    b".relr.auth.dyn",
    b".init",
    b".plt",
    b".iplt",
    b".plt.got",
    b".plt.sec",
    b".text",
    b".fini",
    b".rodata",
    b".rodata1",
    b".eh_frame_hdr",
    b".eh_frame",
    b".sframe",
    b".gcc_except_table",
    b".gnu_extab",
    b".exception_ranges",
    b".eh_frame.rw",
    b".sframe.rw",
    b".gnu_extab.rw",
    b".gcc_except_table.rw",
    b".exception_ranges.rw",
    b".tdata",
    b".tbss",
    b".preinit_array",
    b".init_array",
    b".fini_array",
    b".ctors",
    b".dtors",
    b".jcr",
    b".data.rel.ro",
    b".dynamic",
    b".got",
    b".got2",
    b".toc",
    b".got.plt",
    b".data",
    b".data1",
    b".sdata",
    b".tocbss",
    b".sbss",
    b".bss",
    b".lbss",
    b".lrodata",
    b".ldata",
    b".stab",
    b".stabstr",
    b".stab.excl",
    b".stab.exclstr",
    b".stab.index",
    b".stab.indexstr",
    b".comment",
    b".gnu.build.attributes",
    b".debug",
    b".line",
    b".debug_srcinfo",
    b".debug_sfnames",
    b".debug_aranges",
    b".debug_pubnames",
    b".debug_info",
    b".debug_abbrev",
    b".debug_line",
    b".debug_frame",
    b".debug_str",
    b".debug_loc",
    b".debug_macinfo",
    b".debug_weaknames",
    b".debug_funcnames",
    b".debug_typenames",
    b".debug_varnames",
    b".debug_pubtypes",
    b".debug_ranges",
    b".debug_addr",
    b".debug_line_str",
    b".debug_loclists",
    b".debug_macro",
    b".debug_names",
    b".debug_rnglists",
    b".debug_str_offsets",
    b".debug_sup",
    b".gnu.attributes",
];
/// Where GNU ld 2.44 puts a non-alloc output section no script names: its
/// statement's order, and an orphan after `.comment`, which ldelf.c holds
/// for them, ahead of the debug sections.
pub fn nonalloc_tie(name: &[u8]) -> u8 {
    let position = |wanted: &[u8]| STATEMENTS.iter().position(|statement| *statement == wanted);
    let index = position(name).map_or_else(|| 2 * position(b".comment").unwrap_or(0) + 1, |index| 2 * index);
    u8::try_from(index).unwrap_or(u8::MAX)
}
/// Virtual descriptions used when a positional INSERT moves the default prefix.
pub fn statements() -> &'static [&'static [u8]] {
    STATEMENTS
}

// Derive the hot boundary constants from the same statement vocabulary.
const fn statement_order(name: &[u8]) -> u16 {
    let mut i = 0;
    while i < STATEMENTS.len() {
        let statement = STATEMENTS[i];
        if statement.len() == name.len() {
            let mut byte = 0;
            while byte < name.len() && statement[byte] == name[byte] {
                byte += 1;
            }
            if byte == name.len() {
                return i as u16;
            }
        }
        i += 1;
    }
    panic!("unknown default statement")
}
pub const DATA_START_ORDER: u16 = statement_order(b".eh_frame.rw");
pub const DATA_ORDER: u16 = statement_order(b".data");
pub const GOT_ORDER: u16 = statement_order(b".got");

/// GNU INSERT names statements even when they collected no input. Keep the
/// statement order separate from the built-in layout's coarser section ranks.
pub fn default_order(name: &[u8], flags: u64, sh_type: u32) -> u16 {
    use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOBITS};
    // INSERT groups commonly share this anchor. Avoid rescanning the
    // complete vocabulary for each member and each RELRO/layout pass.
    if name == b".data" {
        return DATA_ORDER;
    }
    if matches!(name, b".igot" | b".igot.plt")
        || matches!(name, b".plt" | b".iplt") && flags & (SHF_WRITE | SHF_EXECINSTR) == SHF_WRITE
    {
        return statement_order(b".got.plt");
    }
    // GNU repeats these descriptions after DATA_SEGMENT_ALIGN under
    // ONLY_IF_RW. Their input flags select the statement that survives.
    let name = if flags & SHF_WRITE != 0 {
        match name {
            b".eh_frame" => b".eh_frame.rw".as_slice(),
            b".sframe" => b".sframe.rw",
            b".gnu_extab" => b".gnu_extab.rw",
            b".gcc_except_table" => b".gcc_except_table.rw",
            b".exception_ranges" => b".exception_ranges.rw",
            _ => name,
        }
    } else {
        name
    };
    if let Some(index) = STATEMENTS.iter().position(|&statement| statement == name) {
        return index as u16;
    }
    let class: &[u8] = if name.starts_with(b".note") {
        b".note"
    } else if flags & SHF_ALLOC == 0 {
        b".debug".as_slice()
    } else if flags & SHF_TLS != 0 {
        if sh_type == SHT_NOBITS { b".tbss" } else { b".tdata" }
    } else if flags & SHF_WRITE != 0 {
        if sh_type == SHT_NOBITS { b".bss" } else { b".data" }
    } else if flags & SHF_EXECINSTR != 0 {
        b".text"
    } else {
        b".rodata"
    };
    STATEMENTS.iter().position(|&statement| statement == class).unwrap() as u16
}
