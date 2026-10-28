use bald_elf_types::{
    SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_FINI_ARRAY, SHT_INIT_ARRAY, SHT_PREINIT_ARRAY,
};

/// The flags BFD's special-section table (`_bfd_elf_special_sections`, and
/// x86-64's own entries) gives an output section of this name that no input
/// section initialized: `.data : { QUAD(0) }` is writable, `.text.x` executable.
/// Entries are exact (`=`), a prefix (`*`), or the name and its `.`-suffixed
/// children (`.`), as BFD's suffix lengths 0, -1 and -2 match. ld.lld
/// derives nothing from the name.
pub fn name_flags(name: &[u8], lld: bool, x86_64: bool) -> u64 {
    if lld {
        return 0;
    }
    const WA: u64 = SHF_ALLOC | SHF_WRITE;
    const AX: u64 = SHF_ALLOC | SHF_EXECINSTR;
    const LARGE: u64 = 0x1000_0000;
    const GENERIC: &[(&[u8], u8, u64)] = &[
        (b".bss", b'.', WA),
        (b".data", b'.', WA),
        (b".data1", b'=', WA),
        (b".dynamic", b'=', SHF_ALLOC),
        (b".fini", b'=', AX),
        (b".fini_array", b'.', WA),
        (b".gnu.linkonce.b", b'.', WA),
        (b".got", b'=', WA),
        (b".init", b'=', AX),
        (b".init_array", b'.', WA),
        (b".noinit", b'.', WA),
        (b".persistent.bss", b'=', WA),
        (b".persistent", b'.', WA),
        (b".preinit_array", b'.', WA),
        (b".plt", b'=', AX),
        (b".tbss", b'.', WA | SHF_TLS),
        (b".tdata", b'.', WA | SHF_TLS),
        (b".text", b'.', AX),
    ];
    const X86_64: &[(&[u8], u8, u64)] = &[
        (b".gnu.linkonce.lb", b'.', WA | LARGE),
        (b".gnu.linkonce.lr", b'.', SHF_ALLOC | LARGE),
        (b".gnu.linkonce.lt", b'.', AX | LARGE),
        (b".lbss", b'.', WA | LARGE),
        (b".ldata", b'.', WA | LARGE),
        (b".lrodata", b'.', SHF_ALLOC | LARGE),
    ];
    let matches = |&&(prefix, kind, _): &&(&[u8], u8, u64)| {
        name.strip_prefix(prefix).is_some_and(|rest| match kind {
            b'=' => rest.is_empty(),
            b'.' => rest.is_empty() || rest[0] == b'.',
            _ => true,
        })
    };
    // BFD searches the backend's table before the generic one.
    let backend = if x86_64 { X86_64 } else { &[] };
    backend
        .iter()
        .find(matches)
        .or_else(|| GENERIC.iter().find(matches))
        .map_or(0, |&(_, _, flags)| flags)
}

pub fn array_type(name: &[u8], sh_type: u32) -> u32 {
    match name {
        b".init_array" => SHT_INIT_ARRAY,
        b".fini_array" => SHT_FINI_ARRAY,
        b".preinit_array" => SHT_PREINIT_ARRAY,
        _ => sh_type,
    }
}
