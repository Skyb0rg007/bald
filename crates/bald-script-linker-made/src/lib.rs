const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;

// One catalog supplies both input order and constant-time flag dispatch.
macro_rules! linker_made {
    ($(($name:literal, $flags:expr)),* $(,)?) => {
        /// Linker-generated inputs in GNU ld's internal input order.
        pub const LINKER_MADE: &[(&[u8], u64)] = &[$(($name, $flags)),*];
        /// Flags of an internal input; ordinary output names miss directly.
        pub fn input_flags(name: &[u8]) -> Option<u64> {
            match name {
                $($name => Some($flags),)*
                _ => None,
            }
        }
    };
}
linker_made! {
    (b".riscv.attributes", 0),
    (b".ARM.attributes", 0),
    (b".gnu.attributes", 0),
    (b".interp", SHF_ALLOC),
    (b".note.gnu.property", SHF_ALLOC),
    (b".note.gnu.build-id", SHF_ALLOC),
    (b".note.package", SHF_ALLOC),
    (b".note.android.memtag", SHF_ALLOC),
    (b".hash", SHF_ALLOC),
    (b".gnu.hash", SHF_ALLOC),
    (b".dynsym", SHF_ALLOC),
    (b".dynstr", SHF_ALLOC),
    (b".gnu.version", SHF_ALLOC),
    (b".gnu.version_d", SHF_ALLOC),
    (b".gnu.version_r", SHF_ALLOC),
    (b".rela.dyn", SHF_ALLOC),
    (b".rel.dyn", SHF_ALLOC),
    (b".relr.dyn", SHF_ALLOC),
    (b".relr.auth.dyn", SHF_ALLOC),
    (b".rela.plt", SHF_ALLOC),
    (b".rel.plt", SHF_ALLOC),
    // A static image's IRELATIVE records, which ld's scripts place inside
    // `.rela.plt` (or `.rela.dyn`) between `__rela_iplt_start`/`end`.
    (b".rela.iplt", SHF_ALLOC),
    (b".rel.iplt", SHF_ALLOC),
    (b".plt", SHF_ALLOC | SHF_EXECINSTR),
    (b".plt.sec", SHF_ALLOC | SHF_EXECINSTR),
    (b".iplt", SHF_ALLOC | SHF_EXECINSTR),
    (b".text.iplt", SHF_ALLOC | SHF_EXECINSTR),
    // ppc64's PLT code; its `.plt` is the slot table.
    (b".glink", SHF_ALLOC | SHF_EXECINSTR),
    // Its IFUNC code is distinct from the writable `.iplt` ABI table.
    (b".text.iplt", SHF_ALLOC | SHF_EXECINSTR),
    (b".eh_frame_hdr", SHF_ALLOC),
    (b".eh_frame", SHF_ALLOC),
    (b".dynbss", SHF_ALLOC | SHF_WRITE),
    // Read-only COPY storage is a backend input even with no regular
    // .data.rel.ro contributions; script patterns must retain its host.
    (b".data.rel.ro", SHF_ALLOC | SHF_WRITE),
    (b".dynamic", SHF_ALLOC | SHF_WRITE),
    (b".got", SHF_ALLOC | SHF_WRITE),
    (b".got.plt", SHF_ALLOC | SHF_WRITE),
    (b".igot", SHF_ALLOC | SHF_WRITE),
    (b".igot.plt", SHF_ALLOC | SHF_WRITE),
}

pub fn default_input(name: &[u8]) -> bool {
    bald_script_decls::default_script_section(name)
        || [
            b".text.".as_slice(),
            b".data.",
            b".bss.",
            b".rodata.",
            b".tdata.",
            b".tbss.",
            b".data.rel.ro.",
            b".gnu.linkonce.t.",
            b".gnu.linkonce.d.",
            b".gnu.linkonce.b.",
            b".gnu.linkonce.r.",
            b".gnu.linkonce.td.",
            b".gnu.linkonce.tb.",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// Initial location counter for explicit or default-augmenting script walks.
pub fn starting_dot(
    assign: bool,
    base: u64,
    headers: u64,
    default_precedes: bool,
    (no_regions, lld): (bool, bool),
) -> Option<u64> {
    if !assign {
        Some(base)
    } else if default_precedes {
        base.checked_add(if no_regions { headers } else { 0 })
    } else {
        Some(if lld { base } else { 0 })
    }
}

/// Unconditional assignments in GNU's built-in ELF script. Their provided
/// aliases (`end`, `edata`) still respect an earlier user definition.
pub fn unconditional_bound(name: &[u8]) -> bool {
    matches!(name, b"_end" | b"_edata" | b"__bss_start")
}

/// The GNU ld symbols that name a layout boundary of the image.
pub fn gnu_bound(name: &[u8]) -> bool {
    matches!(name, b"_end" | b"end" | b"_edata" | b"edata" | b"__bss_start" | b"_etext" | b"etext" | b"__etext")
}
