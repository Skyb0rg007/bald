//! Canonical section names and architecture-specific default-script policy.
#[inline(always)]
fn section_prefix(name: &[u8], prefix: &[u8]) -> bool {
    name == prefix || name.starts_with(prefix) && name.get(prefix.len()) == Some(&b'.')
}
#[inline(always)]
pub fn output_name<'link>(name: &'link [u8]) -> &'link [u8] {
    if name == b"LARGE_COMMON" {
        return b".lbss";
    }
    // Dispatch on the first byte after '.'. Within a bucket order matters: `.data.rel.ro` must precede `.data` because both match `.data.rel.ro.*`.
    let canonical: Option<&'link [u8]> = match name.get(1) {
        Some(b't') => {
            if section_prefix(name, b".text") {
                Some(b".text")
            } else if section_prefix(name, b".tbss") || name == b".tcommon" {
                Some(b".tbss")
            } else if section_prefix(name, b".tdata") {
                Some(b".tdata")
            } else {
                None
            }
        }
        Some(b'd') => {
            if section_prefix(name, b".data.rel.ro") {
                Some(b".data.rel.ro")
            } else if section_prefix(name, b".data") {
                Some(b".data")
            } else {
                None
            }
        }
        Some(b'r') if section_prefix(name, b".rodata") => Some(b".rodata"),
        Some(b's') if section_prefix(name, b".srodata") => Some(b".srodata"),
        Some(b'b') if section_prefix(name, b".bss") => Some(b".bss"),
        Some(b'i') if section_prefix(name, b".init_array") => Some(b".init_array"),
        Some(b'f') if section_prefix(name, b".fini_array") => Some(b".fini_array"),
        Some(b'g') if section_prefix(name, b".gcc_except_table") => Some(b".gcc_except_table"),
        Some(b'p') if name == b".preinit_array" => Some(b".preinit_array"),
        // 32-bit ARM's unwind tables, one index and one table per function, even with no dot after the prefix: clang names a function's in
        // `section("farcode")` `.ARM.exidxfarcode`, and the unwinder only searches the one table (GNU ld's `*(.ARM.exidx*)`, lld's type).
        Some(b'A') => {
            if name.starts_with(b".ARM.exidx") {
                Some(b".ARM.exidx")
            } else if name.starts_with(b".ARM.extab") {
                Some(b".ARM.extab")
            } else {
                None
            }
        }
        Some(b'l') => {
            if section_prefix(name, b".ldata") {
                Some(b".ldata")
            } else if section_prefix(name, b".lrodata") {
                Some(b".lrodata")
            } else if section_prefix(name, b".lbss") {
                Some(b".lbss")
            } else {
                None
            }
        }
        _ => None,
    };
    if let Some(name) = canonical {
        return name;
    }
    // `.gnu.linkonce.t.foo` is a vague-linkage definition from before section groups, and the letter after the prefix says what kind it is. ld's
    // default script collects each into the ordinary section for its kind, and a `.gnu.linkonce.t.*` left standing on its own would be a separate
    // one-function output section per definition.
    if section_prefix(name, b".gnu.linkonce.d.rel.ro") {
        return b".data.rel.ro";
    }
    if let Some(rest) = name.strip_prefix(b".gnu.linkonce.".as_slice())
        && let Some(kind) = rest.split(|&b| b == b'.').next()
    {
        return match kind {
            b"t" => b".text",
            b"td" => b".tdata",
            b"tb" => b".tbss",
            b"r" => b".rodata",
            b"d" | b"s" => b".data",
            b"b" | b"sb" => b".bss",
            b"l" => b".ldata",
            b"lr" => b".lrodata",
            b"lb" => b".lbss",
            b"wi" => b".debug_info",
            b"armexidx" => b".ARM.exidx",
            b"armextab" => b".ARM.extab",
            _ => name,
        };
    }
    name
}

pub(crate) fn small_target(machine: u16) -> bool {
    matches!(
        machine,
        bald_elf_types::EM_RISCV
            | bald_elf_types::EM_PPC
            | bald_elf_types::EM_PPC64
            | bald_elf_types::EM_LOONGARCH
            | bald_elf_types::EM_SH
    )
}
#[inline]
pub fn small_name(name: &[u8], machine: u16, shared: bool, lld: bool) -> Option<&[u8]> {
    if section_prefix(name, b".sdata") && (lld || small_target(machine)) {
        return Some(b".sdata");
    }
    if (section_prefix(name, b".sbss") || name == b".scommon") && (lld || small_target(machine)) {
        return Some(b".sbss");
    }
    if lld || !small_target(machine) {
        return None;
    }
    if machine == bald_elf_types::EM_RISCV && section_prefix(name, b".srodata") {
        return Some(b".sdata");
    }
    if section_prefix(name, b".sdata2") {
        return Some(if shared { b".sdata" } else { b".sdata2" });
    }
    if section_prefix(name, b".sbss2") {
        return Some(if shared { b".sbss" } else { b".sbss2" });
    }
    let rest = name.strip_prefix(b".gnu.linkonce.")?;
    match rest.split(|&byte| byte == b'.').next()? {
        b"s" => Some(b".sdata"),
        b"sb" => Some(b".sbss"),
        b"s2" => Some(if shared { b".sdata" } else { b".sdata2" }),
        b"sb2" => Some(if shared { b".sbss" } else { b".sbss2" }),
        _ => None,
    }
}
#[inline(always)]
pub fn discarded(name: &[u8], machine: u16) -> bool {
    name == b".gnu_debuglink" || machine == bald_elf_types::EM_PPC && name == b".fixup"
}
#[inline(always)]
pub fn small_rank(name: &[u8], machine: u16, lld: bool, rank: u32) -> u32 {
    if !lld && matches!(machine, bald_elf_types::EM_386 | bald_elf_types::EM_X86_64) {
        match name {
            b".plt.got" => return 21 * 4 + 1,
            b".plt.sec" => return 21 * 4 + 2,
            _ => {}
        }
    }
    if !lld
        && rank == 34
        && ((name == b".toc" && machine != bald_elf_types::EM_PPC64)
            || (name == b".got2" && machine != bald_elf_types::EM_PPC))
    {
        return 37 * 4;
    }
    if !lld && machine == bald_elf_types::EM_PPC64 && name == b".tocbss" {
        return 35 * 4 + 2;
    }
    if lld && machine == bald_elf_types::EM_RISCV {
        match name {
            b".sdata" => return 39 * 4,
            b".sbss" => return 39 * 4 + 1,
            _ => {}
        }
    }
    if matches!(name, b".sdata" | b".sbss") && !lld && small_target(machine) {
        match name {
            b".sdata" if machine == bald_elf_types::EM_RISCV => return 37 * 4 + 1,
            b".sdata" if machine == bald_elf_types::EM_PPC64 => return 35 * 4 + 1,
            b".sdata" => return 37 * 4 + 1,
            b".sbss" if machine == bald_elf_types::EM_PPC64 => return 35 * 4 + 3,
            b".sbss" => return 39 * 4,
            _ => {}
        }
    }
    rank * 4
}
/// Output kind and driver personality occupy one byte in core options.
#[repr(u8)]
#[derive(Clone, Copy)]
pub enum LinkMode {
    Gnu,
    GnuRelocatable,
    GnuRelocatableAllocated,
    GnuShared,
    /// GNU script reads whose input offsets require BFD's merge placement.
    GnuScriptMerge,
    GnuSharedScriptMerge,
    Lld,
    LldRelocatable,
    LldRelocatableAllocated,
    LldShared,
    LldNoMerge,
    LldSharedNoMerge,
}
impl LinkMode {
    pub fn with_merge_sections(self, enabled: bool) -> Self {
        match self {
            Self::Lld if !enabled => Self::LldNoMerge,
            Self::LldShared if !enabled => Self::LldSharedNoMerge,
            Self::Gnu
            | Self::GnuRelocatable
            | Self::GnuRelocatableAllocated
            | Self::GnuShared
            | Self::GnuScriptMerge
            | Self::GnuSharedScriptMerge
            | Self::Lld
            | Self::LldRelocatable
            | Self::LldRelocatableAllocated
            | Self::LldShared
            | Self::LldNoMerge
            | Self::LldSharedNoMerge => self,
        }
    }
    /// Defer GNU's observed merges to the source-ordered script merger.
    pub fn with_script_merge(self, enabled: bool) -> Self {
        match self {
            Self::Gnu if enabled => Self::GnuScriptMerge,
            Self::GnuShared if enabled => Self::GnuSharedScriptMerge,
            Self::Gnu
            | Self::GnuShared
            | Self::GnuRelocatable
            | Self::GnuRelocatableAllocated
            | Self::GnuScriptMerge
            | Self::GnuSharedScriptMerge
            | Self::Lld
            | Self::LldRelocatable
            | Self::LldRelocatableAllocated
            | Self::LldShared
            | Self::LldNoMerge
            | Self::LldSharedNoMerge => self,
        }
    }
    pub fn script_merge(self) -> bool {
        matches!(self, Self::GnuScriptMerge | Self::GnuSharedScriptMerge)
    }
    pub fn merge_sections(self) -> bool {
        !matches!(self, Self::LldNoMerge | Self::LldSharedNoMerge | Self::GnuScriptMerge | Self::GnuSharedScriptMerge)
    }
    pub fn with_group_allocation(self, force: bool) -> Self {
        match self {
            Self::GnuRelocatable if force => Self::GnuRelocatableAllocated,
            Self::LldRelocatable if force => Self::LldRelocatableAllocated,
            Self::Gnu
            | Self::GnuRelocatable
            | Self::GnuRelocatableAllocated
            | Self::GnuShared
            | Self::GnuScriptMerge
            | Self::GnuSharedScriptMerge
            | Self::Lld
            | Self::LldRelocatable
            | Self::LldRelocatableAllocated
            | Self::LldShared
            | Self::LldNoMerge
            | Self::LldSharedNoMerge => self,
        }
    }
    pub fn preserves_groups(self) -> bool {
        matches!(self, Self::GnuRelocatable | Self::LldRelocatable)
    }

    pub fn new(relocatable: bool, lld: bool) -> Self {
        match (relocatable, lld) {
            (false, false) => Self::Gnu,
            (true, false) => Self::GnuRelocatable,
            (false, true) => Self::Lld,
            (true, true) => Self::LldRelocatable,
        }
    }
    pub fn with_shared(self, shared: bool) -> Self {
        match self {
            Self::Gnu | Self::GnuShared if shared => Self::GnuShared,
            Self::GnuScriptMerge | Self::GnuSharedScriptMerge if shared => Self::GnuSharedScriptMerge,
            Self::GnuScriptMerge | Self::GnuSharedScriptMerge => Self::GnuScriptMerge,
            Self::Lld | Self::LldShared if shared => Self::LldShared,
            Self::Gnu | Self::GnuShared => Self::Gnu,
            Self::Lld | Self::LldShared => Self::Lld,
            Self::LldNoMerge | Self::LldSharedNoMerge if shared => Self::LldSharedNoMerge,
            Self::LldNoMerge | Self::LldSharedNoMerge => Self::LldNoMerge,
            Self::GnuRelocatable
            | Self::GnuRelocatableAllocated
            | Self::LldRelocatable
            | Self::LldRelocatableAllocated => self,
        }
    }
    pub fn shared(self) -> bool {
        matches!(self, Self::GnuShared | Self::GnuSharedScriptMerge | Self::LldShared | Self::LldSharedNoMerge)
    }
    pub fn relocatable(self) -> bool {
        matches!(
            self,
            Self::GnuRelocatable | Self::GnuRelocatableAllocated | Self::LldRelocatable | Self::LldRelocatableAllocated
        )
    }
    pub fn lld(self) -> bool {
        matches!(
            self,
            Self::Lld
                | Self::LldRelocatable
                | Self::LldRelocatableAllocated
                | Self::LldShared
                | Self::LldNoMerge
                | Self::LldSharedNoMerge
        )
    }
}

/// GNU default-script input patterns used for orphan diagnostics.
pub fn named_by_default_script(name: &[u8]) -> bool {
    const EXACT: &[&[u8]] = &[
        b".comment",
        b".data1",
        b".rodata1",
        b".debug",
        b".dynamic",
        b".dynbss",
        b".dynlbss",
        b".dynstr",
        b".dynsym",
        b".eh_frame_hdr",
        b".fini",
        b".gnu.attributes",
        b".gnu_debuglink",
        b".gnu_extab",
        b".gnu.hash",
        b".gnu.version",
        b".gnu.version_d",
        b".gnu.version_r",
        b".got",
        b".got.plt",
        b".igot",
        b".igot.plt",
        b".hash",
        b".init",
        b".interp",
        b".jcr",
        b".line",
        b".note.gnu.build-id",
        b".plt",
        b".iplt",
        b".plt.got",
        b".plt.sec",
        b".preinit_array",
        b".relr.auth.dyn",
        b".relr.dyn",
        b".shstrtab",
        b".stab",
        b".stabstr",
        b".strtab",
        b".symtab",
        b".tcommon",
    ];
    const PREFIXES: &[&[u8]] = &[
        b".bss",
        b".ctors",
        b".data",
        b".dtors",
        b".eh_frame",
        b".eh_frame_entry",
        b".fini_array",
        b".gcc_except_table",
        b".init_array",
        b".lbss",
        b".ldata",
        b".lrodata",
        b".rodata",
        b".sframe",
        b".tbss",
        b".tdata",
        b".text",
    ];
    EXACT.contains(&name)
        || PREFIXES.iter().any(|p| section_prefix(name, p))
        || matches!(
            name,
            b".debug_aranges"
                | b".debug_pubnames"
                | b".debug_info"
                | b".debug_abbrev"
                | b".debug_line"
                | b".debug_line_end"
                | b".debug_srcinfo"
                | b".debug_sfnames"
                | b".debug_frame"
                | b".debug_str"
                | b".debug_loc"
                | b".debug_macinfo"
                | b".debug_weaknames"
                | b".debug_funcnames"
                | b".debug_typenames"
                | b".debug_varnames"
                | b".debug_pubtypes"
                | b".debug_ranges"
                | b".debug_addr"
                | b".debug_line_str"
                | b".debug_loclists"
                | b".debug_macro"
                | b".debug_names"
                | b".debug_rnglists"
                | b".debug_str_offsets"
                | b".debug_sup"
        )
        || name.starts_with(b".debug_line.")
        || name.starts_with(b".gnu_extab")
        || name.starts_with(b".gnu.linkonce.")
        || name.starts_with(b".gnu.lto_")
        || name.starts_with(b".gnu.warning")
        || name.starts_with(b".gnu.build.attributes")
        || name.starts_with(b".exception_ranges")
        || matches!(name, b".rela.dyn" | b".rela.plt" | b".rela.iplt")
}

/// GNU's partial-link script uses exact section names for ordinary data/code.
pub fn named_by_relocatable_script(name: &[u8], machine: u16) -> bool {
    // Unlike final-link scripts, partial-link scripts leave constructor lists
    // orphaned. Under --unique each input list must retain its own identity.
    if name.starts_with(b".gnu.linkonce.")
        || [b".ctors".as_slice(), b".dtors", b".preinit_array", b".init_array", b".fini_array"]
            .iter()
            .any(|prefix| section_prefix(name, prefix))
    {
        return false;
    }
    // ARM's partial script names the unsuffixed tables alongside .text. Keeping
    // multiple indexes for that one merged text section loses unwind coverage
    // when the next linker selects one index per linked executable section.
    if machine == bald_elf_types::EM_ARM && matches!(name, b".ARM.exidx" | b".ARM.extab") {
        return true;
    }
    const EXACT: &[&[u8]] = &[
        b".text",
        b".stub",
        b".gnu.warning",
        b".rodata",
        b".data",
        b".data.rel.ro",
        b".bss",
        b".tdata",
        b".tbss",
        b".eh_frame",
        b".eh_frame_entry",
        b".gcc_except_table",
        b".sframe",
        b".lbss",
        b".ldata",
        b".lrodata",
    ];
    if EXACT.contains(&name) {
        return true;
    }
    for prefix in [
        b".text.".as_slice(),
        b".rodata.",
        b".data.",
        b".bss.",
        b".tdata.",
        b".tbss.",
        b".eh_frame.",
        b".gcc_except_table.",
        b".sframe.",
        b".lbss.",
        b".ldata.",
        b".lrodata.",
    ] {
        if name.starts_with(prefix) {
            return false;
        }
    }
    named_by_default_script(name)
}

/// Additional GNU default-script wildcards that do not use dot-prefix naming.
pub fn gnu_extra_output_name(name: &[u8]) -> &[u8] {
    if name == b".stub" {
        b".text"
    } else if name.starts_with(b".debug_line.") || name == b".debug_line_end" {
        b".debug_line"
    } else if name.starts_with(b".gnu_extab") {
        b".gnu_extab"
    } else {
        name
    }
}

/// LLD legacy constructor list boundaries, using the input basename.
pub fn lld_crt_rank(path: &str) -> u8 {
    let path = path.strip_suffix(')').and_then(|p| p.rsplit_once('(').map(|(_, member)| member)).unwrap_or(path);
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let Some(base) = name.strip_suffix(".o") else {
        return 1;
    };
    for (stem, rank) in [("crtbegin", 0), ("crtend", 2)] {
        if base.strip_prefix(stem).is_some_and(|tail| tail.len() <= 1)
            || base.strip_prefix("clang_rt.").is_some_and(|base| base.starts_with(stem))
        {
            return rank;
        }
    }
    1
}

/// Extra names owned by the GNU emulation's default script.
pub fn emulation_named(name: &[u8], machine: u16) -> bool {
    name == b".stub"
        || machine == bald_elf_types::EM_AARCH64 && name == b".note.gnu.arm.ident"
        || machine == bald_elf_types::EM_RISCV
            && (matches!(name, b".sdata2" | b".sbss2" | b".scommon" | b".dynsbss")
                || section_prefix(name, b".sdata")
                || section_prefix(name, b".sbss")
                || [b".srodata".as_slice(), b".gnu.linkonce.s.", b".gnu.linkonce.sb."]
                    .iter()
                    .any(|p| name.starts_with(p)))
}

#[inline]
pub fn text_group(name: &[u8]) -> u8 {
    if name.len() < 9 {
        return 5;
    }
    if name[1] != b't' || (!matches!(name[6], b'u' | b'e' | b's' | b'h') && name[name.len() - 1] != b'y') {
        return 5;
    }
    special_text_group(name)
}
#[cold]
fn special_text_group(name: &[u8]) -> u8 {
    if name[name.len() - 1] == b'y' && name.ends_with(b"_unlikely") && name.starts_with(b".text.") {
        return 0;
    }
    match name[6] {
        b'u' if name == b".text.unlikely" || name.starts_with(b".text.unlikely.") => 0,
        b'e' if name == b".text.exit" || name.starts_with(b".text.exit.") => 1,
        b's' if name == b".text.startup" || name.starts_with(b".text.startup.") => 2,
        b's' if name.starts_with(b".text.sorted.") => 4,
        b'h' if name == b".text.hot" || name.starts_with(b".text.hot.") => 3,
        _ => 5,
    }
}
