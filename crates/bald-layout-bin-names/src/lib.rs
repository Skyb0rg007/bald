//! Input-section naming, filtering, and warning policy.
use anyhow::Result;
use bald_elf_abi::Shdr;
use bald_elf_types::{
    SHF_ALLOC, SHF_EXCLUDE, SHF_EXECINSTR, SHT_CREL, SHT_GROUP, SHT_LLVM_ADDRSIG, SHT_NULL,
    SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
};
use bald_input_policy::{is_linker_ir_section, warnings::Sections as WarningSections};
use bald_input_storage::LinkStorage;
use bald_input_types::{ObjectFile, SectionId, incremental_slot_of};
use bald_layout_types::LinkWarning;
/// Suffix of decompressed `.zdebug_*` data. Callers retain the reconstructed `.debug_*` name in the link arena; this hot-loop predicate allocates nothing.
#[inline(always)]
pub fn decompressed_debug_suffix<'link>(
    obj: &ObjectFile<'link>,
    shndx: usize,
    name: &'link [u8],
) -> Option<&'link [u8]> {
    const PREFIX: &[u8] = b".zdebug_";
    (name.starts_with(PREFIX)
        && obj
            .decompressed
            .is_some_and(|map| map.contains_key(&(shndx as u32))))
    .then(|| &name[PREFIX.len()..])
}
#[inline(always)]
pub fn is_gnu_property_section(name: &[u8]) -> bool {
    name == b".note.gnu.property"
}
/// Build attributes merged for RISC-V, ARM, AArch64 and PowerPC.
#[inline(always)]
pub fn is_riscv_attributes_section(name: &[u8], machine: u16) -> bool {
    name == b".riscv.attributes"
        || (name == b".ARM.attributes"
            && (machine == bald_elf_types::EM_ARM || machine == bald_elf_types::EM_AARCH64))
        || (name == b".gnu.attributes"
            && matches!(machine, bald_elf_types::EM_PPC | bald_elf_types::EM_PPC64))
}
#[inline(always)]
pub fn is_eh_frame_section(name: &[u8]) -> bool {
    name == b".eh_frame" || (name.starts_with(b".eh_frame") && name.get(9) == Some(&b'.'))
}
/// --incremental: the padded slot a section of `size` bytes occupies, so a size-drifting edit can be patched in place (the rule and why it is quantized are `incremental_slot_of`'s).
pub fn incremental_slot(size: u64) -> u64 {
    incremental_slot_of(size)
}
/// Which sections get incremental slack: executable PROGBITS whose OUTPUT name is .text (i.e. .text and .text.*). The name rule is load-bearing:
/// it excludes .init/.fini (concatenated code fragments that FALL THROUGH across objects — padding them breaks every program), .plt-like inputs, and everything iterated between __start/__stop or init_array bounds
/// (padding those injects null entries the runtime would walk or call).
pub fn incremental_pad_eligible(sh_type: u32, sh_flags: u64, out_name: &[u8]) -> bool {
    sh_type == SHT_PROGBITS && sh_flags & SHF_EXECINSTR != 0 && out_name.starts_with(b".text")
}
/// `name` is `prefix` or `prefix.<suffix>`.
#[inline(always)]
fn section_prefix(name: &[u8], prefix: &[u8]) -> bool {
    name == prefix
        || (name.len() > prefix.len() && name.starts_with(prefix) && name[prefix.len()] == b'.')
}
/// Where a section goes, given the file it came from.
///
/// Only `.ctors`/`.dtors` need to know: they fold into `.init_array` and
/// `.fini_array`, which is what makes a legacy constructor run at all — the
/// C runtime only walks the arrays. The crt files are the exception, as they
/// are in ld's own script: their `.ctors` holds the terminators of the old
/// list, and folding those in would put a 0 and a -1 among the function
/// pointers.
#[inline(always)]
pub fn output_name_from<'link>(obj_name: &str, name: &'link [u8]) -> &'link [u8] {
    let legacy = match name.get(1) {
        Some(b'c') => section_prefix(name, b".ctors"),
        Some(b'd') => section_prefix(name, b".dtors"),
        _ => false,
    };
    if legacy && !is_crt_list_file(obj_name) {
        return if name[1] == b'c' {
            b".init_array"
        } else {
            b".fini_array"
        };
    }
    output_name(name)
}
/// crtbegin/crtend, whose `.ctors`/`.dtors` are list terminators rather than
/// constructor pointers (ld's default script excludes exactly these). The
/// relink probe asks too: renaming a file into or out of this set reroutes
/// its sections.
pub fn is_crt_list_file(obj_name: &str) -> bool {
    let base = obj_name.rsplit('/').next().unwrap_or(obj_name);
    let base = base.rsplit('(').next().unwrap_or(base);
    let base = base.strip_suffix(')').unwrap_or(base);
    let Some(stem) = base.strip_suffix(".o") else {
        return false;
    };
    ["crtbegin", "crtend"].iter().any(|name| {
        stem.ends_with(name)
            || stem
                .get(..stem.len().saturating_sub(1))
                .is_some_and(|prefix| prefix.ends_with(name))
    })
}
/// The section names GNU ld's built-in linker script places by name, taken
/// from `ld --verbose`. Everything else is an ORPHAN — a section the script
/// never mentions, which ld places by guessing from its flags.
///
/// This exists for bare `--unique`, whose whole definition is "every orphan
/// input section gets an output section of its own". Without a script of its
/// own a link still has ld's, and this is it.
pub fn named_by_default_script(name: &[u8]) -> bool {
    bald_layout_default_names::named_by_default_script(name)
}
/// Under `-z keep-text-section-prefix`, the output section a `.text.hot`,
/// `.text.unknown`, `.text.unlikely`, `.text.startup`, `.text.exit` or
/// `.text.split` (LLVM's machine function splitter's cold parts) input
/// section (or one of theirs with a further suffix) keeps to itself, so the
/// code the compiler marked hot or cold stays together and apart, as in lld.
fn kept_text_prefix(name: &[u8]) -> Option<&'static [u8]> {
    const KEPT: [&[u8]; 6] = [
        b".text.hot",
        b".text.unknown",
        b".text.unlikely",
        b".text.startup",
        b".text.exit",
        b".text.split",
    ];
    KEPT.into_iter().find(|&stem| section_prefix(name, stem))
}
/// The output section of an input section no script places: its built-in
/// name, or with `keep_text_prefix` the kept `.text.hot`-style prefix.
#[inline(always)]
pub fn orphan_output_name<'link>(
    obj_name: &str,
    name: &'link [u8],
    keep_text_prefix: bool,
    lld: bool,
) -> &'link [u8] {
    if lld && name.get(1) == Some(&b'l') && section_prefix(name, b".ltext") {
        if keep_text_prefix {
            for stem in [
                b".ltext.hot".as_slice(),
                b".ltext.unlikely",
                b".ltext.startup",
                b".ltext.exit",
                b".ltext.split",
                b".ltext.unknown",
            ] {
                if section_prefix(name, stem) {
                    return stem;
                }
            }
        }
        return b".ltext";
    }
    if lld && name.get(1) == Some(&b'c') && section_prefix(name, b".ctors") {
        return b".ctors";
    }
    if lld && name.get(1) == Some(&b'd') && section_prefix(name, b".dtors") {
        return b".dtors";
    }
    if lld && name.starts_with(b".gnu.linkonce.") {
        return name;
    }
    if lld && name.get(1) == Some(&b'b') && section_prefix(name, b".bss.rel.ro") {
        return b".bss.rel.ro";
    }
    match keep_text_prefix.then(|| kept_text_prefix(name)).flatten() {
        Some(kept) => kept,
        None => output_name_from(obj_name, name),
    }
}
/// How the link names an orphan's output section: GNU ld renames nothing
/// under a replacing `SECTIONS` script, and otherwise (no script, or an
/// INSERT one) the built-in names apply.
#[derive(Clone, Copy)]
pub struct OrphanNaming {
    pub merge_sections: bool,
    pub keep_text_prefix: bool,
    pub replacing_script: bool,
    pub lld: bool,
    pub shared: bool,
    pub relocatable: bool,
}
impl OrphanNaming {
    pub fn with_merge_sections(mut self, enabled: bool) -> Self {
        self.merge_sections = enabled;
        self
    }
    pub fn with_relocatable(mut self, relocatable: bool) -> Self {
        self.relocatable = relocatable;
        self
    }
    pub fn with_shared(mut self, shared: bool) -> Self {
        self.shared = shared;
        self
    }
    #[inline(always)]
    pub fn discarded(self, object: &ObjectFile<'_>, name: &[u8]) -> bool {
        if !matches!(name.get(1), Some(b'g' | b'f')) {
            return false;
        }
        !self.lld
            && !self.replacing_script
            && !self.relocatable
            && bald_layout_default_names::discarded(name, object.e_machine)
    }
    pub fn of(
        keep_text_prefix: bool,
        script: Option<&bald_script_sections::Sections>,
        lld: bool,
    ) -> Self {
        Self {
            keep_text_prefix,
            lld,
            shared: false,
            relocatable: false,
            merge_sections: true,
            replacing_script: script.is_some_and(|sc| sc.insert().is_none()),
        }
    }
}
/// The output section of an input section no script description claims:
/// under a replacing script the input's own name, except that allocated
/// relocations join `.rel(a).dyn` and ARM's unwind tables `.ARM.exidx`, the
/// one table the unwinder searches, as in lld; otherwise
/// `orphan_output_name`'s.
#[inline(always)]
pub fn scripted_orphan_name<'link>(
    object: &ObjectFile<'link>,
    name: &'link [u8],
    shdr: &Shdr,
    naming: OrphanNaming,
) -> &'link [u8] {
    if !naming.replacing_script {
        if (name.get(1) == Some(&b's') || name.starts_with(b".gnu.linkonce."))
            && let Some(small) = bald_layout_default_names::small_name(
                name,
                object.e_machine,
                naming.shared,
                naming.lld,
            )
        {
            return small;
        }
        return orphan_output_name(object.name, name, naming.keep_text_prefix, naming.lld);
    }
    match shdr.sh_type {
        bald_elf_types::SHT_RELA if shdr.sh_flags & bald_elf_types::SHF_ALLOC != 0 => b".rela.dyn",
        bald_elf_types::SHT_REL if shdr.sh_flags & bald_elf_types::SHF_ALLOC != 0 => b".rel.dyn",
        _ if name.starts_with(b".ARM.exidx") => b".ARM.exidx",
        _ => name,
    }
}
/// Map an input section name to its output section name (mold-style binning).
#[inline(always)]
pub fn output_name(name: &[u8]) -> &[u8] {
    bald_layout_default_names::output_name(name)
}
/// Sort key for an init/fini section priority. The default priority is kept
/// behind the type so callers cannot confuse its compact representation with
/// a priority parsed from a section name.
#[repr(transparent)]
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct InitPriority(u32);
impl InitPriority {
    #[inline]
    pub fn gnu_compare(self, other: Self) -> Option<std::cmp::Ordering> {
        if self.0 == u32::MAX || other.0 == u32::MAX {
            return Some(self.cmp(&other));
        }
        if self.0 == u32::MAX - 1 || other.0 == u32::MAX - 1 || self.0 == 0 || other.0 == 0 {
            None
        } else {
            Some(self.cmp(&other))
        }
    }
    #[inline]
    const fn numbered(value: u32) -> Self {
        Self(value)
    }
}
fn priority_number(suffix: &str, lld: bool) -> Option<u32> {
    if !lld && !suffix.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    suffix
        .parse()
        .ok()
        .filter(|&value| lld || value <= i32::MAX as u32)
}
/// The init/fini priority encoded in an input section name: `.init_array.101`
/// -> 101 (leading zeros are fine). The unsuffixed `.init_array` is default
/// priority, which runs after everything numbered.
pub fn init_priority(in_name: &[u8], out_name: &[u8], lld: bool) -> InitPriority {
    if lld {
        // LLD getPriority parses the last component as an int, without '+'.
        let mut dot = if in_name == out_name {
            None
        } else if in_name.get(out_name.len()) == Some(&b'.') {
            Some(out_name.len())
        } else {
            in_name.iter().rposition(|&c| c == b'.')
        };
        let parse = |pos: usize| {
            std::str::from_utf8(&in_name[pos + 1..])
                .ok()
                .filter(|s| !s.starts_with('+'))
                .and_then(|s| s.parse::<i32>().ok())
        };
        let mut parsed = dot.and_then(parse);
        if parsed.is_none()
            && let Some(pos) = dot
            && let Some(last) = in_name[pos + 1..].iter().rposition(|&c| c == b'.')
        {
            dot = Some(pos + 1 + last);
            parsed = dot.and_then(parse);
        }
        let value = parsed.map_or(65536, |n| {
            if dot == Some(6) && (in_name.starts_with(b".ctors") || in_name.starts_with(b".dtors"))
            {
                65535i32.wrapping_sub(n)
            } else {
                n
            }
        });
        let key = (value as u32) ^ 0x80000000;
        // LLD's legacy lists sort getPriority in descending order.
        return InitPriority(if matches!(out_name, b".ctors" | b".dtors") {
            !key
        } else {
            key
        });
    }
    let default = InitPriority(u32::MAX);
    let suffixed = InitPriority(u32::MAX - 1);
    if let Some(rest) = in_name
        .strip_prefix(b".ctors.".as_slice())
        .or_else(|| in_name.strip_prefix(b".dtors.".as_slice()))
    {
        return std::str::from_utf8(rest)
            .ok()
            .and_then(|s| priority_number(s, lld))
            .map_or(suffixed, |n| {
                InitPriority::numbered(65535u32.saturating_sub(n))
            });
    }
    if in_name.len() > out_name.len() + 1 && in_name[out_name.len()] == b'.' {
        std::str::from_utf8(&in_name[out_name.len() + 1..])
            .ok()
            .and_then(|s| priority_number(s, lld))
            .map_or(suffixed, InitPriority::numbered)
    } else {
        default
    }
}
/// Linker-owned intermediate-representation sections that are never copied
/// into a final output.
/// Which non-allocated debug inputs reach the output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DebugOutput {
    #[default]
    Keep,
    /// An in-place `--gdb-index` reads GNU pubnames/pubtypes from the inputs,
    /// so those sections need no output bytes.
    OmitGnuPubnames,
    /// Selective stripping keeps the dependencies of modern GDB debug units.
    StripNonGdb,
    Strip,
    StripLld,
}
impl DebugOutput {
    pub const fn new(strip_debug: bool, omit_gnu_pubnames: bool, ld_lld: bool) -> Self {
        if strip_debug {
            if ld_lld { Self::StripLld } else { Self::Strip }
        } else if omit_gnu_pubnames {
            Self::OmitGnuPubnames
        } else {
            Self::Keep
        }
    }
    /// Under gold's `--strip-debug-gdb`, unless everything goes anyway.
    #[expect(clippy::wildcard_enum_match_arm)]
    pub const fn with_gdb_only(self, gdb_only: bool) -> Self {
        match self {
            Self::Keep | Self::OmitGnuPubnames if gdb_only => Self::StripNonGdb,
            other => other,
        }
    }
}

/// Keep the dependency closure of retained DWARF units. Gold's original
/// GDB 7.4 list predates DWARF5 line strings and indexed location/range lists.
fn non_gdb_debug_section(name: &[u8]) -> bool {
    !matches!(
        name.strip_prefix(b".debug_".as_slice())
            .or_else(|| name.strip_prefix(b".zdebug_".as_slice())),
        None | Some(
            b"abbrev"
                | b"addr"
                | b"frame"
                | b"gdb_scripts"
                | b"info"
                | b"types"
                | b"line"
                | b"line_str"
                | b"loclists"
                | b"rnglists"
                | b"loc"
                | b"macinfo"
                | b"macro"
                | b"ranges"
                | b"str"
                | b"sup"
                | b"str_offsets"
        )
    )
}

/// The non-allocated sections BFD flags SEC_DEBUGGING, all of which GNU ld's
/// `-S` drops; ld.lld's drops `.debug*`.
pub fn gnu_debugging_section(name: &[u8]) -> bool {
    const PREFIXES: [&[u8]; 4] = [b".debug", b".zdebug", b".line", b".stab"];
    PREFIXES.iter().any(|p| name.starts_with(p))
        || name.starts_with(b".gnu.linkonce.wi.")
        || name.starts_with(b".gnu.debuglto_.debug_")
        || name == b".gdb_index"
}

#[inline]
pub fn is_gnu_pubnames_section(name: &[u8]) -> bool {
    name == b".debug_gnu_pubnames" || name == b".debug_gnu_pubtypes"
}

#[derive(Clone, Copy)]
pub enum SectionDisposition<'link> {
    Placed,
    Dropped,
    LinkWarning(&'link [u8]),
}

/// Decide whether an input section is copied, dropped, or retained only as a
/// GNU link-warning diagnostic. Returning the warning symbol avoids decoding
/// or comparing the name again in the classification pass.
#[inline]
pub fn section_disposition<'link>(
    shdr: &Shdr,
    name: &'link [u8],
    debug: DebugOutput,
    lld: bool,
) -> SectionDisposition<'link> {
    section_disposition_in(shdr, name, debug, WarningSections::for_input(true, lld))
}

#[inline(always)]
pub fn section_disposition_in<'link>(
    shdr: &Shdr,
    name: &'link [u8],
    debug: DebugOutput,
    warnings: WarningSections,
) -> SectionDisposition<'link> {
    debug_assert!(!name_irrelevant_type(shdr.sh_type) || name == b".stabstr");
    if warnings == WarningSections::Gnu && name == b".gnu.warning" {
        return SectionDisposition::Dropped;
    }
    if warnings == WarningSections::Gnu
        && name.get(1) == Some(&b'g')
        && let Some(symbol) = name.strip_prefix(b".gnu.warning.".as_slice())
    {
        return SectionDisposition::LinkWarning(symbol);
    }
    if shdr.sh_flags & (SHF_ALLOC | SHF_EXCLUDE) == SHF_ALLOC {
        return SectionDisposition::Placed;
    }
    if name == b".note.GNU-stack" || is_linker_ir_section(name) {
        return SectionDisposition::Dropped;
    }
    if shdr.sh_flags & SHF_EXCLUDE != 0 {
        return SectionDisposition::Dropped;
    }
    if warnings != WarningSections::Absent
        && let Some(symbol) = name.strip_prefix(b".gnu.warning.".as_slice())
    {
        return SectionDisposition::LinkWarning(symbol);
    }
    let dropped = match debug {
        DebugOutput::Keep => false,
        DebugOutput::Strip => gnu_debugging_section(name),
        DebugOutput::StripLld => name.starts_with(b".debug") || name.starts_with(b".zdebug_"),
        DebugOutput::OmitGnuPubnames => is_gnu_pubnames_section(name),
        DebugOutput::StripNonGdb => non_gdb_debug_section(name),
    };
    if dropped {
        return SectionDisposition::Dropped;
    }
    SectionDisposition::Placed
}

#[inline]
pub fn is_placed(shdr: &Shdr, name: &[u8], debug: DebugOutput) -> bool {
    matches!(
        section_disposition(shdr, name, debug, false),
        SectionDisposition::Placed
    )
}

/// These sections are consumed structurally (or ignored), never placed by
/// their own name. Keep this guard ahead of `section_name`: relocation names
/// duplicate long target names and are intentionally lazy in the parser.
#[inline]
pub fn name_irrelevant_type(sh_type: u32) -> bool {
    matches!(
        sh_type,
        SHT_NULL
            | SHT_SYMTAB
            | SHT_STRTAB
            | SHT_RELA
            | SHT_CREL
            | SHT_REL
            | SHT_GROUP
            | SHT_SYMTAB_SHNDX
            | SHT_LLVM_ADDRSIG
    )
}

/// GNU keeps object-owned stabs strings; other string tables stay structural.
#[inline]
pub fn name_irrelevant_section(obj: &ObjectFile<'_>, header: &Shdr, lld: bool) -> bool {
    name_irrelevant_type(header.sh_type)
        && !bald_section_class::stabs_strings(header, obj.shstrtab, lld)
}

/// Allocated COMMON retains its owning file and GNU's zero input flags.
#[inline]
pub fn script_place<'a, const COMMON: bool>(
    script: &'a bald_script_sections::Sections,
    object: &bald_input_types::ObjectFile,
    name: &[u8],
    flags: u64,
) -> Option<bald_script_sections::Place<'a>> {
    if COMMON && object.common_storage.is_some() && name != b"LARGE_COMMON" {
        common_place(script, object.origin.source(object.name))
    } else {
        script.place(object.origin.source(object.name), name, flags)
    }
}

#[cold]
#[inline(never)]
fn common_place<'a>(
    script: &'a bald_script_sections::Sections,
    file: bald_input_origin::Source<'_>,
) -> Option<bald_script_sections::Place<'a>> {
    script
        .common_place_for(Some(file))
        .or_else(|| script.common_place())
}

/// GNU attaches linker-created inputs to the first regular input. Ordinary
/// selectors can keep matching the empty name when that gives the same answer.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn bind_linker_file(
    script: &bald_script_sections::Sections,
    file: bald_input_origin::Source<'_>,
) {
    if script.insert().is_some() || !script.file_sensitive() {
        return;
    }
    let differs = |spec: &bald_script_sections::InputSpec| {
        if !spec.file_sensitive() {
            return false;
        }
        bald_script_linker_made::LINKER_MADE
            .iter()
            .any(|&(name, flags)| {
                spec.matches(file, name, flags) != spec.matches("".into(), name, flags)
            })
    };
    if script.commands().iter().any(|command| match command {
        bald_script_sections::Command::Discard(specs) => specs.iter().any(differs),
        bald_script_sections::Command::Output(output) => output.body.iter().any(
            |item| matches!(item, bald_script_sections::SecCommand::Input(spec) if differs(spec)),
        ),
        _ => false,
    }) {
        script.set_linker_file(file);
    }
}

/// Backend availability packed into the resolution policy's existing padding.
#[derive(Clone, Copy)]
pub struct SyntheticPolicy(u8);
impl SyntheticPolicy {
    pub fn with_eh_frame_hdr(self, enabled: bool) -> Self {
        Self(self.0 | (u8::from(enabled) << 4))
    }
    pub fn eh_frame_hdr(self) -> bool {
        self.0 & 16 != 0
    }
    pub fn is_dynamic(self) -> bool {
        self.0 & 4 != 0
    }

    #[expect(clippy::wildcard_enum_match_arm)]
    pub fn new(arch: bald_elf_types::Arch, dynamic: bool, build_id: bool) -> Self {
        let machine = match arch {
            bald_elf_types::Arch::X86 => 1,
            bald_elf_types::Arch::X86_64 => 2,
            _ => 0,
        };
        Self(machine | (u8::from(dynamic) << 2) | (u8::from(build_id) << 3))
    }
}

/// GNU's backend inputs exist before deciding ONLY_IF_RO/ONLY_IF_RW, even
/// when their contents will be empty. Relocatable links have no backend inputs.
#[cold]
pub fn synthetic_constraints(
    script: &bald_script_sections::Sections,
    policy: SyntheticPolicy,
    relocatable: bool,
) -> Vec<(bool, Vec<u32>)> {
    use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE};
    let arch = match policy.0 & 3 {
        1 => Some(bald_elf_types::Arch::X86),
        2 => Some(bald_elf_types::Arch::X86_64),
        _ => None,
    };
    let dynamic = policy.0 & 4 != 0;
    let build_id = policy.0 & 8 != 0;
    let always = if relocatable {
        &[][..]
    } else {
        arch.map_or(&[][..], bald_layout_script_empty::EmptySections::made)
    };
    let dynamic_names: &[(&[u8], u64)] = if dynamic {
        &[
            (b".dynamic", SHF_ALLOC | SHF_WRITE),
            (b".dynsym", SHF_ALLOC),
            (b".dynstr", SHF_ALLOC),
        ]
    } else {
        &[]
    };
    let plt: &[(&[u8], u64)] = if dynamic
        && matches!(
            arch,
            Some(bald_elf_types::Arch::X86 | bald_elf_types::Arch::X86_64)
        ) {
        &[(b".plt", SHF_ALLOC | SHF_EXECINSTR)]
    } else {
        &[]
    };
    let note: &[(&[u8], u64)] = if build_id {
        &[(b".note.gnu.build-id", SHF_ALLOC)]
    } else {
        &[]
    };
    always
        .iter()
        .filter(|&&(name, _)| !dynamic || !matches!(name, b".igot.plt" | b".iplt"))
        .filter_map(|&(name, _)| {
            bald_script_linker_made::LINKER_MADE
                .iter()
                .find(|&&(n, _)| n == name)
                .copied()
        })
        .chain(dynamic_names.iter().copied())
        .chain(plt.iter().copied())
        .chain(note.iter().copied())
        .filter_map(|(name, flags)| {
            script
                .constrained_matches(script.linker_file(), name, flags)
                .map(|matches| (flags & SHF_WRITE != 0, matches))
        })
        .collect()
}

/// mold's name for a mergeable `.rodata.*` input under
/// `--relocatable-merge-sections`: `.rodata.str<entsize>.<align>` for
/// strings and `.rodata.cst<entsize>` for constants, so a compiler's
/// per-symbol `.rodata.str1.1.<name>` joins its class and nothing else.
pub fn merge_class_name<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    name: &'link [u8],
    flags: u64,
    entsize: u64,
    align: u64,
) -> &'link [u8] {
    if !name.starts_with(b".rodata.") {
        return name;
    }
    let align = align.max(1);
    let class = if flags & bald_elf_types::SHF_STRINGS != 0 {
        format!(".rodata.str{}.{align}", entsize.max(1))
    } else {
        format!(".rodata.cst{}", if entsize == 0 { align } else { entsize })
    };
    if class.as_bytes() == name {
        name
    } else {
        storage.retain(class.into_bytes()).as_slice()
    }
}

/// Notes whose contents are created after core binning.
#[derive(Clone, Copy, Default)]
pub struct SyntheticNotes(u8);
impl SyntheticNotes {
    pub fn new(build_id: bool, package: bool, memtag: bool, property: bool) -> Self {
        Self(
            u8::from(build_id)
                | (u8::from(package) << 1)
                | (u8::from(memtag) << 2)
                | (u8::from(property) << 3),
        )
    }
    pub fn any(self) -> bool {
        self.0 != 0
    }
    pub fn with_properties(self, present: bool) -> Self {
        Self(self.0 | (u8::from(present) << 3))
    }
    pub fn with_attributes(
        self,
        files: &[bald_input_types::FileRef<'_>],
        inputs: &[bald_input_types::InputSectionId],
    ) -> Self {
        let kind = inputs
            .first()
            .map_or(0, |id| match files[id.file().index()].e_machine {
                bald_elf_types::EM_RISCV => 16,
                bald_elf_types::EM_ARM | bald_elf_types::EM_AARCH64 => 32,
                _ => 48,
            });
        Self(self.0 | kind)
    }
    pub fn contains(self, name: &[u8]) -> bool {
        match name {
            b".riscv.attributes" => return self.0 & 48 == 16,
            b".ARM.attributes" => return self.0 & 48 == 32,
            b".gnu.attributes" => return self.0 & 48 == 48,
            _ => {}
        }
        let bit = match name {
            b".note.gnu.build-id" => 1,
            b".note.package" => 2,
            b".note.android.memtag" => 4,
            b".note.gnu.property" => 8,
            _ => 0,
        };
        self.0 & bit != 0
    }
}

/// GNU-stack and generated-note policy share one byte in core binning options.
#[derive(Clone, Copy)]
pub struct NotePolicy(u8);
impl NotePolicy {
    pub fn new(execstack: Option<bool>, notes: SyntheticNotes) -> Self {
        let stack = match execstack {
            Some(false) => 0,
            Some(true) => 1,
            None => 2,
        };
        Self(stack | (notes.0 << 2))
    }
    pub fn execstack(self) -> Option<bool> {
        match self.0 & 3 {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    pub fn generated(self) -> SyntheticNotes {
        SyntheticNotes(self.0 >> 2)
    }
}

/// The ELF type of a section the linker makes, by its name.
pub fn linker_made_type(name: &[u8]) -> u32 {
    use bald_elf_types::SHT_PROGBITS;
    use bald_elf_types::{
        SHT_DYNAMIC, SHT_DYNSYM, SHT_GNU_HASH, SHT_GNU_VERDEF, SHT_GNU_VERNEED, SHT_GNU_VERSYM,
        SHT_HASH, SHT_NOTE, SHT_REL, SHT_RELA, SHT_RELR, SHT_STRTAB,
    };
    match name {
        b".riscv.attributes" | b".ARM.attributes" => bald_elf_types::SHT_RISCV_ATTRIBUTES,
        b".gnu.attributes" => 0x6fff_fff5,
        b".dynsym" => SHT_DYNSYM,
        b".dynstr" => SHT_STRTAB,
        b".hash" => SHT_HASH,
        b".gnu.hash" => SHT_GNU_HASH,
        b".gnu.version" => SHT_GNU_VERSYM,
        b".gnu.version_d" => SHT_GNU_VERDEF,
        b".gnu.version_r" => SHT_GNU_VERNEED,
        b".dynamic" => SHT_DYNAMIC,
        b".rela.dyn" | b".rela.plt" | b".rela.iplt" => SHT_RELA,
        b".rel.dyn" | b".rel.plt" | b".rel.iplt" => SHT_REL,
        b".relr.dyn" => SHT_RELR,
        b".relr.auth.dyn" => bald_aarch64_pauth::SHT_AARCH64_AUTH_RELR,
        n if n.starts_with(b".note") => SHT_NOTE,
        _ => SHT_PROGBITS,
    }
}

/// Whether a script's `/DISCARD/` claims a note the linker makes.
pub fn discarded_note(script: Option<&bald_script_sections::Sections>, name: &[u8]) -> bool {
    script.and_then(|sc| sc.claim_linker_made(name)) == Some(bald_script_sections::Place::Discard)
}
/// A generated property note keeps the type of the input being rebuilt.
pub fn property_type(
    files: &[bald_input_types::FileRef<'_>],
    inputs: &[bald_input_types::InputSectionId],
) -> u32 {
    inputs.first().map_or(bald_elf_types::SHT_NOTE, |input| {
        files[input.file().index()].sections[input.section().index()].sh_type
    })
}
/// An empty partial-link description has its name-derived ELF type.
pub fn empty_output_type(name: &[u8]) -> u32 {
    if name.starts_with(b".note") {
        bald_elf_types::SHT_NOTE
    } else {
        bald_elf_types::SHT_PROGBITS
    }
}
/// A removed property input cannot supply provisional storage for orphan placement.
#[cold]
pub fn clear_absent_property_storage(
    plans: &[bald_layout_script_types::ScriptSecPlan],
    outsecs: &mut [bald_layout_merge_types::OutputSection],
) {
    for plan in plans {
        if plan.items.iter().any(|item| {
            matches!(
                item,
                bald_layout_script_types::ScriptItem::Synthetic {
                    name: b".note.gnu.property"
                }
            )
        }) && plan.items.iter().all(|item| {
            item.assignment_only()
                || matches!(
                    item,
                    bald_layout_script_types::ScriptItem::Data { .. }
                        | bald_layout_script_types::ScriptItem::Synthetic {
                            name: b".note.gnu.property"
                        }
                )
        }) {
            outsecs[plan.out_sec].size = 0;
        }
    }
}
/// Absorbed nonallocated metadata follows the host's final file placement.
#[cold]
pub fn refresh_metadata_offsets(
    plans: &[bald_layout_script_types::ScriptSecPlan],
    outsecs: &mut [bald_layout_merge_types::OutputSection],
) {
    for plan in plans {
        let host = plan.out_sec.index();
        if outsecs[host].flags & bald_elf_types::SHF_ALLOC != 0 {
            continue;
        }
        for item in &plan.items {
            let source = match item {
                bald_layout_script_types::ScriptItem::DynamicRelocations { section, .. } => {
                    Some(section.index())
                }
                bald_layout_script_types::ScriptItem::Synthetic { name }
                    if bald_layout_script_types::metadata_name(name)
                        || matches!(*name, b".rela.dyn" | b".rel.dyn") =>
                {
                    outsecs
                        .iter()
                        .position(|section| section.name.as_ref() == *name)
                }
                bald_layout_script_types::ScriptItem::ClassSlot { .. }
                | bald_layout_script_types::ScriptItem::Input { .. }
                | bald_layout_script_types::ScriptItem::Align(_)
                | bald_layout_script_types::ScriptItem::SetDot { .. }
                | bald_layout_script_types::ScriptItem::Advance(_)
                | bald_layout_script_types::ScriptItem::Data { .. }
                | bald_layout_script_types::ScriptItem::Symbol { .. }
                | bald_layout_script_types::ScriptItem::Fill { .. }
                | bald_layout_script_types::ScriptItem::Commons { .. }
                | bald_layout_script_types::ScriptItem::Synthetic { .. }
                | bald_layout_script_types::ScriptItem::RelocationSlot { .. }
                | bald_layout_script_types::ScriptItem::Merged { .. } => None,
            };
            if let Some(source) = source.filter(|&source| source != host) {
                outsecs[source].offset =
                    outsecs[host].offset + outsecs[source].addr - outsecs[host].addr;
            }
        }
    }
}
/// Keep script-only descriptions distinct from actual rebuilt metadata storage.
#[cold]
#[expect(clippy::wildcard_enum_match_arm)]
pub fn mark_metadata_storage(
    files: &[bald_input_types::FileRef<'_>],
    metadata: &bald_layout_types::MetadataLayout,
    plans: &mut [bald_layout_script_types::ScriptSecPlan],
    outsecs: &mut [bald_layout_merge_types::OutputSection],
) {
    let sections = [
        metadata.build_id.as_ref().map(|note| note.section),
        metadata.package.as_ref().map(|note| note.section),
        metadata.memtag.as_ref().map(|note| note.section),
        metadata.gnu_property.as_ref().map(|note| note.section),
        metadata.riscv_attributes.as_ref().map(|note| note.section),
    ];
    if sections.iter().any(Option::is_some) {
        for plan in plans.iter_mut() {
            plan.input_policy |= 16;
        }
    }
    for plan in plans {
        let allocated = plan.items.iter().any(|item| match item {
            bald_layout_script_types::ScriptItem::Input { section, .. } => {
                let input = &files[section.file().index()].sections[section.section().index()];
                input.sh_flags & SHF_ALLOC != 0 && input.sh_type != bald_elf_types::SHT_NOBITS
            }
            bald_layout_script_types::ScriptItem::Merged { .. } => plan.memory_eligible,
            bald_layout_script_types::ScriptItem::Synthetic { name } => {
                let allocated = bald_script_linker_made::LINKER_MADE
                    .iter()
                    .any(|(input, flags)| input == name && flags & SHF_ALLOC != 0)
                    && (!name.starts_with(b".note")
                        || outsecs[plan.out_sec].size != 0
                        || outsecs
                            .iter()
                            .any(|section| section.name.as_ref() == *name && section.size != 0));
                plan.memory_eligible |= allocated;
                allocated
            }
            _ => false,
        });
        outsecs[plan.out_sec].script_input_policy.restart(allocated);
    }
}
/// Ordinary inputs retain their permissions when metadata shares the output.
#[cold]
pub fn attribute_flags(
    plans: &[bald_layout_script_types::ScriptSecPlan],
    section: bald_layout_merge_types::OutputSectionId,
    flags: u64,
) -> u64 {
    if plans.iter().any(|plan| {
        plan.out_sec == section
            && plan.items.iter().any(|item| {
                matches!(
                    item,
                    bald_layout_script_types::ScriptItem::Input { .. }
                        | bald_layout_script_types::ScriptItem::Commons { size: 1.., .. }
                        | bald_layout_script_types::ScriptItem::Merged { .. }
                )
            })
    }) {
        flags
    } else {
        0
    }
}
#[inline]
pub fn classified_name<'link>(
    storage: &'link LinkStorage,
    obj: &ObjectFile<'link>,
    shndx: usize,
    strip_debug: DebugOutput,
    stack_exec: &mut bool,
    naming: OrphanNaming,
    warning_secs: &mut Vec<(SectionId, LinkWarning<'link>)>,
) -> Result<Option<&'link [u8]>> {
    let shdr = &obj.sections[shndx];
    let raw_name = obj.section_name(shdr);
    let in_name = match decompressed_debug_suffix(obj, shndx, raw_name) {
        Some(suffix) => {
            let renamed = [b".debug_", suffix].concat();
            storage.retain(renamed)
        }
        None => raw_name,
    };
    match section_disposition_in(
        shdr,
        in_name,
        strip_debug,
        WarningSections::for_input(obj.name_flags.gnu_warnings(), naming.lld),
    ) {
        SectionDisposition::Placed => {}
        SectionDisposition::LinkWarning(symbol) => {
            warning_secs.push((
                SectionId::from_usize_unchecked(shndx),
                LinkWarning {
                    symbol,
                    text: obj.section_bytes(shndx)?,
                },
            ));
            if !naming.shared || shdr.sh_flags & SHF_EXCLUDE != 0 {
                return Ok(None);
            }
        }
        SectionDisposition::Dropped => {
            if in_name == b".note.GNU-stack" && shdr.sh_flags & SHF_EXECINSTR != 0 {
                *stack_exec = true;
            }
            return Ok(None);
        }
    }
    Ok(Some(in_name))
}
