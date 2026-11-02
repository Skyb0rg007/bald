mod created;
use crate::common::Definition as CommonDefinition;
use anyhow::{Context, Result};
use bald_error::implementation::{integer_context as int_context, integer_context_message as int_context_message};
use rustc_hash::FxHashMap;

use bald_macho_core::{Arch, OutSec, checked_align_up};
use bald_macho_ids::OutputSectionId;
use bald_macho_names::{NameId, NameTable};
use bald_macho_types::{
    S_ATTR_NO_DEAD_STRIP, S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS, S_CSTRING_LITERALS, S_LITERAL_POINTERS,
    S_NON_LAZY_SYMBOL_POINTERS, S_REGULAR, S_SYMBOL_STUBS, S_THREAD_LOCAL_VARIABLE_POINTERS, S_ZEROFILL,
};

pub mod boundaries;
pub mod common;

pub const OBJC_STUB_SIZE: usize = 32;
/// ld64.lld's x86-64 selector stub: `movq selref(%rip), %rsi` and
/// `jmpq *_objc_msgSend@GOT(%rip)`, packed without alignment.
pub const OBJC_STUB_SIZE_X86_64: usize = 13;

pub struct SyntheticRequest<'a> {
    pub sectcreate: &'a [(String, String, Vec<u8>)],
    pub out_secs: &'a mut Vec<OutSec>,
    pub names: &'a NameTable<'a>,
    pub tlvp_names: &'a [NameId],
    pub objc_stub_names: &'a [NameId],
    pub stub_names: &'a [NameId],
    pub got_names: &'a [NameId],
    pub local_got_names: &'a [NameId],
    pub commons: &'a FxHashMap<NameId, CommonDefinition>,
    pub stub_size: usize,
    pub arch: Arch,
    pub got_const: bool,
    pub cu_entry_count: usize,
    pub cu_lsda_count: usize,
    pub personality_count: usize,
    /// `-no_compact_unwind`: no __unwind_info; unwinding uses __eh_frame.
    pub no_unwind_info: bool,
    /// An `--incremental` image: `__stubs` and `__got` keep free entries
    /// for imports a later patch adds.
    pub incremental: bool,
    pub header: &'a bald_macho_core::HeaderOptions,
}

/// The free entries an incremental image's stub or GOT table keeps beyond
/// its `count` used ones.
fn slot_reserve(incremental: bool, count: usize) -> usize {
    // Patches add entries for new imports and for names newly loaded
    // through the GOT; an entry is 8 or 12 bytes, so room is cheap.
    if incremental { (count / 2).max(256) } else { 0 }
}

pub struct SyntheticSections {
    pub tlvp: Option<OutputSectionId>,
    pub sectcreate: Vec<(OutputSectionId, u64)>,
    pub unwind: Option<OutputSectionId>,
    pub objc_methname: Option<OutputSectionId>,
    pub objc_methname_base: u64,
    pub objc_stubs: Option<OutputSectionId>,
    pub objc_stubs_base: u64,
    /// One selector stub's size, by architecture.
    pub objc_stub_size: usize,
    pub objc_selrefs: Option<OutputSectionId>,
    pub objc_selrefs_base: u64,
    pub stubs: Option<OutputSectionId>,
    pub got: Option<OutputSectionId>,
    pub common: Option<OutputSectionId>,
    pub common_layout: Vec<(NameId, u64, bool, usize)>,
}

/// The `__common` section, and each common symbol's offset in it.
type CommonSection = (Option<OutputSectionId>, Vec<(NameId, u64, bool, usize)>);

fn section(segname: &str, sectname: &str, flags: u32, align_pow2: u32, size: u64) -> OutSec {
    OutSec {
        segname: segname.into(),
        sectname: sectname.into(),
        flags,
        align_pow2,
        size,
        addr: 0,
        offset: 0,
        zerofill: false,
        reserved1: 0,
        reserved2: 0,
        parts: Vec::new(),
    }
}

fn push_section(out_secs: &mut Vec<OutSec>, section: OutSec) -> OutputSectionId {
    out_secs.push(section);
    OutputSectionId::from_usize_unchecked(out_secs.len() - 1)
}

fn table_size(count: usize, entry_size: usize, name: &str) -> Result<u64> {
    let count = u64::try_from(count).map_err(|conversion_error| {
        int_context_message(conversion_error, format!("Mach-O {name} count exceeds u64"))
    })?;
    let entry_size = u64::try_from(entry_size).map_err(|conversion_error| {
        int_context_message(conversion_error, format!("Mach-O {name} entry size exceeds u64"))
    })?;
    count.checked_mul(entry_size).with_context(|| format!("Mach-O {name} size exceeds u64"))
}

fn validate_output_section_capacity(current: usize, requested: usize) -> Result<()> {
    let maximum_additions = requested.checked_add(9).context("Mach-O synthetic-section count overflows usize")?;
    let final_section_bound =
        current.checked_add(maximum_additions).context("Mach-O output-section count overflows usize")?;
    u32::try_from(final_section_bound).map_err(|e| int_context(e, "Mach-O output-section count exceeds u32"))?;
    Ok(())
}

pub fn add(request: SyntheticRequest<'_>) -> Result<SyntheticSections> {
    let SyntheticRequest {
        sectcreate: requested_sections,
        out_secs,
        names,
        tlvp_names,
        objc_stub_names,
        stub_names,
        got_names,
        local_got_names,
        commons,
        stub_size,
        arch,
        got_const,
        cu_entry_count,
        cu_lsda_count,
        personality_count,
        no_unwind_info,
        incremental,
        header,
    } = request;
    let routing = bald_macho_section_renames::Routing::new(header)?;
    let section = |segment: &str, name: &str, flags, align, size| {
        let (segment, name) = routing.synthetic(segment, name);
        section(segment, name, flags, align, size)
    };
    // Each conditional below adds at most one output section, except
    // -sectcreate which adds exactly one per request. Establish the aggregate
    // ID bound once before any mutation; the internal constructors can then
    // remain branch-free.
    validate_output_section_capacity(out_secs.len(), requested_sections.len())?;
    // Synthetic sections own their layout and entry-size metadata. A second
    // section with the same loader-visible name would make that ambiguous.
    for (segment, name) in out_secs
        .iter()
        .map(|section| (section.segname.as_str(), section.sectname.as_str()))
        .chain(requested_sections.iter().map(|(segment, name, _)| (segment.as_str(), name.as_str())))
    {
        let collision = match (segment, name) {
            ("__DATA", "__got") => !got_names.is_empty() || !local_got_names.is_empty() || incremental,
            ("__DATA_CONST", "__got") => {
                got_const && (!got_names.is_empty() || !local_got_names.is_empty() || incremental)
            }
            ("__DATA", "__thread_ptrs") => !tlvp_names.is_empty(),
            ("__TEXT", "__stubs") => !stub_names.is_empty() || incremental,
            ("__TEXT", "__unwind_info") => cu_entry_count != 0 && !no_unwind_info,
            _ => false,
        };
        anyhow::ensure!(
            routing.active() || !collision,
            "input section {},{} conflicts with a synthetic section",
            segment,
            name
        );
    }
    let tlvp = add_section_if(
        out_secs,
        !tlvp_names.is_empty(),
        section(
            "__DATA",
            "__thread_ptrs",
            S_THREAD_LOCAL_VARIABLE_POINTERS,
            3,
            table_size(tlvp_names.len(), 8, "thread-pointer section")?,
        ),
    );
    let unwind_size = bald_macho_unwind::section_size(cu_entry_count, cu_lsda_count, personality_count)?;
    let unwind = add_section_if(
        out_secs,
        unwind_size > 0 && !no_unwind_info,
        section(
            "__TEXT",
            "__unwind_info",
            S_REGULAR,
            2,
            u64::try_from(unwind_size).map_err(|e| int_context(e, "Mach-O unwind section exceeds u64"))?,
        ),
    );
    let objc_info = routing.synthetic("__DATA", "__objc_imageinfo");
    if !objc_stub_names.is_empty()
        && !out_secs.iter().any(|section| (section.segname.as_str(), section.sectname.as_str()) == objc_info)
    {
        push_section(out_secs, section("__DATA", "__objc_imageinfo", S_REGULAR, 2, 8));
    }
    let objc_methname_size = objc_stub_names.iter().try_fold(0usize, |total, &name| {
        let selector = names[name]
            .strip_prefix(b"_objc_msgSend$")
            .context("Mach-O Objective-C stub name lacks _objc_msgSend$ prefix")?;
        total
            .checked_add(selector.len())
            .and_then(|size| size.checked_add(1))
            .context("Mach-O Objective-C method-name section exceeds usize")
    })?;
    let (objc_stub_size, objc_stub_align) = match arch {
        Arch::Arm64 if header.objc_stubs_small => (12, 2),
        Arch::Arm64 => (OBJC_STUB_SIZE, 5),
        Arch::X86_64 => (OBJC_STUB_SIZE_X86_64, 0),
    };
    let ((objc_methname, objc_methname_base), (objc_stubs, objc_stubs_base), (objc_selrefs, objc_selrefs_base)) =
        if objc_stub_names.is_empty() {
            ((None, 0), (None, 0), (None, 0))
        } else {
            (
                append_objc(
                    out_secs,
                    &routing,
                    "__TEXT",
                    "__objc_methname",
                    S_CSTRING_LITERALS,
                    0,
                    u64::try_from(objc_methname_size)
                        .map_err(|error| int_context(error, "Mach-O Objective-C method-name section exceeds u64"))?,
                )?,
                append_objc(
                    out_secs,
                    &routing,
                    "__TEXT",
                    "__objc_stubs",
                    S_REGULAR | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
                    objc_stub_align,
                    table_size(objc_stub_names.len(), objc_stub_size, "Objective-C stub section")?,
                )?,
                append_objc(
                    out_secs,
                    &routing,
                    "__DATA",
                    "__objc_selrefs",
                    S_LITERAL_POINTERS | S_ATTR_NO_DEAD_STRIP,
                    3,
                    table_size(objc_stub_names.len(), 8, "Objective-C selector-reference section")?,
                )?,
            )
        };
    let stubs = add_section_if(
        out_secs,
        !stub_names.is_empty() || incremental,
        OutSec {
            reserved2: u32::try_from(stub_size).map_err(|e| int_context(e, "Mach-O stub size exceeds u32"))?,
            ..section(
                "__TEXT",
                "__stubs",
                S_SYMBOL_STUBS | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
                2,
                table_size(stub_names.len() + slot_reserve(incremental, stub_names.len()), stub_size, "stub section")?,
            )
        },
    );
    let got_slots =
        got_names.len().checked_add(local_got_names.len()).context("Mach-O GOT slot count exceeds usize")?;
    let got = add_section_if(
        out_secs,
        got_slots != 0 || incremental,
        section(
            "__DATA",
            "__got",
            S_NON_LAZY_SYMBOL_POINTERS,
            3,
            table_size(got_slots + slot_reserve(incremental, got_slots), 8, "GOT section")?,
        ),
    );
    let (common, common_layout) = add_common(out_secs, commons, names, &routing)?;
    if routing.active() {
        for id in [got, stubs, unwind, tlvp].into_iter().flatten() {
            let own = &out_secs[id.index()];
            anyhow::ensure!(
                !out_secs.iter().enumerate().any(|(index, other)| index != id.index()
                    && other.segname == own.segname
                    && other.sectname == own.sectname),
                "input section conflicts with synthetic section {},{}",
                own.segname,
                own.sectname
            );
            anyhow::ensure!(
                !requested_sections.iter().any(|(segment, section, _)| {
                    routing.input(segment, section) == (own.segname.as_str(), own.sectname.as_str())
                }),
                "created section conflicts with synthetic section {},{}",
                own.segname,
                own.sectname
            );
        }
    }
    let sectcreate = created::append(out_secs, requested_sections, &routing)?;
    Ok(SyntheticSections {
        tlvp,
        sectcreate,
        unwind,
        objc_methname,
        objc_methname_base,
        objc_stubs,
        objc_stubs_base,
        objc_stub_size,
        objc_selrefs,
        objc_selrefs_base,
        stubs,
        got,
        common,
        common_layout,
    })
}

fn add_section_if(out_secs: &mut Vec<OutSec>, condition: bool, section: OutSec) -> Option<OutputSectionId> {
    condition.then(|| push_section(out_secs, section))
}

fn append_objc(
    out_secs: &mut Vec<OutSec>,
    routing: &bald_macho_section_renames::Routing,
    segment: &str,
    sectname: &str,
    flags: u32,
    align_pow2: u32,
    size: u64,
) -> Result<(Option<OutputSectionId>, u64)> {
    let (segment, sectname) = routing.synthetic(segment, sectname);
    if let Some(index) = out_secs.iter().position(|item| item.segname == segment && item.sectname == sectname) {
        let base = out_secs[index].size;
        out_secs[index].size =
            out_secs[index].size.checked_add(size).context("Mach-O Objective-C synthetic section exceeds u64")?;
        out_secs[index].flags |= flags;
        out_secs[index].align_pow2 = out_secs[index].align_pow2.max(align_pow2);
        return Ok((Some(OutputSectionId::from_usize_unchecked(index)), base));
    }
    let id = push_section(out_secs, section(segment, sectname, flags, align_pow2, size));
    Ok((Some(id), 0))
}

fn add_common(
    out_secs: &mut Vec<OutSec>,
    commons: &FxHashMap<NameId, CommonDefinition>,
    names: &NameTable,
    routing: &bald_macho_section_renames::Routing,
) -> Result<CommonSection> {
    if commons.is_empty() {
        return Ok((None, Vec::new()));
    }
    let mut ids: Vec<NameId> = commons.keys().copied().collect();
    ids.sort_by(|&left, &right| {
        commons[&left].object.cmp(&commons[&right].object).then_with(|| names[left].cmp(&names[right]))
    });
    let mut size = 0u64;
    let mut max_align = 3u32;
    let mut layout = Vec::with_capacity(ids.len());
    for name in ids {
        let CommonDefinition { size: symbol_size, align: align_pow2, private, object } = commons[&name];
        max_align = max_align.max(align_pow2);
        let alignment = 1u64.checked_shl(align_pow2).context("Mach-O common-symbol alignment exponent is too large")?;
        size = checked_align_up(size, alignment, "common section size")?;
        layout.push((name, size, private, object));
        size = size.checked_add(symbol_size).context("Mach-O common section exceeds u64")?;
    }
    let (segment, name) = routing.synthetic("__DATA", "__common");
    // Inputs may bring a `__DATA,__common` of their own (Rust objects do):
    // the commons follow its contents in one section, as in ld64, so a lookup
    // by name sees them all.
    if let Some(index) = out_secs.iter().position(|out| out.segname == segment && out.sectname == name) {
        let existing = &mut out_secs[index];
        let base = checked_align_up(existing.size, 1 << max_align, "common section size")?;
        existing.size = base.checked_add(size).context("Mach-O common section exceeds u64")?;
        existing.align_pow2 = existing.align_pow2.max(max_align);
        for (_, offset, _, _) in &mut layout {
            *offset += base;
        }
        return Ok((Some(OutputSectionId::from_usize_unchecked(index)), layout));
    }
    let common = OutSec { zerofill: true, ..section(segment, name, S_ZEROFILL, max_align, size) };
    Ok((Some(push_section(out_secs, common)), layout))
}

/// A late range check may add slots after the first address plan. Ordinary
/// links never enter this path. Keep routing and incremental reserves identical
/// to the initial synthetic GOT allocation.
pub fn grow_got(
    out_secs: &mut Vec<OutSec>,
    got: &mut Option<OutputSectionId>,
    count: usize,
    header: &bald_macho_core::HeaderOptions,
) -> Result<()> {
    let size = table_size(count + slot_reserve(header.incremental, count), 8, "GOT section")?;
    if let Some(id) = *got {
        out_secs[id.index()].size = size;
    } else {
        let routing = bald_macho_section_renames::Routing::new(header)?;
        let (segment, name) = routing.synthetic("__DATA", "__got");
        let segment = if !routing.active()
            && bald_macho_section_renames::const_data(header.data_const, header.data_const_default, segment, name)
        {
            "__DATA_CONST"
        } else {
            segment
        };
        anyhow::ensure!(
            !out_secs.iter().any(|s| s.segname == segment && s.sectname == name),
            "input section conflicts with synthetic section {segment},{name}"
        );
        validate_output_section_capacity(out_secs.len(), 1)?;
        *got = Some(push_section(out_secs, section(segment, name, S_NON_LAZY_SYMBOL_POINTERS, 3, size)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_sizes_report_overflow() {
        assert_eq!(table_size(3, 8, "test").unwrap(), 24);
        assert!(table_size(usize::MAX, usize::MAX, "test").is_err());
    }

    #[test]
    fn compact_output_section_limit_is_fallible() {
        validate_output_section_capacity(10, 20).unwrap();
        assert!(validate_output_section_capacity(u32::MAX as usize, 0).is_err());
        assert!(validate_output_section_capacity(0, usize::MAX).is_err());
    }
}
