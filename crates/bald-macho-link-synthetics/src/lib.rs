use anyhow::{Context, Result};
use rustc_hash::FxHashMap;

use bald_macho::{
    S_ATTR_NO_DEAD_STRIP, S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS, S_CSTRING_LITERALS,
    S_INIT_FUNC_OFFSETS, S_LITERAL_POINTERS, S_NON_LAZY_SYMBOL_POINTERS, S_REGULAR, S_SYMBOL_STUBS,
    S_THREAD_LOCAL_VARIABLE_POINTERS, S_ZEROFILL,
};
use bald_macho_core::OutSec;
use bald_macho_ids::OutputSectionId;
use bald_macho_names::{NameId, NameTable};

pub const OBJC_STUB_SIZE: usize = 32;

pub struct SyntheticRequest<'a> {
    pub sectcreate: &'a [(String, String, Vec<u8>)],
    pub has_init: bool,
    pub out_secs: &'a mut Vec<OutSec>,
    pub names: &'a NameTable,
    pub tlvp_names: &'a [NameId],
    pub objc_stub_names: &'a [NameId],
    pub stub_names: &'a [NameId],
    pub got_names: &'a [NameId],
    pub local_got_names: &'a [NameId],
    pub commons: &'a FxHashMap<NameId, (u64, u32)>,
    pub stub_size: usize,
    pub cu_entry_count: usize,
    pub cu_lsda_count: usize,
    pub personality_count: usize,
    /// `-no_compact_unwind`: no __unwind_info; unwinding uses __eh_frame.
    pub no_unwind_info: bool,
}

pub struct SyntheticSections {
    pub tlvp: Option<OutputSectionId>,
    pub sectcreate: Vec<OutputSectionId>,
    pub init: Option<OutputSectionId>,
    pub unwind: Option<OutputSectionId>,
    pub objc_methname: Option<OutputSectionId>,
    pub objc_methname_base: u64,
    pub objc_stubs: Option<OutputSectionId>,
    pub objc_stubs_base: u64,
    pub objc_selrefs: Option<OutputSectionId>,
    pub objc_selrefs_base: u64,
    pub stubs: Option<OutputSectionId>,
    pub got: Option<OutputSectionId>,
    pub common: Option<OutputSectionId>,
    pub common_layout: Vec<(NameId, u64)>,
}

struct CommonSection {
    id: Option<OutputSectionId>,
    layout: Vec<(NameId, u64)>,
}

fn table_size(count: usize, entry_size: usize, name: &str) -> Result<u64> {
    let count = u64::try_from(count).with_context(|| format!("Mach-O {name} count exceeds u64"))?;
    let entry_size = u64::try_from(entry_size)
        .with_context(|| format!("Mach-O {name} entry size exceeds u64"))?;
    count
        .checked_mul(entry_size)
        .with_context(|| format!("Mach-O {name} size exceeds u64"))
}

fn checked_align_up(value: u64, alignment: u64, name: &str) -> Result<u64> {
    bald_arithmetic::checked_align_up_pow2(value, alignment)
        .with_context(|| format!("Mach-O {name} size overflows while aligning"))
}

fn validate_output_section_capacity(current: usize, requested: usize) -> Result<()> {
    let maximum_additions = requested
        .checked_add(9)
        .context("Mach-O synthetic-section count overflows usize")?;
    let final_section_bound = current
        .checked_add(maximum_additions)
        .context("Mach-O output-section count overflows usize")?;
    u32::try_from(final_section_bound).context("Mach-O output-section count exceeds u32")?;
    Ok(())
}

pub fn add(request: SyntheticRequest<'_>) -> Result<SyntheticSections> {
    let SyntheticRequest {
        sectcreate: requested_sections,
        has_init,
        out_secs,
        names,
        tlvp_names,
        objc_stub_names,
        stub_names,
        got_names,
        local_got_names,
        commons,
        stub_size,
        cu_entry_count,
        cu_lsda_count,
        personality_count,
        no_unwind_info,
    } = request;
    // Each conditional below adds at most one output section, except
    // -sectcreate which adds exactly one per request. Establish the aggregate
    // ID bound once before any mutation; the internal constructors can then
    // remain branch-free.
    validate_output_section_capacity(out_secs.len(), requested_sections.len())?;
    let tlvp = add_section_if(
        out_secs,
        !tlvp_names.is_empty(),
        OutSec {
            segname: "__DATA".into(),
            sectname: "__thread_ptrs".into(),
            flags: S_THREAD_LOCAL_VARIABLE_POINTERS,
            align_pow2: 3,
            size: table_size(tlvp_names.len(), 8, "thread-pointer section")?,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        },
    );
    let sectcreate = requested_sections
        .iter()
        .map(|(segment, section, data)| -> Result<OutputSectionId> {
            let size = u64::try_from(data.len()).context("Mach-O -sectcreate data exceeds u64")?;
            out_secs.push(OutSec {
                segname: segment.clone(),
                sectname: section.clone(),
                flags: S_REGULAR,
                align_pow2: 0,
                size,
                addr: 0,
                offset: 0,
                zerofill: false,
                reserved1: 0,
                reserved2: 0,
                parts: Vec::new(),
            });
            Ok(OutputSectionId::from_usize_unchecked(out_secs.len() - 1))
        })
        .collect::<Result<_>>()?;
    let init = add_section_if(
        out_secs,
        has_init,
        OutSec {
            segname: "__TEXT".into(),
            sectname: "__init_offsets".into(),
            flags: S_INIT_FUNC_OFFSETS,
            align_pow2: 2,
            size: 4,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        },
    );
    let unwind_size =
        bald_macho_unwind::section_size(cu_entry_count, cu_lsda_count, personality_count)?;
    let unwind = add_section_if(
        out_secs,
        unwind_size > 0 && !no_unwind_info,
        OutSec {
            segname: "__TEXT".into(),
            sectname: "__unwind_info".into(),
            flags: S_REGULAR,
            align_pow2: 2,
            size: u64::try_from(unwind_size).context("Mach-O unwind section exceeds u64")?,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        },
    );
    let objc_methname_size = objc_stub_names.iter().try_fold(0usize, |total, &name| {
        let selector = names[name]
            .strip_prefix(b"_objc_msgSend$")
            .context("Mach-O Objective-C stub name lacks _objc_msgSend$ prefix")?;
        total
            .checked_add(selector.len())
            .and_then(|size| size.checked_add(1))
            .context("Mach-O Objective-C method-name section exceeds usize")
    })?;
    let (
        (objc_methname, objc_methname_base),
        (objc_stubs, objc_stubs_base),
        (objc_selrefs, objc_selrefs_base),
    ) = if objc_stub_names.is_empty() {
        ((None, 0), (None, 0), (None, 0))
    } else {
        (
            append_objc(
                out_secs,
                "__TEXT",
                "__objc_methname",
                S_CSTRING_LITERALS,
                0,
                u64::try_from(objc_methname_size)
                    .context("Mach-O Objective-C method-name section exceeds u64")?,
            )?,
            append_objc(
                out_secs,
                "__TEXT",
                "__objc_stubs",
                S_REGULAR | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
                5,
                table_size(
                    objc_stub_names.len(),
                    OBJC_STUB_SIZE,
                    "Objective-C stub section",
                )?,
            )?,
            append_objc(
                out_secs,
                "__DATA",
                "__objc_selrefs",
                S_LITERAL_POINTERS | S_ATTR_NO_DEAD_STRIP,
                3,
                table_size(
                    objc_stub_names.len(),
                    8,
                    "Objective-C selector-reference section",
                )?,
            )?,
        )
    };
    let stubs = add_section_if(
        out_secs,
        !stub_names.is_empty(),
        OutSec {
            segname: "__TEXT".into(),
            sectname: "__stubs".into(),
            flags: S_SYMBOL_STUBS | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
            align_pow2: 2,
            size: table_size(stub_names.len(), stub_size, "stub section")?,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: u32::try_from(stub_size).context("Mach-O stub size exceeds u32")?,
            parts: Vec::new(),
        },
    );
    let got_slots = got_names
        .len()
        .checked_add(local_got_names.len())
        .context("Mach-O GOT slot count exceeds usize")?;
    let got = add_section_if(
        out_secs,
        got_slots != 0,
        OutSec {
            segname: "__DATA".into(),
            sectname: "__got".into(),
            flags: S_NON_LAZY_SYMBOL_POINTERS,
            align_pow2: 3,
            size: table_size(got_slots, 8, "GOT section")?,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        },
    );
    let CommonSection {
        id: common,
        layout: common_layout,
    } = add_common(out_secs, commons, names)?;
    Ok(SyntheticSections {
        tlvp,
        sectcreate,
        init,
        unwind,
        objc_methname,
        objc_methname_base,
        objc_stubs,
        objc_stubs_base,
        objc_selrefs,
        objc_selrefs_base,
        stubs,
        got,
        common,
        common_layout,
    })
}

fn add_section_if(
    out_secs: &mut Vec<OutSec>,
    condition: bool,
    section: OutSec,
) -> Option<OutputSectionId> {
    condition.then(|| {
        out_secs.push(section);
        OutputSectionId::from_usize_unchecked(out_secs.len() - 1)
    })
}

fn append_objc(
    out_secs: &mut Vec<OutSec>,
    segment: &str,
    section: &str,
    flags: u32,
    align_pow2: u32,
    size: u64,
) -> Result<(Option<OutputSectionId>, u64)> {
    if let Some(index) = out_secs
        .iter()
        .position(|item| item.segname == segment && item.sectname == section)
    {
        let base = out_secs[index].size;
        out_secs[index].size = out_secs[index]
            .size
            .checked_add(size)
            .context("Mach-O Objective-C synthetic section exceeds u64")?;
        out_secs[index].flags |= flags;
        out_secs[index].align_pow2 = out_secs[index].align_pow2.max(align_pow2);
        return Ok((Some(OutputSectionId::from_usize_unchecked(index)), base));
    }
    out_secs.push(OutSec {
        segname: segment.into(),
        sectname: section.into(),
        flags,
        align_pow2,
        size,
        addr: 0,
        offset: 0,
        zerofill: false,
        reserved1: 0,
        reserved2: 0,
        parts: Vec::new(),
    });
    Ok((
        Some(OutputSectionId::from_usize_unchecked(out_secs.len() - 1)),
        0,
    ))
}

fn add_common(
    out_secs: &mut Vec<OutSec>,
    commons: &FxHashMap<NameId, (u64, u32)>,
    names: &NameTable,
) -> Result<CommonSection> {
    if commons.is_empty() {
        return Ok(CommonSection {
            id: None,
            layout: Vec::new(),
        });
    }
    let mut ids: Vec<NameId> = commons.keys().copied().collect();
    ids.sort_by(|&left, &right| names[left].cmp(&names[right]));
    let mut size = 0u64;
    let mut max_align = 3u32;
    let mut layout = Vec::with_capacity(ids.len());
    for name in ids {
        let (symbol_size, align_pow2) = commons[&name];
        max_align = max_align.max(align_pow2);
        let alignment = 1u64
            .checked_shl(align_pow2)
            .context("Mach-O common-symbol alignment exponent is too large")?;
        size = checked_align_up(size, alignment, "common section")?;
        layout.push((name, size));
        size = size
            .checked_add(symbol_size)
            .context("Mach-O common section exceeds u64")?;
    }
    out_secs.push(OutSec {
        segname: "__DATA".into(),
        sectname: "__common".into(),
        flags: S_ZEROFILL,
        align_pow2: max_align,
        size,
        addr: 0,
        offset: 0,
        zerofill: true,
        reserved1: 0,
        reserved2: 0,
        parts: Vec::new(),
    });
    Ok(CommonSection {
        id: Some(OutputSectionId::from_usize_unchecked(out_secs.len() - 1)),
        layout,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_sizes_report_overflow() {
        assert_eq!(table_size(3, 8, "test").unwrap(), 24);
        assert!(table_size(usize::MAX, usize::MAX, "test").is_err());
        assert!(checked_align_up(u64::MAX, 8, "test").is_err());
    }

    #[test]
    fn compact_output_section_limit_is_fallible() {
        validate_output_section_capacity(10, 20).unwrap();
        assert!(validate_output_section_capacity(u32::MAX as usize, 0).is_err());
        assert!(validate_output_section_capacity(0, usize::MAX).is_err());
    }
}
