//! Canonical LLD section characteristics and its directory normalizations.
use bald_coff_types::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    IMAGE_SCN_MEM_DISCARDABLE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
    OUTPUT_CHARACTERISTICS_MASK,
};

pub(super) fn standard(name: &[u8]) -> Option<u32> {
    let data = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    Some(match name {
        b".text" => IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        b".bss" => IMAGE_SCN_CNT_UNINITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        b".data" | b".ctors" | b".dtors" => data | IMAGE_SCN_MEM_WRITE,
        b".rdata" | b".buildid" | b".cvinfo" | b".pdata" | b".idata" | b".edata" | b".didat"
        | b".rsrc" => data,
        b".reloc" => data | IMAGE_SCN_MEM_DISCARDABLE,
        _ => return None,
    })
}

pub(super) fn input(name: &[u8], chars: u32) -> u32 {
    match name {
        // LLD fixes GNU import, export, resource and CRT partial sections
        // before binning them into output headers.
        b".idata" | b".edata" | b".rsrc" | b".CRT" => {
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
        }
        _ => chars & OUTPUT_CHARACTERISTICS_MASK,
    }
}

/// Standard merge targets exist with LLD's permissions even without an input
/// contribution; an arbitrary new name inherits the first source's flags.
pub(super) fn merge_destinations<'a>(
    objects: &'a [bald_coff::CoffObject<'a>],
    sections: &mut Vec<bald_pe_write_plan::OutSec>,
    names: &mut rustc_hash::FxHashMap<&'a [u8], bald_pe_write_types::OutputSectionId>,
) {
    for object in objects {
        for (option, argument) in object.directives() {
            if !option.eq_ignore_ascii_case(b"merge") {
                continue;
            }
            let Some(argument) = argument else {
                continue;
            };
            let Some(at) = argument.iter().position(|&b| b == b'=') else {
                continue;
            };
            let name = &argument[at + 1..];
            if names.contains_key(name) {
                continue;
            }
            let Some(chars) = standard(name) else {
                continue;
            };
            let id = bald_pe_write_types::OutputSectionId::from_usize_unchecked(sections.len());
            let mut section = crate::output_section(name);
            section.chars = chars;
            sections.push(section);
            names.insert(name, id);
        }
    }
}
