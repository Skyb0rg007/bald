//! Script placement of merged ARM indexes and dependent link-order metadata.
use anyhow::{Result, bail};
use bald_elf_types::{EM_ARM, SHF_LINK_ORDER};
use bald_input_types::ObjectFile;
use bald_script_sections::{Command, Place, Sections};

#[inline(always)]
pub fn place<'a, const COMMON: bool>(
    script: Option<&'a Sections>,
    obj: &ObjectFile<'_>,
    index: usize,
    name: &[u8],
) -> Result<Option<Place<'a>>> {
    let Some(script) = script else {
        return Ok(None);
    };
    let section = &obj.sections[index];
    let arm_exidx = obj.e_machine == EM_ARM && section.sh_type == 0x7000_0001;
    let name = if script.lld && arm_exidx { b".ARM.exidx".as_slice() } else { name };
    let own = bald_layout_bin_names::script_place::<COMMON>(script, obj, name, section.sh_flags);
    if own == Some(Place::Discard) || section.sh_flags & SHF_LINK_ORDER == 0 {
        return Ok(own);
    }
    let source = obj.origin.source(obj.name);
    let mut current = section;
    // Follow the association to its root, including when section headers are
    // in reverse dependency order. The count bounds malformed cycles.
    for _ in 0..obj.sections.len() {
        let Some(target) = obj.sections.get(current.sh_link as usize).filter(|_| current.sh_link != 0) else {
            break;
        };
        let target_name = obj.section_name(target);
        if script.place(source, target_name, target.sh_flags) == Some(Place::Discard) {
            // ARM unwind entries disappear with their described code, even
            // when a preceding output statement placed the index explicitly.
            if let Some(Place::Into { rank, .. }) = own
                && !arm_exidx
            {
                let discarded_later = script.commands().iter().any(|command| {
                    if let Command::Discard(specs) = command {
                        specs.iter().any(|spec| spec.rank > rank && spec.matches(source, target_name, target.sh_flags))
                    } else {
                        false
                    }
                });
                if !script.lld || discarded_later {
                    bail!(
                        "{}: sh_link of section `{}` points to discarded section `{}`",
                        obj.name,
                        String::from_utf8_lossy(name),
                        String::from_utf8_lossy(target_name)
                    );
                }
            }
            return Ok(Some(Place::Discard));
        }
        if target.sh_flags & SHF_LINK_ORDER == 0 {
            break;
        }
        current = target;
    }
    Ok(own)
}

#[inline]
pub fn ordering_fragment_name<'a>(
    fragment: Option<&'a Sections>,
    object: &ObjectFile<'_>,
    name: &[u8],
    flags: u64,
) -> Option<&'a [u8]> {
    match fragment?.place(object.origin.source(object.name), name, flags)? {
        Place::Into { name: target, .. } => {
            let original = bald_layout_bin_names::orphan_output_name(object.name, name, false, false);
            (bald_script_decls::default_script_section(target)
                && bald_layout_insert_contract::default_order(target, flags, 0)
                    <= bald_layout_insert_contract::default_order(original, flags, 0))
            .then_some(target)
        }
        Place::Discard => None,
    }
}
