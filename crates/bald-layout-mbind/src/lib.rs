//! GNU NUMA section identity and loader-facing metadata.
#![forbid(unsafe_code)]
use anyhow::{Result, ensure};
use bald_elf_abi::{Phdr, Shdr};
use bald_elf_types::{
    PF_R, PF_W, PF_X, SHF_ALLOC, SHF_EXCLUDE, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOBITS,
};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_types::OutSecs;
use rustc_hash::FxHashMap;

pub const FLAG: u64 = 0x0100_0000;
pub const SEGMENT_BASE: u32 = 0x6474_e555;

type GroupKey<'a> = (&'a [u8], u64, u32, u16, Option<OutputSectionId>);
#[derive(Default)]
pub struct Groups<'a> {
    sections: FxHashMap<GroupKey<'a>, OutputSectionId>,
}
impl<'a> Groups<'a> {
    /// This table is populated only by GNU MBIND contributions. Ordinary
    /// links allocate nothing and retain the parallel classifier's records.
    pub fn section(
        &mut self,
        outputs: &mut OutSecs,
        name: &'a [u8],
        input: &Shdr,
        command: Option<usize>,
        (unique, relocatable, linked): (bool, bool, Option<OutputSectionId>),
    ) -> Result<OutputSectionId> {
        ensure!(
            input.sh_flags & SHF_ALLOC != 0,
            "GNU MBIND section must be allocated"
        );
        let info = input.sh_info;
        // BFD accepts the inclusive boundary as well as the 4096 defined types.
        ensure!(
            info <= 4096,
            "GNU MBIND section has invalid sh_info {}",
            info
        );
        let node = info as u16;
        let name: &[u8] = if command.is_some() || relocatable {
            name
        } else {
            output_name(input.sh_flags, input.sh_type)
        };
        let index = if let Some(command) = command {
            outputs.get_script_sec(name, input.sh_flags, input.sh_type, command)
        } else if relocatable && unique {
            outputs.add_unique(name, input.sh_flags, input.sh_type)
        } else {
            let flags = input.sh_flags
                & (FLAG | SHF_ALLOC | SHF_EXCLUDE | SHF_WRITE | SHF_EXECINSTR | SHF_TLS);
            *self
                .sections
                .entry((
                    name,
                    flags,
                    if relocatable { input.sh_type } else { 0 },
                    node,
                    linked,
                ))
                .or_insert_with(|| outputs.add_another(name, input.sh_flags, input.sh_type))
        };
        outputs.secs[index].flags |= FLAG;
        if outputs.secs[index].size == 0 {
            outputs.secs[index].mbind_node = node;
        }
        Ok(index)
    }
}

/// Page-separated MBIND outputs each require their own segment. Scripts with
/// an explicit PHDRS table replace this table later, as for other extra headers.
pub fn prepare(sections: &mut [OutputSection], paged: bool, common_page: u64) -> u64 {
    let mut count = 0;
    if paged {
        for section in sections
            .iter_mut()
            .filter(|section| section.flags & FLAG != 0 && section.size != 0)
        {
            section.align = section.align.max(common_page);
            count += 1;
        }
    }
    count
}

pub fn segments(sections: &[OutputSection], paged: bool) -> impl Iterator<Item = Phdr> + '_ {
    sections
        .iter()
        .filter(move |section| paged && section.flags & FLAG != 0 && section.size != 0)
        .map(|section| Phdr {
            p_type: SEGMENT_BASE + u32::from(section.mbind_node),
            p_flags: PF_R
                | if section.flags & SHF_WRITE != 0 {
                    PF_W
                } else {
                    0
                }
                | if section.flags & SHF_EXECINSTR != 0 {
                    PF_X
                } else {
                    0
                },
            p_offset: section.offset.get(),
            p_vaddr: section.addr,
            p_paddr: section.lma.get(),
            p_filesz: if section.sh_type == SHT_NOBITS {
                0
            } else {
                section.size
            },
            p_memsz: if section.sh_type == SHT_NOBITS && section.flags & SHF_TLS != 0 {
                0
            } else {
                section.size
            },
            p_align: section.align,
        })
}

/// GNU orphan names group by storage and permission class, independently of
/// the input spelling. The node remains a separate output identity.
pub fn output_name(flags: u64, kind: u32) -> &'static [u8] {
    if kind == SHT_NOBITS {
        b".mbind.bss"
    } else if flags & SHF_WRITE != 0 {
        b".mbind.data"
    } else if flags & SHF_EXECINSTR != 0 {
        b".mbind.text"
    } else {
        b".mbind.rodata"
    }
}

/// Reuse ordinary contributions of the same node without merging other nodes.
pub fn merge_section(
    outputs: &mut OutSecs,
    name: &[u8],
    flags: u64,
    kind: u32,
    identity: u32,
) -> OutputSectionId {
    let node = ((identity & 0xffff) - 1) as u16;
    let mask = FLAG | SHF_ALLOC | SHF_EXCLUDE | SHF_WRITE | SHF_EXECINSTR | SHF_TLS;
    let old = outputs.secs.iter().position(|section| {
        section.name.as_ref() == name
            && section.mbind_node == node
            && section.flags & mask == flags & mask
            && section.script_index().is_none()
    });
    let id = old
        .map(OutputSectionId::from_usize_unchecked)
        .unwrap_or_else(|| outputs.add_another(name, flags, kind));
    outputs.secs[id].flags |= FLAG;
    outputs.secs[id].mbind_node = node;
    id
}
