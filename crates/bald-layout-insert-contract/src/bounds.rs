//! Cursor queries at default-script assignments, including spliced sections.
use bald_elf_types::{Arch, SHF_ALLOC, SHF_TLS, SHF_WRITE};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_script_sections::Sections;
use crate::{default_order, inserted_position};

pub struct Bounds {
    pub file: u64,
    pub bss: u64,
    pub image: u64,
    sdata: u64,
    bss_end: u64,
}
impl Bounds {
    pub fn value(&self, name: &[u8]) -> Option<u64> {
        Some(match name {
            b"__SDATA_BEGIN__" => self.sdata,
            b"__BSS_END__" | b"__end__" => self.image,
            b"__bss_end__" | b"_bss_end__" => self.bss_end,
            _ => return None,
        })
    }
}
/// Statement phases: leading INSERT, output, trailing plain assignments,
/// trailing INSERT. The next dot assignment runs after all four phases.
pub fn evaluate(
    script: Option<&Sections>,
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    arch: Arch,
    (base, alignment, skew): (u64, u64, bool),
) -> Option<Box<Bounds>> {
    let script = script.filter(|script| !script.lld && !script.owns_addresses()
        && script.inserts.iter().any(|insert| !insert.section.is_empty()))?;
    let rank = |name: &[u8]| u32::from(default_order(name, 0, 0));
    let events: Vec<_> = order.iter().filter_map(|&id| {
        let output = &outputs[id];
        if output.flags & SHF_ALLOC == 0 || output.size == 0
            || output.flags & SHF_TLS != 0 && output.is_nobits() { return None; }
        let key = output.script_index().and_then(|command| {
            inserted_position(script, command, |name| {
                outputs.iter().find(|s| s.name.as_ref() == name && s.script_index().is_none())
                    .map(|s| default_order(&s.name, s.flags, s.sh_type))
            })
        }).map_or_else(
            || u32::from(default_order(&output.name, output.flags, output.sh_type)) * 4 + 1,
            |(rank, after)| u32::from(rank) * 4 + if after { 3 } else { 0 },
        );
        Some((key, output))
    }).collect();
    let cursor = |cutoff: u32| {
        let previous = events.iter().enumerate().filter(|(_, (key, _))| *key < cutoff)
            .max_by_key(|(index, (key, _))| (*key, *index)).map(|(_, (_, output))| *output);
        let value = previous.map_or(base, |s| s.addr + s.size);
        if previous.is_none_or(|s| s.flags & SHF_WRITE == 0)
            && cutoff >= rank(b".data") * 4 {
            value.next_multiple_of(alignment.max(1)) + if skew { value % alignment.max(1) } else { 0 }
        } else { value }
    };
    let file_rank = rank(if arch.is_riscv() { b".sdata" } else { b".data1" });
    let bss_rank = rank(if arch.is_riscv() { b".sbss" } else { b".bss" });
    let file = cursor(file_rank * 4 + 3);
    let bss = cursor(bss_rank * 4 + 1);
    let sdata = cursor(rank(b".sdata") * 4 + 1);
    let bss_end = cursor(rank(b".bss") * 4 + 3);
    let image = cursor(rank(b".ldata") * 4 + 4).next_multiple_of(arch.word_size());
    Some(Box::new(Bounds { file, bss, image, sdata, bss_end }))
}
