//! Full links record only actual transformed words and active stub ownership.
use crate::codec::{Rewrite, Section, encode_section, stub_key, stub_value};
use bald_aarch64_errata_types::Patch;
use bald_elf_types::SHF_EXECINSTR;
use bald_input_cache_state::CacheRecorder;
use bald_input_types::FileRef;
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::Placement;
use bald_relink_reuse::Session;
use std::collections::BTreeMap;

pub struct Capture {
    sections: BTreeMap<u64, Section>,
    before: Vec<(u64, u64, u32, Option<u64>)>,
}
fn offset(sections: &[OutputSection], section: u32, address: u64) -> Option<u64> {
    let section = if section == u32::MAX {
        sections.iter().find(|s| {
            s.flags & SHF_EXECINSTR != 0 && address >= s.addr && address - s.addr < s.size
        })?
    } else {
        sections.get(section as usize)?
    };
    section
        .offset
        .checked_add(address.checked_sub(section.addr)?)
}
pub(crate) fn word(image: &[u8], at: u64) -> Option<u32> {
    let at = usize::try_from(at).ok()?;
    Some(u32::from_le_bytes(
        image.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}
impl Capture {
    pub fn new<'a>(
        image: &[u8],
        files: &[FileRef<'a>],
        cache: CacheRecorder<'a>,
        geometry: (&[&mut [Placement]], &[OutputSection]),
        patches: &[Patch],
    ) -> Option<Self> {
        let (placements, outputs) = geometry;
        let mut sites = patches
            .iter()
            .map(|p| Some((offset(outputs, p.section, p.site)?, p)))
            .collect::<Option<Vec<_>>>()?;
        sites.sort_unstable_by_key(|row| row.0);
        let mut covered = 0usize;
        let mut sections = BTreeMap::new();
        let mut before = Vec::new();
        if !sites.is_empty() {
            for (file, &object) in files.iter().enumerate() {
                let Some(record) = object.cache_record else {
                    continue;
                };
                cache.with_record_jobs(record, |jobs| -> Option<()> {
                    for job in jobs {
                        let start = job.output_offset;
                        let end = start.checked_add(job.size)?;
                        let first = sites.partition_point(|&(at, _)| at < start);
                        let hits = &sites[first..sites.partition_point(|&(at, _)| at < end)];
                        if hits.is_empty() {
                            continue;
                        }
                        covered += hits.len();
                        let input = job.section.index();
                        let header = &object.sections[input];
                        let output =
                            &outputs[placements[file][input].out_sec.output_section()?.index()];
                        let capacity = if object.section_name(header).starts_with(b".text")
                            && bald_layout_bin_names::incremental_pad_eligible(
                                header.sh_type,
                                header.sh_flags,
                                &output.name,
                            ) {
                            bald_input_types::incremental_slot_of(job.size)
                        } else {
                            job.size
                        };
                        if sections
                            .insert(
                                start,
                                Section {
                                    input: input as u32,
                                    offset: start,
                                    address: output
                                        .addr
                                        .checked_add(placements[file][input].offset)?,
                                    len: job.size,
                                    capacity,
                                    rewrites: Vec::new(),
                                },
                            )
                            .is_some()
                        {
                            return None;
                        }
                        for &(site, patch) in hits {
                            if site.checked_add(4)? > end {
                                return None;
                            }
                            let stub = offset(outputs, patch.section, patch.stub)?;
                            for back in if patch.adr { &[0, 8, 12][..] } else { &[0][..] } {
                                let Some(at) = site.checked_sub(*back).filter(|&at| at >= start)
                                else {
                                    continue;
                                };
                                before.push((
                                    start,
                                    at,
                                    word(image, at)?,
                                    (at == site).then_some(stub),
                                ));
                            }
                        }
                    }
                    Some(())
                })??;
            }
        }
        if covered != patches.len() {
            return None;
        }
        before.sort_unstable();
        before.dedup();
        Some(Self { sections, before })
    }
    pub fn finish(
        mut self,
        image: &[u8],
        cache: CacheRecorder<'_>,
        session: &Session,
    ) -> Option<()> {
        let mut items = Vec::new();
        for (owner, offset, original, stub) in self.before {
            let applied = word(image, offset)?;
            if applied != original {
                let stub = stub.filter(|_| applied & 0xfc00_0000 == 0x1400_0000);
                if let Some(stub) = stub {
                    items.push((stub_key(stub), stub_value(owner, offset)));
                }
                self.sections.get_mut(&owner)?.rewrites.push(Rewrite {
                    offset,
                    original,
                    applied,
                    stub,
                });
            }
        }
        for (offset, section) in self.sections {
            if !section.rewrites.is_empty() {
                items.push((u128::from(offset), encode_section(&section)));
            }
        }
        cache.record_code_root(bald_relink_state_map::initial(session, items)?);
        Some(())
    }
}
