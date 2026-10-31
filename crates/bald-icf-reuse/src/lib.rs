//! Persistent ICF candidate analyses. Equality/refinement still verifies bytes.
use bald_icf_types::target_record::CompactTarget;
use bald_icf_types::{Cand, CandidateId, Target};
use bald_input_types::{FileRef, InputSectionId, InputSymbolId, SectionId};
use bald_relink_reuse::Session;
mod proof;
mod targets;
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
struct Record {
    seed: u64,
    lsda: Option<u32>,
    targets: Vec<[u64; 6]>,
}
pub struct Proof<'ctx, 'a> {
    context: &'ctx bald_icf_candidates::CandidateContext<'a>,
    count: usize,
    fingerprinted: bool,
}
impl<'ctx, 'a> Proof<'ctx, 'a> {
    pub fn new(
        context: &'ctx bald_icf_candidates::CandidateContext<'a>,
        count: usize,
        fingerprinted: bool,
    ) -> Self {
        Self {
            context,
            count,
            fingerprinted,
        }
    }
    pub fn key(&self, section: InputSectionId) -> Option<[u8; 16]> {
        proof::key(self.context, section, self.fingerprinted)
    }
    pub fn load(
        &self,
        session: &Session,
        section: InputSectionId,
        files: &[FileRef<'_>],
    ) -> Option<Option<Cand>> {
        let key = self.key(section)?;
        let bytes = session.probe_plan("icf-candidates", key)?;
        let record: Option<Record> = serde_json::from_slice(&bytes).ok()?;
        let cand = match record {
            None => None,
            Some(r) => {
                let obj = files.get(section.file().index())?;
                if r.lsda.is_some_and(|id| id as usize >= obj.sections.len()) {
                    return None;
                }
                let lsda = r.lsda.map(SectionId::from_u32);
                // The proof identifies unwind contents, not their position in
                // .eh_frame. Rebind the current checked record coordinates.
                let fdes = self.context.fde_indexes[section.file().index()]
                    .as_ref()?
                    .span(section.section());
                // LLD ignores non-LSDA unwind records for folding. Preserve
                // the builder's empty span when rebinding cached coordinates.
                let fdes = if self.context.relocations.binding.lld {
                    0..0
                } else {
                    fdes
                };
                let targets = r
                    .targets
                    .into_iter()
                    .map(|t| {
                        Some(CompactTarget::from_view(
                            match t[0] {
                                0 if t[1] < self.count as u64 => Target::Cand(
                                    CandidateId::from_usize_unchecked(t[1] as usize),
                                    t[2],
                                ),
                                1 => Target::Absolute(t[1], t[2]),
                                2 => Target::Global(u32::try_from(t[1]).ok()?, t[2]),
                                3 => {
                                    let object = files.get(usize::try_from(t[1]).ok()?)?;
                                    if t[2] >= object.sections.len() as u64 {
                                        return None;
                                    }
                                    let id = InputSectionId::from_usize_unchecked(
                                        t[1] as usize,
                                        t[2] as usize,
                                    );
                                    Target::Section(id, t[3])
                                }
                                4 => Target::Merge(t[1], t[2], t[3]),
                                5 => Target::Lsda(t[1]),
                                6 => {
                                    let object = files.get(usize::try_from(t[1]).ok()?)?;
                                    if t[2] >= object.symbols.len() as u64 {
                                        return None;
                                    }
                                    Target::Indirect(
                                        InputSymbolId::from_usize_unchecked(
                                            t[1] as usize,
                                            t[2] as usize,
                                        ),
                                        t[3],
                                    )
                                }
                                7 => {
                                    let object = files.get(usize::try_from(t[1]).ok()?)?;
                                    if t[2] >= object.sections.len() as u64 {
                                        return None;
                                    }
                                    Target::UnmappedMerge(
                                        InputSectionId::from_usize_unchecked(
                                            t[1] as usize,
                                            t[2] as usize,
                                        ),
                                        t[3],
                                        t[4],
                                    )
                                }
                                _ => return None,
                            },
                            self.context.relocations.target_context,
                        ))
                    })
                    .collect::<Option<Vec<_>>>()?;
                Some(Cand {
                    section,
                    lsda,
                    fdes,
                    seed: r.seed,
                    targets,
                })
            }
        };
        session.accept_plan("icf-candidates", key, bytes);
        Some(cand)
    }
    pub fn record(&self, session: &Session, section: InputSectionId, cand: Option<&Cand>) {
        let record = cand.map(|c| Record {
            seed: c.seed,
            lsda: c.lsda.map(SectionId::get),
            targets: c
                .targets
                .iter()
                .map(|&target| targets::encode(target, self.context.relocations.target_context))
                .collect(),
        });
        if let Ok(bytes) = serde_json::to_vec(&record)
            && let Some(key) = self.key(section)
        {
            session.record(key, &bytes);
        }
    }
}
