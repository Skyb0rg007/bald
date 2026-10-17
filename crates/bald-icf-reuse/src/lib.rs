//! Persistent ICF candidate analyses. Equality/refinement still verifies bytes.
use bald_icf_types::{Cand, CandidateId, FdeRef, Target};
use bald_input_types::{FileRef, InputSectionId, InputSymbolId, SectionId};
use bald_relink_reuse::Session;
mod proof;
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
struct Record {
    seed: u64,
    lsda: Option<u32>,
    fdes: Vec<[u32; 10]>,
    targets: Vec<[u64; 6]>,
}
pub struct Proof<'ctx, 'a> {
    context: &'ctx bald_icf_candidates::CandidateContext<'a>,
    count: usize,
}
impl<'ctx, 'a> Proof<'ctx, 'a> {
    pub fn new(context: &'ctx bald_icf_candidates::CandidateContext<'a>, count: usize) -> Self {
        Self { context, count }
    }
    pub fn key(&self, section: InputSectionId) -> Option<[u8; 16]> {
        proof::key(self.context, section)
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
                let lsda = r
                    .lsda
                    .map(|id| {
                        ((id as usize) < obj.sections.len()).then_some(SectionId::from_u32(id))
                    })
                    .transpose_option()?;
                let fdes = r
                    .fdes
                    .into_iter()
                    .map(|f| {
                        if f[0] as usize >= obj.sections.len() || f[9] > 1 {
                            return None;
                        }
                        Some(FdeRef {
                            eh_shndx: SectionId::from_u32(f[0]),
                            off: f[1],
                            len: f[2],
                            cie_off: f[3],
                            cie_len: f[4],
                            fde_relas: (f[5], f[6]),
                            cie_relas: (f[7], f[8]),
                            relocations_sorted: f[9] != 0,
                        })
                    })
                    .collect::<Option<Vec<_>>>()?;
                let targets = r
                    .targets
                    .into_iter()
                    .map(|t| {
                        Some(match t[0] {
                            0 if t[1] < self.count as u64 => {
                                Target::Cand(CandidateId::from_usize_unchecked(t[1] as usize), t[2])
                            }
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
                        })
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
            fdes: c
                .fdes
                .iter()
                .map(|f| {
                    [
                        f.eh_shndx.get(),
                        f.off,
                        f.len,
                        f.cie_off,
                        f.cie_len,
                        f.fde_relas.0,
                        f.fde_relas.1,
                        f.cie_relas.0,
                        f.cie_relas.1,
                        u32::from(f.relocations_sorted),
                    ]
                })
                .collect(),
            targets: c
                .targets
                .iter()
                .map(|t| match *t {
                    Target::Cand(id, offset) => [0, id.index() as u64, offset, 0, 0, 0],
                    Target::Absolute(a, b) => [1, a, b, 0, 0, 0],
                    Target::Global(id, offset) => [2, id as u64, offset, 0, 0, 0],
                    Target::Section(id, offset) => [
                        3,
                        id.file().get() as u64,
                        id.section().get() as u64,
                        offset,
                        0,
                        0,
                    ],
                    Target::Merge(namespace, offset, extra) => [4, namespace, offset, extra, 0, 0],
                    Target::Indirect(symbol, addend) => [
                        6,
                        symbol.file.get() as u64,
                        symbol.sym.get() as u64,
                        addend,
                        0,
                        0,
                    ],
                    Target::UnmappedMerge(section, offset, extra) => [
                        7,
                        section.file().get() as u64,
                        section.section().get() as u64,
                        offset,
                        extra,
                        0,
                    ],
                    Target::Lsda(offset) => [5, offset, 0, 0, 0, 0],
                })
                .collect(),
        });
        if let Ok(bytes) = serde_json::to_vec(&record)
            && let Some(key) = self.key(section)
        {
            session.record(key, &bytes);
        }
    }
}
trait TransposeOption<T> {
    fn transpose_option(self) -> Option<Option<T>>;
}
impl<T> TransposeOption<T> for Option<Option<T>> {
    fn transpose_option(self) -> Option<Option<T>> {
        match self {
            None => Some(None),
            Some(value) => value.map(Some),
        }
    }
}
