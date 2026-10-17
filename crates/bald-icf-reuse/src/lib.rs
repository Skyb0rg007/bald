//! Persistent ICF candidate analyses. Equality/refinement still verifies bytes.
use bald_icf_types::{Cand, CandidateId, FdeRef, Target};
use bald_input_types::{FileRef, InputSectionId, SectionId};
use bald_relink_reuse::{Key, Session};
use bald_resolve_types::Resolution;
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
struct Record {
    seed: u64,
    lsda: Option<u32>,
    fdes: Vec<[u32; 10]>,
    targets: Vec<[u64; 6]>,
}
pub struct Proof {
    files: Vec<[u8; 16]>,
    count: usize,
}
impl Proof {
    pub fn new(
        files: &[FileRef<'_>],
        resolution: &Resolution<'_>,
        order: &[InputSectionId],
        arch: bald_elf_types::Arch,
        preemptible: impl IntoIterator<Item = bool>,
    ) -> Self {
        let mut k = Key::default();
        k.bytes(b"icf-candidates-v2");
        for flag in preemptible {
            k.word(u64::from(flag));
        }
        k.word(arch as u64);
        k.word(order.len() as u64);
        for id in order {
            k.word(id.file().get() as u64);
            k.word(id.section().get() as u64);
        }
        k.word(resolution.globals.len() as u64);
        for g in &resolution.globals {
            k.bytes(g.name);
            k.bytes(format!("{:?}", g.def).as_bytes());
        }
        for globals in &resolution.file_globals {
            k.bytes(bytemuck::cast_slice(globals));
        }
        for file in files {
            k.bytes(bytemuck::cast_slice(file.symbols));
            k.bytes(bytemuck::cast_slice(file.sections));
            for symbol in 0..file.symbols.len() {
                k.optional(file.sym_real_section(symbol).map(|s| s.index() as u64));
            }
            // Candidate hashing follows merge references into other objects.
            for (index, section) in file.sections.iter().enumerate() {
                if section.sh_flags & bald_elf_types::SHF_MERGE != 0
                    && let Ok(bytes) = file.section_bytes(index)
                {
                    k.bytes(bytes);
                }
            }
        }
        let world = k.finish();
        Self {
            count: order.len(),
            files: files
                .iter()
                .map(|file| {
                    let mut k = Key::default();
                    k.bytes(&world);
                    k.bytes(file.data);
                    k.finish()
                })
                .collect(),
        }
    }
    pub fn key(&self, section: InputSectionId) -> [u8; 16] {
        let mut k = Key::default();
        k.bytes(&self.files[section.file().index()]);
        k.word(section.file().get() as u64);
        k.word(section.section().get() as u64);
        k.finish()
    }
    pub fn load(
        &self,
        session: &Session,
        section: InputSectionId,
        files: &[FileRef<'_>],
    ) -> Option<Option<Cand>> {
        let key = self.key(section);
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
                            3 | 4 => {
                                let object = files.get(usize::try_from(t[1]).ok()?)?;
                                if t[2] >= object.sections.len() as u64 {
                                    return None;
                                }
                                let id = InputSectionId::from_usize_unchecked(
                                    t[1] as usize,
                                    t[2] as usize,
                                );
                                if t[0] == 3 {
                                    Target::Section(id, t[3])
                                } else {
                                    Target::Merge(id, t[3], t[4])
                                }
                            }
                            5 => Target::Lsda(t[1]),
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
                    Target::Merge(id, offset, extra) => [
                        4,
                        id.file().get() as u64,
                        id.section().get() as u64,
                        offset,
                        extra,
                        0,
                    ],
                    Target::Lsda(offset) => [5, offset, 0, 0, 0, 0],
                })
                .collect(),
        });
        if let Ok(bytes) = serde_json::to_vec(&record) {
            session.record(self.key(section), &bytes);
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
