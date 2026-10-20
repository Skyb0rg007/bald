//! Mach-O atom liveness and its validated persistent representation.
use bald_macho_ids::AtomId;
use bald_ragged_table::RaggedTable;
use bald_relink_reuse::Session;
use serde::{Deserialize, Serialize};
pub struct LiveSections {
    pub sections: RaggedTable<bool>,
    /// By name index: whether a live atom or a root names it. `None` when
    /// liveness did not strip names (for example, weak-copy coalescing).
    pub names: Option<Vec<bool>>,
    /// For `-why_live`: each live atom's first referrer; roots have none.
    pub parents: Option<RaggedTable<Option<AtomId>>>,
}

impl LiveSections {
    /// Per object, per atom; every name counts as referenced.
    pub fn from_rows(rows: &[Vec<bool>]) -> Self {
        Self {
            sections: RaggedTable::from_fn(rows.iter().map(Vec::len), |object, section| {
                rows[object][section]
            }),
            names: None,
            parents: None,
        }
    }

    /// The atom that first reached `atom`, when parents were recorded.
    pub fn parent(&self, atom: AtomId) -> Option<AtomId> {
        let parents = self.parents.as_ref()?;
        *parents
            .get(atom.object().index())?
            .get(atom.section().index())?
    }

    /// Whether anything live refers to this name. A common (tentative)
    /// definition no live code names is stripped, as ld64 strips it.
    #[inline]
    pub fn name_is_referenced(&self, name: usize) -> bool {
        self.names
            .as_ref()
            .is_none_or(|names| names.get(name).copied().unwrap_or(true))
    }

    #[inline]
    pub fn get(&self, atom: AtomId) -> Option<bool> {
        self.sections
            .get(atom.object().index())
            .and_then(|sections| sections.get(atom.section().index()))
            .copied()
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    sections: Vec<Vec<bool>>,
    names: Option<Vec<bool>>,
    parents: Option<Vec<Vec<Option<[u32; 2]>>>>,
}
impl LiveSections {
    pub fn retained(
        session: Option<&Session>,
        key: [u8; 16],
        shape: &[usize],
        names: usize,
        build: impl FnOnce() -> Self,
    ) -> Self {
        if let Some(session) = session
            && let Some(bytes) = session.probe_plan("gc", key)
            && let Ok(record) = serde_json::from_slice::<Record>(&bytes)
            && let Some(live) = Self::decode(record, shape, names)
        {
            session.accept_plan("gc", key, bytes);
            return live;
        }
        let live = build();
        if let Some(session) = session {
            let record = Record {
                sections: live.sections.iter().map(|row| row.to_vec()).collect(),
                names: live.names.clone(),
                parents: live.parents.as_ref().map(|parents| {
                    parents
                        .iter()
                        .map(|row| {
                            row.iter()
                                .map(|parent| {
                                    parent.map(|id| {
                                        [id.object().index() as u32, id.section().index() as u32]
                                    })
                                })
                                .collect()
                        })
                        .collect()
                }),
            };
            if let Ok(bytes) = serde_json::to_vec(&record) {
                session.record(key, &bytes);
            }
        }
        live
    }
    fn decode(record: Record, shape: &[usize], names: usize) -> Option<Self> {
        if record.sections.len() != shape.len()
            || record
                .sections
                .iter()
                .zip(shape)
                .any(|(row, &len)| row.len() != len)
            || record.names.as_ref().is_some_and(|n| n.len() != names)
        {
            return None;
        }
        if let Some(parents) = &record.parents
            && (parents.len() != shape.len()
                || parents.iter().zip(shape).any(|(row, &len)| {
                    row.len() != len
                        || row.iter().flatten().any(|&[object, section]| {
                            shape
                                .get(object as usize)
                                .is_none_or(|&len| section as usize >= len)
                        })
                }))
        {
            return None;
        }
        let mut live = Self::from_rows(&record.sections);
        live.names = record.names;
        live.parents = record.parents.map(|parents| {
            RaggedTable::from_fn(shape.iter().copied(), |object, section| {
                parents[object][section]
                    .map(|[o, s]| AtomId::from_indices_unchecked(o as usize, s as usize))
            })
        });
        Some(live)
    }
}

pub mod index;
