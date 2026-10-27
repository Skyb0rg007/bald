//! Mach-O atom liveness.
use bald_macho_ids::AtomId;
use bald_ragged_table::RaggedTable;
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

pub mod index;
