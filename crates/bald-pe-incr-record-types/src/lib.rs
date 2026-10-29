//! Full-link source views shared by PE proof producers.
#![forbid(unsafe_code)]
use bald_coff::CoffObject;
use bald_pe_write_plan::Def;
use bald_pe_write_prepare::Prepared;
use bstr::BString;
use rustc_hash::{FxHashMap, FxHashSet};
pub struct Inputs<'r, 'a> {
    pub options: &'r bald_pe_write_plan::PeOptions,
    pub symtab_policy: &'r [u8],
    pub objects: &'r [CoffObject<'a>],
    pub code: &'r bald_pe_incr_refs::CodeReferences,
    pub guard: Option<bald_pe_incr_synthetic::Guard<'static>>,
    pub guard_pending: &'r [(Vec<u8>, u32)],
    pub tls_alignments: &'r [(u32, u16)],
    pub prepared: &'r Prepared<'a>,
    pub definitions: &'r bald_pe_names::names::NameMap<'a, Def>,
    pub absolutes: &'r FxHashMap<&'a [u8], u64>,
    pub unresolved: &'r FxHashSet<&'a [u8]>,
    pub local_rvas: &'r [Vec<u64>],
    pub import_slots: &'r FxHashMap<BString, u64>,
    pub import_thunks: &'r FxHashMap<BString, u64>,
    pub hot: &'r FxHashSet<String>,
    pub archives: &'r [(String, [u8; 16])],
    pub indexes: &'r [bald_pe_write_plan::ArchiveIndex],
    pub importable: &'r bald_pe_write_plan::Importable,
    pub digests: &'r [[u8; 16]],
    /// Per object, its PDB type-merge state, if recorded.
    pub pdb_states: &'r [Vec<u8>],
    pub image: &'r [u8],
    /// The entry point's name.
    pub entry: &'r str,
    /// `/IGNORE:4217`: no local import warns.
    pub ignore_local_imports: bool,
    /// The short imports a hashed CodeView GUID mixes, if it is one.
    pub guid_imports: Option<&'r [bald_coff_archive::ShortImport]>,
}

impl Inputs<'_, '_> {
    /// Unknown GNU partial-link bindings must not masquerade as the valid
    /// absolute u64::MAX in a retained patch. Gone requires fresh resolution.
    pub fn absolute(&self, name: &[u8], value: u64) -> bald_pe_incr_model::Resolved {
        if self.unresolved.contains(name) {
            bald_pe_incr_model::Resolved::Gone
        } else {
            bald_pe_incr_model::Resolved::Absolute(value)
        }
    }
}
