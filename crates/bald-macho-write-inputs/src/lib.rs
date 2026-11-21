//! Borrowed Mach-O symbol-table inputs and one phase's compiled visibility policies.
use bald_macho_core::{Def, MachoPlacements, OutSec};
use bald_macho_ids::{DylibOrdinal, OutputSectionId};
use bald_macho_input::MachoObject;
use bald_macho_link_synthetics::common::{IndexedVisibility, Symbol as CommonSymbol};
use bald_macho_names::{NameId, NameTable, ObjectNames};
use bald_symbol_pattern::bytes::BytePattern;
use rustc_hash::{FxHashMap, FxHashSet};

pub struct SymtabInputs<'a> {
    pub folded: Option<&'a bald_macho_atoms::Folds>,
    pub out_secs: &'a [OutSec],
    pub sec_order: &'a [OutputSectionId],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    pub names: &'a NameTable<'a>,
    pub object_names: &'a ObjectNames,
    pub common_syms: &'a [CommonSymbol],
    pub import_syms: &'a [NameId],
    pub import_ordinal: &'a FxHashMap<NameId, DylibOrdinal>,
    /// Imports whose references are all weak carry N_WEAK_REF, as in ld64.
    /// Imports resolved to weak definitions in their provider.
    pub weak_def_imports: &'a FxHashSet<NameId>,
    /// Synthesized private selector stub definitions.
    pub objc_stubs: &'a FxHashMap<NameId, u64>,
    pub weak_imports: &'a FxHashSet<NameId>,
    pub globals: &'a FxHashMap<NameId, Def>,
    /// Weak names resolution found hidden; see `symbols::Plan::hidden_weak`.
    pub hidden_weak: &'a FxHashSet<NameId>,
    /// `__mh_execute_header`, `__mh_dylib_header` or `__mh_bundle_header`.
    pub header_symbol: &'static [u8],
    pub base: u64,
    pub discard_locals: bool,
    /// Emit a debug map (N_SO/N_OSO/N_FUN stabs) for objects carrying DWARF.
    pub debug_map: bool,
    pub ast_paths: &'a [String],
    /// -exported_symbols_list: the only names that stay EXTERNAL. Anything
    /// else defined here becomes a local symbol.
    pub exported: Option<&'a [BytePattern]>,
    /// -unexported_symbols_list: names forced local whatever `exported` says.
    pub unexported: Option<&'a [BytePattern]>,
    /// -alias: (existing symbol, new name). Each becomes a second external
    /// entry at the same address, so both names resolve to one definition.
    pub aliases: &'a [(String, String)],
    /// `-oso_prefix`: removed from the front of each debug-map object path.
    pub oso_prefix: Option<&'a str>,
    /// `-non_global_symbols_(no_)strip_list`: (keep the matches, patterns).
    pub local_symbols: Option<(bool, &'a [BytePattern])>,
}

pub struct View<'a, 'data> {
    pub(crate) raw: &'a SymtabInputs<'data>,
    pub policy: IndexedVisibility<'a>,
}
impl<'a, 'data> View<'a, 'data> {
    pub fn new(raw: &'a SymtabInputs<'data>) -> Self {
        Self { raw, policy: IndexedVisibility::new(raw.exported, raw.unexported, raw.local_symbols) }
    }
}
impl<'data> std::ops::Deref for View<'_, 'data> {
    type Target = SymtabInputs<'data>;
    fn deref(&self) -> &Self::Target {
        self.raw
    }
}
