pub mod attributes;
use bald_call_graph_types::NamedCallGraphEdge;
use bald_pe_write_plan::{OutSec, Placement, TraditionalImportPlan};
use bald_pe_write_types::{InputSectionRef, OutputSectionId};
use rustc_hash::FxHashMap;
pub type Contribution = (InputSectionRef, OutputSectionId, u64);
/// Linker-provided section merges, applied between CLI options and input directives.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DefaultMerges {
    None,
    Msvc,
    MinGw,
}
pub struct SectionPlan<'a> {
    pub contribution_order: Vec<Contribution>,
    pub comdats: Vec<Vec<Option<bald_pe_comdat::Comdat<'a>>>>,
    pub outsecs: Vec<OutSec>,
    pub out_index: FxHashMap<&'a [u8], OutputSectionId>,
    pub placements: Vec<Vec<Placement>>,
    pub traditional_import: Option<TraditionalImportPlan>,
    /// What planning reports and continues past (`/FORCE:MULTIPLE`).
    pub warnings: Vec<String>,
    /// Directory merges run after all generated ranges have been reserved.
    pub deferred_merges: Vec<(&'a [u8], &'a [u8])>,
}

#[derive(Clone, Copy, Default)]
pub struct CallGraphOptions<'a> {
    pub enabled: bool,
    pub named: &'a [NamedCallGraphEdge],
    /// `/ORDER`: COMDAT leaders to lay out first, in order. Replaces the
    /// call-graph sort.
    pub order: &'a [bstr::BString],
    /// lld-link's `/PRINT-SYMBOL-ORDER:file`: write the call-graph sort's
    /// symbol order there.
    pub print_symbol_order: Option<&'a std::path::Path>,
}

pub struct Discovered<'a> {
    pub outsecs: Vec<OutSec>,
    pub out_index: FxHashMap<&'a [u8], OutputSectionId>,
    pub placements: Vec<Vec<Placement>>,
    pub contributions: Vec<Contribution>,
}

pub fn rank(name: &[u8]) -> Option<usize> {
    const ORDER: &[&[u8]] = &[
        b".text",
        b".data",
        b".rdata",
        b".pdata",
        b".xdata",
        b".bss",
        b".edata",
        b".idata",
        b".CRT",
        b".tls",
        b".endjunk",
        b".rsrc",
        b".reloc",
        b".stab",
        b".stabstr",
        b".debug_aranges",
        b".debug_pubnames",
        b".debug_info",
        b".debug_abbrev",
        b".debug_line",
        b".debug_frame",
        b".debug_str",
        b".debug_loc",
        b".debug_macinfo",
        b".debug_weaknames",
        b".debug_funcnames",
        b".debug_typenames",
        b".debug_varnames",
        b".debug_pubtypes",
        b".debug_ranges",
        b".debug_types",
        b".debug_addr",
        b".debug_line_str",
        b".debug_loclists",
        b".debug_macro",
        b".debug_names",
        b".debug_rnglists",
        b".debug_str_offsets",
        b".debug_sup",
    ];
    ORDER.iter().position(|&statement| statement == name)
}
