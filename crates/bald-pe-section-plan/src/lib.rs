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
    pub script_outputs: Vec<Option<OutputSectionId>>,
    pub contribution_order: Vec<Contribution>,
    pub comdats: Vec<Vec<Option<bald_pe_comdat::Comdat<'a>>>>,
    pub outsecs: Vec<OutSec>,
    pub out_index: FxHashMap<&'a [u8], OutputSectionId>,
    pub placements: Vec<Vec<Placement>>,
    pub traditional_import: Option<TraditionalImportPlan>,
    /// What planning reports and continues past (`/FORCE:MULTIPLE`).
    pub warnings: Vec<bald_pe_warning::Warning>,
    /// Directory merges run after all generated ranges have been reserved.
    pub deferred_merges: Vec<(&'a [u8], &'a [u8])>,
}

impl SectionPlan<'_> {
    /// GNU ld: an image that imports nothing has as its import table a
    /// script's own `.idata`, holding only the null descriptor it writes.
    pub fn adopt_script_null_import(&mut self) {
        if self.traditional_import.is_none()
            && let Some(&out) = self.out_index.get(b".idata".as_slice())
            && self.outsecs[out.index()].size >= 20
        {
            self.traditional_import =
                Some(TraditionalImportPlan { out, dir_off: 0, dir_size: 20, iat_off: 0, iat_size: 0 });
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct CallGraphOptions<'a> {
    pub enabled: bool,
    pub named: &'a [NamedCallGraphEdge],
    pub named_file: bool,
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

/// Complete final-image statement order from GNU binutils 2.42's PE templates.
/// EXE and DLL use the same descriptions; PE+ additionally has `.xdata`.
/// Cache the parsed descriptions so INSERT groups only pay a hash lookup.
pub fn rank(name: &[u8], machine: u16) -> Option<usize> {
    use std::sync::OnceLock;
    static PE: OnceLock<FxHashMap<&'static [u8], usize>> = OnceLock::new();
    static PEP: OnceLock<FxHashMap<&'static [u8], usize>> = OnceLock::new();
    let (cache, source) = if machine == 0x14c { (&PE, include_str!("pe.sc")) } else { (&PEP, include_str!("pep.sc")) };
    cache
        .get_or_init(|| {
            source
                .lines()
                .filter_map(|line| {
                    let line = line.strip_prefix("  ")?;
                    if !line.starts_with('.') {
                        return None;
                    }
                    Some(line.split_whitespace().next()?.as_bytes())
                })
                .enumerate()
                .map(|(rank, name)| (name, rank))
                .collect()
        })
        .get(name)
        .copied()
}

#[cfg(test)]
mod tests {
    #[test]
    fn all_template_descriptions_are_valid_anchors() {
        for (machine, source) in [(0x14c, include_str!("pe.sc")), (0x8664, include_str!("pep.sc"))] {
            for line in source.lines().filter_map(|line| line.strip_prefix("  .")) {
                let name = format!(".{}", line.split_whitespace().next().unwrap());
                assert!(super::rank(name.as_bytes(), machine).is_some(), "{name}");
            }
        }
        assert!(super::rank(b".xdata", 0x14c).is_none());
        assert!(super::rank(b".xdata", 0x8664).is_some());
    }
}
