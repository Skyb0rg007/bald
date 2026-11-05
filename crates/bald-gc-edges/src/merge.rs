//! Compact local/global fragment roots, retaining the source through ICF.
use bald_input_types::{FileId, GlobalId, InputSectionId, SectionId};

/// A root into a mergeable section, packed to 16 bytes since there is one
/// per reference. A reserved `source_section` of `u32::MAX` tags the forms
/// other than a local reference (see `Kind`); build roots with the
/// constructors and read the form with `kind`.
#[derive(Clone, Copy)]
pub struct MergeRoot {
    pub file: FileId,
    pub source_section: SectionId,
    pub target_section: SectionId,
    pub offset: u32,
}
/// What a `MergeRoot` roots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Offset `offset` of `target_section`, referenced from `source_section`.
    Local,
    /// All of `target_section`.
    Whole,
    /// The global `symbol`, referenced from section `source` of `file`.
    Global { source: SectionId, symbol: GlobalId },
    /// Every live raw relocation source of `file`.
    GlobalScan,
}
const TAGGED: u32 = u32::MAX;
impl MergeRoot {
    /// Offset `offset` of `target`, referenced from `source` (a validated
    /// section index, so below the reserved one).
    pub fn local(file: FileId, source: SectionId, target: SectionId, offset: u32) -> Self {
        debug_assert!(source.get() != TAGGED);
        Self { file, source_section: source, target_section: target, offset }
    }
    /// A whole input section.
    pub fn whole(section: InputSectionId) -> Self {
        Self {
            file: section.file(),
            source_section: SectionId::from_u32(TAGGED),
            target_section: section.section(),
            offset: 0,
        }
    }
    /// Validated source indices are below MAX; +1 leaves zero for whole roots.
    pub fn global(source: InputSectionId, symbol: GlobalId) -> Self {
        Self {
            file: source.file(),
            source_section: SectionId::from_u32(TAGGED),
            target_section: SectionId::from_u32(symbol.get()),
            offset: source.section().get() + 1,
        }
    }
    /// Global STT_SECTION needs individual relocation addends. Only this file
    /// falls back to its live raw relocation sources after final ICF placement.
    pub fn global_scan(file: FileId) -> Self {
        Self {
            file,
            source_section: SectionId::from_u32(TAGGED),
            target_section: SectionId::from_u32(TAGGED),
            offset: 0,
        }
    }
    #[inline]
    pub fn kind(&self) -> Kind {
        match (self.source_section.get(), self.offset, self.target_section.get()) {
            (TAGGED, 0, TAGGED) => Kind::GlobalScan,
            (TAGGED, 0, _) => Kind::Whole,
            (TAGGED, source, symbol) => {
                Kind::Global { source: SectionId::from_u32(source - 1), symbol: GlobalId::from_u32(symbol) }
            }
            _ => Kind::Local,
        }
    }
    pub fn needs_global_scan(&self) -> bool {
        self.kind() == Kind::GlobalScan
    }
    pub fn is_whole(&self) -> bool {
        self.kind() == Kind::Whole
    }
    pub fn global_symbol(&self) -> Option<GlobalId> {
        match self.kind() {
            Kind::Global { symbol, .. } => Some(symbol),
            Kind::Local | Kind::Whole | Kind::GlobalScan => None,
        }
    }
    pub fn source(&self) -> SectionId {
        match self.kind() {
            Kind::Global { source, .. } => source,
            Kind::Local | Kind::Whole | Kind::GlobalScan => self.source_section,
        }
    }
}
const _: [(); 16] = [(); std::mem::size_of::<MergeRoot>()];

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compact_tags_keep_source_and_target_identities_distinct() {
        let source = InputSectionId::from_u32(7, 9);
        let root = MergeRoot::global(source, GlobalId::from_u32(55));
        assert_eq!(root.file, source.file());
        assert_eq!(root.source(), source.section());
        assert_eq!(root.global_symbol(), Some(GlobalId::from_u32(55)));
        assert!(!root.is_whole() && !root.needs_global_scan());
        let whole = MergeRoot::whole(source);
        assert!(whole.is_whole() && whole.global_symbol().is_none());
        let fallback = MergeRoot::global_scan(source.file());
        assert!(fallback.needs_global_scan() && !fallback.is_whole());
        assert!(fallback.global_symbol().is_none());
        let local = MergeRoot::local(source.file(), source.section(), SectionId::from_u32(3), 12);
        assert_eq!(local.kind(), Kind::Local);
        assert_eq!(local.source(), source.section());
        let last = MergeRoot::global(InputSectionId::from_u32(1, u32::MAX - 1), GlobalId::from_u32(u32::MAX - 1));
        assert_eq!(last.source().get(), u32::MAX - 1);
        assert_eq!(last.global_symbol().unwrap().get(), u32::MAX - 1);
    }
}
