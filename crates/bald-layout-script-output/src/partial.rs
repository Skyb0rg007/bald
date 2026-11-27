//! LLD evaluates partial-link byte expressions after section VAs become zero.
//! MEMORY fields have already consumed the raw walk values in the caller.
use bald_layout_script_state::LayoutEnv;
use bald_script_env::{Env, SectionRef, SymbolOrigin};
use bald_script_expr::Expr;

pub(super) fn eval(expr: &Expr, env: &LayoutEnv<'_>) -> bald_error_core::Result<u64> {
    bald_script_expr::eval::eval_data(expr, &Partial(env))
}
struct Partial<'a>(&'a dyn Env);
impl Env for Partial<'_> {
    fn section_ref_processed(&self, section: &SectionRef) -> bool {
        self.0.section_ref_processed(section)
    }
    fn section_lma_effectful(&self, name: &[u8]) -> bool {
        self.0.section_lma_effectful(name)
    }
    fn assignment_name(&self) -> Option<&[u8]> {
        self.0.assignment_name()
    }
    fn lld(&self) -> bool {
        true
    }
    fn dot(&self) -> u64 {
        self.0.dot()
    }
    fn align_dot(&self) -> u64 {
        self.0.align_dot()
    }
    fn dot_section(&self) -> Option<SectionRef> {
        self.0.dot_section()
    }
    fn dot_provenance(&self) -> (Option<SectionRef>, bool) {
        self.0.dot_provenance()
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        let value = self.0.symbol(name)?;
        let (section, origin) = self.0.symbol_provenance(name);
        if origin == SymbolOrigin::Offset {
            return Some(value);
        }
        Some(match section.and_then(|owner| self.0.section_ref(&owner)) {
            Some((address, size)) => {
                let offset = value.wrapping_sub(address);
                // LLVM's -1 input offset denotes the typed section's end.
                if origin != SymbolOrigin::Input && offset == u64::MAX { size } else { offset }
            }
            None => value,
        })
    }
    fn symbol_section(&self, name: &[u8]) -> Option<SectionRef> {
        self.0.symbol_section(name)
    }
    fn symbol_provenance(&self, name: &[u8]) -> (Option<SectionRef>, SymbolOrigin) {
        self.0.symbol_provenance(name)
    }
    fn symbol_from_dot(&self, name: &[u8]) -> bool {
        self.0.symbol_from_dot(name)
    }
    fn sane_expr(&self) -> bool {
        self.0.sane_expr()
    }
    fn defined(&self, name: &[u8]) -> bool {
        self.0.defined(name)
    }
    fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
        self.0.section(name).map(|(_, size)| (0, size))
    }
    fn section_ref(&self, section: &SectionRef) -> Option<(u64, u64)> {
        self.0.section_ref(section).map(|(_, size)| (0, size))
    }
    fn section_identity(&self, name: &[u8]) -> SectionRef {
        self.0.section_identity(name)
    }
    fn section_exists(&self, name: &[u8]) -> bool {
        self.0.section_exists(name)
    }
    fn section_has_at(&self, name: &[u8]) -> bool {
        self.0.section_has_at(name)
    }
    fn section_vma_processed(&self, name: &[u8]) -> bool {
        self.0.section_vma_processed(name)
    }
    fn section_lma(&self, name: &[u8], scope: Option<&SectionRef>) -> Option<u64> {
        self.0.section_lma(name, scope).map(|_| 0)
    }
    fn region(&self, name: &[u8]) -> Option<(u64, u64)> {
        self.0.region(name)
    }
    fn region_origin(&self, name: &[u8]) -> Option<u64> {
        self.0.region_origin(name)
    }
    fn region_length(&self, name: &[u8]) -> Option<u64> {
        self.0.region_length(name)
    }
    fn note_relro_end(&self, raw: u64, rounded: u64, prefix: u64) {
        self.0.note_relro_end(raw, rounded, prefix);
    }
    fn note_headers_read(&self) {
        self.0.note_headers_read();
    }
    fn note_data_segment(&self, address: u64, page: u64) {
        self.0.note_data_segment(address, page);
    }
    fn data_segment_page_size(&self) -> u64 {
        self.0.data_segment_page_size()
    }
    fn relro_enabled(&self) -> bool {
        self.0.relro_enabled()
    }
    fn relro_adjustment(&self) -> Option<bald_script_relro_types::RelroAdjustment> {
        self.0.relro_adjustment()
    }
    fn note_assert(&self, message: &[u8]) -> bool {
        self.0.note_assert(message)
    }
    fn defers(&self, name: &[u8]) -> bool {
        self.0.defers(name)
    }
    fn headers_size(&self) -> u64 {
        self.0.headers_size()
    }
    fn max_page_size(&self) -> u64 {
        self.0.max_page_size()
    }
    fn common_page_size(&self) -> u64 {
        self.0.common_page_size()
    }
    fn segment_start(&self, name: &str) -> Option<u64> {
        self.0.segment_start(name)
    }
    fn section_align(&self, name: &[u8]) -> Option<u64> {
        self.0.section_align(name)
    }
    fn effect_checkpoint(&self) -> Option<Box<dyn FnOnce() + '_>> {
        self.0.effect_checkpoint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_script_env_methods::probe::Distinct;
    use bald_script_env_methods::{Hook, Query};

    #[test]
    fn every_env_member_has_an_explicit_partial_decision() {
        let probe = Distinct::default();
        let partial = Partial(&probe);
        for query in Query::ALL {
            let forward = match query {
                // Partial-link byte expressions: LLD dialect, section VAs zero,
                // section-relative symbols become offsets: deliberate overrides.
                Query::Lld | Query::Symbol | Query::Section | Query::SectionRef | Query::SectionLma => false,
                Query::AssignmentName
                | Query::Dot
                | Query::AlignDot
                | Query::SymbolSection
                | Query::SaneExpr
                | Query::Defined
                | Query::SectionIdentity
                | Query::SectionExists
                | Query::Region
                | Query::DataSegmentPageSize
                | Query::RelroAdjustment
                | Query::Defers
                | Query::HeadersSize
                | Query::MaxPageSize
                | Query::CommonPageSize
                | Query::SegmentStart
                | Query::SectionAlign
                | Query::RelroEnabled
                | Query::DotSection
                | Query::RegionOrigin
                | Query::RegionLength
                | Query::SymbolFromDot
                | Query::SymbolProvenance
                | Query::DotProvenance
                | Query::SectionHasAt
                | Query::SectionVmaProcessed
                | Query::SectionRefProcessed
                | Query::SectionLmaEffectful => true,
            };
            assert!(!forward || probe.forwards(&partial, query), "{query:?}");
        }
        for hook in Hook::ALL {
            match hook {
                Hook::EffectCheckpoint
                | Hook::NoteRelroEnd
                | Hook::NoteDataSegment
                | Hook::NoteHeadersRead
                | Hook::NoteAssert => assert!(probe.forwards_hook(&partial, hook), "{hook:?}"),
            }
        }
    }
}
