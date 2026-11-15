//! The script expression environment: what evaluation may ask about the
//! link at the point an expression is evaluated.
//!
//! [`Env`] has no default members. An adapter that wraps another
//! environment implements it directly, so each member it fails to decide
//! (forward, override or deliberately answer) is a compile error rather than
//! a silent default. An environment that answers queries itself implements
//! [`BaseEnv`], whose defaults describe an environment without that fact,
//! and receives `Env` through the blanket implementation.
pub mod values;
use bald_script_relro_types::RelroAdjustment;

/// Output identity; same-named descriptions can have distinct bases.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SectionRef {
    /// Rejected output descriptions have the undefined section as their base.
    Undefined,
    Name(bald_script_name::Name),
    Output(u32),
}
impl From<&str> for SectionRef {
    fn from(name: &str) -> Self {
        Self::Name(name.into())
    }
}
impl From<&[u8]> for SectionRef {
    fn from(name: &[u8]) -> Self {
        Self::Name(name.into())
    }
}
impl From<String> for SectionRef {
    fn from(name: String) -> Self {
        Self::Name(name.into())
    }
}

/// A section value stores either an address or an early partial-link offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SymbolOrigin {
    Ordinary,
    Dot,
    Offset,
    /// A definition whose relocation base is an input section.
    Input,
}

/// Every query and effect of expression evaluation. Implement it directly only
/// for an adapter over another environment; see the crate documentation.
/// New members must be classified in `bald-script-env-methods` and decided by every adapter.
pub trait Env {
    fn lld(&self) -> bool;
    /// Roll back all speculative note_data/relro effects, on hits and misses.
    fn effect_checkpoint(&self) -> Option<Box<dyn FnOnce() + '_>>;
    fn dot(&self) -> u64;
    /// Relocation base of the location counter, if one has been established.
    fn dot_section(&self) -> Option<SectionRef>;
    /// Dot's value is an early section offset in LLD partial links before placement.
    fn dot_provenance(&self) -> (Option<SectionRef>, bool);
    fn assignment_name(&self) -> Option<&[u8]> {
        None
    }
    fn symbol(&self, name: &[u8]) -> Option<u64>;
    /// Relocation base of a symbol; absolute symbols read as plain numbers in bodies.
    fn symbol_section(&self, name: &[u8]) -> Option<SectionRef>;
    /// Preserve dot origin through aliases for frontend-specific restrictions.
    fn symbol_provenance(&self, name: &[u8]) -> (Option<SectionRef>, SymbolOrigin);
    fn symbol_from_dot(&self, name: &[u8]) -> bool;
    /// LD_FEATURE(SANE_EXPR) treats outside-section numbers as plain numbers.
    fn sane_expr(&self) -> bool;
    /// `DEFINED(name)`: whether the name is defined at this point in the pass.
    fn defined(&self, name: &[u8]) -> bool;
    fn section(&self, name: &[u8]) -> Option<(u64, u64)>;
    /// Resolve a script name to the section whose relocation base it denotes.
    fn section_identity(&self, name: &[u8]) -> SectionRef;
    fn section_ref(&self, section: &SectionRef) -> Option<(u64, u64)>;
    fn section_ref_processed(&self, section: &SectionRef) -> bool;
    /// Require existence only for evaluated operands, preserving forward references.
    fn section_exists(&self, name: &[u8]) -> bool;
    /// GNU explicit AT expressions use the querying expression's relocation scope.
    fn section_lma(&self, name: &[u8], scope: Option<&SectionRef>) -> Option<u64>;
    fn section_lma_effectful(&self, name: &[u8]) -> bool;
    fn section_has_at(&self, name: &[u8]) -> bool;
    fn section_vma_processed(&self, name: &[u8]) -> bool;
    fn region(&self, name: &[u8]) -> Option<(u64, u64)>;
    fn region_origin(&self, name: &[u8]) -> Option<u64>;
    fn region_length(&self, name: &[u8]) -> Option<u64>;
    /// Record the raw and rounded ends of the RELRO prefix.
    fn note_relro_end(&self, raw: u64, rounded: u64, prefix_end: u64);
    /// Record where `DATA_SEGMENT_ALIGN` started the data segment.
    fn note_headers_read(&self);
    fn note_data_segment(&self, addr: u64, max_page: u64);
    fn data_segment_page_size(&self) -> u64;
    /// Previous-pass placement adjustment for the RELRO prefix.
    fn relro_adjustment(&self) -> Option<RelroAdjustment>;
    /// False under GNU ld's `-z norelro`: `DATA_SEGMENT_RELRO_END` is `exp`.
    fn relro_enabled(&self) -> bool;
    /// True rejects a false ASSERT; fixpoint callers record it and return false.
    fn note_assert(&self, msg: &[u8]) -> bool;
    /// Forward assignments may read as zero while settling; misspellings remain errors.
    fn defers(&self, name: &[u8]) -> bool;
    fn headers_size(&self) -> u64;
    fn max_page_size(&self) -> u64;
    fn common_page_size(&self) -> u64;
    /// Command-line segment address, overriding SEGMENT_START's default.
    fn segment_start(&self, name: &str) -> Option<u64>;
    fn section_align(&self, name: &[u8]) -> Option<u64>;
}

/// An environment that answers queries itself; the defaults describe an
/// environment that lacks the fact. Implementors get [`Env`].
pub trait BaseEnv {
    fn lld(&self) -> bool {
        false
    }
    /// Roll back all speculative note_data/relro effects, on hits and misses.
    fn effect_checkpoint(&self) -> Option<Box<dyn FnOnce() + '_>> {
        None
    }
    fn dot(&self) -> u64;
    /// Relocation base of the location counter, if one has been established.
    fn dot_section(&self) -> Option<SectionRef> {
        None
    }
    /// Dot's value is an early section offset in LLD partial links before placement.
    fn dot_provenance(&self) -> (Option<SectionRef>, bool) {
        (BaseEnv::dot_section(self), false)
    }
    fn assignment_name(&self) -> Option<&[u8]> {
        None
    }
    fn symbol(&self, name: &[u8]) -> Option<u64>;
    /// Relocation base of a symbol; absolute symbols read as plain numbers in bodies.
    fn symbol_section(&self, _name: &[u8]) -> Option<SectionRef> {
        None
    }
    /// Preserve dot origin through aliases for frontend-specific restrictions.
    fn symbol_provenance(&self, name: &[u8]) -> (Option<SectionRef>, SymbolOrigin) {
        let section = BaseEnv::symbol_section(self, name);
        let origin = if section.is_some() && BaseEnv::symbol_from_dot(self, name) {
            SymbolOrigin::Dot
        } else {
            SymbolOrigin::Ordinary
        };
        (section, origin)
    }
    fn symbol_from_dot(&self, _name: &[u8]) -> bool {
        false
    }
    /// LD_FEATURE(SANE_EXPR) treats outside-section numbers as plain numbers.
    fn sane_expr(&self) -> bool {
        false
    }
    /// `DEFINED(name)`: whether the name is defined at this point in the pass.
    fn defined(&self, name: &[u8]) -> bool {
        BaseEnv::symbol(self, name).is_some()
    }
    fn section(&self, name: &[u8]) -> Option<(u64, u64)>;
    /// Resolve a script name to the section whose relocation base it denotes.
    fn section_identity(&self, name: &[u8]) -> SectionRef {
        name.into()
    }
    fn section_ref(&self, section: &SectionRef) -> Option<(u64, u64)> {
        match section {
            SectionRef::Name(name) => BaseEnv::section(self, name),
            SectionRef::Output(_) => None,
            SectionRef::Undefined => Some((0, 0)),
        }
    }
    fn section_ref_processed(&self, _section: &SectionRef) -> bool {
        true
    }
    /// Require existence only for evaluated operands, preserving forward references.
    fn section_exists(&self, _name: &[u8]) -> bool {
        true
    }
    fn section_lma(&self, name: &[u8], _scope: Option<&SectionRef>) -> Option<u64> {
        BaseEnv::section(self, name).map(|(addr, _)| addr)
    }
    fn section_lma_effectful(&self, _name: &[u8]) -> bool {
        false
    }
    fn section_has_at(&self, _name: &[u8]) -> bool {
        false
    }
    fn section_vma_processed(&self, _name: &[u8]) -> bool {
        true
    }
    fn region(&self, _name: &[u8]) -> Option<(u64, u64)> {
        None
    }
    fn region_origin(&self, name: &[u8]) -> Option<u64> {
        BaseEnv::region(self, name).map(|region| region.0)
    }
    fn region_length(&self, name: &[u8]) -> Option<u64> {
        BaseEnv::region(self, name).map(|region| region.1)
    }
    /// Record the raw and rounded ends of the RELRO prefix.
    fn note_relro_end(&self, _raw: u64, _rounded: u64, _prefix_end: u64) {}
    /// Record where `DATA_SEGMENT_ALIGN` started the data segment.
    fn note_headers_read(&self) {}
    fn note_data_segment(&self, _addr: u64, _max_page: u64) {}
    fn data_segment_page_size(&self) -> u64 {
        BaseEnv::max_page_size(self)
    }
    /// Previous-pass placement adjustment for the RELRO prefix.
    fn relro_adjustment(&self) -> Option<RelroAdjustment> {
        None
    }
    /// False under GNU ld's `-z norelro`: `DATA_SEGMENT_RELRO_END` is `exp`.
    fn relro_enabled(&self) -> bool {
        true
    }
    /// True rejects a false ASSERT; fixpoint callers record it and return false.
    fn note_assert(&self, _msg: &[u8]) -> bool {
        true
    }
    /// Forward assignments may read as zero while settling; misspellings remain errors.
    fn defers(&self, _name: &[u8]) -> bool {
        false
    }
    fn headers_size(&self) -> u64;
    fn max_page_size(&self) -> u64;
    fn common_page_size(&self) -> u64;
    /// Command-line segment address, overriding SEGMENT_START's default.
    fn segment_start(&self, _name: &str) -> Option<u64> {
        None
    }
    fn section_align(&self, name: &[u8]) -> Option<u64> {
        BaseEnv::section(self, name).map(|_| 1)
    }
}

impl<T: BaseEnv> Env for T {
    #[inline]
    fn lld(&self) -> bool {
        BaseEnv::lld(self)
    }
    #[inline]
    fn effect_checkpoint(&self) -> Option<Box<dyn FnOnce() + '_>> {
        BaseEnv::effect_checkpoint(self)
    }
    #[inline]
    fn dot(&self) -> u64 {
        BaseEnv::dot(self)
    }
    #[inline]
    fn dot_section(&self) -> Option<SectionRef> {
        BaseEnv::dot_section(self)
    }
    #[inline]
    fn dot_provenance(&self) -> (Option<SectionRef>, bool) {
        BaseEnv::dot_provenance(self)
    }
    #[inline]
    fn assignment_name(&self) -> Option<&[u8]> {
        BaseEnv::assignment_name(self)
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        BaseEnv::symbol(self, name)
    }
    #[inline]
    fn symbol_section(&self, name: &[u8]) -> Option<SectionRef> {
        BaseEnv::symbol_section(self, name)
    }
    #[inline]
    fn symbol_provenance(&self, name: &[u8]) -> (Option<SectionRef>, SymbolOrigin) {
        BaseEnv::symbol_provenance(self, name)
    }
    #[inline]
    fn symbol_from_dot(&self, name: &[u8]) -> bool {
        BaseEnv::symbol_from_dot(self, name)
    }
    #[inline]
    fn sane_expr(&self) -> bool {
        BaseEnv::sane_expr(self)
    }
    #[inline]
    fn defined(&self, name: &[u8]) -> bool {
        BaseEnv::defined(self, name)
    }
    #[inline]
    fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
        BaseEnv::section(self, name)
    }
    #[inline]
    fn section_identity(&self, name: &[u8]) -> SectionRef {
        BaseEnv::section_identity(self, name)
    }
    #[inline]
    fn section_ref(&self, section: &SectionRef) -> Option<(u64, u64)> {
        BaseEnv::section_ref(self, section)
    }
    fn section_ref_processed(&self, section: &SectionRef) -> bool {
        BaseEnv::section_ref_processed(self, section)
    }
    #[inline]
    fn section_exists(&self, name: &[u8]) -> bool {
        BaseEnv::section_exists(self, name)
    }
    #[inline]
    fn section_lma(&self, name: &[u8], scope: Option<&SectionRef>) -> Option<u64> {
        BaseEnv::section_lma(self, name, scope)
    }
    fn section_lma_effectful(&self, name: &[u8]) -> bool {
        BaseEnv::section_lma_effectful(self, name)
    }
    fn section_has_at(&self, name: &[u8]) -> bool {
        BaseEnv::section_has_at(self, name)
    }
    fn section_vma_processed(&self, name: &[u8]) -> bool {
        BaseEnv::section_vma_processed(self, name)
    }
    #[inline]
    fn region(&self, name: &[u8]) -> Option<(u64, u64)> {
        BaseEnv::region(self, name)
    }
    #[inline]
    fn region_origin(&self, name: &[u8]) -> Option<u64> {
        BaseEnv::region_origin(self, name)
    }
    #[inline]
    fn region_length(&self, name: &[u8]) -> Option<u64> {
        BaseEnv::region_length(self, name)
    }
    #[inline]
    fn note_relro_end(&self, raw: u64, rounded: u64, prefix_end: u64) {
        BaseEnv::note_relro_end(self, raw, rounded, prefix_end)
    }
    #[inline]
    fn note_headers_read(&self) {
        BaseEnv::note_headers_read(self)
    }
    fn note_data_segment(&self, addr: u64, max_page: u64) {
        BaseEnv::note_data_segment(self, addr, max_page)
    }
    #[inline]
    fn data_segment_page_size(&self) -> u64 {
        BaseEnv::data_segment_page_size(self)
    }
    #[inline]
    fn relro_adjustment(&self) -> Option<RelroAdjustment> {
        BaseEnv::relro_adjustment(self)
    }
    #[inline]
    fn relro_enabled(&self) -> bool {
        BaseEnv::relro_enabled(self)
    }
    #[inline]
    fn note_assert(&self, msg: &[u8]) -> bool {
        BaseEnv::note_assert(self, msg)
    }
    #[inline]
    fn defers(&self, name: &[u8]) -> bool {
        BaseEnv::defers(self, name)
    }
    #[inline]
    fn headers_size(&self) -> u64 {
        BaseEnv::headers_size(self)
    }
    #[inline]
    fn max_page_size(&self) -> u64 {
        BaseEnv::max_page_size(self)
    }
    #[inline]
    fn common_page_size(&self) -> u64 {
        BaseEnv::common_page_size(self)
    }
    #[inline]
    fn segment_start(&self, name: &str) -> Option<u64> {
        BaseEnv::segment_start(self, name)
    }
    #[inline]
    fn section_align(&self, name: &[u8]) -> Option<u64> {
        BaseEnv::section_align(self, name)
    }
}

/// Snapshot three independent cells for speculative environment observations.
pub fn cell_checkpoint<'a, A: Copy + 'a, B: Copy + 'a, C: Copy + 'a>(
    a: &'a std::cell::Cell<A>,
    b: &'a std::cell::Cell<B>,
    c: &'a std::cell::Cell<C>,
) -> Box<dyn FnOnce() + 'a> {
    let (av, bv, cv) = (a.get(), b.get(), c.get());
    Box::new(move || {
        a.set(av);
        b.set(bv);
        c.set(cv);
    })
}
