//! An environment whose every member answers differently from the trait
//! default and from the members that default derives it from, so a wrapper
//! that inherits a default instead of forwarding is observable.
use crate::{Hook, Query, observe};
use bald_script_env::{Env, SectionRef, SymbolOrigin};
use bald_script_relro_types::RelroAdjustment;
use std::cell::RefCell;

/// The name and section argument every probe query uses.
const NAME: &[u8] = b"probe";

fn section() -> SectionRef {
    SectionRef::Name(NAME.into())
}

fn tag(name: &[u8]) -> u64 {
    name.iter().fold(0x9e37, |hash, &byte| hash * 31 + u64::from(byte))
}

/// Hooks append their member name and arguments to `log`.
#[derive(Default)]
pub struct Distinct {
    pub log: RefCell<Vec<String>>,
}

impl Distinct {
    /// Answer `query` with the probe arguments.
    fn observe(&self, env: &dyn Env, query: Query) -> Option<serde_json::Value> {
        observe(env, query, Some(NAME), Some(&section()))
    }

    /// Whether `wrapper` answers `query` exactly as this inner environment.
    pub fn forwards(&self, wrapper: &dyn Env, query: Query) -> bool {
        let inner = self.observe(self, query);
        inner.is_some() && self.observe(wrapper, query) == inner
    }

    /// Whether invoking `hook` on `wrapper` reaches this inner environment
    /// with the same arguments and result.
    pub fn forwards_hook(&self, wrapper: &dyn Env, hook: Hook) -> bool {
        self.log.borrow_mut().clear();
        let result = match hook {
            Hook::EffectCheckpoint => wrapper.effect_checkpoint().map(|restore| restore()).is_some(),
            Hook::NoteRelroEnd => {
                wrapper.note_relro_end(1, 2, 3);
                true
            }
            Hook::NoteDataSegment => {
                wrapper.note_data_segment(4, 5);
                true
            }
            Hook::NoteHeadersRead => {
                wrapper.note_headers_read();
                true
            }
            Hook::NoteAssert => !wrapper.note_assert(NAME),
        };
        let expected = match hook {
            Hook::EffectCheckpoint => "effect_checkpoint restored".to_owned(),
            Hook::NoteRelroEnd => "note_relro_end 1 2 3".to_owned(),
            Hook::NoteDataSegment => "note_data_segment 4 5".to_owned(),
            Hook::NoteHeadersRead => "note_headers_read".to_owned(),
            Hook::NoteAssert => "note_assert probe".to_owned(),
        };
        result && *self.log.borrow() == [expected]
    }
}

impl Env for Distinct {
    fn section_ref_processed(&self, _: &SectionRef) -> bool {
        false
    }
    fn section_lma_effectful(&self, _: &[u8]) -> bool {
        true
    }
    fn assignment_name(&self) -> Option<&[u8]> {
        Some(NAME)
    }
    fn lld(&self) -> bool {
        true
    }
    fn effect_checkpoint(&self) -> Option<Box<dyn FnOnce() + '_>> {
        Some(Box::new(|| {
            self.log.borrow_mut().push("effect_checkpoint restored".to_owned());
        }))
    }
    fn dot(&self) -> u64 {
        0x1111
    }
    fn align_dot(&self) -> u64 {
        0x3232
    }
    fn dot_section(&self) -> Option<SectionRef> {
        Some(SectionRef::Output(21))
    }
    fn dot_provenance(&self) -> (Option<SectionRef>, bool) {
        (Some(SectionRef::Output(26)), true)
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        Some(tag(name))
    }
    fn symbol_section(&self, name: &[u8]) -> Option<SectionRef> {
        Some(SectionRef::Output(tag(name) as u32))
    }
    fn symbol_provenance(&self, _: &[u8]) -> (Option<SectionRef>, SymbolOrigin) {
        (Some(SectionRef::Output(25)), SymbolOrigin::Offset)
    }
    fn symbol_from_dot(&self, _: &[u8]) -> bool {
        true
    }
    fn sane_expr(&self) -> bool {
        true
    }
    fn defined(&self, _: &[u8]) -> bool {
        false
    }
    fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
        Some((tag(name), 5))
    }
    fn section_identity(&self, _: &[u8]) -> SectionRef {
        SectionRef::Output(6)
    }
    fn section_ref(&self, _: &SectionRef) -> Option<(u64, u64)> {
        Some((7, 7))
    }
    fn section_exists(&self, _: &[u8]) -> bool {
        false
    }
    fn section_has_at(&self, _: &[u8]) -> bool {
        true
    }
    fn section_vma_processed(&self, _: &[u8]) -> bool {
        false
    }
    fn section_lma(&self, _: &[u8], _: Option<&SectionRef>) -> Option<u64> {
        Some(9)
    }
    fn region(&self, _: &[u8]) -> Option<(u64, u64)> {
        Some((10, 10))
    }
    fn region_origin(&self, _: &[u8]) -> Option<u64> {
        Some(22)
    }
    fn region_length(&self, _: &[u8]) -> Option<u64> {
        Some(23)
    }
    fn note_relro_end(&self, raw: u64, rounded: u64, prefix_end: u64) {
        self.log.borrow_mut().push(format!("note_relro_end {raw} {rounded} {prefix_end}"));
    }
    fn note_headers_read(&self) {
        self.log.borrow_mut().push("note_headers_read".to_owned());
    }
    fn note_data_segment(&self, address: u64, page: u64) {
        self.log.borrow_mut().push(format!("note_data_segment {address} {page}"));
    }
    fn data_segment_page_size(&self) -> u64 {
        11
    }
    fn relro_adjustment(&self) -> Option<RelroAdjustment> {
        Some(RelroAdjustment::Start(12, 12))
    }
    fn relro_enabled(&self) -> bool {
        false
    }
    fn note_assert(&self, message: &[u8]) -> bool {
        self.log.borrow_mut().push(format!("note_assert {}", String::from_utf8_lossy(message)));
        false
    }
    fn defers(&self, _: &[u8]) -> bool {
        true
    }
    fn headers_size(&self) -> u64 {
        14
    }
    fn max_page_size(&self) -> u64 {
        15
    }
    fn common_page_size(&self) -> u64 {
        16
    }
    fn segment_start(&self, name: &str) -> Option<u64> {
        Some(tag(name.as_bytes()) + 17)
    }
    fn section_align(&self, _: &[u8]) -> Option<u64> {
        Some(18)
    }
}
