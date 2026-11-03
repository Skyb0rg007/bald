use super::{GroupPasses, dense::DensePasses};
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::ExtractionInput;
use bald_resolve_group_growing::GrowingPasses;
use bald_resolve_group_queries as queries;
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::Visit;
/// Cloning copies a seeded tracker, so a replay need not seed it again.
#[derive(Clone)]
pub struct GroupTracking<'link>(Mode<'link>);
#[derive(Clone)]
enum Mode<'link> {
    Inactive,
    All(GroupPasses<'link>),
    Dense(Box<DensePasses<'link>>),
    Growing(Box<GrowingPasses<'link>>),
}
impl Default for GroupTracking<'_> {
    fn default() -> Self {
        Self(Mode::All(GroupPasses::default()))
    }
}
impl<'link> GroupTracking<'link> {
    pub fn seed<T: ExtractionInput<'link> + Sync, R: Fn(&[u8]) -> Option<&'link [u8]> + Sync>(
        &mut self,
        files: &[T],
        lazy: &LazyTable,
        roots: &[bald_script_name::Name],
        keys: &'link NameHashKeys,
        rename: &R,
    ) {
        if !lazy.order().needs_group_tracking()
            && !(lazy.has_common_queries()
                && lazy.order().has_explicit_groups()
                && bald_resolve_group_growing::eager::has_weak_definition(files))
        {
            self.0 = Mode::Inactive;
            return;
        }
        let mut base = GroupPasses::default();
        self.0 = if lazy.is_partitioned() {
            base.seed(files, lazy.order(), &[], Some(keys), rename);
            if lazy.filters_definitions() && lazy.name_key_bound() >= 1 << 17 {
                Mode::Growing(Box::new(GrowingPasses::new(keys, base.eager, roots, lazy)))
            } else {
                let names = queries::collect(files, lazy, keys, rename);
                let mut dense = DensePasses::new(keys, names, base.eager, roots);
                dense.prepare(files, rename);
                Mode::Dense(Box::new(dense))
            }
        } else {
            base.seed(files, lazy.order(), roots, None, rename);
            Mode::All(base)
        };
    }
    #[inline]
    pub fn active(&self) -> bool {
        !matches!(self.0, Mode::Inactive)
    }
    #[inline]
    pub fn allows(&mut self, visit: Visit) -> bool {
        match &mut self.0 {
            Mode::Inactive => true,
            Mode::All(base) => base.allows(visit),
            Mode::Dense(dense) => dense.allows(visit),
            Mode::Growing(growing) => growing.allows(visit),
        }
    }
    #[inline(always)]
    pub fn extracted<R: Fn(&[u8]) -> Option<&'link [u8]>>(
        &mut self,
        lazy: &LazyTable,
        (member, visit): (usize, Visit),
        symbols: &[LazySym<'link>],
        metadata: &[GsymMeta],
        entries: &[Option<EntryRef<'_>>],
        rename: &R,
    ) {
        match &mut self.0 {
            Mode::Inactive => {}
            Mode::All(base) => base.extracted(lazy, visit, symbols, entries, rename),
            Mode::Dense(dense) => dense.extracted_member(lazy, (member, visit), symbols, metadata, entries, rename),
            Mode::Growing(growing) => growing.extracted(lazy, visit, symbols, metadata, entries, rename),
        }
    }
}
