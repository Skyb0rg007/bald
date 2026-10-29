//! DSO references hidden only if their conditional provider is actually kept.
use super::{Worklist, keeps_seed};
use bald_input_name::NameHashKeys;
use bald_input_types::FileId;
use bald_resolve_extract_demand::{DemandScan, as_needed_libraries_demanded};
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_seeds::FileSeed;
use bald_resolve_extract_shadows::DsoShadows;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView, WhyReferrer};
use bald_resolve_lazy_table::LazyTable;

struct Pending<'link, 'table> {
    source: usize,
    conditional_source: bool,
    entry: QueueEntry<'table>,
    name: &'link [u8],
    providers: Vec<usize>,
}
#[derive(Default)]
pub struct References<'link, 'table> {
    pending: Vec<Pending<'link, 'table>>,
    libraries: Vec<usize>,
    scan: Option<DemandScan>,
}
impl<'link, 'table> References<'link, 'table> {
    #[cold]
    #[inline(never)]
    pub fn new<T: ExtractionInput<'link>>(
        files: &[T],
        seeds: &[FileSeed<'link, 'table>],
        shadows: &DsoShadows,
        lazy: &LazyTable,
    ) -> Option<Box<Self>> {
        let mut result = Self::default();
        // No new input or symbol walk on static and unconditional-DSO links.
        if lazy.order().is_lld() || !shadows.has_conditional() {
            return None;
        }
        for (source, seed) in seeds.iter().enumerate().filter(|(_, seed)| seed.dso) {
            let ExtractionView::Dso(dso) = files[source].extraction_view() else {
                continue;
            };
            // A live DSO's strong reference otherwise keeps its later provider.
            // Only DT_NEEDED exclusions can leave this shadow inactive.
            if dso.needed.is_empty() {
                continue;
            }
            for (index, &entry) in seed.queue.iter().enumerate() {
                let providers = shadows.conditional_for(&entry, source, lazy.order());
                if !providers.iter().any(|&provider| {
                    matches!(files[provider].extraction_view(),
                    ExtractionView::Dso(other) if dso.needed.contains(&other.soname.as_slice()))
                }) {
                    continue;
                }
                if providers.is_empty() {
                    continue;
                }
                result.libraries.extend_from_slice(&providers);
                if seed.as_needed {
                    result.libraries.push(source);
                }
                result.pending.push(Pending {
                    source,
                    conditional_source: seed.as_needed,
                    entry,
                    name: seed.names.get(index).copied().unwrap_or_default(),
                    providers,
                });
            }
        }
        result.libraries.sort_unstable();
        result.libraries.dedup();
        (!result.pending.is_empty()).then(|| Box::new(result))
    }

    #[inline(never)]
    pub fn release<T: ExtractionInput<'link>>(
        &mut self,
        keys: &NameHashKeys,
        files: &[T],
        want_why: bool,
        worklist: &mut Worklist<'link, 'table>,
    ) -> bool {
        self.pending
            .retain(|item| keeps_seed(worklist.lazy, &item.entry));
        if self.pending.is_empty() {
            return false;
        }
        // Drain ordinary references first: newly extracted regular members may
        // keep a provider. The existing scan accounts for DT_NEEDED exclusions.
        let kept = as_needed_libraries_demanded(
            keys,
            files,
            &self.libraries,
            &worklist.live,
            &mut self.scan,
        );
        let active = |file| kept[self.libraries.binary_search(&file).unwrap()];
        let mut released = false;
        self.pending.retain(|item| {
            if item.providers.iter().copied().any(active) {
                return false;
            }
            if item.conditional_source && !active(item.source) {
                return true;
            }
            worklist.queue.push(item.entry);
            if want_why {
                worklist.causes.push((
                    item.name,
                    WhyReferrer::File(FileId::from_usize_unchecked(item.source)),
                ));
            }
            released = true;
            false
        });
        released
    }
}
