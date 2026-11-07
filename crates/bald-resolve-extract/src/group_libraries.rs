//! Conditional DSO events are published only at the group pass that keeps them.
use bald_input_name::NameHashKeys;
use bald_input_types::LazySym;
use bald_resolve_extract_chosen::Chosen;
use bald_resolve_extract_demand::{DemandScan, as_needed_libraries_demanded, at_read_with_kept};
use bald_resolve_extract_seeds::FileSeed;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::LazyTable;
#[derive(Default)]
pub(super) struct Libraries {
    pub passes: Vec<Option<u32>>,
    scan: Option<Box<Option<DemandScan>>>,
}
impl Libraries {
    pub fn new<'link, T: ExtractionInput<'link>>(
        keys: &NameHashKeys,
        files: &[T],
        seeds: &[FileSeed<'link, '_>],
        lazy: &LazyTable,
        live: &[bool],
        scan: &mut Option<DemandScan>,
    ) -> Self {
        if lazy.order().is_lld()
            || !lazy.order().has_explicit_groups()
            || !files.iter().zip(seeds).any(|(file, seed)| {
                file.grouped() && seed.as_needed && (!seed.queue.is_empty() || !seed.codegen_shadows.is_empty())
            })
        {
            return Self::default();
        }
        let common = files.iter().zip(live).any(|(file, &live)| {
            live && match file.extraction_view() {
                ExtractionView::Object(obj) => obj.symbols.iter().skip(obj.first_global).any(|s| s.is_common()),
                ExtractionView::Summary { syms, .. } => syms.iter().any(|s| matches!(s, LazySym::Common(_))),
                ExtractionView::Dso(_) => false,
            }
        });
        let mut result = Self {
            passes: seeds.iter().map(|seed| (!seed.as_needed).then_some(0)).collect(),
            scan: Some(DemandScan::for_group_libraries(keys, files, live, scan)),
        };
        let mut kept = Vec::new();
        let mut views = result.inputs(files);
        for (input, _) in seeds.iter().enumerate().filter(|(_, seed)| seed.as_needed) {
            views[input].visible = true;
            let needed = at_read_with_kept(keys, &views, input, live, result.scan.as_deref_mut().unwrap(), &kept);
            result.passes[input] = needed.then_some(0);
            kept.extend((needed && !common).then_some(input));
            views[input].visible = needed;
        }
        result
    }
    pub fn inputs<'a, T>(&self, files: &'a [T]) -> Vec<Input<'a, T>> {
        files
            .iter()
            .zip(&self.passes)
            .map(|(file, &pass)| Input { file, visible: pass.is_some(), pass: pass.unwrap_or(0) })
            .collect()
    }
    pub fn update<'link, T: ExtractionInput<'link>>(
        &mut self,
        keys: &NameHashKeys,
        files: &[T],
        lazy: &LazyTable,
        live: &[bool],
        chosen: &Chosen<'_>,
    ) -> bool {
        let Some(visits) = chosen.visits().filter(|_| !self.passes.is_empty()) else {
            return false;
        };
        let mut changed = false;
        for (input, file) in files.iter().enumerate() {
            if self.passes[input].is_some() || !file.grouped() {
                continue;
            }
            let rank = lazy.order().read(input).group_pass().0;
            let last = visits
                .iter()
                .filter(|visit| visit.group_pass().0 == rank)
                .map(|visit| visit.group_pass().1)
                .max()
                .unwrap_or(0)
                + 1;
            for pass in 1..=last {
                let at = lazy.order().read(input).with_group_pass(pass);
                let mut before: Vec<_> = live
                    .iter()
                    .enumerate()
                    .map(|(index, &live)| {
                        live && (!matches!(files[index].extraction_view(), ExtractionView::Summary { lazy: true, .. })
                            || visits[index] <= at)
                    })
                    .collect();
                let mut views = self.inputs(files);
                for (index, view) in views.iter_mut().enumerate() {
                    view.visible &= lazy.order().read(index).with_group_pass(view.pass) <= at;
                    before[index] &= view.visible && !matches!(files[index].extraction_view(), ExtractionView::Dso(_));
                }
                views[input].visible = true;
                let scan = self.scan.as_deref_mut().unwrap();
                scan.as_mut().unwrap().prepare_group_query(&before);
                if as_needed_libraries_demanded(keys, &views, &[input], &before, scan)[0] {
                    self.passes[input] = Some(pass);
                    changed = true;
                    break;
                }
            }
        }
        changed
    }
}
pub(super) struct Input<'a, T> {
    file: &'a T,
    visible: bool,
    pass: u32,
}
impl<'link, T: ExtractionInput<'link>> ExtractionInput<'link> for Input<'_, T> {
    fn group_event_pass(&self) -> u32 {
        self.pass
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        if self.visible {
            self.file.extraction_view()
        } else {
            ExtractionView::Summary { name: "", data: &[], syms: &[], meta: &[], lazy: true }
        }
    }
    fn is_plugin_input(&self) -> bool {
        self.file.is_plugin_input()
    }
    fn grouped(&self) -> bool {
        self.file.grouped()
    }
    fn extraction_queries_complete(&self) -> bool {
        self.file.extraction_queries_complete()
    }
    fn archive_name_len(&self) -> u32 {
        self.file.archive_name_len()
    }
    fn rank(&self) -> u32 {
        self.file.rank()
    }
    fn read_until(&self) -> u32 {
        self.file.read_until()
    }
}
