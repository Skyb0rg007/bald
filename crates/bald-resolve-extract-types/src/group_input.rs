//! A conditional DSO view at one chronological group pass.
use crate::{ExtractionInput, ExtractionView};

pub struct Input<'a, T> {
    pub file: &'a T,
    pub visible: bool,
    pub pass: u32,
}
impl<'link, T: ExtractionInput<'link>> ExtractionInput<'link> for Input<'_, T> {
    fn group_input_kept(&self) -> bool {
        self.visible
    }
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
    fn unfiltered_view(&self) -> ExtractionView<'_, 'link> {
        self.file.unfiltered_view()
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
