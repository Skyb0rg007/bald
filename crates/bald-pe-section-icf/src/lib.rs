pub mod addrsig;
pub mod icf;
#[derive(Clone, Copy, Default)]
pub struct IcfOptions<'a> {
    pub mode: bald_pe_write_plan::IcfMode,
    pub exports: &'a [String],
    pub export_all: bool,
    pub filter: bald_pe_write_plan::export_filter::AutoExportFilter<'a>,
}
