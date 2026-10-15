pub mod addrsig;
pub mod icf;
#[derive(Clone, Copy, Default)]
pub struct IcfOptions<'a> {
    pub mode: bald_pe_write_plan::IcfMode,
    /// Parsed exports with targets resolved to COFF spellings.
    pub exports: &'a [bald_pe_export_request::ExportRequest],
    pub export_all: bool,
    pub filter: bald_pe_write_plan::export_filter::AutoExportFilter<'a>,
}
