pub mod addrsig;
pub mod icf;
#[derive(Clone, Copy, Debug, Default)]
pub struct IcfOptions<'a> {
    pub reuse: Option<&'a bald_relink_reuse::Session>,
    pub mode: bald_pe_write_plan::IcfMode,
    /// Parsed exports with targets resolved to COFF spellings.
    pub exports: &'a [bald_pe_export_request::ExportRequest],
    pub export_all: bool,
    pub filter: bald_pe_write_plan::export_filter::AutoExportFilter<'a>,
}
