pub mod addrsig;
pub mod icf;
#[derive(Clone, Copy, Debug, Default)]
pub struct IcfOptions<'a> {
    pub command_absolute_values: &'a [u64],
    pub reuse: Option<&'a bald_relink_reuse::Session>,
    pub mode: bald_pe_write_plan::IcfMode,
    /// Parsed exports with targets resolved to COFF spellings.
    pub exports: &'a [bald_pe_export_request::ExportRequest],
    pub export_all: bool,
    pub filter: bald_pe_auto_export::filter::AutoExportFilter<'a>,
}

impl IcfOptions<'_> {
    /// Fold reuse must distinguish full values whose COFF low words coincide.
    pub fn policy(&self) -> Vec<u8> {
        let mut policy = format!(
            "{:?}|{:?}|{}|{:?}",
            self.mode, self.exports, self.export_all, self.filter
        )
        .into_bytes();
        if !self.command_absolute_values.is_empty() {
            policy.extend_from_slice(b"\0wide-command-absolutes\0");
            policy.extend_from_slice(&(self.command_absolute_values.len() as u64).to_le_bytes());
            for value in self.command_absolute_values {
                policy.extend_from_slice(&value.to_le_bytes());
            }
        }
        policy
    }
}
