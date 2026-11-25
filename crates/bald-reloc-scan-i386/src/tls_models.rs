//! GNU i386 merges mixed TLS models only after the first demand scan.
use anyhow::Result;
use bald_got_types::GotEntry;
use bald_input_types::FileId;
use bald_reloc_scan::{ScanContext, ScanResult};

pub fn merge(context: &ScanContext<'_>, placements: &[(usize, usize)], demands: &mut [ScanResult]) -> Result<()> {
    bald_reloc_scan_tls_rescan::merge(
        placements,
        demands,
        |entry, initial_exec| {
            matches!(entry, GotEntry::TlsIndex(target) | GotEntry::TlsDesc(target) | GotEntry::NegTpOff(target)
                if initial_exec.contains(target))
        },
        |index, placed, initial_exec| {
            super::scan_with_models(
                &context.inputs,
                context.x86.publish_weak,
                Some(initial_exec),
                FileId::from_usize_unchecked(index),
                context.inputs.files[index],
                placed,
            )
        },
    )
}
