//! GNU AArch64 merges mixed TLS models only after the first demand scan.
use anyhow::Result;
use bald_got_types::GotEntry;
use bald_input_types::FileId;
use bald_reloc_scan::{ScanContext, ScanResult};

pub fn merge(context: &ScanContext<'_>, placements: &[(usize, usize)], demands: &mut [ScanResult]) -> Result<()> {
    bald_reloc_scan_tls_rescan::merge(
        placements,
        demands,
        |entry, initial_exec| matches!(entry, GotEntry::TlsIndex(target) | GotEntry::TlsDesc(target) if initial_exec.contains(target)),
        |index, placed, initial_exec| {
            super::scan_file_aarch64(
                &context.inputs,
                (context.x86.pie, context.lld, context.memtag, context.no_dynamic_linker),
                (context.x86.relax, context.x86.far_got, Some(initial_exec), context.tls_ie),
                FileId::from_usize_unchecked(index),
                context.inputs.files[index],
                placed,
            )
        },
    )
}
