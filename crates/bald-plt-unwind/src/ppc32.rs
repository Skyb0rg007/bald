//! Each self-locating PPC32 stub temporarily saves LR in r0.

use anyhow::Result;
use bald_binary_read::endian::{Be, ByteOrder};
use bald_error::implementation::missing;
use bald_layout_merge_types::OutputSection;
use bald_layout_script_types::EhFrames;
use bald_layout_types::PltSections;
use bald_plt_unwind_types::Plan;

pub(super) fn attach(eh: &mut EhFrames, plt: PltSections, sections: &[OutputSection]) -> Result<()> {
    if eh.input != bald_eh_frame_policy::Input::Gnu || sections[plt.code].size == 0 {
        return Ok(());
    }
    let mut offset = 0;
    let cie = eh.size.saturating_sub(4);
    while offset < sections[plt.code].size {
        let first = offset == 0;
        let span = if first { plt.header_size } else { plt.entry_size };
        if span == 0 {
            return Err(missing("PPC32 glink entry has zero size"));
        }
        let mut plan = Box::new(Plan {
            next: None,
            offset: eh.size.saturating_sub(4),
            section: plt.code,
            span: span.min(sections[plt.code].size - offset),
            code_offset: offset,
            bytes: [0; 128],
            len: 0,
            wide: false,
            x64: false,
            big: true,
            cie,
            fde: if first { 20 } else { 0 },
            phase: 0,
            mask: 0,
            bias: None,
        });
        if first {
            plan.bytes[..20]
                .copy_from_slice(&[0, 0, 0, 16, 0, 0, 0, 0, 1, b'z', b'R', 0, 4, 0x7c, 65, 1, 0x1b, 0x0c, 1, 0]);
        }
        let fde = usize::from(plan.fde);
        let distance = u32::try_from(plan.offset + fde as u64 + 4 - cie)
            .map_err(|_| missing("PPC32 glink CIE distance exceeds u32"))?;
        Be::put_at::<u32>(&mut plan.bytes, fde + 4, distance);
        let at = plan.pc_offset() + 9;
        // After mflr r0, LR is in r0 until mtlr r0 completes at +16.
        plan.bytes[at..at + 7].copy_from_slice(&[0x41, 0x09, 65, 0, 0x43, 0x06, 65]);
        let len = (at + 7).next_multiple_of(4);
        Be::put_at(&mut plan.bytes, fde, (len - fde - 4) as u32);
        plan.len = len as u8;
        eh.size =
            plan.offset.checked_add(len as u64 + 4).ok_or_else(|| missing("PPC32 glink unwind size overflows"))?;
        eh.fde_count = eh.fde_count.checked_add(1).ok_or_else(|| missing("PPC32 glink FDE count overflows"))?;
        plan.next = eh.generated.take();
        eh.generated = Some(plan);
        offset += span;
    }
    Ok(())
}
