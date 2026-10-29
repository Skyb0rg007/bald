//! GNU x86 PLT unwind records, describing Bald's actual instruction streams.
use anyhow::Result;
use bald_elf_types::Arch;
use bald_error::implementation::{integer_context as integer, missing};
use bald_layout_merge_types::OutputSection;
use bald_layout_script_types::EhFrames;
use bald_layout_types::PltSections;
use bald_plt_unwind_types::{Bias, Plan};

const CIE_SIZE: usize = 24;
const FDE_PC: usize = CIE_SIZE + 8;

/// Append one CIE/FDE before the rebuilt frame stream's final terminator.
#[cold]
pub fn attach(
    eh: &mut EhFrames,
    plt: PltSections,
    sections: &[OutputSection],
    arch: Arch,
) -> Result<()> {
    // Retpolines are an LLD extension. GNU ld has no such generated CFI.
    if eh.input != bald_eh_frame_policy::Input::Gnu
        || plt.retpoline
        || !matches!(arch, Arch::X86 | Arch::X86_64)
    {
        return Ok(());
    }
    let span = sections[plt.code].size;
    if span == 0 {
        return Ok(());
    }
    let wide = arch == Arch::X86_64;
    let word = if wide { 8 } else { 4 };
    let (sp, ip) = if wide { (7, 16) } else { (4, 8) };
    let mut plan = Box::new(Plan {
        offset: eh.size.saturating_sub(4),
        section: plt.code,
        span,
        bytes: [0; 128],
        len: 0,
        wide,
        bias: None,
    });
    plan.bytes[..CIE_SIZE].copy_from_slice(&[
        20,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        1,
        b'z',
        b'R',
        0,
        1,
        0x80 - word,
        ip,
        1,
        if wide { 0x1c } else { 0x1b },
        0x0c,
        sp,
        word,
        0x80 + ip,
        1,
        0,
        0,
    ]);
    plan.bytes[CIE_SIZE + 4..CIE_SIZE + 8].copy_from_slice(&((CIE_SIZE + 4) as u32).to_le_bytes());
    // x86-64 uses sdata8 so even a script separating PLT and EH by >2 GiB works.
    let width = if wide { 8 } else { 4 };
    let mut at = FDE_PC + 2 * width + 1; // zero-length augmentation
    let mut emit = |bytes: &[u8]| {
        let start = at;
        plan.bytes[at..at + bytes.len()].copy_from_slice(bytes);
        at += bytes.len();
        start
    };
    if wide && plt.ibt {
        // ENDBR; push r11; push link-map; jmp resolver. Bound entries push nothing.
        emit(&[0x46, 0x0e, 16, 0x46, 0x0e, 24, 0x54, 0x0e, 8]);
    } else {
        // PLT0 receives the lazy index; its push adds one further machine word.
        emit(&[0x0e, 2 * word, 0x46, 0x0e, 3 * word, 0x4a]);
        let mask = if plt.ibt { 31 } else { 15 };
        let pushed = if plt.ibt { 19 } else { 11 };
        let expression = [
            0x70 + sp,
            word,
            0x70 + ip,
            0,
            0x30,
            0x22,
            0x30 + mask,
            0x1a,
            0x30 + pushed,
            0x2a,
            if wide { 0x33 } else { 0x32 },
            0x24,
            0x22,
        ];
        emit(&[0x0f, expression.len() as u8]);
        let bias = emit(&expression) + 4;
        plan.bias = Some(Bias {
            index: bias as u8,
            phase: plt.header_size as u8,
            mask,
        });
    }
    let len = at.next_multiple_of(8);
    plan.bytes[CIE_SIZE..CIE_SIZE + 4]
        .copy_from_slice(&((len - CIE_SIZE - 4) as u32).to_le_bytes());
    plan.len = len as u8;
    eh.size = plan
        .offset
        .checked_add(len as u64)
        .and_then(|n| n.checked_add(4))
        .ok_or_else(|| missing("generated PLT unwind size overflows"))?;
    eh.fde_count = eh
        .fde_count
        .checked_add(1)
        .ok_or_else(|| missing("generated PLT FDE count overflows"))?;
    eh.generated = Some(plan);
    Ok(())
}

/// Copy and relocate the synthetic FDE, then join the ordinary header entries.
#[cold]
pub fn write(
    out: &mut [u8],
    eh: &EhFrames,
    section: &OutputSection,
    sections: &[OutputSection],
    fdes: &mut Vec<(u64, u64)>,
) -> Result<()> {
    let Some(plan) = &eh.generated else {
        return Ok(());
    };
    let offset = eh
        .base
        .checked_add(plan.offset)
        .ok_or_else(|| missing("PLT unwind offset overflows"))?;
    let file = section
        .offset
        .checked_add(offset)
        .ok_or_else(|| missing("PLT unwind file offset overflows"))?;
    let at = usize::try_from(file)
        .map_err(|error| integer(error, "PLT unwind file offset exceeds usize"))?;
    let end = at
        .checked_add(usize::from(plan.len))
        .ok_or_else(|| missing("PLT unwind file range overflows"))?;
    let bytes = out
        .get_mut(at..end)
        .ok_or_else(|| missing("PLT unwind records exceed output"))?;
    bytes.copy_from_slice(&plan.bytes[..usize::from(plan.len)]);
    let pc = sections[plan.section].addr;
    let record = section
        .addr
        .checked_add(offset)
        .ok_or_else(|| missing("PLT unwind address overflows"))?;
    let delta = pc.wrapping_sub(record.wrapping_add(FDE_PC as u64));
    if plan.wide {
        bytes[FDE_PC..FDE_PC + 8].copy_from_slice(&delta.to_le_bytes());
        bytes[FDE_PC + 8..FDE_PC + 16].copy_from_slice(&plan.span.to_le_bytes());
    } else {
        bytes[FDE_PC..FDE_PC + 4].copy_from_slice(&(delta as u32).to_le_bytes());
        bytes[FDE_PC + 4..FDE_PC + 8].copy_from_slice(
            &u32::try_from(plan.span)
                .map_err(|error| integer(error, "i386 PLT span exceeds u32"))?
                .to_le_bytes(),
        );
    }
    if let Some(bias) = plan.bias {
        bytes[usize::from(bias.index)] =
            0x30 + (pc.wrapping_add(u64::from(bias.phase)).wrapping_neg() as u8 & bias.mask);
    }
    fdes.push((pc, section.addr + eh.base + plan.fde_offset()));
    Ok(())
}
