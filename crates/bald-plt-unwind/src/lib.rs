//! GNU generated PLT unwind records, describing the actual instruction streams.
mod ppc32;
mod ppc64;
pub mod ppc64_stubs;
use anyhow::Result;
use bald_elf_types::Arch;
use bald_error::implementation::{integer_context as integer, missing};
use bald_input_types::FileRef;
use bald_layout_merge_types::OutputSection;
use bald_layout_script_types::{EhFrames, FragKind};
use bald_layout_types::{DynInfo, PltSections};
use bald_plt_unwind_types::{Bias, Hints, Plan};

const CIE_SIZE: usize = 24;

/// Select the actual PLT only for the enabled GNU unwind feature.
#[cold]
pub fn prepare(
    eh: &mut EhFrames,
    info: Option<&DynInfo>,
    files: &[FileRef<'_>],
    sections: &[OutputSection],
    (arch, hints): (Arch, Hints),
    ppc64_power10: bool,
) -> Result<()> {
    let Some(plt) = info.and_then(|info| info.layout.plt.entries()) else {
        return Ok(());
    };
    attach(eh, plt, sections, (arch, files, hints))?;
    if matches!(arch, Arch::Ppc64 | Arch::Ppc64Be) && eh.input == bald_eh_frame_policy::Input::Gnu {
        ppc64_stubs::plt(eh, info.unwrap(), ppc64_power10, arch.big_endian(), hints)?;
    }
    Ok(())
}

/// Append one CIE/FDE before the rebuilt frame stream's final terminator.
#[cold]
pub fn attach(
    eh: &mut EhFrames,
    plt: PltSections,
    sections: &[OutputSection],
    (arch, files, hints): (Arch, &[FileRef<'_>], Hints),
) -> Result<()> {
    if arch == Arch::Ppc32 {
        return ppc32::attach(eh, plt, sections);
    }
    if arch.is_ppc64() {
        return ppc64::attach(eh, plt, sections, arch, hints);
    }
    if let Some(lazy) = plt.lazy {
        let resolver = PltSections { code: lazy, header_size: 16, entry_size: 16, ..plt };
        attach_one(eh, resolver, sections, (arch, files, hints))?;
    }
    attach_one(eh, plt, sections, (arch, files, hints))
}

fn attach_one(
    eh: &mut EhFrames,
    plt: PltSections,
    sections: &[OutputSection],
    (arch, files, hints): (Arch, &[FileRef<'_>], Hints),
) -> Result<()> {
    // Retpolines are an LLD extension. GNU ld has no such generated CFI.
    if eh.input != bald_eh_frame_policy::Input::Gnu || plt.retpoline || !matches!(arch, Arch::X86 | Arch::X86_64) {
        return Ok(());
    }
    let span = sections[plt.code].size;
    if span == 0 {
        return Ok(());
    }
    let x64 = arch == Arch::X86_64;
    let wide = hints.wide;
    let word = if x64 { 8 } else { 4 };
    let (sp, ip) = if x64 { (7, 16) } else { (4, 8) };
    let mut plan = Box::new(Plan {
        next: None,
        offset: eh.size.saturating_sub(4),
        section: plt.code,
        span,
        code_offset: 0,
        bytes: [0; 128],
        len: 0,
        wide,
        x64,
        big: false,
        cie: 0,
        fde: CIE_SIZE as u8,
        phase: plt.header_size as u8,
        mask: 0,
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
    let standard: [u8; CIE_SIZE] = plan.bytes[..CIE_SIZE].try_into().unwrap();
    let mut reusable = None;
    for frag in eh.frags.iter() {
        if !matches!(frag.kind, FragKind::Cie { relative_at: 0 })
            || plan.offset.checked_sub(frag.out_off).is_none_or(|n| n > u64::from(u32::MAX) - 4)
        {
            continue;
        }
        let object = files[frag.section.file().index()];
        let section = frag.section.section().index();
        let raw = object.section_bytes(section)?;
        let record = eh.rewrite_record(frag.out_off).map_or_else(
            || raw.get(frag.in_off as usize..frag.in_off as usize + frag.len as usize),
            |record| Some(record.bytes.as_slice()),
        );
        if record == Some(standard.as_slice())
            && !object.relas_for(section)?.iter().any(|rela| {
                (u64::from(frag.in_off)..u64::from(frag.in_off) + u64::from(frag.len)).contains(&{ rela.r_offset })
            })
        {
            reusable = Some(frag.out_off);
            break;
        }
    }
    plan.cie = reusable.unwrap_or(plan.offset);
    if reusable.is_some() {
        plan.fde = 0;
        plan.bytes.fill(0);
    }
    let fde = usize::from(plan.fde);
    let cie_pointer = plan
        .offset
        .checked_add(fde as u64 + 4)
        .and_then(|end| end.checked_sub(plan.cie))
        .ok_or_else(|| missing("generated PLT unwind size overflows"))?;
    plan.bytes[fde + 4..fde + 8].copy_from_slice(&(cie_pointer as u32).to_le_bytes());
    let width = if wide { 8 } else { 4 };
    let mut at = plan.pc_offset() + 2 * width + 1; // zero-length augmentation
    let mut emit = |bytes: &[u8]| {
        let start = at;
        plan.bytes[at..at + bytes.len()].copy_from_slice(bytes);
        at += bytes.len();
        start
    };
    if plt.lazy.is_some() && plt.header_size == 0 {
        // Bound .plt.sec stubs never change the stack: the CIE is sufficient.
    } else if x64 && plt.ibt && plt.lazy.is_none() {
        // ENDBR; push r11; push link-map; jmp resolver. Bound entries push nothing.
        emit(&[0x46, 0x0e, 16, 0x46, 0x0e, 24, 0x54, 0x0e, 8]);
    } else {
        // PLT0 receives the lazy index; its push adds one further machine word.
        emit(&[0x0e, 2 * word, 0x46, 0x0e, 3 * word, 0x4a]);
        let mask = if plt.ibt && plt.lazy.is_none() { 31 } else { 15 };
        let pushed = if plt.lazy.is_some() {
            9
        } else if plt.ibt {
            19
        } else {
            11
        };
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
            if x64 { 0x33 } else { 0x32 },
            0x24,
            0x22,
        ];
        if hints.bias {
            emit(&[0x0f, expression.len() as u8]);
            let bias = emit(&expression) + 4;
            plan.bias = Some(Bias { index: bias as u8 });
        } else {
            emit(&[0x0f, expression.len() as u8 - 2]);
            emit(&expression[..4]);
            emit(&expression[6..]);
        }
        plan.mask = mask;
    }
    let len = at.next_multiple_of(if x64 && wide { 8 } else { 4 });
    plan.bytes[fde..fde + 4].copy_from_slice(&((len - fde - 4) as u32).to_le_bytes());
    plan.len = len as u8;
    eh.size = plan
        .offset
        .checked_add(len as u64)
        .and_then(|n| n.checked_add(4))
        .ok_or_else(|| missing("generated PLT unwind size overflows"))?;
    eh.fde_count = eh.fde_count.checked_add(1).ok_or_else(|| missing("generated PLT FDE count overflows"))?;
    plan.next = eh.generated.take();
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
    let mut current = eh.generated.as_deref();
    while let Some(plan) = current {
        write_plan(out, eh, section, sections, fdes, plan)?;
        current = plan.next.as_deref();
    }
    Ok(())
}

fn write_plan(
    out: &mut [u8],
    eh: &EhFrames,
    section: &OutputSection,
    sections: &[OutputSection],
    fdes: &mut Vec<(u64, u64)>,
    plan: &Plan,
) -> Result<()> {
    let offset = eh.base.checked_add(plan.offset).ok_or_else(|| missing("PLT unwind offset overflows"))?;
    let file = section.offset.checked_add(offset).ok_or_else(|| missing("PLT unwind file offset overflows"))?;
    let at = usize::try_from(file).map_err(|error| integer(error, "PLT unwind file offset exceeds usize"))?;
    let end = at.checked_add(usize::from(plan.len)).ok_or_else(|| missing("PLT unwind file range overflows"))?;
    let bytes = out.get_mut(at..end).ok_or_else(|| missing("PLT unwind records exceed output"))?;
    bytes.copy_from_slice(&plan.bytes[..usize::from(plan.len)]);
    let pc = sections[plan.section].addr.wrapping_add(plan.code_offset);
    let record = section.addr.checked_add(offset).ok_or_else(|| missing("PLT unwind address overflows"))?;
    let fde_pc = plan.pc_offset();
    let delta = pc.wrapping_sub(record.wrapping_add(fde_pc as u64));
    if plan.wide {
        let pointer = if plan.big { delta.to_be_bytes() } else { delta.to_le_bytes() };
        let span = if plan.big { plan.span.to_be_bytes() } else { plan.span.to_le_bytes() };
        bytes[fde_pc..fde_pc + 8].copy_from_slice(&pointer);
        bytes[fde_pc + 8..fde_pc + 16].copy_from_slice(&span);
    } else {
        if plan.x64 {
            i32::try_from(delta as i64).map_err(|error| integer(error, "PLT unwind pointer exceeds sdata4"))?;
            i32::try_from(plan.span).map_err(|error| integer(error, "PLT unwind span exceeds sdata4"))?;
        }
        let span = u32::try_from(plan.span).map_err(|error| integer(error, "PLT span exceeds u32"))?;
        let pointer = if plan.big { (delta as u32).to_be_bytes() } else { (delta as u32).to_le_bytes() };
        let span = if plan.big { span.to_be_bytes() } else { span.to_le_bytes() };
        bytes[fde_pc..fde_pc + 4].copy_from_slice(&pointer);
        bytes[fde_pc + 4..fde_pc + 8].copy_from_slice(&span);
    }
    if let Some(bias) = plan.bias {
        bytes[usize::from(bias.index)] =
            0x30 + (pc.wrapping_add(u64::from(plan.phase)).wrapping_neg() as u8 & plan.mask);
    }
    fdes.push((pc, section.addr + eh.base + plan.fde_offset()));
    Ok(())
}

/// Append generated x86-64 PLT rows to an existing SFrame table.
pub fn sframe(
    arch: Arch,
    metadata: &mut bald_layout_types::MetadataLayout,
    sections: &mut [OutputSection],
    info: Option<&DynInfo>,
) {
    let plt = info.and_then(|info| info.layout.plt.entries().filter(|plt| !plt.retpoline));
    if let (Some(sframe), Some(plt)) = (metadata.sframe.as_mut(), plt)
        && arch == bald_elf_types::Arch::X86_64
    {
        if let Some(lazy) = plt.lazy {
            (sframe.value).add_x86_64_ibt_lazy(lazy, sections[lazy].size);
        }
        let size = sections[plt.code].size;
        (sframe.value).add_x86_64_plt(plt.code, size, plt.header_size, plt.entry_size, plt.ibt);
        sections[sframe.section].size = sframe.value.size();
    }
}
