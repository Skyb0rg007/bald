//! Unwind state for ELFv2 call stubs that acquire their PC through LR.
use anyhow::Result;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::EhFrames;
use bald_layout_types::{DynInfo, Layout};
use bald_plt_unwind_types::{Hints, Plan};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stub {
    pub section: OutputSectionId,
    pub offset: u64,
    pub size: u64,
    /// Offset at which LR is saved in r0; zero means saved on entry.
    pub saved: Option<u8>,
    /// Offset at which mtlr restores LR, if it is restored inside this range.
    pub restored: Option<u8>,
}

pub(crate) fn local_stubs(layout: &Layout<'_>) -> Vec<Stub> {
    if !matches!(layout.target.arch, bald_elf_types::Arch::Ppc64 | bald_elf_types::Arch::Ppc64Be) {
        return Vec::new();
    }
    let mut stubs = Vec::with_capacity(layout.relocations.veneers.len());
    for veneer in &layout.relocations.veneers {
        let section = if veneer.section != u32::MAX {
            Some(OutputSectionId::from_u32(veneer.section))
        } else {
            layout.sections.order.iter().copied().find(|&id| {
                let s = &layout.sections.outsecs[id];
                s.addr <= veneer.address && veneer.address < s.addr + s.size
            })
        };
        let Some(section) = section else { continue };
        let (target, kind) = bald_elf_ppc64::thunk_parts(veneer.target);
        let policy = bald_elf_ppc64::ThunkPolicy {
            toc: layout.synthetic.ppc64_toc,
            power10: layout.target.ppc64_power10_stubs,
            save_restore: layout.synthetic.ppc64_save_restore,
        };
        // The original helpers have no FDE; do not describe their copies as
        // generic PC-acquiring stubs with an unrelated LR convention.
        if bald_output_plt_ppc64::copied_helper_len(target, kind, policy).is_some() {
            continue;
        }
        let legacy = kind == 1 && !layout.target.ppc64_power10_stubs;
        let (_, size) = bald_output_plt_ppc64::thunk_code_with_policy_in::<bald_elf_ppc64::V2>(
            veneer.address,
            target,
            kind,
            policy,
        );
        stubs.push(Stub {
            section,
            offset: veneer.address - layout.sections.outsecs[section].addr,
            size: size as u64,
            saved: legacy.then_some(4),
            restored: legacy.then_some(16),
        });
    }
    stubs.sort_unstable_by_key(|s| (s.section.index(), s.offset));
    stubs
}

/// Reserve exact FDE bytes from the planner's stable target inventory.
pub fn reserve(
    eh: &mut EhFrames,
    inventory: &[(OutputSectionId, u64)],
    power10: bool,
    big: bool,
    hints: Hints,
) -> Result<()> {
    for &(section, target) in inventory {
        let (_, kind) = bald_elf_ppc64::thunk_parts(target);
        let legacy = kind == 1 && !power10;
        append(
            eh,
            Stub { section, offset: 0, size: 0, saved: legacy.then_some(4), restored: legacy.then_some(16) },
            big,
            hints,
        )?;
    }
    Ok(())
}

/// Replace the planned inventory with final routes inside its fixed reservation.
/// A route can discard a conservative target, leaving zero bytes after the
/// final frame terminator just as unused island slots remain code padding.
pub fn bind(layout: &mut Layout<'_>, reserved: usize, exact_count: Option<usize>) -> Result<()> {
    let stubs = local_stubs(layout);
    anyhow::ensure!(stubs.len() <= reserved, "PPC64 thunk inventory grew after reservation");
    let eh = &mut layout.synthetic.eh;
    if eh.input != bald_eh_frame_policy::Input::Gnu {
        return Ok(());
    }
    let unused = reserved - stubs.len();
    for _ in 0..unused {
        let plan = eh.generated.take().ok_or_else(|| bald_error::internal("missing PPC64 thunk unwind reservation"))?;
        eh.generated = plan.next;
    }
    eh.fde_count = exact_count.unwrap_or_else(|| eh.fde_count.saturating_sub(unused));
    let mut current = eh.generated.as_deref_mut();
    for stub in stubs {
        let plan = current.ok_or_else(|| bald_error::internal("missing PPC64 thunk unwind record"))?;
        plan.section = stub.section;
        plan.code_offset = stub.offset;
        plan.span = stub.size;
        let at = plan.pc_offset() + 2 * if plan.wide { 8 } else { 4 } + 1;
        plan.bytes[at..usize::from(plan.len)].fill(0);
        program(plan, stub);
        current = plan.next.as_deref_mut();
    }
    Ok(())
}

pub(super) fn plt(eh: &mut EhFrames, info: &DynInfo, power10: bool, big: bool, hints: Hints) -> Result<()> {
    let Some(plt) = info.layout.plt.entries() else { return Ok(()) };
    let count = info.metadata.plt_syms.len() as u64;
    if count == 0 {
        return Ok(());
    }
    let mut stub = Stub { section: plt.code, offset: plt.header_size, size: count * 16, saved: None, restored: None };
    append(eh, stub, big, hints)?;
    for (i, global) in info.metadata.plt_syms.iter().enumerate() {
        let legacy = !power10 || info.metadata.canonical_plts.contains(global);
        stub.offset = plt.header_size + count * 16 + i as u64 * 16;
        stub.size = 16;
        stub.saved = legacy.then_some(4);
        stub.restored = None;
        append(eh, stub, big, hints)?;
    }
    if !power10 || info.metadata.canonical_plts.iter().next().is_some() {
        stub.offset = plt.header_size + count * 32;
        stub.size = 32;
        stub.saved = Some(0);
        stub.restored = Some(8);
        append(eh, stub, big, hints)?;
    }
    Ok(())
}

pub fn append(eh: &mut EhFrames, stub: Stub, big: bool, hints: Hints) -> Result<()> {
    if eh.input != bald_eh_frame_policy::Input::Gnu {
        return Ok(());
    }
    let mut plan = Box::new(Plan {
        next: None,
        offset: eh.size.saturating_sub(4),
        section: stub.section,
        span: stub.size,
        code_offset: stub.offset,
        bytes: [0; 128],
        len: 0,
        wide: hints.wide,
        x64: true,
        big,
        cie: 0,
        fde: 24,
        phase: 0,
        mask: 0,
        bias: None,
    });
    let shared = eh.generated.as_deref().filter(|p| p.wide == hints.wide && p.big == big);
    plan.cie = shared.map_or(plan.offset, |p| p.cie);
    plan.fde = if shared.is_some() { 0 } else { 24 };
    plan.bytes[..20].copy_from_slice(&[
        16,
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
        4,
        0x78,
        65,
        1,
        if hints.wide { 0x1c } else { 0x1b },
        0x0c,
        1,
        0,
    ]);
    let put = |dst: &mut [u8], v: u32| dst.copy_from_slice(&if big { v.to_be_bytes() } else { v.to_le_bytes() });
    if plan.fde == 0 {
        plan.bytes.fill(0);
    } else {
        put(&mut plan.bytes[..4], 20);
    }
    let fde = usize::from(plan.fde);
    let distance = u32::try_from(plan.offset + fde as u64 + 4 - plan.cie)
        .map_err(|_| bald_error::internal("PPC64 stub CIE distance overflows"))?;
    put(&mut plan.bytes[fde + 4..fde + 8], distance);
    let at = program(&mut plan, stub);
    let len = at.next_multiple_of(8);
    put(&mut plan.bytes[fde..fde + 4], (len - fde - 4) as u32);
    plan.len = len as u8;
    eh.size = plan
        .offset
        .checked_add(len as u64 + 4)
        .ok_or_else(|| bald_error::internal("PPC64 stub unwind size overflows"))?;
    eh.fde_count = eh.fde_count.checked_add(1).ok_or_else(|| bald_error::internal("PPC64 stub FDE count overflows"))?;
    plan.next = eh.generated.take();
    eh.generated = Some(plan);
    Ok(())
}

fn program(plan: &mut Plan, stub: Stub) -> usize {
    let mut at = plan.pc_offset() + 2 * if plan.wide { 8 } else { 4 } + 1;
    if let Some(saved) = stub.saved {
        if saved != 0 {
            plan.bytes[at] = 0x40 + saved / 4;
            at += 1;
        }
        plan.bytes[at..at + 3].copy_from_slice(&[0x09, 65, 0]);
        at += 3;
        if let Some(restored) = stub.restored {
            plan.bytes[at..at + 3].copy_from_slice(&[0x40 + (restored - saved) / 4, 0x06, 65]);
            at += 3;
        }
    }
    at
}
