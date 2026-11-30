use anyhow::Result;
use bald_elf_abi::Rela;
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::{InputSymbolId, ObjectFile, SymbolId};
use bald_output_apply_errors::reloc_err;
use bald_output_apply_types::{DynamicLayout, Job, RelocationLayout};
use bald_resolve_types::{Definition, Resolution};

pub struct ApplyInput<'a, 'link> {
    pub job: &'a Job,
    pub obj: &'a ObjectFile<'link>,
    pub resolution: &'a Resolution<'link>,
    pub layout: &'a RelocationLayout<'a, 'link>,
    pub rela: &'a Rela,
    pub shared_dyn: Option<&'a DynamicLayout<'a>>,
    pub off: usize,
    pub rtype: u32,
    pub sym_idx: usize,
    pub symbol: i64,
    pub addend: i64,
    pub place: i64,
    pub thread_pointer: i64,
}

#[inline(always)]
pub fn apply_arm<const BE: bool>(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<()> {
    use bald_elf_arm::{
        R_ARM_CALL, R_ARM_GOT_BREL, R_ARM_GOT_PREL, R_ARM_JUMP24, R_ARM_PLT32, R_ARM_THM_CALL, R_ARM_THM_JUMP24,
        R_ARM_THM_TLS_CALL, R_ARM_TLS_CALL, R_ARM_TLS_GD32, R_ARM_TLS_GOTDESC, R_ARM_TLS_IE32, R_ARM_TLS_LDM32, branch,
    };
    use bald_output_apply_arm::TlsDesc;
    let ApplyInput {
        job,
        obj,
        resolution,
        layout,
        rela,
        shared_dyn,
        off,
        rtype,
        sym_idx,
        symbol,
        addend,
        place,
        thread_pointer,
    } = input;
    let err_ctx = |what: &str| reloc_err(obj, rtype, sym_idx, what);
    let at = || (job.output.start() + off) as u64; // a site's file offset
    let rtype = layout.arm.effective(rtype);
    let target_id = InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym()));
    let slot_of = |entry| layout.got_slot(obj, resolution, target_id, entry);
    let got_slot = match rtype {
        R_ARM_GOT_PREL | R_ARM_GOT_BREL => Some(
            layout
                .got_addr
                .wrapping_add(bald_output_apply_routing::got_addr_offset(obj, resolution, layout, target_id)?),
        ),
        R_ARM_TLS_GD32 => Some(slot_of(GotEntry::TlsIndex)?),
        R_ARM_TLS_IE32 => Some(slot_of(GotEntry::TpOff)?),
        R_ARM_TLS_LDM32 => Some(layout.got_addr + layout.got.offset_of(GotEntry::TlsLdIndex)?),
        _ => None,
    };
    let global = (sym_idx >= obj.first_global)
        .then(|| resolution.file_globals[job.section.file().index()][sym_idx - obj.first_global]);
    let tls_desc = match rtype {
        R_ARM_TLS_GOTDESC | R_ARM_TLS_CALL | R_ARM_THM_TLS_CALL
            if layout.shared
                || (!layout.lld
                    && global.is_some_and(|id| {
                        !matches!(resolution.globals[id.index()].def, Definition::Dynamic { source, .. } if source.dso().is_some())
                            && resolution.globals[id.index()].is_undefined_weak()
                            && layout.got.get(&GotEntry::TlsDesc(GotTarget::Global(id))).is_some()
                    })) =>
        {
            TlsDesc::Keep(slot_of(GotEntry::TlsDesc)?)
        }
        R_ARM_TLS_GOTDESC | R_ARM_TLS_CALL | R_ARM_THM_TLS_CALL
            if layout.tls_loader_bound(obj, resolution, target_id) =>
        {
            TlsDesc::Initial(slot_of(GotEntry::TpOff)?)
        }
        _ => TlsDesc::Local,
    };
    let branch = matches!(
        rtype,
        R_ARM_CALL
            | R_ARM_JUMP24
            | R_ARM_PLT32
            | R_ARM_THM_CALL
            | bald_elf_arm::R_ARM_PC24
            | bald_elf_arm::R_ARM_THM_JUMP8
            | bald_elf_arm::R_ARM_THM_JUMP11
            | bald_elf_arm::R_ARM_THM_JUMP19
            | R_ARM_THM_JUMP24
    );
    let mut s = symbol;
    let mut via_plt = false; // A call sent to a PLT entry lands in its state: its low bit's.
    if (branch || rtype == bald_elf_arm::R_ARM_PREL31)
        && let Some(dynamic) = shared_dyn
        && let Some(global) = global
        && let Some(address) = dynamic.preemptible_plt(layout.outsecs, global)
    {
        s = address as i64;
        via_plt = true;
    } else if rtype == bald_elf_arm::R_ARM_REL32
        && s == 0
        && !layout.lld
        && !layout.pie
        && !layout.shared
        && let Some(global) = global
        && let Some(dynamic) = &layout.dynamic
        && let Some(address) = dynamic.plt_addr(layout.outsecs, global)
    {
        // GNU REL32 reaches the ordinary PLT entry without publishing a
        // canonical function address in the executable's dynamic table.
        s = address as i64 | i64::from(layout.arm_thumb_only);
        via_plt = true;
    }
    let plt_entry = branch
        && s & 1 == 0
        && layout
            .dynamic
            .as_ref()
            .and_then(|dynamic| dynamic.plt_sec)
            .map(|plt| &layout.outsecs[plt])
            .is_some_and(|plt| (plt.addr..plt.addr + plt.size).contains(&(s as u64)));
    // LLD preserves an ignored strong branch as a branch to the following
    // instruction; GNU retains its zero target. Neither is a weak-call NOP.
    if branch
        && s == 0
        && layout.lld
        && global.is_some_and(|g| {
            let g = &resolution.globals[g.index()];
            g.is_undefined_weak() && !g.is_unbound_weak()
        })
    {
        let size = if matches!(rtype, bald_elf_arm::R_ARM_THM_JUMP8 | bald_elf_arm::R_ARM_THM_JUMP11) { 2 } else { 4 };
        s = place + size + i64::from(bald_elf_arm::branch::is_thumb_reloc(rtype));
    }
    if layout.pie
        && rtype == bald_elf_types::R_ARM_ABS32
        && addend == 0
        && let Some(target) =
            bald_reloc::irelative_site(obj, resolution, (layout.global_flags, Some(layout.iplt)), target_id)
        && let Some(slot) = layout.iplt.slots.get(&target)
    {
        s = *layout.iplt_resolvers.get(slot.index()).ok_or_else(|| err_ctx("IFUNC word has no resolver"))? as i64;
    }
    let undef_weak = s == 0 && global.is_some_and(|global| resolution.globals[global.index()].is_unbound_weak());
    if layout.lld && undef_weak {
        s = bald_output_apply_arm::undefined_relative_weak(rtype, place).unwrap_or(s);
    }
    // An import's plain PLT entry (calls only) is no address the word
    // could hold: the loader fills it, as the dynamic writer decided.
    let symbolic = rtype == bald_elf_types::R_ARM_ABS32
        && layout.symbolic_word(obj, resolution, job, global, layout.word_symbol(global, symbol));
    let place_state = bald_arm_symbol_state::place_policy(
        layout.files,
        Some(resolution),
        layout.lld,
        job.section.file().index(),
        sym_idx,
    )
    .filter(|_| !via_plt)
    .map(|caller| caller && branch::place_state::<BE>(dst, off, rtype));
    let place_state = if layout.lld
        && rtype == bald_elf_arm::R_ARM_THM_CALL
        && branch::BranchContext::no_blx(layout.arm_cpu_arch, layout.arm.fix_arm1176)
    {
        None
    } else {
        place_state
    };
    let thumb_target = !plt_entry && branch::target_is_thumb(s as u64, place_state) || layout.arm_thumb_only;
    let zero_tls = layout.lld && undef_weak && layout.weak_tls(obj, resolution, target_id);
    bald_output_apply_arm::apply::<BE>(
        dst,
        bald_output_apply_arm::ApplyInput {
            offset: off,
            rtype,
            static_base: 0,
            symbol: s,
            addend,
            place,
            thread_pointer: if zero_tls { 0 } else { thread_pointer },
            tls_block: if zero_tls { 0 } else { layout.tls_vaddr as i64 },
            got: layout.got_base as i64,
            got_slot,
            tls_desc,
            undef_weak,
            thumb_target,
            plt_entry,
            // Only branches and TLS calls need a route lookup.
            thunk: (branch || matches!(rtype, R_ARM_TLS_CALL | R_ARM_THM_TLS_CALL))
                .then(|| layout.veneer_route.get_at(place as u64, at))
                .flatten(),
            symbolic,
            fix_v4bx: layout.arm.fix_v4bx == bald_args_elf::FixV4bx::Rewrite,
            v4bx_interworking: layout.arm.fix_v4bx == bald_args_elf::FixV4bx::Interworking,
            cpu_arch: layout.arm_cpu_arch,
            no_blx: branch::BranchContext::no_blx(layout.arm_cpu_arch, layout.arm.fix_arm1176),
            lld: layout.lld,
        },
        &err_ctx,
    )
}

#[inline(never)]
pub fn apply_arm_static_base<const BE: bool>(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<()> {
    let ApplyInput { job, obj, resolution, layout, rtype, sym_idx, symbol, addend, off, .. } = input;
    let base = layout.arm_static_base(rtype, symbol);
    let thumb = symbol & 1 != 0
        && bald_arm_symbol_state::place_policy(
            layout.files,
            Some(resolution),
            layout.lld,
            job.section.file().index(),
            sym_idx,
        )
        .is_none();
    bald_output_apply_arm::apply::<BE>(
        dst,
        bald_output_apply_arm::ApplyInput::for_static_base(off, rtype, base, symbol, addend, thumb),
        &|what| reloc_err(obj, rtype, sym_idx, what),
    )
}
