use anyhow::Result;
use bald_elf_abi::Rela;
use bald_got_types::GotEntry;
use bald_input_types::{InputSymbolId, ObjectFile, SymbolId};
use bald_output_apply_errors::reloc_err;
use bald_output_apply_types::{DynamicLayout, Job, RelocationLayout};
use bald_resolve_types::Resolution;

pub(super) struct ApplyInput<'a, 'link> {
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

/// Apply one 32-bit ARM relocation: find its GOT slot, TLS descriptor mode,
/// PLT or thunk route and branch-target state, then hand the arithmetic to
/// the ARM crate. Inlining keeps this out of the other instantiations.
#[inline(always)]
pub(super) fn apply_arm<const BE: bool>(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<()> {
    use bald_elf_arm::{
        R_ARM_CALL, R_ARM_GOT_BREL, R_ARM_GOT_PREL, R_ARM_JUMP24, R_ARM_PLT32, R_ARM_THM_CALL,
        R_ARM_THM_JUMP24, R_ARM_THM_TLS_CALL, R_ARM_TLS_CALL, R_ARM_TLS_GD32, R_ARM_TLS_GOTDESC,
        R_ARM_TLS_IE32, R_ARM_TLS_LDM32, branch,
    };
    use bald_elf_types::{STT_FUNC, STT_GNU_IFUNC};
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
        R_ARM_GOT_PREL | R_ARM_GOT_BREL => Some(slot_of(GotEntry::Addr)?),
        R_ARM_TLS_GD32 => Some(slot_of(GotEntry::TlsIndex)?),
        R_ARM_TLS_IE32 => Some(slot_of(GotEntry::TpOff)?),
        R_ARM_TLS_LDM32 => Some(layout.got_addr + layout.got.offset_of(GotEntry::TlsLdIndex)?),
        _ => None,
    };
    let global = (sym_idx >= obj.first_global)
        .then(|| resolution.file_globals[job.section.file().index()][sym_idx - obj.first_global]);
    // The scan's choice: kept in a shared library, initial-exec for a
    // thread-local the loader places, local-exec otherwise.
    let tls_desc = match rtype {
        R_ARM_TLS_GOTDESC | R_ARM_TLS_CALL | R_ARM_THM_TLS_CALL if layout.shared => {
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
    // A call to a preemptible export of this library goes through its PLT
    // entry; the addend keeps the assembler's pipeline bias. So does an
    // unwind table's reference to its personality routine.
    let mut s = symbol;
    if (branch || rtype == bald_elf_arm::R_ARM_PREL31)
        && let Some(dynamic) = shared_dyn
        && let Some(global) = global
        && let Some(address) = dynamic.preemptible_plt(layout.outsecs, global)
    {
        s = address as i64;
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
        let size = if matches!(
            rtype,
            bald_elf_arm::R_ARM_THM_JUMP8 | bald_elf_arm::R_ARM_THM_JUMP11
        ) {
            2
        } else {
            4
        };
        s = place + size + i64::from(bald_elf_arm::branch::is_thumb_reloc(rtype));
    }
    let undef_weak =
        s == 0 && global.is_some_and(|global| resolution.globals[global.index()].is_unbound_weak());
    if layout.lld && undef_weak {
        s = bald_output_apply_arm::undefined_relative_weak(rtype, place).unwrap_or(s);
    }
    // A place has no Thumb bit: a local, or a global defined in an object,
    // that is no function or IFUNC (lld: "interworking not performed").
    let place_symbol = if let Some(symbol) = global.and_then(|id| resolution.script_symbol(id)) {
        !matches!(symbol.sym_type, STT_FUNC | STT_GNU_IFUNC)
    } else {
        match global.map(|global| &resolution.globals[global.index()].def) {
            None => !matches!(obj.symbols[sym_idx].sym_type(), STT_FUNC | STT_GNU_IFUNC),
            Some(bald_resolve_types::Definition::Section(id)) => !matches!(
                layout.files[id.file.index()].symbols[id.sym.index()].sym_type(),
                STT_FUNC | STT_GNU_IFUNC
            ),
            Some(
                bald_resolve_types::Definition::Absolute { sym_type, .. }
                | bald_resolve_types::Definition::Dynamic { sym_type, .. },
            ) => !matches!(*sym_type, STT_FUNC | STT_GNU_IFUNC),
            Some(bald_resolve_types::Definition::LinkerDefined) => true,
            Some(_) => false,
        }
    };
    // An import's plain PLT entry (calls only) is no address the word
    // could hold: the loader fills it, as the dynamic writer decided.
    let symbolic = rtype == bald_elf_types::R_ARM_ABS32
        && layout.symbolic_word(
            obj,
            resolution,
            job,
            global,
            layout.word_symbol(global, symbol),
        );
    let place_state =
        (layout.lld && place_symbol).then(|| branch::place_state::<BE>(dst, off, rtype));
    let thumb_target = !plt_entry && branch::target_is_thumb(s as u64, place_state);
    bald_output_apply_arm::apply::<BE>(
        dst,
        bald_output_apply_arm::ApplyInput {
            offset: off,
            rtype,
            static_base: layout.arm_static_base(rtype, s),
            symbol: s,
            addend,
            place,
            thread_pointer: if layout.lld
                && undef_weak
                && layout.weak_tls(
                    obj,
                    resolution,
                    InputSymbolId::new(job.section.file(), SymbolId::from_usize_unchecked(sym_idx)),
                ) {
                0
            } else {
                thread_pointer
            },
            tls_block: layout.tls_vaddr as i64,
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
            cpu_arch: layout.arm_cpu_arch,
            no_blx: branch::BranchContext::no_blx(layout.arm_cpu_arch, layout.arm.fix_arm1176),
            lld: layout.lld,
        },
        &err_ctx,
    )
}
