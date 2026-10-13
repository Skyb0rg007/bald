//! Architecture-specific dispatch around the small encoding crates.

use anyhow::Result;

use bald_elf_abi::Rela;
use bald_elf_types::{
    R_AARCH64_ADR_GOT_PAGE, R_AARCH64_ADR_PREL_LO21, R_AARCH64_ADR_PREL_PG_HI21,
    R_AARCH64_ADR_PREL_PG_HI21_NC, R_AARCH64_CALL26, R_AARCH64_JUMP26, R_AARCH64_LD_PREL_LO19,
    R_AARCH64_LD64_GOT_LO12_NC, R_AARCH64_LD64_GOTPAGE_LO15, R_AARCH64_PREL16, R_AARCH64_PREL64,
    R_AARCH64_TLSDESC_ADD_LO12, R_AARCH64_TLSDESC_ADR_PAGE21, R_AARCH64_TLSDESC_CALL,
    R_AARCH64_TLSDESC_LD64_LO12, R_AARCH64_TLSGD_ADD_LO12_NC, R_AARCH64_TLSGD_ADR_PAGE21,
    R_AARCH64_TLSGD_ADR_PREL21, R_AARCH64_TLSGD_MOVW_G0_NC, R_AARCH64_TLSGD_MOVW_G1,
    R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC,
};
use bald_input_types::{InputSymbolId, ObjectFile, SymbolId};
use bald_layout_types::GotEntry;
use bald_output_apply_types::{DynamicLayout, Job, RelocationLayout};
use bald_reloc::got_target;
use bald_resolve_types::Resolution;

use crate::{aarch64, reloc_err};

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

/// Apply one AArch64 relocation. Inlining retains the compile-time removal of
/// this entire path from both x86 instantiations of the outer loop.
#[inline(always)]
pub(super) fn apply_aarch64<const BE: bool>(
    dst: &mut [u8],
    input: ApplyInput<'_, '_>,
) -> Result<()> {
    let ApplyInput {
        job,
        obj,
        resolution,
        layout,
        rela,
        shared_dyn: _,
        off,
        rtype,
        sym_idx,
        symbol,
        addend,
        place,
        thread_pointer,
    } = input;
    let err_ctx = |what: &str| reloc_err(obj, rtype, sym_idx, what);
    let target_id = InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym()));
    // GOT-relative forms reference a GOT slot's address, not the symbol's.
    // Address loads use an Addr slot, TLS initial-exec a TpOff slot, and a
    // kept TLSDESC descriptor a 16-byte TlsDesc slot.
    let got_slot = match rtype {
        // The scan keeps no slot for a target it relaxed every pair of.
        R_AARCH64_ADR_GOT_PAGE | R_AARCH64_LD64_GOT_LO12_NC | R_AARCH64_LD64_GOTPAGE_LO15 => {
            let target = got_target(obj, resolution, target_id)?;
            let offset = layout.got.offsets.get(&GotEntry::Addr(target));
            offset.map(|offset| layout.got_addr + offset)
        }
        R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 | R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC => {
            Some(layout.got_slot(obj, resolution, target_id, GotEntry::TpOff)?)
        }
        R_AARCH64_TLSDESC_ADR_PAGE21
        | R_AARCH64_TLSDESC_LD64_LO12
        | R_AARCH64_TLSDESC_ADD_LO12
        | R_AARCH64_TLSDESC_CALL => {
            layout.general_dynamic_slot(obj, resolution, target_id, GotEntry::TlsDesc)?
        }
        R_AARCH64_TLSGD_ADR_PREL21
        | R_AARCH64_TLSGD_ADR_PAGE21
        | R_AARCH64_TLSGD_ADD_LO12_NC
        | R_AARCH64_TLSGD_MOVW_G1
        | R_AARCH64_TLSGD_MOVW_G0_NC => {
            let values = (symbol, addend, thread_pointer);
            return aarch64_general_dynamic(dst, job, obj, resolution, layout, rela, values);
        }
        _ => None,
    };

    // The caller has resolved preemptible PLT targets. Calls beyond the
    // architectural branch range route through a layout-created veneer.
    let branch = matches!(rtype, R_AARCH64_CALL26 | R_AARCH64_JUMP26);
    let page = matches!(
        rtype,
        R_AARCH64_ADR_PREL_PG_HI21 | R_AARCH64_ADR_PREL_PG_HI21_NC
    );
    let relative = matches!(
        rtype,
        R_AARCH64_ADR_PREL_LO21 | R_AARCH64_LD_PREL_LO19 | R_AARCH64_PREL64..=R_AARCH64_PREL16
    );
    let (mut branch_symbol, mut branch_addend) = (symbol, addend);
    // An undefined weak symbol nothing bound — no PLT entry took it, so it
    // is still zero — as GNU ld and lld have it: a branch to it goes
    // nowhere, ADRP addresses its own page, in reach from anywhere, and
    // ADR, a literal load or a relative word reach the place plus addend.
    if (branch || page || relative)
        && symbol == 0
        && bald_output_apply_routing::undefined_weak(obj, resolution, job, sym_idx).is_some()
    {
        if branch {
            return aarch64::unresolved_weak_branch(dst, off, &err_ctx);
        }
        branch_symbol = if page { place & !0xfff } else { place };
    }
    let in_branch_range = |target: u64| {
        let distance = (target as i64).wrapping_sub(place);
        (-(1 << 27)..(1 << 27)).contains(&distance) && distance & 3 == 0
    };
    if branch
        && let Some(routes) = layout.branch_routes
        && let Some(target) = routes.get(branch_symbol.wrapping_add(branch_addend) as u64)
        && in_branch_range(target)
    {
        // A direct in-range destination supersedes a veneer for the old chain.
        branch_symbol = target as i64;
        branch_addend = 0;
    } else if branch && let Some(veneer) = layout.veneer_route.get(place as u64) {
        branch_symbol = veneer as i64;
        branch_addend = 0;
    }
    aarch64::apply::<BE>(
        dst,
        aarch64::ApplyInput {
            offset: off,
            rtype,
            symbol: branch_symbol,
            addend: branch_addend,
            place,
            thread_pointer,
            shared: layout.shared,
            got_slot,
            got_addr: layout.got_addr,
        },
        &err_ctx,
    )
}

/// Apply a traditional general-dynamic TLS relocation (`aarch64::tlsgd`):
/// kept in a shared library on a tls_index pair, relaxed in an executable
/// as a TLSDESC sequence is. Out of line, and given `ApplyInput`'s parts
/// rather than the struct, which the section loop would otherwise build in
/// memory for every relocation.
#[inline(never)]
fn aarch64_general_dynamic(
    dst: &mut [u8],
    job: &Job,
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
    rela: &Rela,
    (symbol, addend, thread_pointer): (i64, i64, i64),
) -> Result<()> {
    let target_id = InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym()));
    let got_slot = layout.general_dynamic_slot(obj, resolution, target_id, GotEntry::TlsIndex)?;
    let input = aarch64::ApplyInput {
        offset: rela.r_offset as usize,
        rtype: rela.rtype(),
        symbol,
        addend,
        place: (job.addr + rela.r_offset) as i64,
        thread_pointer,
        shared: layout.shared,
        got_slot,
        got_addr: layout.got_addr,
    };
    let sym_idx = SymbolId::from_u32(rela.sym()).index();
    let err = |what: &str| reloc_err(obj, input.rtype, sym_idx, what);
    aarch64::tlsgd::apply(dst, input, &err)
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
    // TARGET1 and TARGET2 apply as the type they read as.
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
            if layout.dynamic.as_ref().is_some_and(|dynamic| {
                bald_reloc::interposable_gidx(obj, resolution, dynamic.preemptible, target_id)
                    .is_some()
            }) =>
        {
            TlsDesc::Initial(slot_of(GotEntry::TpOff)?)
        }
        _ => TlsDesc::Local,
    };
    let branch = matches!(
        rtype,
        R_ARM_CALL | R_ARM_JUMP24 | R_ARM_PLT32 | R_ARM_THM_CALL | R_ARM_THM_JUMP24
    );
    // A call to a preemptible export of this library goes through its PLT
    // entry; the addend keeps the assembler's pipeline bias. So does an
    // unwind table's reference to its personality routine.
    // A conditional Thumb B.W reaches a PLT entry too, through its Thumb
    // stub, but has no thunk.
    let plt_branch = branch || rtype == bald_elf_arm::R_ARM_THM_JUMP19;
    let mut s = symbol;
    if (plt_branch || rtype == bald_elf_arm::R_ARM_PREL31)
        && let Some(dynamic) = shared_dyn
        && let Some(global) = global
        && let Some(address) = dynamic.preemptible_plt(layout.outsecs, global)
    {
        s = address as i64;
    }
    let plt_entry = plt_branch
        && layout
            .dynamic
            .as_ref()
            .and_then(|dynamic| dynamic.plt_sec)
            .map(|plt| &layout.outsecs[plt.index()])
            .is_some_and(|plt| (plt.addr..plt.addr + plt.size).contains(&(s as u64)));
    let undef_weak = s == 0
        && global.is_some_and(|global| {
            matches!(
                resolution.globals[global.index()].def,
                bald_resolve_types::Definition::WeakUndef
            )
        });
    let place_symbol =
        sym_idx < obj.first_global && obj.symbols[sym_idx].sym_type() != bald_elf_types::STT_FUNC;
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
    let thumb_target = !plt_entry
        && branch::target_is_thumb(branch::is_thumb_reloc(rtype), s as u64, place_symbol);
    bald_output_apply_arm::apply::<BE>(
        dst,
        bald_output_apply_arm::ApplyInput {
            offset: off,
            rtype,
            symbol: s,
            addend,
            place,
            thread_pointer,
            tls_block: layout.tls_vaddr as i64,
            got: layout.got_base as i64,
            got_slot,
            tls_desc,
            undef_weak,
            thumb_target,
            plt_entry,
            // Only a branch or TLS call has a route; a lookup per data word
            // would cost a hash probe each.
            thunk: (branch || matches!(rtype, R_ARM_TLS_CALL | R_ARM_THM_TLS_CALL))
                .then(|| layout.veneer_route.get(place as u64))
                .flatten(),
            symbolic,
            fix_v4bx: layout.arm.fix_v4bx == bald_args_elf::FixV4bx::Rewrite,
        },
        &err_ctx,
    )
}
