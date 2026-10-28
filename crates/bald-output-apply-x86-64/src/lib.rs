//! x86-64 relocation encodings and TLS/GOT relaxations.
mod basic;
mod got;
mod tls;
use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_types::{
    R_X86_64_8, R_X86_64_16, R_X86_64_32, R_X86_64_32S, R_X86_64_64,
    R_X86_64_CODE_4_GOTPC32_TLSDESC, R_X86_64_CODE_4_GOTPCRELX, R_X86_64_CODE_4_GOTTPOFF,
    R_X86_64_CODE_5_GOTPC32_TLSDESC, R_X86_64_CODE_5_GOTPCRELX, R_X86_64_CODE_5_GOTTPOFF,
    R_X86_64_CODE_6_GOTPC32_TLSDESC, R_X86_64_CODE_6_GOTPCRELX, R_X86_64_CODE_6_GOTTPOFF,
    R_X86_64_DTPOFF32, R_X86_64_DTPOFF64, R_X86_64_GOT32, R_X86_64_GOT64, R_X86_64_GOTOFF64,
    R_X86_64_GOTPC32, R_X86_64_GOTPC32_TLSDESC, R_X86_64_GOTPC64, R_X86_64_GOTPCREL,
    R_X86_64_GOTPCREL64, R_X86_64_GOTPCRELX, R_X86_64_GOTPLT64, R_X86_64_GOTTPOFF, R_X86_64_PC8,
    R_X86_64_PC16, R_X86_64_PC32, R_X86_64_PC64, R_X86_64_PLT32, R_X86_64_PLTOFF64,
    R_X86_64_REX_GOTPCRELX, R_X86_64_SIZE32, R_X86_64_SIZE64, R_X86_64_TLSDESC_CALL,
    R_X86_64_TLSGD, R_X86_64_TLSLD, R_X86_64_TPOFF32, R_X86_64_TPOFF64,
};
use bald_input_types::{GlobalId, ObjectFile};
use bald_layout_merge_types::OutputSection;
use bald_output_apply_routing::got_addr_offset;
use bald_output_apply_types::{DynamicLayout, Job, RelocationLayout};
use bald_output_apply_util::field_fits;
use bald_output_apply_x86_64_errors::{reloc_err, unsupported_relocation};
use bald_resolve_types::Resolution;
#[inline(always)]
fn preemptible_plt_target(
    symbol: i64,
    sym_idx: usize,
    first_global: usize,
    file_globals: &[GlobalId],
    dynamic: Option<&DynamicLayout<'_>>,
    outsecs: &[OutputSection],
) -> i64 {
    let Some(dynamic) = dynamic else {
        return symbol;
    };
    let Some(global) = sym_idx
        .checked_sub(first_global)
        .and_then(|index| file_globals.get(index))
        .copied()
    else {
        return symbol;
    };
    dynamic
        .preemptible
        .contains(&global)
        .then(|| dynamic.plt_addr(outsecs, global))
        .flatten()
        .map_or(symbol, |address| address as i64)
}
#[derive(Clone, Copy)]
pub struct ApplyInput<'a, 'link> {
    pub job: &'a Job,
    pub obj: &'a ObjectFile<'link>,
    pub resolution: &'a Resolution<'link>,
    pub layout: &'a RelocationLayout<'a, 'link>,
    pub src: &'link [u8],
    pub rela: &'a Rela,
    pub shared_dyn: Option<&'a DynamicLayout<'a>>,
    pub branch_routes: Option<bald_veneer_routes::ShardedLookup<'a>>,
    pub off: usize,
    pub rtype: u32,
    pub sym_idx: usize,
    pub symbol: i64,
    pub addend: i64,
    pub place: i64,
    pub thread_pointer: i64,
    pub dynamic_thread_pointer: i64,
}
impl ApplyInput<'_, '_> {
    #[inline(always)]
    fn range_error<const INSPECT: bool>(&self, what: &str) -> Result<()> {
        bald_output_apply_x86_64_errors::range_error::<INSPECT>(
            self.layout,
            self.obj,
            self.rtype,
            self.sym_idx,
            what,
        )
    }
}
#[inline(always)]
pub fn apply<const INSPECT: bool>(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<bool> {
    if !field_fits(dst, input.off, input.rtype) {
        return Err(reloc_err(
            input.obj,
            input.rtype,
            input.sym_idx,
            "has out-of-bounds offset",
        ));
    }
    use basic::Kind as Basic;
    use got::Kind as Got;
    use tls::Kind as Tls;
    let consumed_tls_call = match input.rtype {
        R_X86_64_64 => basic::apply::<INSPECT>(dst, input, Basic::Absolute64)?,
        R_X86_64_PC64 => basic::apply::<INSPECT>(dst, input, Basic::PcRelative64)?,
        R_X86_64_32 => basic::apply::<INSPECT>(dst, input, Basic::Absolute32)?,
        R_X86_64_32S => basic::apply::<INSPECT>(dst, input, Basic::Signed32)?,
        R_X86_64_PC32 | R_X86_64_PLT32 => basic::apply::<INSPECT>(dst, input, Basic::PcRelative32)?,
        R_X86_64_16 => basic::apply::<INSPECT>(dst, input, Basic::Absolute16)?,
        R_X86_64_PC16 => basic::apply::<INSPECT>(dst, input, Basic::PcRelative16)?,
        R_X86_64_8 => basic::apply::<INSPECT>(dst, input, Basic::Absolute8)?,
        R_X86_64_PC8 => basic::apply::<INSPECT>(dst, input, Basic::PcRelative8)?,
        R_X86_64_GOTPC32 => got::apply::<INSPECT>(dst, input, Got::GotPc32)?,
        R_X86_64_GOTPC64 => got::apply::<INSPECT>(dst, input, Got::GotPc64)?,
        R_X86_64_GOTOFF64 => got::apply::<INSPECT>(dst, input, Got::GotOffset64)?,
        R_X86_64_GOT32 => got::apply::<INSPECT>(dst, input, Got::Got32)?,
        R_X86_64_GOT64 | R_X86_64_GOTPLT64 => got::apply::<INSPECT>(dst, input, Got::Got64)?,
        R_X86_64_GOTPCREL64 => got::apply::<INSPECT>(dst, input, Got::GotPcRelative64)?,
        R_X86_64_SIZE32 => basic::apply::<INSPECT>(dst, input, Basic::Size32)?,
        R_X86_64_SIZE64 => basic::apply::<INSPECT>(dst, input, Basic::Size64)?,
        R_X86_64_PLTOFF64 => got::apply::<INSPECT>(dst, input, Got::PltOffset64)?,
        R_X86_64_GOTPCREL
        | R_X86_64_GOTPCRELX
        | R_X86_64_REX_GOTPCRELX
        | R_X86_64_CODE_4_GOTPCRELX
        | R_X86_64_CODE_5_GOTPCRELX
        | R_X86_64_CODE_6_GOTPCRELX => got::apply::<INSPECT>(dst, input, Got::GotPcRelative)?,
        R_X86_64_TPOFF32 => tls::apply::<INSPECT>(dst, input, Tls::TpOffset32)?,
        R_X86_64_TPOFF64 => tls::apply::<INSPECT>(dst, input, Tls::TpOffset64)?,
        R_X86_64_DTPOFF32 => tls::apply::<INSPECT>(dst, input, Tls::DtpOffset32)?,
        R_X86_64_DTPOFF64 => tls::apply::<INSPECT>(dst, input, Tls::DtpOffset64)?,
        R_X86_64_GOTTPOFF
        | R_X86_64_CODE_4_GOTTPOFF
        | R_X86_64_CODE_5_GOTTPOFF
        | R_X86_64_CODE_6_GOTTPOFF => tls::apply::<INSPECT>(dst, input, Tls::GotTpOffset)?,
        R_X86_64_TLSGD => tls::apply::<INSPECT>(dst, input, Tls::GeneralDynamic)?,
        R_X86_64_TLSLD => tls::apply::<INSPECT>(dst, input, Tls::LocalDynamic)?,
        R_X86_64_GOTPC32_TLSDESC
        | R_X86_64_CODE_4_GOTPC32_TLSDESC
        | R_X86_64_CODE_5_GOTPC32_TLSDESC
        | R_X86_64_CODE_6_GOTPC32_TLSDESC => tls::apply::<INSPECT>(dst, input, Tls::Descriptor)?,
        R_X86_64_TLSDESC_CALL => tls::apply::<INSPECT>(dst, input, Tls::DescriptorCall)?,
        other => {
            return Err(unsupported_relocation(input.obj.name, other));
        }
    };
    Ok(consumed_tls_call)
}
