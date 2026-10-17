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
use bald_elf_x86_64::rtype_name;
use bald_input_types::{GlobalId, InputSymbolId, ObjectFile};
use bald_layout_merge_types::OutputSection;
use bald_layout_types::GotEntry;
use bald_output_apply_types::{DynamicLayout, Job, RelocationLayout};
use bald_output_apply_util::reloc_width;
use bald_reloc::got_target;
use bald_resolve_types::Resolution;

#[cold]
#[inline(never)]
fn reloc_err(obj: &ObjectFile, rtype: u32, sym_idx: usize, what: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{}: relocation {} against `{}` {}",
        obj.name,
        rtype_name(rtype),
        obj.sym_display_name(sym_idx),
        what
    )
}

#[cold]
#[inline(never)]
fn internal_reloc_err(obj: &ObjectFile, rtype: u32, sym_idx: usize, what: &str) -> anyhow::Error {
    bald_error::categorize(
        bald_error::ErrorKind::InternalInvariant,
        reloc_err(obj, rtype, sym_idx, what),
    )
    .into_anyhow()
}

#[cold]
#[inline(never)]
fn unsupported_relocation(name: &str, rtype: u32) -> anyhow::Error {
    bald_error::unsupported(format!(
        "{name}: unsupported relocation {}",
        rtype_name(rtype)
    ))
}

#[inline]
fn got_addr_offset(
    obj: &ObjectFile,
    resolution: &Resolution,
    layout: &RelocationLayout<'_, '_>,
    target: InputSymbolId,
) -> Result<u64> {
    let sym_idx = target.sym.index();
    if sym_idx >= obj.first_global {
        let global = resolution.file_globals[target.file.index()][sym_idx - obj.first_global];
        if let Some(offset) = layout.got_addr_off_global[global.index()] {
            return Ok(offset.get() as u64);
        }
    }
    let got_target = got_target(obj, resolution, target)?;
    layout.got.offset_of(GotEntry::Addr(got_target))
}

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
    pub off: usize,
    pub rtype: u32,
    pub sym_idx: usize,
    pub symbol: i64,
    pub addend: i64,
    pub place: i64,
    pub thread_pointer: i64,
    pub dynamic_thread_pointer: i64,
}

/// Apply one x86-64 relocation. The boolean reports whether a paired
/// `__tls_get_addr` relocation was consumed by an executable TLS rewrite.
/// Family helpers are forced inline so this remains one relocation dispatch
/// inside the const-generic section loop.
#[inline(always)]
pub fn apply(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<bool> {
    // Every x86-64 arm writes at most 8 bytes. Only tail relocations need the
    // precise width lookup, keeping that table load off the hot path.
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
        R_X86_64_64 => apply_basic(dst, input, Basic::Absolute64)?,
        R_X86_64_PC64 => apply_basic(dst, input, Basic::PcRelative64)?,
        R_X86_64_32 => apply_basic(dst, input, Basic::Absolute32)?,
        R_X86_64_32S => apply_basic(dst, input, Basic::Signed32)?,
        R_X86_64_PC32 | R_X86_64_PLT32 => apply_basic(dst, input, Basic::PcRelative32)?,
        R_X86_64_16 => apply_basic(dst, input, Basic::Absolute16)?,
        R_X86_64_PC16 => apply_basic(dst, input, Basic::PcRelative16)?,
        R_X86_64_8 => apply_basic(dst, input, Basic::Absolute8)?,
        R_X86_64_PC8 => apply_basic(dst, input, Basic::PcRelative8)?,
        R_X86_64_GOTPC32 => apply_got(dst, input, Got::GotPc32)?,
        R_X86_64_GOTPC64 => apply_got(dst, input, Got::GotPc64)?,
        R_X86_64_GOTOFF64 => apply_got(dst, input, Got::GotOffset64)?,
        R_X86_64_GOT32 => apply_got(dst, input, Got::Got32)?,
        R_X86_64_GOT64 | R_X86_64_GOTPLT64 => apply_got(dst, input, Got::Got64)?,
        R_X86_64_GOTPCREL64 => apply_got(dst, input, Got::GotPcRelative64)?,
        R_X86_64_SIZE32 => apply_basic(dst, input, Basic::Size32)?,
        R_X86_64_SIZE64 => apply_basic(dst, input, Basic::Size64)?,
        R_X86_64_PLTOFF64 => apply_got(dst, input, Got::PltOffset64)?,
        R_X86_64_GOTPCREL
        | R_X86_64_GOTPCRELX
        | R_X86_64_REX_GOTPCRELX
        | R_X86_64_CODE_4_GOTPCRELX
        | R_X86_64_CODE_5_GOTPCRELX
        | R_X86_64_CODE_6_GOTPCRELX => apply_got(dst, input, Got::GotPcRelative)?,
        R_X86_64_TPOFF32 => tls::apply(dst, input, Tls::TpOffset32)?,
        R_X86_64_TPOFF64 => tls::apply(dst, input, Tls::TpOffset64)?,
        R_X86_64_DTPOFF32 => tls::apply(dst, input, Tls::DtpOffset32)?,
        R_X86_64_DTPOFF64 => tls::apply(dst, input, Tls::DtpOffset64)?,
        R_X86_64_GOTTPOFF
        | R_X86_64_CODE_4_GOTTPOFF
        | R_X86_64_CODE_5_GOTTPOFF
        | R_X86_64_CODE_6_GOTTPOFF => tls::apply(dst, input, Tls::GotTpOffset)?,
        R_X86_64_TLSGD => tls::apply(dst, input, Tls::GeneralDynamic)?,
        R_X86_64_TLSLD => tls::apply(dst, input, Tls::LocalDynamic)?,
        R_X86_64_GOTPC32_TLSDESC
        | R_X86_64_CODE_4_GOTPC32_TLSDESC
        | R_X86_64_CODE_5_GOTPC32_TLSDESC
        | R_X86_64_CODE_6_GOTPC32_TLSDESC => tls::apply(dst, input, Tls::Descriptor)?,
        R_X86_64_TLSDESC_CALL => tls::apply(dst, input, Tls::DescriptorCall)?,
        other => {
            return Err(unsupported_relocation(input.obj.name, other));
        }
    };
    Ok(consumed_tls_call)
}

#[inline(always)]
fn field_fits(dst: &[u8], off: usize, rtype: u32) -> bool {
    // A slice's length is at most isize::MAX. Once off is bounded by it,
    // adding either write width cannot wrap; retain the hot loop's additions.
    off <= dst.len() && (off + 8 <= dst.len() || off + reloc_width(rtype) <= dst.len())
}

#[cfg(test)]
#[path = "../tests/support/bounds.rs"]
mod bounds;

#[inline(always)]
fn apply_basic(dst: &mut [u8], input: ApplyInput<'_, '_>, kind: basic::Kind) -> Result<bool> {
    basic::apply(dst, input, kind)?;
    Ok(false)
}

#[inline(always)]
fn apply_got(dst: &mut [u8], input: ApplyInput<'_, '_>, kind: got::Kind) -> Result<bool> {
    got::apply(dst, input, kind)?;
    Ok(false)
}
