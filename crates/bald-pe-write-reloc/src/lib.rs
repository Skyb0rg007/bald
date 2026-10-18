//! AMD64, ARM64 and i386 PE relocation application.

pub mod imports;

use anyhow::{Context, Result, bail};
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
    IMAGE_REL_AMD64_ABSOLUTE, IMAGE_REL_AMD64_ADDR32, IMAGE_REL_AMD64_ADDR32NB,
    IMAGE_REL_AMD64_ADDR64, IMAGE_REL_AMD64_REL32, IMAGE_REL_AMD64_REL32_1,
    IMAGE_REL_AMD64_REL32_2, IMAGE_REL_AMD64_REL32_3, IMAGE_REL_AMD64_REL32_4,
    IMAGE_REL_AMD64_REL32_5, IMAGE_REL_AMD64_SECREL, IMAGE_REL_AMD64_SECTION,
    IMAGE_REL_ARM64_ABSOLUTE, IMAGE_REL_ARM64_ADDR32, IMAGE_REL_ARM64_ADDR32NB,
    IMAGE_REL_ARM64_ADDR64, IMAGE_REL_ARM64_BRANCH14, IMAGE_REL_ARM64_BRANCH19,
    IMAGE_REL_ARM64_BRANCH26, IMAGE_REL_ARM64_PAGEBASE_REL21, IMAGE_REL_ARM64_PAGEOFFSET_12A,
    IMAGE_REL_ARM64_PAGEOFFSET_12L, IMAGE_REL_ARM64_REL21, IMAGE_REL_ARM64_REL32,
    IMAGE_REL_ARM64_SECREL, IMAGE_REL_ARM64_SECREL_HIGH12A, IMAGE_REL_ARM64_SECREL_LOW12A,
    IMAGE_REL_ARM64_SECREL_LOW12L, IMAGE_REL_ARM64_SECTION, IMAGE_REL_I386_ABSOLUTE,
    IMAGE_REL_I386_DIR32, IMAGE_REL_I386_DIR32NB, IMAGE_REL_I386_REL32, IMAGE_REL_I386_SECREL,
    IMAGE_REL_I386_SECTION, IMAGE_SYM_ABSOLUTE, Symbol, SymbolId,
};
use bald_output_field::Field;
use bald_pe_write_plan::{
    Def, IMAGE_REL_BASED_ABSOLUTE, IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGHLOW, NO_RVA,
    Placement, RelocTarget,
};
use rustc_hash::FxHashMap;
use std::fmt;

pub struct RelocTargetContext<'a, 'data> {
    pub absolutes: &'a FxHashMap<&'data [u8], u64>,
    pub definitions: &'a bald_pe_names::names::NameMap<'data, Def>,
    pub alternate_names: &'a FxHashMap<&'data [u8], &'data [u8]>,
    pub coff_weak: &'a FxHashMap<&'data [u8], &'data [u8]>,
    pub local_rvas: &'a [u64],
    pub placements: &'a [Placement],
    pub import_slot_rvas: &'a FxHashMap<String, u64>,
    pub thunk_rvas: &'a FxHashMap<String, u64>,
}

/// Resolve a relocation's target symbol to an image RVA and, when applicable,
/// the output section containing it.
pub fn resolve_target(
    o: &CoffObject,
    sym: &Symbol,
    idx: SymbolId,
    context: &RelocTargetContext<'_, '_>,
) -> Result<RelocTarget> {
    // Bound the parallel local-symbol table independently rather than assume
    // it stayed in lockstep with the object's symbol table.
    let rva = *context.local_rvas.get(idx.index()).with_context(|| {
        format!(
            "{}: relocation names symbol {} but the table has {}",
            o.name,
            idx.get(),
            context.local_rvas.len()
        )
    })?;
    if rva != NO_RVA {
        let input = usize::try_from(sym.section_number - 1)
            .with_context(|| format!("{}: local relocation target has no section", o.name))?;
        let placement = context.placements.get(input).with_context(|| {
            format!(
                "{}: relocation target names section {} but the object has {}",
                o.name,
                sym.section_number,
                context.placements.len()
            )
        })?;
        return Ok(RelocTarget {
            absolute: false,
            rva,
            out: Some(placement.out),
        });
    }
    if sym.section_number == IMAGE_SYM_ABSOLUTE {
        return Ok(RelocTarget {
            absolute: true,
            rva: sym.value as u64,
            out: None,
        });
    }
    // GNU COFF uses IMAGE_WEAK_EXTERN_SEARCH_NOLIBRARY with an
    // absolute-zero fallback for optional hooks such as
    // `__cxa_pure_virtual`. Absolute symbols are intentionally absent
    // from `defs` (they have no output section), so resolve that aux
    // target directly instead of reporting the weak name undefined.
    let absolute_fallback = || {
        let fallback = o.symbols.get(o.weak_fallback_index(idx)?.index())?;
        (fallback.section_number == IMAGE_SYM_ABSOLUTE).then_some(fallback.value as u64)
    };
    resolve_name(o.symbol_name(sym), context, absolute_fallback)
}

/// Resolve a symbol by name, as an undefined reference to it resolves:
/// the image base, a definition, an absolute value, an import's slot or
/// thunk, or what a weak or alternate name leads to. `absolute_fallback` is
/// the absolute value a weak reference named `original` falls back to.
pub fn resolve_name(
    original: &[u8],
    context: &RelocTargetContext<'_, '_>,
    absolute_fallback: impl Fn() -> Option<u64>,
) -> Result<RelocTarget> {
    // Both spellings are conventional linker-defined symbols for the PE
    // image base. Their RVA is zero; absolute relocations add ImageBase in
    // `apply_reloc`, which produces the loader-visible virtual address.
    let mut name = original;
    for _ in 0..=context.alternate_names.len() + context.coff_weak.len() {
        if matches!(name, b"__ImageBase" | b"___ImageBase" | b"__image_base__") {
            return Ok(RelocTarget {
                absolute: false,
                rva: 0,
                out: None,
            });
        }
        if let Some(d) = context.definitions.get(name) {
            return Ok(RelocTarget {
                absolute: false,
                rva: d.rva,
                out: Some(d.out),
            });
        }
        if let Some(&value) = context.absolutes.get(name) {
            return Ok(RelocTarget {
                absolute: true,
                rva: value,
                out: None,
            });
        }
        if let Some(&fallback_name) = context.coff_weak.get(name) {
            if name == original
                && let Some(value) = absolute_fallback()
            {
                return Ok(RelocTarget {
                    absolute: true,
                    rva: value,
                    out: None,
                });
            }
            name = fallback_name;
            continue;
        }
        let ns = String::from_utf8_lossy(name);
        // `__imp_<X>` is the address of X's IAT slot; a bare code import
        // resolves to its jump thunk.
        if let Some(x) = ns.strip_prefix("__imp_") {
            if let Some(&slot) = context.import_slot_rvas.get(x) {
                return Ok(RelocTarget {
                    absolute: false,
                    rva: slot,
                    out: None,
                });
            }
        } else if let Some(&t) = context.thunk_rvas.get(ns.as_ref()) {
            return Ok(RelocTarget {
                absolute: false,
                rva: t,
                out: None,
            });
        }
        let Some(&next) = context.alternate_names.get(name) else {
            break;
        };
        name = next;
    }
    bail!("undefined symbol `{}`", String::from_utf8_lossy(original));
}

/// Bounds-check a relocation field before any arm reads or writes it.
///
/// `field` is derived from the relocation's VirtualAddress, which a malformed
/// object controls, so it can point anywhere — including past the image. The
/// check is by WIDTH rather than a single worst-case guard at the top: an
/// image whose last 4 bytes hold a legitimate 4-byte relocation must still
/// link, so demanding 8 bytes everywhere would reject valid input.
fn output_field<const N: usize>(file: &mut [u8], offset: usize) -> Result<Field<'_, N>> {
    let file_len = file.len();
    Field::at(file, offset).with_context(|| {
        format!(
            "relocation field at {offset:#x} (+{N} bytes) is outside the {file_len:#x}-byte image"
        )
    })
}

fn write_checked_i32(mut field: Field<'_, 4>, value: i128, name: fmt::Arguments) -> Result<()> {
    let value = i32::try_from(value)
        .with_context(|| format!("{name} relocation value {value:#x} exceeds signed 32 bits"))?;
    field.write_signed_le(value);
    Ok(())
}

fn write_checked_u32(mut field: Field<'_, 4>, value: i128, name: fmt::Arguments) -> Result<()> {
    let value = u32::try_from(value)
        .with_context(|| format!("{name} relocation value {value:#x} exceeds 32 bits"))?;
    field.write_le(value);
    Ok(())
}

#[derive(Clone, Copy)]
pub struct RelocInput {
    pub target_absolute: bool,
    pub machine: u16,
    pub field: usize,
    pub rtype: u16,
    pub target_rva: u64,
    pub target_section_offset: Option<u64>,
    pub target_section_number: Option<u16>,
    pub site_rva: u64,
    pub image_base: u64,
}

/// The relocation forms AMD64 and ARM64 apply identically.
#[derive(Clone, Copy)]
enum SharedForm {
    Addr32Nb,
    Addr32,
    Addr64,
    SecRel,
    Section,
}

impl SharedForm {
    fn of(input: &RelocInput) -> Option<Self> {
        let arm64 = input.machine == IMAGE_FILE_MACHINE_ARM64;
        Some(match (arm64, input.rtype) {
            (false, IMAGE_REL_AMD64_ADDR32NB) | (true, IMAGE_REL_ARM64_ADDR32NB) => Self::Addr32Nb,
            (false, IMAGE_REL_AMD64_ADDR32) | (true, IMAGE_REL_ARM64_ADDR32) => Self::Addr32,
            (false, IMAGE_REL_AMD64_ADDR64) | (true, IMAGE_REL_ARM64_ADDR64) => Self::Addr64,
            (false, IMAGE_REL_AMD64_SECREL) | (true, IMAGE_REL_ARM64_SECREL) => Self::SecRel,
            (false, IMAGE_REL_AMD64_SECTION) | (true, IMAGE_REL_ARM64_SECTION) => Self::Section,
            _ => return None,
        })
    }
}

fn apply_shared(
    file: &mut [u8],
    input: RelocInput,
    base_relocs: &mut Vec<(u64, u16)>,
    form: SharedForm,
) -> Result<()> {
    let arm64 = input.machine == IMAGE_FILE_MACHINE_ARM64;
    let machine = if arm64 { "ARM64" } else { "AMD64" };
    let RelocInput {
        target_absolute: _,
        machine: _,
        field,
        rtype: _,
        target_rva,
        target_section_offset,
        target_section_number,
        site_rva,
        image_base,
    } = input;
    match form {
        SharedForm::Addr32Nb => {
            let output = output_field::<4>(file, field)?;
            let value = i128::from(output.read_signed_le()) + i128::from(target_rva);
            write_checked_u32(output, value, format_args!("{machine} ADDR32NB"))?;
        }
        SharedForm::Addr32 => {
            let output = output_field::<4>(file, field)?;
            let value = i128::from(output.read_signed_le())
                + i128::from(target_rva)
                + i128::from(image_base);
            write_checked_u32(output, value, format_args!("{machine} ADDR32"))?;
            base_relocs.push((site_rva, IMAGE_REL_BASED_HIGHLOW));
        }
        SharedForm::Addr64 => {
            let mut output = output_field::<8>(file, field)?;
            let a = output.read_signed_le();
            let v = a
                .wrapping_add(target_rva as i64)
                .wrapping_add(image_base as i64);
            output.write_signed_le(v);
            base_relocs.push((site_rva, IMAGE_REL_BASED_DIR64));
        }
        SharedForm::SecRel => {
            let offset = target_section_offset.with_context(|| {
                format!("{machine} SECREL relocation targets a non-section symbol")
            })?;
            let output = output_field::<4>(file, field)?;
            let value = i128::from(offset) + i128::from(output.read_signed_le());
            write_checked_u32(output, value, format_args!("{machine} SECREL"))?;
        }
        SharedForm::Section => {
            let section = target_section_number.with_context(|| {
                format!("{machine} SECTION relocation targets a non-section symbol")
            })?;
            let mut output = output_field::<2>(file, field)?;
            let addend = output.read_signed_le();
            let value = u16::try_from(i32::from(section) + i32::from(addend))
                .with_context(|| format!("{machine} SECTION relocation value exceeds 16 bits"))?;
            output.write_le(value);
        }
    }
    Ok(())
}

pub fn apply_reloc(
    file: &mut [u8],
    input: RelocInput,
    base_relocs: &mut Vec<(u64, u16)>,
) -> Result<()> {
    if input.target_absolute {
        return apply_absolute(file, input);
    }
    if input.machine == IMAGE_FILE_MACHINE_ARM64 {
        return apply_reloc_arm64(file, input, base_relocs);
    }
    if input.machine == IMAGE_FILE_MACHINE_I386 {
        return apply_reloc_i386(file, input, base_relocs);
    }
    let RelocInput {
        target_absolute: _,
        machine: _,
        field,
        rtype,
        target_rva,
        target_section_offset: _,
        target_section_number: _,
        site_rva,
        image_base: _,
    } = input;
    match rtype {
        IMAGE_REL_AMD64_ABSOLUTE => {}
        IMAGE_REL_AMD64_REL32
        | IMAGE_REL_AMD64_REL32_1
        | IMAGE_REL_AMD64_REL32_2
        | IMAGE_REL_AMD64_REL32_3
        | IMAGE_REL_AMD64_REL32_4
        | IMAGE_REL_AMD64_REL32_5 => {
            let output = output_field::<4>(file, field)?;
            let extra = (rtype - IMAGE_REL_AMD64_REL32) as i64;
            let value = i128::from(output.read_signed_le()) + i128::from(target_rva)
                - i128::from(site_rva)
                - 4
                - i128::from(extra);
            write_checked_i32(output, value, format_args!("AMD64 REL32"))?;
        }
        other => {
            let Some(form) = SharedForm::of(&input) else {
                return Err(bald_error::unsupported(format!(
                    "unsupported AMD64 relocation type {other:#x}"
                )));
            };
            apply_shared(file, input, base_relocs, form)?;
        }
    }
    Ok(())
}

pub fn write_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

/// Add an ARM64 instruction relocation value to an existing imm12 field.
/// `range_limit` removes high encoded bits that would extend beyond the
/// relocation's byte range after a load/store scale is applied.
fn apply_arm64_imm12(mut output: Field<'_, 4>, imm: u64, range_limit: u32) {
    let orig = output.read_le();
    let encoded = imm.wrapping_add(((orig >> 10) & 0xfff) as u64);
    let mask = 0xfff >> range_limit;
    output.write_le(bald_aarch64_encoding::patch_field(
        orig,
        10,
        12,
        (encoded as u32) & mask,
    ));
}

/// Patch an ARM64 unsigned-immediate load/store. Scalar accesses encode
/// log2(size) in bits 31:30; a 128-bit SIMD/FP access uses an additional pair
/// of opcode bits and therefore has scale 4 despite size bits 00.
fn apply_arm64_ldr_offset(file: &mut [u8], field: usize, byte_offset: u64) -> Result<()> {
    let output = output_field::<4>(file, field)?;
    let orig = output.read_le();
    let mut scale = orig >> 30;
    if orig & 0x0480_0000 == 0x0480_0000 {
        scale += 4;
    }
    if byte_offset & ((1u64 << scale) - 1) != 0 {
        bail!("misaligned ARM64 load/store relocation offset {byte_offset:#x}");
    }
    apply_arm64_imm12(output, byte_offset >> scale, scale);
    Ok(())
}

/// Patch ADR/ADRP while preserving the signed implicit addend already encoded
/// in the instruction's split 21-bit immediate.
fn apply_arm64_addr(
    file: &mut [u8],
    field: usize,
    target_rva: u64,
    site_rva: u64,
    shift: u32,
    name: &str,
) -> Result<()> {
    let mut output = output_field::<4>(file, field)?;
    let orig = output.read_le();
    let addend = bald_aarch64_encoding::adr_immediate(orig);
    let imm =
        ((i128::from(target_rva) + i128::from(addend)) >> shift) - (i128::from(site_rva) >> shift);
    let limit = 1i128 << 20;
    if !(-limit..limit).contains(&imm) {
        bail!("ARM64 {name} relocation offset {imm:#x} is out of range");
    }
    output.write_le(bald_aarch64_encoding::patch_adr(orig, imm as i64));
    Ok(())
}

pub fn fits_signed(value: i64, bits: u32) -> bool {
    let limit = 1i64 << (bits - 1);
    (-limit..limit).contains(&value)
}

#[inline]
pub fn arm64_branch_bits(rtype: u16) -> Option<u32> {
    match rtype {
        IMAGE_REL_ARM64_BRANCH26 => Some(28),
        IMAGE_REL_ARM64_BRANCH19 => Some(21),
        IMAGE_REL_ARM64_BRANCH14 => Some(16),
        _ => None,
    }
}

/// Decode a COFF branch's signed byte addend, excluding opcode/register bits.
#[inline]
pub fn arm64_branch_addend(instruction: u32, bits: u32) -> i64 {
    let lsb = if bits == 28 { 0 } else { 5 };
    let width = bits - 2;
    let encoded = (instruction >> lsb) & ((1 << width) - 1);
    if encoded == 0 {
        return 0;
    }
    let shift = 32 - width;
    i64::from((encoded << shift) as i32 >> shift) << 2
}

pub fn arm64_branch_offset_fits(delta: i64, bits: u32) -> bool {
    delta & 3 == 0 && fits_signed(delta, bits)
}

fn check_arm64_branch_offset(delta: i64, bits: u32, name: &str) -> Result<()> {
    if delta & 3 != 0 {
        bail!("ARM64 {name} relocation has misaligned offset {delta:#x}");
    }
    if !fits_signed(delta, bits) {
        bail!("ARM64 {name} relocation offset {delta:#x} is out of range");
    }
    Ok(())
}

/// `adrp x16,target; add x16,x16,#pageoff; br x16`. IP0/x16 is the platform
/// ABI's intra-procedure-call scratch register, so the thunk is transparent to
/// both B tail calls and BL calls (whose link register already names the real
/// caller continuation).
pub fn write_arm64_range_thunk(
    file: &mut [u8],
    field: usize,
    thunk_rva: u64,
    target_rva: u64,
) -> Result<()> {
    let file_len = file.len();
    let end = field
        .checked_add(12)
        .filter(|&end| end <= file_len)
        .with_context(|| {
            format!(
                "relocation field at {field:#x} (+12 bytes) is outside the {file_len:#x}-byte image"
            )
        })?;
    let output = &mut file[field..end];
    let target32 = u32::try_from(target_rva).context("ARM64 thunk target exceeds 32-bit PE RVA")?;
    let page_delta = (target_rva as i64 >> 12) - (thunk_rva as i64 >> 12);
    if !fits_signed(page_delta, 21) {
        bail!("ARM64 range-extension thunk target is outside ADRP's +/-4 GiB range");
    }
    let adrp = bald_aarch64_encoding::patch_adr(0x9000_0010, page_delta);
    let add = bald_aarch64_encoding::patch_field(0x9100_0210, 10, 12, target32 & 0xfff);
    output[..4].copy_from_slice(&adrp.to_le_bytes());
    output[4..8].copy_from_slice(&add.to_le_bytes());
    output[8..].copy_from_slice(&0xd61f_0200u32.to_le_bytes()); // br x16
    Ok(())
}

/// Write a 12-byte thunk to the absolute address `value`, which must fit 32
/// bits: `movz x16, #lo; movk x16, #hi, lsl #16; br x16`.
pub fn write_arm64_absolute_thunk(output: &mut [u8], value: u64) -> Result<()> {
    let value = u32::try_from(value).context("ARM64 absolute thunk target exceeds 32 bits")?;
    let movz = 0xd280_0010 | ((value & 0xffff) << 5);
    let movk = 0xf2a0_0010 | ((value >> 16) << 5);
    output[..4].copy_from_slice(&movz.to_le_bytes());
    output[4..8].copy_from_slice(&movk.to_le_bytes());
    output[8..12].copy_from_slice(&0xd61f_0200u32.to_le_bytes()); // br x16
    Ok(())
}

/// The i386 relocations: DIR32 (a virtual address, which the loader moves
/// with a HIGHLOW base relocation), DIR32NB (an RVA), REL32 (from the end of
/// the field), and the debug forms SECTION and SECREL.
fn apply_reloc_i386(
    file: &mut [u8],
    input: RelocInput,
    base_relocs: &mut Vec<(u64, u16)>,
) -> Result<()> {
    let RelocInput {
        field,
        rtype,
        target_rva,
        site_rva,
        image_base,
        ..
    } = input;
    match rtype {
        IMAGE_REL_I386_ABSOLUTE => {}
        IMAGE_REL_I386_DIR32 => {
            let output = output_field::<4>(file, field)?;
            let value = i128::from(output.read_signed_le())
                + i128::from(target_rva)
                + i128::from(image_base);
            write_checked_u32(output, value, format_args!("i386 DIR32"))?;
            base_relocs.push((site_rva, IMAGE_REL_BASED_HIGHLOW));
        }
        IMAGE_REL_I386_DIR32NB => {
            let output = output_field::<4>(file, field)?;
            let value = i128::from(output.read_signed_le()) + i128::from(target_rva);
            write_checked_u32(output, value, format_args!("i386 DIR32NB"))?;
        }
        IMAGE_REL_I386_REL32 => {
            let output = output_field::<4>(file, field)?;
            let value = i128::from(output.read_signed_le()) + i128::from(target_rva)
                - i128::from(site_rva)
                - 4;
            write_checked_i32(output, value, format_args!("i386 REL32"))?;
        }
        IMAGE_REL_I386_SECTION => apply_shared(file, input, base_relocs, SharedForm::Section)?,
        IMAGE_REL_I386_SECREL => apply_shared(file, input, base_relocs, SharedForm::SecRel)?,
        other => {
            return Err(bald_error::unsupported(format!(
                "unsupported i386 relocation type {other:#x}"
            )));
        }
    }
    Ok(())
}

fn apply_absolute(file: &mut [u8], input: RelocInput) -> Result<()> {
    // An image-relative field takes the address less the image base,
    // truncated as lld-link adds it: unwind data naming a personality
    // routine /FORCE:UNRESOLVED left at zero still links.
    if matches!(
        (input.machine, input.rtype),
        (IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_DIR32NB)
            | (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32NB)
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32NB)
    ) {
        let mut field = output_field::<4>(file, input.field)?;
        let rva = input.target_rva.wrapping_sub(input.image_base);
        field.write_le(field.read_le().wrapping_add(rva as u32));
        return Ok(());
    }
    if input.machine == IMAGE_FILE_MACHINE_I386 {
        return match input.rtype {
            IMAGE_REL_I386_DIR32 => {
                let field = output_field::<4>(file, input.field)?;
                let value = i128::from(field.read_signed_le()) + i128::from(input.target_rva);
                write_checked_u32(field, value, format_args!("absolute DIR32"))
            }
            IMAGE_REL_I386_REL32 => {
                let mut field = output_field::<4>(file, input.field)?;
                let site = input.image_base.wrapping_add(input.site_rva + 4);
                let value =
                    (field.read_le() as u64).wrapping_add(input.target_rva.wrapping_sub(site));
                field.write_le(value as u32);
                Ok(())
            }
            0 => Ok(()),
            other => bail!("unsupported relocation {other:#x} against an absolute PE symbol"),
        };
    }
    let arm64 = input.machine == IMAGE_FILE_MACHINE_ARM64;
    if (!arm64 && input.rtype == IMAGE_REL_AMD64_ADDR64)
        || (arm64 && input.rtype == IMAGE_REL_ARM64_ADDR64)
    {
        let mut field = output_field::<8>(file, input.field)?;
        field.write_le(field.read_le().wrapping_add(input.target_rva));
    } else if (!arm64 && input.rtype == IMAGE_REL_AMD64_ADDR32)
        || (arm64 && input.rtype == IMAGE_REL_ARM64_ADDR32)
    {
        let field = output_field::<4>(file, input.field)?;
        let value = i128::from(field.read_signed_le()) + i128::from(input.target_rva);
        write_checked_u32(field, value, format_args!("absolute ADDR32"))?;
    } else if !arm64 && (IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5).contains(&input.rtype) {
        // As lld-link: the 32-bit difference from the site's address,
        // truncated (an absolute is rarely within reach of the image).
        let mut field = output_field::<4>(file, input.field)?;
        let extra = u64::from(input.rtype - IMAGE_REL_AMD64_REL32);
        let site = input.image_base.wrapping_add(input.site_rva + 4 + extra);
        let value = (field.read_le() as u64).wrapping_add(input.target_rva.wrapping_sub(site));
        field.write_le(value as u32);
    } else if arm64 {
        return apply_absolute_arm64(file, input);
    } else if input.rtype != 0 {
        bail!(
            "unsupported relocation {:#x} against an absolute PE symbol",
            input.rtype
        );
    }
    Ok(())
}

/// ARM64 instruction fields against an absolute symbol, such as one
/// /FORCE:UNRESOLVED leaves at zero. ADRP and ADR take its address when in
/// reach and otherwise become a MOVZ of it into the same register, so a
/// reference to a missing symbol reads null where lld-link truncates the
/// page delta and reads elsewhere. A branch goes there directly only when
/// in reach; others were routed to a thunk before this.
fn apply_absolute_arm64(file: &mut [u8], input: RelocInput) -> Result<()> {
    let value = input.target_rva;
    let site = input.image_base.wrapping_add(input.site_rva);
    let field = input.field;
    match input.rtype {
        IMAGE_REL_ARM64_ABSOLUTE => {}
        IMAGE_REL_ARM64_PAGEBASE_REL21 | IMAGE_REL_ARM64_REL21 => {
            let shift = if input.rtype == IMAGE_REL_ARM64_REL21 {
                0
            } else {
                12
            };
            let mut output = output_field::<4>(file, field)?;
            let orig = output.read_le();
            let target = i128::from(value) + i128::from(bald_aarch64_encoding::adr_immediate(orig));
            let imm = (target >> shift) - (i128::from(site) >> shift);
            if (-(1i128 << 20)..1i128 << 20).contains(&imm) {
                output.write_le(bald_aarch64_encoding::patch_adr(orig, imm as i64));
            } else {
                let address = target >> shift << shift;
                if !(0..=0xffff).contains(&address) {
                    bail!("ARM64 address of absolute symbol {value:#x} is out of range");
                }
                // movz xd, #address
                output.write_le(0xd280_0000 | ((address as u32) << 5) | (orig & 0x1f));
            }
        }
        IMAGE_REL_ARM64_PAGEOFFSET_12A => {
            apply_arm64_imm12(output_field::<4>(file, field)?, value & 0xfff, 0);
        }
        IMAGE_REL_ARM64_PAGEOFFSET_12L => apply_arm64_ldr_offset(file, field, value & 0xfff)?,
        IMAGE_REL_ARM64_BRANCH26 => {
            apply_arm64_branch(file, field, value, site, 28, 0, "BRANCH26")?
        }
        IMAGE_REL_ARM64_BRANCH19 => {
            apply_arm64_branch(file, field, value, site, 21, 5, "BRANCH19")?
        }
        IMAGE_REL_ARM64_BRANCH14 => {
            apply_arm64_branch(file, field, value, site, 16, 5, "BRANCH14")?
        }
        other => bail!("unsupported relocation {other:#x} against an absolute PE symbol"),
    }
    Ok(())
}

/// Patch a B/BL, B.cond/CBZ or TBZ/TBNZ word offset of `bits - 2` bits
/// starting at instruction bit `lsb`.
#[inline(always)]
fn apply_arm64_branch(
    file: &mut [u8],
    field: usize,
    target_rva: u64,
    site_rva: u64,
    bits: u32,
    lsb: u32,
    name: &str,
) -> Result<()> {
    let mut output = output_field::<4>(file, field)?;
    let orig = output.read_le();
    let effective = target_rva.wrapping_add_signed(arm64_branch_addend(orig, bits));
    let delta = i128::from(effective) - i128::from(site_rva);
    let delta = i64::try_from(delta)
        .with_context(|| format!("ARM64 {name} relocation offset exceeds i64"))?;
    check_arm64_branch_offset(delta, bits, name)?;
    let width = bits - 2;
    let imm = ((delta >> 2) & ((1 << width) - 1)) as u32;
    output.write_le(bald_aarch64_encoding::patch_field(orig, lsb, width, imm));
    Ok(())
}

/// Apply an ARM64 COFF relocation to a non-absolute target. Page-relative
/// forms (ADRP/ADD/LDR, branches) are position-independent within the image
/// and need no base relocation; only the absolute ADDR32/ADDR64 forms do.
/// Instruction immediates are inserted by read-modify-write so register/opcode
/// bits survive.
fn apply_reloc_arm64(
    file: &mut [u8],
    input: RelocInput,
    base_relocs: &mut Vec<(u64, u16)>,
) -> Result<()> {
    let RelocInput {
        target_absolute: _,
        machine: _,
        field,
        rtype,
        target_rva,
        target_section_offset,
        target_section_number: _,
        site_rva,
        image_base: _,
    } = input;
    match rtype {
        IMAGE_REL_ARM64_ABSOLUTE => {}
        // ADRP: 21-bit page delta, encoded as immlo (bits 30:29) + immhi (23:5).
        IMAGE_REL_ARM64_PAGEBASE_REL21 => {
            apply_arm64_addr(file, field, target_rva, site_rva, 12, "PAGEBASE_REL21")?;
        }
        // ADR: like ADRP without the page shift.
        IMAGE_REL_ARM64_REL21 => {
            apply_arm64_addr(file, field, target_rva, site_rva, 0, "REL21")?;
        }
        // ADD/SUB imm12 — the low 12 bits of the target, into bits 21:10.
        IMAGE_REL_ARM64_PAGEOFFSET_12A => {
            apply_arm64_imm12(output_field::<4>(file, field)?, target_rva & 0xfff, 0);
        }
        // LDR/STR imm12 — low 12 bits scaled by the access size (bits 31:30).
        IMAGE_REL_ARM64_PAGEOFFSET_12L => {
            apply_arm64_ldr_offset(file, field, target_rva & 0xfff)?;
        }
        // B/BL: 26-bit signed word offset into bits 25:0.
        IMAGE_REL_ARM64_BRANCH26 => {
            apply_arm64_branch(file, field, target_rva, site_rva, 28, 0, "BRANCH26")?;
        }
        // B.cond / CBZ: 19-bit offset into bits 23:5.
        IMAGE_REL_ARM64_BRANCH19 => {
            apply_arm64_branch(file, field, target_rva, site_rva, 21, 5, "BRANCH19")?;
        }
        // TBZ/TBNZ: 14-bit offset into bits 18:5.
        IMAGE_REL_ARM64_BRANCH14 => {
            apply_arm64_branch(file, field, target_rva, site_rva, 16, 5, "BRANCH14")?;
        }
        IMAGE_REL_ARM64_REL32 => {
            let output = output_field::<4>(file, field)?;
            let value = i128::from(output.read_signed_le()) + i128::from(target_rva)
                - i128::from(site_rva)
                - 4;
            write_checked_i32(output, value, format_args!("ARM64 REL32"))?;
        }
        // ADD/ADDS immediate: bits 0:11 or 12:23 of the target's offset in
        // its output section are inserted into instruction bits 21:10.
        IMAGE_REL_ARM64_SECREL_LOW12A => {
            let offset = target_section_offset
                .context("ARM64 split SECREL relocation targets a non-section symbol")?;
            apply_arm64_imm12(output_field::<4>(file, field)?, offset & 0xfff, 0);
        }
        IMAGE_REL_ARM64_SECREL_HIGH12A => {
            let offset = target_section_offset
                .context("ARM64 split SECREL relocation targets a non-section symbol")?;
            let mut output = output_field::<4>(file, field)?;
            let orig = output.read_le();
            // The immediate is a byte addend, as LLVM's assembler writes it
            // and lld-link reads it: add it before taking the high half.
            let addend = ((orig >> 10) & 0xfff) as u64;
            let imm = (offset + addend) >> 12;
            if imm > 0xfff {
                bail!("ARM64 SECREL_HIGH12A target exceeds 24-bit section offset");
            }
            output.write_le(bald_aarch64_encoding::patch_field(orig, 10, 12, imm as u32));
        }
        // LDR/STR unsigned immediate: the low 12 bits of the section offset,
        // scaled by the access size encoded in instruction bits 31:30.
        IMAGE_REL_ARM64_SECREL_LOW12L => {
            let offset = target_section_offset
                .context("ARM64 split SECREL relocation targets a non-section symbol")?;
            apply_arm64_ldr_offset(file, field, offset & 0xfff)?;
        }
        other => {
            let Some(form) = SharedForm::of(&input) else {
                return Err(bald_error::unsupported(format!(
                    "unsupported ARM64 relocation type {other:#x}"
                )));
            };
            apply_shared(file, input, base_relocs, form)?;
        }
    }
    Ok(())
}

/// Build the `.reloc` section from collected base-relocation sites, grouped
/// into per-4KB-page blocks (each block 4-byte aligned).
pub fn build_reloc(sites: &[(u64, u16)]) -> Result<Vec<u8>> {
    if sites.is_empty() {
        return Ok(Vec::new());
    }
    let mut sorted = sites.to_vec();
    sorted.sort_by_key(|&(rva, _)| rva);
    let mut out = Vec::new();
    let mut i = 0;
    while i < sorted.len() {
        let page = sorted[i].0 & !0xFFF;
        let mut entries: Vec<u16> = Vec::new();
        while i < sorted.len() && (sorted[i].0 & !0xFFF) == page {
            let (rva, kind) = sorted[i];
            if kind > 0xf {
                bail!("PE base relocation kind {kind:#x} exceeds four bits");
            }
            let offset = u16::try_from(rva - page)
                .context("PE base relocation page offset exceeds 12 bits")?;
            entries.push((kind << 12) | offset);
            i += 1;
        }
        if entries.len() % 2 == 1 {
            entries.push(IMAGE_REL_BASED_ABSOLUTE << 12); // pad to 4-byte
        }
        let block_size = entries
            .len()
            .checked_mul(2)
            .and_then(|size| size.checked_add(8))
            .context("PE base-relocation block size exceeds usize")?;
        let page = u32::try_from(page).context("PE base-relocation RVA exceeds u32")?;
        let block_size =
            u32::try_from(block_size).context("PE base-relocation block size exceeds u32")?;
        out.extend_from_slice(&page.to_le_bytes());
        out.extend_from_slice(&block_size.to_le_bytes());
        for e in entries {
            out.extend_from_slice(&e.to_le_bytes());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(machine: u16, rtype: u16, target_rva: u64, site_rva: u64) -> RelocInput {
        RelocInput {
            target_absolute: false,
            machine,
            field: 0,
            rtype,
            target_rva,
            target_section_offset: None,
            target_section_number: None,
            site_rva,
            image_base: 0,
        }
    }

    #[test]
    fn absolute_values_do_not_rebase_on_either_machine() {
        for (machine, rtype) in [
            (0x8664, IMAGE_REL_AMD64_ADDR64),
            (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR64),
        ] {
            let mut bytes = [0; 8];
            let mut relocations = Vec::new();
            let mut input = input(machine, rtype, 42, 0x1000);
            input.target_absolute = true;
            input.image_base = 0x140000000;
            apply_reloc(&mut bytes, input, &mut relocations).unwrap();
            assert_eq!(u64::from_le_bytes(bytes), 42);
            assert!(relocations.is_empty());
        }
    }

    #[test]
    fn addr32nb_preserves_signed_addends_and_checks_the_result() {
        let mut field = (-4i32).to_le_bytes();
        apply_reloc(
            &mut field,
            input(0, IMAGE_REL_AMD64_ADDR32NB, 0x1000, 0),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(u32::from_le_bytes(field), 0xffc);

        let mut field = 1i32.to_le_bytes();
        let error = apply_reloc(
            &mut field,
            input(0, IMAGE_REL_AMD64_ADDR32NB, u64::from(u32::MAX), 0),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("exceeds 32 bits"), "{error}");
    }

    #[test]
    fn relative_relocations_reject_truncation() {
        let mut field = 0i32.to_le_bytes();
        let error = apply_reloc(
            &mut field,
            input(0, IMAGE_REL_AMD64_REL32, u64::from(u32::MAX), 0),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("exceeds signed 32 bits"),
            "{error}"
        );
    }

    #[test]
    fn arm64_adr_relocations_check_their_signed_immediate() {
        let mut field = 0u32.to_le_bytes();
        let error = apply_reloc(
            &mut field,
            input(IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_REL21, 1 << 20, 0),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("is out of range"), "{error}");
    }

    #[test]
    fn base_relocation_encoding_checks_compact_fields() {
        let bytes = build_reloc(&[(0x1234, IMAGE_REL_BASED_DIR64)]).unwrap();
        assert_eq!(u32::from_le_bytes(bytes[0..4].try_into().unwrap()), 0x1000);
        assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 12);
        assert_eq!(
            u16::from_le_bytes(bytes[8..10].try_into().unwrap()),
            (IMAGE_REL_BASED_DIR64 << 12) | 0x234
        );

        assert!(build_reloc(&[(0x1_0000_0000, IMAGE_REL_BASED_DIR64)]).is_err());
        assert!(build_reloc(&[(0x1000, 0x10)]).is_err());
    }
}
