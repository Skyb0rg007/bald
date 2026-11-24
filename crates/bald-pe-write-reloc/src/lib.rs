//! AMD64, ARM64 and i386 PE relocation application.

use bald_error::implementation::{integer_context as int_context, integer_context_message as int_context_message};
pub mod gnu_extensions;
pub mod imports;
use anyhow::{Context, Result, bail};
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386, IMAGE_REL_AMD64_ABSOLUTE,
    IMAGE_REL_AMD64_ADDR32, IMAGE_REL_AMD64_ADDR32NB, IMAGE_REL_AMD64_ADDR64, IMAGE_REL_AMD64_REL32,
    IMAGE_REL_AMD64_REL32_1, IMAGE_REL_AMD64_REL32_2, IMAGE_REL_AMD64_REL32_3, IMAGE_REL_AMD64_REL32_4,
    IMAGE_REL_AMD64_REL32_5, IMAGE_REL_AMD64_SECREL, IMAGE_REL_AMD64_SECTION, IMAGE_REL_ARM64_ABSOLUTE,
    IMAGE_REL_ARM64_ADDR32, IMAGE_REL_ARM64_ADDR32NB, IMAGE_REL_ARM64_ADDR64, IMAGE_REL_ARM64_BRANCH14,
    IMAGE_REL_ARM64_BRANCH19, IMAGE_REL_ARM64_BRANCH26, IMAGE_REL_ARM64_PAGEBASE_REL21, IMAGE_REL_ARM64_PAGEOFFSET_12A,
    IMAGE_REL_ARM64_PAGEOFFSET_12L, IMAGE_REL_ARM64_REL21, IMAGE_REL_ARM64_REL32, IMAGE_REL_ARM64_SECREL,
    IMAGE_REL_ARM64_SECREL_HIGH12A, IMAGE_REL_ARM64_SECREL_LOW12A, IMAGE_REL_ARM64_SECREL_LOW12L,
    IMAGE_REL_ARM64_SECTION, IMAGE_REL_I386_ABSOLUTE, IMAGE_REL_I386_DIR32, IMAGE_REL_I386_DIR32NB,
    IMAGE_REL_I386_REL32, IMAGE_REL_I386_SECREL, IMAGE_REL_I386_SECTION,
};
use bald_output_field::Field;
use bald_pe_write_plan::{IMAGE_REL_BASED_ABSOLUTE, IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGHLOW};
use rayon::slice::ParallelSliceMut as _;
use std::fmt;

/// Relocations whose value depends on an output section's coordinates.
pub fn section_relative(machine: u16, kind: u16) -> bool {
    if machine == IMAGE_FILE_MACHINE_ARM64 {
        matches!(kind, 8..=11 | 13)
    } else {
        matches!(kind, IMAGE_REL_AMD64_SECTION | IMAGE_REL_AMD64_SECREL)
    }
}
/// Check the actual field width so valid narrow fields at the image end fit. The relocation offset is untrusted and may point past the image.
fn output_field<const N: usize>(file: &mut [u8], offset: usize) -> Result<Field<'_, N>> {
    let file_len = file.len();
    Field::at(file, offset).with_context(|| {
        format!("relocation field at {offset:#x} (+{N} bytes) is outside the {file_len:#x}-byte image")
    })
}
fn write_checked_i32(mut field: Field<'_, 4>, value: i128, name: fmt::Arguments) -> Result<()> {
    let value = i32::try_from(value).map_err(|conversion_error| {
        int_context_message(conversion_error, format!("{name} relocation value {value:#x} exceeds signed 32 bits"))
    })?;
    field.write_signed_le(value);
    Ok(())
}
fn write_checked_u32(mut field: Field<'_, 4>, value: i128, name: fmt::Arguments) -> Result<()> {
    // A COFF word can also encode a positive unsigned addend. When its signed interpretation stays negative, use the unsigned interpretation.
    let value = if value < 0 { value + (1i128 << 32) } else { value };
    let value = u32::try_from(value).map_err(|conversion_error| {
        int_context_message(conversion_error, format!("{name} relocation value {value:#x} exceeds 32 bits"))
    })?;
    field.write_le(value);
    Ok(())
}
/// ADDR32's signed addend can cancel at most 2 GiB. Bound the unsigned
/// address first so ordinary PE addresses need only word-sized arithmetic.
#[inline]
fn write_address32(mut field: Field<'_, 4>, target: u64, base: u64, name: fmt::Arguments) -> Result<()> {
    let addend = field.read_signed_le();
    if let Some(address) = target.checked_add(base)
        && address <= u64::from(u32::MAX) + (1 << 31)
    {
        let value = address as i64 + i64::from(addend);
        if value < (1i64 << 32) {
            field.write_le(value as u32);
            return Ok(());
        }
    }
    write_checked_u32(field, i128::from(target) + i128::from(base) + i128::from(addend), name)
}
#[inline]
fn write_relative32(mut field: Field<'_, 4>, target: u64, site: u64, extra: u16) -> Result<()> {
    let addend = field.read_signed_le();
    if (target | site) <= u64::from(u32::MAX) {
        let value = target as i64 - site as i64 - 4 - i64::from(extra) + i64::from(addend);
        if let Ok(value) = i32::try_from(value) {
            field.write_signed_le(value);
            return Ok(());
        }
    }
    let value = i128::from(target) - i128::from(site) - 4 - i128::from(extra) + i128::from(addend);
    write_checked_i32(field, value, format_args!("AMD64 REL32"))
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
fn apply_shared(file: &mut [u8], input: RelocInput, base_relocs: &mut Vec<(u64, u16)>, form: SharedForm) -> Result<()> {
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
            // An address field must preserve the target, including the image base.
            write_address32(output, target_rva, image_base, format_args!("{machine} ADDR32"))?;
            base_relocs.push((site_rva, IMAGE_REL_BASED_HIGHLOW));
        }
        SharedForm::Addr64 => {
            let mut output = output_field::<8>(file, field)?;
            let a = output.read_signed_le();
            let v = a.wrapping_add(target_rva as i64).wrapping_add(image_base as i64);
            output.write_signed_le(v);
            base_relocs.push((site_rva, IMAGE_REL_BASED_DIR64));
        }
        SharedForm::SecRel => {
            let offset = target_section_offset
                .with_context(|| format!("{machine} SECREL relocation targets a non-section symbol"))?;
            let output = output_field::<4>(file, field)?;
            let offset = u32::try_from(offset).map_err(|e| int_context(e, "SECREL target offset exceeds 32 bits"))?;
            let mut output = output;
            output.write_le(output.read_le().wrapping_add(offset));
        }
        SharedForm::Section => {
            let section = target_section_number
                .with_context(|| format!("{machine} SECTION relocation targets a non-section symbol"))?;
            let mut output = output_field::<2>(file, field)?;
            output.write_le(output.read_le().wrapping_add(section));
        }
    }
    Ok(())
}
pub fn apply_reloc(file: &mut [u8], input: RelocInput, base_relocs: &mut Vec<(u64, u16)>) -> Result<()> {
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
            write_relative32(output, target_rva, site_rva, rtype - IMAGE_REL_AMD64_REL32)?;
        }
        other => {
            let Some(form) = SharedForm::of(&input) else {
                return Err(bald_error::unsupported(format!("unsupported AMD64 relocation type {other:#x}")));
            };
            apply_shared(file, input, base_relocs, form)?;
        }
    }
    Ok(())
}

/// Preserve GCC/COFF's guarded call to an unresolved weak function at null.
/// The binding proof is consulted only after a failed ordinary relocation;
/// valid fields retain the shared writer's fast path and allocate no state.
#[inline]
pub fn apply_reloc_with_weak(
    file: &mut [u8],
    input: RelocInput,
    base_relocs: &mut Vec<(u64, u16)>,
    undefined_weak: impl FnOnce() -> bool,
) -> Result<()> {
    let result = apply_reloc(file, input, base_relocs);
    if result.is_err()
        && input.target_absolute
        && input.target_rva == 0
        && input.machine == IMAGE_FILE_MACHINE_AMD64
        && input.rtype == IMAGE_REL_AMD64_REL32
        && input.field.checked_sub(1).and_then(|at| file.get(at)).is_some_and(|op| matches!(op, 0xe8 | 0xe9))
        && undefined_weak()
    {
        let mut field = output_field::<4>(file, input.field)?;
        let next = input.image_base.wrapping_add(input.site_rva).wrapping_add(4);
        field.write_le(field.read_le().wrapping_sub(next as u32));
        return Ok(());
    }
    result
}
/// Preserve an unresolved RVA only in explicitly requested inspection output.
/// The caller must prove that the target was missing under /FORCE:UNRESOLVED;
/// an ordinary defined absolute zero is not such a target.
pub fn apply_unresolved_rva(file: &mut [u8], input: RelocInput) -> Result<bool> {
    if !input.target_absolute
        || input.target_rva != 0
        || !matches!(
            (input.machine, input.rtype),
            (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32NB) | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32NB)
        )
    {
        return Ok(false);
    }
    let mut field = output_field::<4>(file, input.field)?;
    field.write_le(field.read_le().wrapping_sub(input.image_base as u32));
    Ok(true)
}

/// Preserve LLD's truncated relative field only in forced inspection output.
/// The caller must prove /FORCE:UNRESOLVED left this target missing; a defined
/// absolute zero remains subject to the ordinary signed displacement check.
pub fn apply_unresolved_relative(file: &mut [u8], input: RelocInput) -> Result<bool> {
    if !input.target_absolute
        || input.target_rva != 0
        || input.machine != IMAGE_FILE_MACHINE_AMD64
        || !(IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5).contains(&input.rtype)
    {
        return Ok(false);
    }
    let extra = u64::from(input.rtype - IMAGE_REL_AMD64_REL32);
    let next = input.image_base.wrapping_add(input.site_rva).wrapping_add(4 + extra);
    let mut field = output_field::<4>(file, input.field)?;
    field.write_le(field.read_le().wrapping_sub(next as u32));
    Ok(true)
}

/// Add an ARM64 instruction relocation value to an existing imm12 field. `range_limit` removes high encoded bits that would extend beyond the
/// relocation's byte range after a load/store scale is applied.
fn apply_arm64_imm12(mut output: Field<'_, 4>, imm: u64, range_limit: u32) {
    let orig = output.read_le();
    let encoded = imm.wrapping_add(((orig >> 10) & 0xfff) as u64);
    let mask = 0xfff >> range_limit;
    output.write_le(bald_aarch64_encoding::patch_field(orig, 10, 12, (encoded as u32) & mask));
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
    let imm = ((i128::from(target_rva) + i128::from(addend)) >> shift) - (i128::from(site_rva) >> shift);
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
pub fn write_arm64_range_thunk(file: &mut [u8], field: usize, thunk_rva: u64, target_rva: u64) -> Result<()> {
    let file_len = file.len();
    let end = field.checked_add(12).filter(|&end| end <= file_len).with_context(|| {
        format!("relocation field at {field:#x} (+12 bytes) is outside the {file_len:#x}-byte image")
    })?;
    let output = &mut file[field..end];
    let target32 = u32::try_from(target_rva).map_err(|e| int_context(e, "ARM64 thunk target exceeds 32-bit PE RVA"))?;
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
    let value = u32::try_from(value).map_err(|e| int_context(e, "ARM64 absolute thunk target exceeds 32 bits"))?;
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
fn apply_reloc_i386(file: &mut [u8], input: RelocInput, base_relocs: &mut Vec<(u64, u16)>) -> Result<()> {
    let RelocInput { field, rtype, target_rva, site_rva, image_base, .. } = input;
    match rtype {
        IMAGE_REL_I386_ABSOLUTE => {}
        IMAGE_REL_I386_DIR32 => {
            let output = output_field::<4>(file, field)?;
            let value = i128::from(output.read_signed_le()) + i128::from(target_rva) + i128::from(image_base);
            write_checked_u32(output, value, format_args!("i386 DIR32"))?;
            base_relocs.push((site_rva, IMAGE_REL_BASED_HIGHLOW));
        }
        IMAGE_REL_I386_DIR32NB => {
            let output = output_field::<4>(file, field)?;
            let value = i128::from(output.read_signed_le()) + i128::from(target_rva);
            write_checked_u32(output, value, format_args!("i386 DIR32NB"))?;
        }
        IMAGE_REL_I386_REL32 => {
            // EIP arithmetic wraps in the 32-bit address space.
            let mut output = output_field::<4>(file, field)?;
            output.write_le(output.read_le().wrapping_add(target_rva.wrapping_sub(site_rva).wrapping_sub(4) as u32));
        }
        IMAGE_REL_I386_SECTION => apply_shared(file, input, base_relocs, SharedForm::Section)?,
        IMAGE_REL_I386_SECREL => apply_shared(file, input, base_relocs, SharedForm::SecRel)?,
        other => {
            return Err(bald_error::unsupported(format!("unsupported i386 relocation type {other:#x}")));
        }
    }
    Ok(())
}

#[inline]
fn write_absolute_rva32(mut field: Field<'_, 4>, target: u64, base: u64) -> Result<()> {
    let addend = field.read_signed_le();
    if let Some(rva) = target.checked_sub(base)
        && rva <= u64::from(u32::MAX) + (1 << 31)
        && let Ok(value) = u32::try_from(rva as i64 + i64::from(addend))
    {
        field.write_le(value);
        return Ok(());
    }
    let value = i128::from(target) - i128::from(base) + i128::from(addend);
    let rva = u32::try_from(value).map_err(|e| {
        int_context_message(
            e,
            format!("absolute ADDR32NB relocation value {value:#x} is outside unsigned 32-bit RVA range"),
        )
    })?;
    field.write_le(rva);
    Ok(())
}

fn apply_absolute(file: &mut [u8], input: RelocInput) -> Result<()> {
    if matches!(
        (input.machine, input.rtype),
        (IMAGE_FILE_MACHINE_I386 | IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_SECTION)
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_SECTION)
    ) {
        return apply_shared(file, input, &mut Vec::new(), SharedForm::Section);
    }
    // PE32+ loader addresses add an unsigned RVA to the full image base.
    // A wrapped difference would name a different address. PE32 arithmetic
    // instead wraps in its native 32-bit address domain.
    if matches!(
        (input.machine, input.rtype),
        (IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_DIR32NB)
            | (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32NB)
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32NB)
    ) {
        let mut field = output_field::<4>(file, input.field)?;
        if input.machine == IMAGE_FILE_MACHINE_I386 {
            let rva = input.target_rva.wrapping_sub(input.image_base);
            field.write_le(field.read_le().wrapping_add(rva as u32));
        } else {
            write_absolute_rva32(field, input.target_rva, input.image_base)?;
        }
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
                let value = (field.read_le() as u64).wrapping_add(input.target_rva.wrapping_sub(site));
                field.write_le(value as u32);
                Ok(())
            }
            0 => Ok(()),
            other => bail!("unsupported relocation {other:#x} against an absolute PE symbol"),
        };
    }
    let arm64 = input.machine == IMAGE_FILE_MACHINE_ARM64;
    if (!arm64 && input.rtype == IMAGE_REL_AMD64_ADDR64) || (arm64 && input.rtype == IMAGE_REL_ARM64_ADDR64) {
        let mut field = output_field::<8>(file, input.field)?;
        field.write_le(field.read_le().wrapping_add(input.target_rva));
    } else if (!arm64 && input.rtype == IMAGE_REL_AMD64_ADDR32) || (arm64 && input.rtype == IMAGE_REL_ARM64_ADDR32) {
        let field = output_field::<4>(file, input.field)?;
        let value = i128::from(field.read_signed_le()) + i128::from(input.target_rva as i64);
        write_checked_u32(field, value, format_args!("absolute ADDR32"))?;
    } else if !arm64 && (IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5).contains(&input.rtype) {
        let field = output_field::<4>(file, input.field)?;
        let extra = i128::from(input.rtype - IMAGE_REL_AMD64_REL32);
        let value = i128::from(field.read_signed_le()) + i128::from(input.target_rva)
            - i128::from(input.image_base)
            - i128::from(input.site_rva)
            - 4
            - extra;
        write_checked_i32(field, value, format_args!("absolute AMD64 REL32"))?;
    } else if arm64 {
        return apply_absolute_arm64(file, input);
    } else if input.rtype != 0 {
        bail!("unsupported relocation {:#x} against an absolute PE symbol", input.rtype);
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
            let shift = if input.rtype == IMAGE_REL_ARM64_REL21 { 0 } else { 12 };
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
        IMAGE_REL_ARM64_BRANCH26 => apply_arm64_branch(file, field, value, site, 28, 0, "BRANCH26")?,
        IMAGE_REL_ARM64_BRANCH19 => apply_arm64_branch(file, field, value, site, 21, 5, "BRANCH19")?,
        IMAGE_REL_ARM64_BRANCH14 => apply_arm64_branch(file, field, value, site, 16, 5, "BRANCH14")?,
        IMAGE_REL_ARM64_REL32 => {
            let mut output = output_field::<4>(file, field)?;
            let delta = value.wrapping_sub(site.wrapping_add(4));
            output.write_le(output.read_le().wrapping_add(delta as u32));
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
    let delta = i64::try_from(delta).map_err(|conversion_error| {
        int_context_message(conversion_error, format!("ARM64 {name} relocation offset exceeds i64"))
    })?;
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
fn apply_reloc_arm64(file: &mut [u8], input: RelocInput, base_relocs: &mut Vec<(u64, u16)>) -> Result<()> {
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
            let value = i128::from(output.read_signed_le()) + i128::from(target_rva) - i128::from(site_rva) - 4;
            write_checked_i32(output, value, format_args!("ARM64 REL32"))?;
        }
        // ADD/ADDS immediate: bits 0:11 or 12:23 of the target's offset in
        // its output section are inserted into instruction bits 21:10.
        IMAGE_REL_ARM64_SECREL_LOW12A => {
            let offset = target_section_offset.context("ARM64 split SECREL relocation targets a non-section symbol")?;
            apply_arm64_imm12(output_field::<4>(file, field)?, offset & 0xfff, 0);
        }
        IMAGE_REL_ARM64_SECREL_HIGH12A => {
            let offset = target_section_offset.context("ARM64 split SECREL relocation targets a non-section symbol")?;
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
            let offset = target_section_offset.context("ARM64 split SECREL relocation targets a non-section symbol")?;
            apply_arm64_ldr_offset(file, field, offset & 0xfff)?;
        }
        other => {
            let Some(form) = SharedForm::of(&input) else {
                return Err(bald_error::unsupported(format!("unsupported ARM64 relocation type {other:#x}")));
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
    // Stable, like sort_by_key: Godot's 300k sites took 8 ms on one thread.
    sorted.par_sort_by_key(|&(rva, _)| rva);
    let mut out = Vec::new();
    let (mut i, mut entries) = (0, Vec::<u16>::new());
    while i < sorted.len() {
        let page = sorted[i].0 & !0xFFF;
        entries.clear();
        while i < sorted.len() && (sorted[i].0 & !0xFFF) == page {
            let (rva, kind) = sorted[i];
            if kind > 0xf {
                bail!("PE base relocation kind {kind:#x} exceeds four bits");
            }
            let offset = u16::try_from(rva - page)
                .map_err(|error| int_context(error, "PE base relocation page offset exceeds 12 bits"))?;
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
        let page = u32::try_from(page).map_err(|e| int_context(e, "PE base-relocation RVA exceeds u32"))?;
        let block_size =
            u32::try_from(block_size).map_err(|e| int_context(e, "PE base-relocation block size exceeds u32"))?;
        out.extend_from_slice(&page.to_le_bytes());
        out.extend_from_slice(&block_size.to_le_bytes());
        for &e in &entries {
            out.extend_from_slice(&e.to_le_bytes());
        }
    }
    Ok(out)
}
