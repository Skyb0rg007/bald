//! AMD64 and ARM64 PE relocation application.

use anyhow::{Context, Result, bail};
use bald_coff::{
    CoffObject, IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_AMD64_ABSOLUTE, IMAGE_REL_AMD64_ADDR32,
    IMAGE_REL_AMD64_ADDR32NB, IMAGE_REL_AMD64_ADDR64, IMAGE_REL_AMD64_REL32,
    IMAGE_REL_AMD64_REL32_1, IMAGE_REL_AMD64_REL32_2, IMAGE_REL_AMD64_REL32_3,
    IMAGE_REL_AMD64_REL32_4, IMAGE_REL_AMD64_REL32_5, IMAGE_REL_AMD64_SECREL,
    IMAGE_REL_AMD64_SECTION, IMAGE_REL_ARM64_ABSOLUTE, IMAGE_REL_ARM64_ADDR32,
    IMAGE_REL_ARM64_ADDR32NB, IMAGE_REL_ARM64_ADDR64, IMAGE_REL_ARM64_BRANCH14,
    IMAGE_REL_ARM64_BRANCH19, IMAGE_REL_ARM64_BRANCH26, IMAGE_REL_ARM64_PAGEBASE_REL21,
    IMAGE_REL_ARM64_PAGEOFFSET_12A, IMAGE_REL_ARM64_PAGEOFFSET_12L, IMAGE_REL_ARM64_REL21,
    IMAGE_REL_ARM64_REL32, IMAGE_REL_ARM64_SECREL, IMAGE_REL_ARM64_SECREL_HIGH12A,
    IMAGE_REL_ARM64_SECREL_LOW12A, IMAGE_REL_ARM64_SECREL_LOW12L, IMAGE_REL_ARM64_SECTION,
    IMAGE_SYM_ABSOLUTE, Symbol,
};
use bald_pe_write_plan::{
    Def, IMAGE_REL_BASED_ABSOLUTE, IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGHLOW, Placement,
    RelocTarget,
};
use rustc_hash::FxHashMap;

pub struct RelocTargetContext<'a, 'data> {
    pub definitions: &'a FxHashMap<&'data [u8], Def>,
    pub alternate_names: &'a FxHashMap<&'data [u8], &'data [u8]>,
    pub coff_weak: &'a FxHashMap<&'data [u8], &'data [u8]>,
    pub local_rvas: &'a [Option<u64>],
    pub placements: &'a [Placement],
    pub import_slot_rvas: &'a FxHashMap<String, u64>,
    pub thunk_rvas: &'a FxHashMap<String, u64>,
}

/// Resolve a relocation's target symbol to an image RVA and, when applicable,
/// the output section containing it.
pub fn resolve_target(
    o: &CoffObject,
    sym: &Symbol,
    idx: u32,
    context: &RelocTargetContext<'_, '_>,
) -> Result<RelocTarget> {
    // Same raw index as the caller's symbol lookup, and equally unchecked in
    // the object: bound it here too rather than trust the caller's copy.
    let slot = context.local_rvas.get(idx as usize).with_context(|| {
        format!(
            "{}: relocation names symbol {idx} but the table has {}",
            o.name,
            context.local_rvas.len()
        )
    })?;
    if let Some(rva) = *slot {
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
            rva,
            out: Some(placement.out),
        });
    }
    if sym.section_number == IMAGE_SYM_ABSOLUTE {
        return Ok(RelocTarget {
            rva: sym.value as u64,
            out: None,
        });
    }
    let original = o.symbol_name(sym);
    // Both spellings are conventional linker-defined symbols for the PE
    // image base. Their RVA is zero; absolute relocations add ImageBase in
    // `apply_reloc`, which produces the loader-visible virtual address.
    if matches!(original, b"__ImageBase" | b"__image_base__") {
        return Ok(RelocTarget { rva: 0, out: None });
    }
    let mut name = original;
    for _ in 0..=context.alternate_names.len() + context.coff_weak.len() {
        if let Some(d) = context.definitions.get(name) {
            return Ok(RelocTarget {
                rva: d.rva,
                out: Some(d.out),
            });
        }
        if let Some(&fallback_name) = context.coff_weak.get(name) {
            // GNU COFF uses IMAGE_WEAK_EXTERN_SEARCH_NOLIBRARY with an
            // absolute-zero fallback for optional hooks such as
            // `__cxa_pure_virtual`. Absolute symbols are intentionally absent
            // from `defs` (they have no output section), so resolve that aux
            // target directly instead of reporting the weak name undefined.
            if name == original
                && let Some(fallback_index) = o.weak_fallback_index(idx as usize)
                && let Some(fallback) = o.symbols.get(fallback_index as usize)
                && fallback.section_number == IMAGE_SYM_ABSOLUTE
            {
                return Ok(RelocTarget {
                    rva: fallback.value as u64,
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
                    rva: slot,
                    out: None,
                });
            }
        } else if let Some(&t) = context.thunk_rvas.get(ns.as_ref()) {
            return Ok(RelocTarget { rva: t, out: None });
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
pub fn check_field(file_len: usize, field: usize, width: usize) -> Result<()> {
    match field.checked_add(width) {
        Some(end) if end <= file_len => Ok(()),
        _ => bail!(
            "relocation field at {field:#x} (+{width} bytes) is outside the {file_len:#x}-byte image"
        ),
    }
}

pub fn read32(b: &[u8], o: usize) -> i64 {
    i32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as i64
}
pub fn write32(b: &mut [u8], o: usize, v: i64) {
    b[o..o + 4].copy_from_slice(&(v as i32).to_le_bytes());
}

#[derive(Clone, Copy)]
pub struct RelocInput {
    pub machine: u16,
    pub field: usize,
    pub rtype: u16,
    pub target_rva: u64,
    pub target_section_offset: Option<u64>,
    pub target_section_number: Option<u16>,
    pub site_rva: u64,
    pub image_base: u64,
}

pub fn apply_reloc(
    file: &mut [u8],
    input: RelocInput,
    base_relocs: &mut Vec<(u64, u16)>,
) -> Result<()> {
    if input.machine == IMAGE_FILE_MACHINE_ARM64 {
        return apply_reloc_arm64(file, input, base_relocs);
    }
    let RelocInput {
        machine: _,
        field,
        rtype,
        target_rva,
        target_section_offset,
        target_section_number,
        site_rva,
        image_base,
    } = input;
    let s = target_rva as i64;
    let p = site_rva as i64;
    // ABSOLUTE touches no bytes; SECTION takes two, ADDR64 eight, and the
    // remaining implemented AMD64 forms four. An unsupported type still falls
    // to the bail! arm below.
    match rtype {
        IMAGE_REL_AMD64_ABSOLUTE => {}
        IMAGE_REL_AMD64_SECTION => check_field(file.len(), field, 2)?,
        IMAGE_REL_AMD64_ADDR64 => check_field(file.len(), field, 8)?,
        _ => check_field(file.len(), field, 4)?,
    }
    match rtype {
        IMAGE_REL_AMD64_ABSOLUTE => {}
        IMAGE_REL_AMD64_REL32
        | IMAGE_REL_AMD64_REL32_1
        | IMAGE_REL_AMD64_REL32_2
        | IMAGE_REL_AMD64_REL32_3
        | IMAGE_REL_AMD64_REL32_4
        | IMAGE_REL_AMD64_REL32_5 => {
            let extra = (rtype - IMAGE_REL_AMD64_REL32) as i64;
            let a = read32(file, field);
            write32(file, field, a + s - p - 4 - extra);
        }
        IMAGE_REL_AMD64_ADDR32NB => {
            let a = read32(file, field);
            write32(file, field, a + s);
        }
        IMAGE_REL_AMD64_ADDR32 => {
            let a = read32(file, field);
            write32(file, field, a + s + image_base as i64);
            base_relocs.push((site_rva, IMAGE_REL_BASED_HIGHLOW));
        }
        IMAGE_REL_AMD64_ADDR64 => {
            let a = i64::from_le_bytes(file[field..field + 8].try_into().unwrap());
            let v = a.wrapping_add(s).wrapping_add(image_base as i64);
            file[field..field + 8].copy_from_slice(&v.to_le_bytes());
            base_relocs.push((site_rva, IMAGE_REL_BASED_DIR64));
        }
        IMAGE_REL_AMD64_SECREL => {
            let offset = target_section_offset
                .context("AMD64 SECREL relocation targets a non-section symbol")?;
            let value = u32::try_from(offset)
                .context("AMD64 SECREL target exceeds 32-bit section offset")?;
            let addend = read_u32(file, field);
            write_u32(file, field, addend.wrapping_add(value));
        }
        IMAGE_REL_AMD64_SECTION => {
            let section = target_section_number
                .context("AMD64 SECTION relocation targets a non-section symbol")?;
            let addend = u16::from_le_bytes(file[field..field + 2].try_into().unwrap());
            file[field..field + 2].copy_from_slice(&addend.wrapping_add(section).to_le_bytes());
        }
        other => bail!("unsupported AMD64 relocation type {other:#x}"),
    }
    Ok(())
}

pub fn read_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
pub fn write_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

/// Add an ARM64 instruction relocation value to an existing imm12 field.
/// `range_limit` removes high encoded bits that would extend beyond the
/// relocation's byte range after a load/store scale is applied.
pub fn apply_arm64_imm12(file: &mut [u8], field: usize, imm: u64, range_limit: u32) {
    let mut orig = read_u32(file, field);
    let encoded = imm.wrapping_add(((orig >> 10) & 0xfff) as u64);
    orig &= !(0xfff << 10);
    let mask = 0xfff >> range_limit;
    write_u32(file, field, orig | (((encoded as u32) & mask) << 10));
}

/// Patch an ARM64 unsigned-immediate load/store. Scalar accesses encode
/// log2(size) in bits 31:30; a 128-bit SIMD/FP access uses an additional pair
/// of opcode bits and therefore has scale 4 despite size bits 00.
pub fn apply_arm64_ldr_offset(file: &mut [u8], field: usize, byte_offset: u64) -> Result<()> {
    let orig = read_u32(file, field);
    let mut scale = orig >> 30;
    if orig & 0x0480_0000 == 0x0480_0000 {
        scale += 4;
    }
    if byte_offset & ((1u64 << scale) - 1) != 0 {
        bail!("misaligned ARM64 load/store relocation offset {byte_offset:#x}");
    }
    apply_arm64_imm12(file, field, byte_offset >> scale, scale);
    Ok(())
}

/// Patch ADR/ADRP while preserving the signed implicit addend already encoded
/// in the instruction's split 21-bit immediate.
pub fn apply_arm64_addr(file: &mut [u8], field: usize, s: i64, p: i64, shift: u32) {
    let orig = read_u32(file, field);
    let encoded = (((orig >> 29) & 0x3) | ((orig >> 3) & 0x1f_fffc)) as i64;
    let addend = (encoded << 43) >> 43;
    let imm = ((s + addend) >> shift) - (p >> shift);
    let cleared = orig & !((0x3 << 29) | (0x7ffff << 5));
    write_u32(
        file,
        field,
        cleared | (((imm as u32) & 0x3) << 29) | ((((imm as u32) >> 2) & 0x7ffff) << 5),
    );
}

pub fn fits_signed(value: i64, bits: u32) -> bool {
    let limit = 1i64 << (bits - 1);
    (-limit..limit).contains(&value)
}

pub fn arm64_branch_bits(rtype: u16) -> Option<u32> {
    match rtype {
        IMAGE_REL_ARM64_BRANCH26 => Some(28),
        IMAGE_REL_ARM64_BRANCH19 => Some(21),
        IMAGE_REL_ARM64_BRANCH14 => Some(16),
        _ => None,
    }
}

pub fn arm64_branch_offset_fits(delta: i64, bits: u32) -> bool {
    delta & 3 == 0 && fits_signed(delta, bits)
}

pub fn check_arm64_branch_offset(delta: i64, bits: u32, name: &str) -> Result<()> {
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
    check_field(file.len(), field, 12)?;
    let target32 = u32::try_from(target_rva).context("ARM64 thunk target exceeds 32-bit PE RVA")?;
    let page_delta = (target_rva as i64 >> 12) - (thunk_rva as i64 >> 12);
    if !fits_signed(page_delta, 21) {
        bail!("ARM64 range-extension thunk target is outside ADRP's +/-4 GiB range");
    }
    let encoded = page_delta as u32;
    let adrp = 0x9000_0010u32 | ((encoded & 0x3) << 29) | (((encoded >> 2) & 0x7ffff) << 5);
    let add = 0x9100_0210u32 | ((target32 & 0xfff) << 10);
    write_u32(file, field, adrp);
    write_u32(file, field + 4, add);
    write_u32(file, field + 8, 0xd61f_0200); // br x16
    Ok(())
}

/// Apply an ARM64 COFF relocation. Page-relative forms (ADRP/ADD/LDR, branches)
/// are position-independent within the image and need no base relocation; only
/// the absolute ADDR32/ADDR64 forms do. Instruction immediates are inserted by
/// read-modify-write so register/opcode bits survive.
pub fn apply_reloc_arm64(
    file: &mut [u8],
    input: RelocInput,
    base_relocs: &mut Vec<(u64, u16)>,
) -> Result<()> {
    let RelocInput {
        machine: _,
        field,
        rtype,
        target_rva,
        target_section_offset,
        target_section_number,
        site_rva,
        image_base,
    } = input;
    let s = target_rva as i64;
    let p = site_rva as i64;
    // Same width rule as the AMD64 path: ABSOLUTE touches nothing, SECTION
    // takes two, ADDR64 eight, and every other implemented form four.
    match rtype {
        IMAGE_REL_ARM64_ABSOLUTE => {}
        IMAGE_REL_ARM64_SECTION => check_field(file.len(), field, 2)?,
        IMAGE_REL_ARM64_ADDR64 => check_field(file.len(), field, 8)?,
        _ => check_field(file.len(), field, 4)?,
    }
    match rtype {
        IMAGE_REL_ARM64_ABSOLUTE => {}
        IMAGE_REL_ARM64_ADDR32NB => {
            let a = read32(file, field);
            write32(file, field, a + s);
        }
        IMAGE_REL_ARM64_ADDR32 => {
            let a = read32(file, field);
            write32(file, field, a + s + image_base as i64);
            base_relocs.push((site_rva, IMAGE_REL_BASED_HIGHLOW));
        }
        IMAGE_REL_ARM64_ADDR64 => {
            let a = i64::from_le_bytes(file[field..field + 8].try_into().unwrap());
            let v = a.wrapping_add(s).wrapping_add(image_base as i64);
            file[field..field + 8].copy_from_slice(&v.to_le_bytes());
            base_relocs.push((site_rva, IMAGE_REL_BASED_DIR64));
        }
        // ADRP: 21-bit page delta, encoded as immlo (bits 30:29) + immhi (23:5).
        IMAGE_REL_ARM64_PAGEBASE_REL21 => {
            apply_arm64_addr(file, field, s, p, 12);
        }
        // ADR: like ADRP without the page shift.
        IMAGE_REL_ARM64_REL21 => {
            apply_arm64_addr(file, field, s, p, 0);
        }
        // ADD/SUB imm12 — the low 12 bits of the target, into bits 21:10.
        IMAGE_REL_ARM64_PAGEOFFSET_12A => {
            apply_arm64_imm12(file, field, (s as u64) & 0xfff, 0);
        }
        // LDR/STR imm12 — low 12 bits scaled by the access size (bits 31:30).
        IMAGE_REL_ARM64_PAGEOFFSET_12L => {
            apply_arm64_ldr_offset(file, field, (s as u64) & 0xfff)?;
        }
        // B/BL: 26-bit signed word offset into bits 25:0.
        IMAGE_REL_ARM64_BRANCH26 => {
            let delta = s - p;
            check_arm64_branch_offset(delta, 28, "BRANCH26")?;
            let imm = ((delta >> 2) & 0x3ff_ffff) as u32;
            let orig = read_u32(file, field);
            write_u32(file, field, (orig & !0x3ff_ffff) | imm);
        }
        // B.cond / CBZ: 19-bit offset into bits 23:5.
        IMAGE_REL_ARM64_BRANCH19 => {
            let delta = s - p;
            check_arm64_branch_offset(delta, 21, "BRANCH19")?;
            let imm = ((delta >> 2) & 0x7ffff) as u32;
            let orig = read_u32(file, field);
            write_u32(file, field, (orig & !(0x7ffff << 5)) | (imm << 5));
        }
        // TBZ/TBNZ: 14-bit offset into bits 18:5.
        IMAGE_REL_ARM64_BRANCH14 => {
            let delta = s - p;
            check_arm64_branch_offset(delta, 16, "BRANCH14")?;
            let imm = ((delta >> 2) & 0x3fff) as u32;
            let orig = read_u32(file, field);
            write_u32(file, field, (orig & !(0x3fff << 5)) | (imm << 5));
        }
        IMAGE_REL_ARM64_REL32 => {
            let a = read32(file, field);
            write32(file, field, a + s - p - 4);
        }
        IMAGE_REL_ARM64_SECREL => {
            let offset = target_section_offset
                .context("ARM64 SECREL relocation targets a non-section symbol")?;
            let value = u32::try_from(offset)
                .context("ARM64 SECREL target exceeds 32-bit section offset")?;
            let addend = read_u32(file, field);
            write_u32(file, field, addend.wrapping_add(value));
        }
        // ADD/ADDS immediate: bits 0:11 or 12:23 of the target's offset in
        // its output section are inserted into instruction bits 21:10.
        IMAGE_REL_ARM64_SECREL_LOW12A => {
            let offset = target_section_offset
                .context("ARM64 split SECREL relocation targets a non-section symbol")?;
            apply_arm64_imm12(file, field, offset & 0xfff, 0);
        }
        IMAGE_REL_ARM64_SECREL_HIGH12A => {
            let offset = target_section_offset
                .context("ARM64 split SECREL relocation targets a non-section symbol")?;
            let mut orig = read_u32(file, field);
            let addend = ((orig >> 10) & 0xfff) as u64;
            let imm = (offset + addend) >> 12;
            if imm > 0xfff {
                bail!("ARM64 SECREL_HIGH12A target exceeds 24-bit section offset");
            }
            orig &= !(0xfff << 10);
            write_u32(file, field, orig | ((imm as u32) << 10));
        }
        // LDR/STR unsigned immediate: the low 12 bits of the section offset,
        // scaled by the access size encoded in instruction bits 31:30.
        IMAGE_REL_ARM64_SECREL_LOW12L => {
            let offset = target_section_offset
                .context("ARM64 split SECREL relocation targets a non-section symbol")?;
            apply_arm64_ldr_offset(file, field, offset & 0xfff)?;
        }
        IMAGE_REL_ARM64_SECTION => {
            let section = target_section_number
                .context("ARM64 SECTION relocation targets a non-section symbol")?;
            let addend = u16::from_le_bytes(file[field..field + 2].try_into().unwrap());
            file[field..field + 2].copy_from_slice(&addend.wrapping_add(section).to_le_bytes());
        }
        other => bail!("unsupported ARM64 relocation type {other:#x}"),
    }
    Ok(())
}

/// Build the `.reloc` section from collected base-relocation sites, grouped
/// into per-4KB-page blocks (each block 4-byte aligned).
pub fn build_reloc(sites: &[(u64, u16)]) -> Vec<u8> {
    if sites.is_empty() {
        return Vec::new();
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
            entries.push((kind << 12) | (rva - page) as u16);
            i += 1;
        }
        if entries.len() % 2 == 1 {
            entries.push(IMAGE_REL_BASED_ABSOLUTE << 12); // pad to 4-byte
        }
        let block_size = 8 + entries.len() * 2;
        out.extend_from_slice(&(page as u32).to_le_bytes());
        out.extend_from_slice(&(block_size as u32).to_le_bytes());
        for e in entries {
            out.extend_from_slice(&e.to_le_bytes());
        }
    }
    out
}
