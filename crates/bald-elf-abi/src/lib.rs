//! Fixed-layout ELF records shared by readers and writers.

pub mod labels;

use bytemuck::{Pod, Zeroable};

const ELFCLASS32: u8 = 1;
const SHN_UNDEF: u16 = 0;
const SHN_ABS: u16 = 0xfff1;
const SHN_COMMON: u16 = 0xfff2;

// Symbol-version records (.gnu.version_d and .gnu.version_r).
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C)]
pub struct Verdef {
    pub vd_version: u16,
    pub vd_flags: u16,
    pub vd_ndx: u16,
    pub vd_cnt: u16,
    pub vd_hash: u32,
    pub vd_aux: u32,
    pub vd_next: u32,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C)]
pub struct Verdaux {
    pub vda_name: u32,
    pub vda_next: u32,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C)]
pub struct Verneed {
    pub vn_version: u16,
    pub vn_cnt: u16,
    pub vn_file: u32,
    pub vn_aux: u32,
    pub vn_next: u32,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C)]
pub struct Vernaux {
    pub vna_hash: u32,
    pub vna_flags: u16,
    pub vna_other: u16,
    pub vna_name: u32,
    pub vna_next: u32,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Ehdr {
    pub e_ident: [u8; 16],
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Ehdr32 {
    pub(crate) e_ident: [u8; 16],
    pub(crate) e_type: u16,
    pub(crate) e_machine: u16,
    pub(crate) e_version: u32,
    pub(crate) e_entry: u32,
    pub(crate) e_phoff: u32,
    pub(crate) e_shoff: u32,
    pub(crate) e_flags: u32,
    pub(crate) e_ehsize: u16,
    pub(crate) e_phentsize: u16,
    pub(crate) e_phnum: u16,
    pub(crate) e_shentsize: u16,
    pub(crate) e_shnum: u16,
    pub(crate) e_shstrndx: u16,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Shdr32 {
    pub(crate) sh_name: u32,
    pub(crate) sh_type: u32,
    pub(crate) sh_flags: u32,
    pub(crate) sh_addr: u32,
    pub(crate) sh_offset: u32,
    pub(crate) sh_size: u32,
    pub(crate) sh_link: u32,
    pub(crate) sh_info: u32,
    pub(crate) sh_addralign: u32,
    pub(crate) sh_entsize: u32,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Phdr32 {
    pub(crate) p_type: u32,
    pub(crate) p_offset: u32,
    pub(crate) p_vaddr: u32,
    pub(crate) p_paddr: u32,
    pub(crate) p_filesz: u32,
    pub(crate) p_memsz: u32,
    pub(crate) p_flags: u32,
    pub(crate) p_align: u32,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Sym32 {
    pub(crate) st_name: u32,
    pub(crate) st_value: u32,
    pub(crate) st_size: u32,
    pub(crate) st_info: u8,
    pub(crate) st_other: u8,
    pub(crate) st_shndx: u16,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Rel32 {
    pub(crate) r_offset: u32,
    pub(crate) r_info: u32,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Rela32 {
    pub(crate) r_offset: u32,
    pub(crate) r_info: u32,
    pub(crate) r_addend: i32,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Dyn32 {
    pub(crate) d_tag: i32,
    pub(crate) d_val: u32,
}

pub(crate) const EHDR32_SIZE: u64 = 52;
pub(crate) const PHDR32_SIZE: u64 = 32;
pub(crate) const SHDR32_SIZE: u64 = 40;

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Shdr {
    pub sh_name: u32,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u64,
    pub sh_entsize: u64,
}

#[inline]
pub fn valid_section_header_entsize(shoff: u64, shentsize: u16) -> bool {
    (shoff == 0) | (shentsize as usize == std::mem::size_of::<Shdr>())
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C)]
pub struct Chdr {
    pub ch_type: u32,
    pub ch_reserved: u32,
    pub ch_size: u64,
    pub ch_addralign: u64,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Sym {
    pub st_name: u32,
    pub st_info: u8,
    pub st_other: u8,
    pub st_shndx: u16,
    pub st_value: u64,
    pub st_size: u64,
}

impl Sym {
    #[inline]
    pub fn binding(&self) -> u8 {
        self.st_info >> 4
    }

    #[inline]
    pub fn sym_type(&self) -> u8 {
        self.st_info & 0xf
    }

    #[inline]
    pub fn is_undef(&self) -> bool {
        self.st_shndx == SHN_UNDEF
    }

    #[inline]
    pub fn is_common(&self) -> bool {
        self.st_shndx == SHN_COMMON
    }

    #[inline]
    pub fn is_abs(&self) -> bool {
        self.st_shndx == SHN_ABS
    }
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Rela {
    pub r_offset: u64,
    pub r_info: u64,
    pub r_addend: i64,
}

impl Rela {
    #[inline]
    pub fn sym(&self) -> u32 {
        u32::try_from(self.r_info >> 32).expect("upper ELF64 r_info half fits u32")
    }

    #[inline]
    pub fn rtype(&self) -> u32 {
        u32::try_from(self.r_info & u64::from(u32::MAX)).expect("masked ELF64 r_info half fits u32")
    }
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C)]
pub struct Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C)]
pub struct Dyn {
    pub d_tag: i64,
    pub d_val: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Elf32RangeError {
    field: &'static str,
}

impl Elf32RangeError {
    pub const fn new(field: &'static str) -> Self {
        Self { field }
    }
}

impl std::fmt::Display for Elf32RangeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} does not fit the ELF32 representation", self.field)
    }
}

impl std::error::Error for Elf32RangeError {}

fn elf32_u32(value: u64, field: &'static str) -> Result<u32, Elf32RangeError> {
    u32::try_from(value).map_err(|_| Elf32RangeError::new(field))
}

fn elf32_i32(value: i64, field: &'static str) -> Result<i32, Elf32RangeError> {
    i32::try_from(value).map_err(|_| Elf32RangeError::new(field))
}

impl TryFrom<&Ehdr> for Ehdr32 {
    type Error = Elf32RangeError;

    fn try_from(e: &Ehdr) -> Result<Ehdr32, Self::Error> {
        let mut ident = e.e_ident;
        ident[4] = ELFCLASS32;
        Ok(Ehdr32 {
            e_ident: ident,
            e_type: e.e_type,
            e_machine: e.e_machine,
            e_version: e.e_version,
            e_entry: elf32_u32(e.e_entry, "ELF entry address")?,
            e_phoff: elf32_u32(e.e_phoff, "program-header offset")?,
            e_shoff: elf32_u32(e.e_shoff, "section-header offset")?,
            e_flags: e.e_flags,
            e_ehsize: u16::try_from(EHDR32_SIZE).expect("ELF32 header size fits u16"),
            e_phentsize: if e.e_phnum == 0 {
                0
            } else {
                u16::try_from(PHDR32_SIZE).expect("ELF32 program-header size fits u16")
            },
            e_phnum: e.e_phnum,
            e_shentsize: if e.e_shentsize == 0 {
                0
            } else {
                u16::try_from(SHDR32_SIZE).expect("ELF32 section-header size fits u16")
            },
            e_shnum: e.e_shnum,
            e_shstrndx: e.e_shstrndx,
        })
    }
}

impl TryFrom<&Shdr> for Shdr32 {
    type Error = Elf32RangeError;

    fn try_from(s: &Shdr) -> Result<Shdr32, Self::Error> {
        Ok(Shdr32 {
            sh_name: s.sh_name,
            sh_type: s.sh_type,
            sh_flags: elf32_u32(s.sh_flags, "section flags")?,
            sh_addr: elf32_u32(s.sh_addr, "section address")?,
            sh_offset: elf32_u32(s.sh_offset, "section offset")?,
            sh_size: elf32_u32(s.sh_size, "section size")?,
            sh_link: s.sh_link,
            sh_info: s.sh_info,
            sh_addralign: elf32_u32(s.sh_addralign, "section alignment")?,
            sh_entsize: elf32_u32(s.sh_entsize, "section entry size")?,
        })
    }
}

impl TryFrom<&Phdr> for Phdr32 {
    type Error = Elf32RangeError;

    fn try_from(p: &Phdr) -> Result<Phdr32, Self::Error> {
        Ok(Phdr32 {
            p_type: p.p_type,
            p_offset: elf32_u32(p.p_offset, "segment offset")?,
            p_vaddr: elf32_u32(p.p_vaddr, "segment virtual address")?,
            p_paddr: elf32_u32(p.p_paddr, "segment physical address")?,
            p_filesz: elf32_u32(p.p_filesz, "segment file size")?,
            p_memsz: elf32_u32(p.p_memsz, "segment memory size")?,
            p_flags: p.p_flags,
            p_align: elf32_u32(p.p_align, "segment alignment")?,
        })
    }
}

impl TryFrom<&Sym> for Sym32 {
    type Error = Elf32RangeError;

    fn try_from(s: &Sym) -> Result<Sym32, Self::Error> {
        Ok(Sym32 {
            st_name: s.st_name,
            // TLS values are offsets and may be negative before the TLS segment.
            st_value: if s.st_info & 0xf == 6 && (-(i64::from(u32::MAX))..0).contains(&(s.st_value as i64)) {
                s.st_value as u32
            } else {
                elf32_u32(s.st_value, "symbol value")?
            },
            st_size: elf32_u32(s.st_size, "symbol size")?,
            st_info: s.st_info,
            st_other: s.st_other,
            st_shndx: s.st_shndx,
        })
    }
}

impl TryFrom<&Dyn> for Dyn32 {
    type Error = Elf32RangeError;

    fn try_from(d: &Dyn) -> Result<Dyn32, Self::Error> {
        Ok(Dyn32 { d_tag: elf32_i32(d.d_tag, "dynamic tag")?, d_val: elf32_u32(d.d_val, "dynamic value")? })
    }
}

impl TryFrom<&Rela> for Rel32 {
    type Error = Elf32RangeError;

    fn try_from(r: &Rela) -> Result<Rel32, Self::Error> {
        let symbol = r.sym();
        if symbol > 0x00ff_ffff {
            return Err(Elf32RangeError::new("relocation symbol index"));
        }
        let relocation_type = r.rtype();
        if relocation_type > 0xff {
            return Err(Elf32RangeError::new("relocation type"));
        }
        Ok(Rel32 { r_offset: elf32_u32(r.r_offset, "relocation offset")?, r_info: (symbol << 8) | relocation_type })
    }
}

/// Elf32_Rela (RV32). An addend is a 32-bit quantity the target adds modulo
/// 2^32, so an unsigned address above i32::MAX is as representable as a
/// negative offset.
impl TryFrom<&Rela> for Rela32 {
    type Error = Elf32RangeError;

    fn try_from(r: &Rela) -> Result<Rela32, Self::Error> {
        let rel = Rel32::try_from(r)?;
        let addend = r.r_addend;
        if !(i64::from(i32::MIN)..=i64::from(u32::MAX)).contains(&addend) {
            return Err(Elf32RangeError::new("relocation addend"));
        }
        Ok(Rela32 { r_offset: rel.r_offset, r_info: rel.r_info, r_addend: addend as i32 })
    }
}

/// Write `r` as the target's 32-bit record — Elf32_Rela when `rela`, else
/// Elf32_Rel — at the start of `out`, returning the bytes written.
pub fn put_reloc32(out: &mut [u8], r: &Rela, rela: bool) -> Result<usize, Elf32RangeError> {
    if rela {
        let record = Rela32::try_from(r)?;
        out[..12].copy_from_slice(bytemuck::bytes_of(&record));
        Ok(12)
    } else {
        let record = Rel32::try_from(r)?;
        out[..8].copy_from_slice(bytemuck::bytes_of(&record));
        Ok(8)
    }
}

#[cfg(test)]
impl Rel32 {
    fn try_new(offset: u64, symbol: u32, relocation_type: u32) -> Result<Self, Elf32RangeError> {
        let relocation =
            Rela { r_offset: offset, r_info: (u64::from(symbol) << 32) | u64::from(relocation_type), r_addend: 0 };
        Self::try_from(&relocation)
    }

    fn sym(&self) -> u32 {
        self.r_info >> 8
    }

    fn rel_type(&self) -> u32 {
        self.r_info & 0xff
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf32_header_rejects_large_offsets() {
        let mut header = Ehdr::zeroed();
        header.e_phoff = u64::from(u32::MAX) + 1;
        assert_eq!(Ehdr32::try_from(&header).unwrap_err(), Elf32RangeError::new("program-header offset"));
    }

    #[test]
    fn elf32_records_reject_large_values() {
        let mut section = Shdr::zeroed();
        section.sh_size = u64::from(u32::MAX) + 1;
        assert_eq!(Shdr32::try_from(&section).unwrap_err(), Elf32RangeError::new("section size"));

        let mut segment = Phdr::zeroed();
        segment.p_vaddr = u64::from(u32::MAX) + 1;
        assert_eq!(Phdr32::try_from(&segment).unwrap_err(), Elf32RangeError::new("segment virtual address"));

        let mut symbol = Sym::zeroed();
        symbol.st_value = u64::from(u32::MAX) + 1;
        assert_eq!(Sym32::try_from(&symbol).unwrap_err(), Elf32RangeError::new("symbol value"));

        let dynamic = Dyn { d_tag: i64::from(i32::MAX) + 1, d_val: 0 };
        assert_eq!(Dyn32::try_from(&dynamic).unwrap_err(), Elf32RangeError::new("dynamic tag"));
    }

    #[test]
    fn elf32_tls_symbols_keep_wrapped_negative_offsets() {
        let mut symbol = Sym::zeroed();
        symbol.st_info = 6;
        symbol.st_value = (-0x1018i64) as u64;
        let encoded = Sym32::try_from(&symbol).unwrap();
        let value = encoded.st_value;
        assert_eq!(value, 0xffff_efe8);
        symbol.st_info = 2;
        assert_eq!(Sym32::try_from(&symbol).unwrap_err(), Elf32RangeError::new("symbol value"));
    }

    #[test]
    fn elf32_relocation_preserves_valid_packed_fields() {
        let relocation = Rel32::try_new(u64::from(u32::MAX), 0x00ff_ffff, 0xff).unwrap();
        let offset = relocation.r_offset;
        assert_eq!(offset, u32::MAX);
        assert_eq!(relocation.sym(), 0x00ff_ffff);
        assert_eq!(relocation.rel_type(), 0xff);
    }

    #[test]
    fn elf32_rela_keeps_addends_modulo_two_to_the_32() {
        let mut out = [0u8; 12];
        for (addend, stored) in [(-4i64, -4i32), (0x8000_1000, 0x8000_1000u32 as i32)] {
            let relocation = Rela { r_offset: 0x1000, r_info: (7 << 32) | 3, r_addend: addend };
            assert_eq!(put_reloc32(&mut out, &relocation, true).unwrap(), 12);
            let record: Rela32 = bytemuck::pod_read_unaligned(&out);
            let (offset, info, value) = (record.r_offset, record.r_info, record.r_addend);
            assert_eq!((offset, info, value), (0x1000, (7 << 8) | 3, stored));
        }
        let too_far = Rela { r_offset: 0, r_info: 3, r_addend: i64::from(u32::MAX) + 1 };
        assert_eq!(Rela32::try_from(&too_far).unwrap_err(), Elf32RangeError::new("relocation addend"));
        // REL keeps only the offset and info words.
        assert_eq!(put_reloc32(&mut out, &too_far, false).unwrap(), 8);
    }

    #[test]
    fn elf32_relocation_rejects_packed_field_overflow() {
        assert_eq!(Rel32::try_new(0, 0x0100_0000, 1).unwrap_err(), Elf32RangeError::new("relocation symbol index"));
        assert_eq!(Rel32::try_new(0, 1, 0x100).unwrap_err(), Elf32RangeError::new("relocation type"));
    }
}
