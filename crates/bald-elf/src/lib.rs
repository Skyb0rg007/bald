//! Zero-copy ELF64 little-endian definitions.
//!
//! Input files are mmapped and these `Pod` structs are cast directly onto the
//! mapped bytes — no parsing into intermediate representations, no copies.

#![allow(dead_code)]

use bytemuck::{Pod, Zeroable};

pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EV_CURRENT: u8 = 1;

pub const ET_REL: u16 = 1;
pub const ET_EXEC: u16 = 2;

pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;

/// Target architecture of the link, inferred from the input objects.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arch {
    X86_64,
    Aarch64,
    Riscv64,
}

impl Arch {
    pub fn from_machine(m: u16) -> Option<Arch> {
        match m {
            EM_X86_64 => Some(Arch::X86_64),
            EM_AARCH64 => Some(Arch::Aarch64),
            EM_RISCV => Some(Arch::Riscv64),
            _ => None,
        }
    }
    pub fn e_machine(self) -> u16 {
        match self {
            Arch::X86_64 => EM_X86_64,
            Arch::Aarch64 => EM_AARCH64,
            Arch::Riscv64 => EM_RISCV,
        }
    }
    /// Default maximum page size (segment alignment). aarch64 images use
    /// 64 KiB so they load on kernels with any of the 4/16/64 KiB page sizes;
    /// riscv64 uses 4 KiB like x86-64.
    pub fn default_max_page_size(self) -> u64 {
        match self {
            Arch::X86_64 | Arch::Riscv64 => 0x1000,
            Arch::Aarch64 => 0x1_0000,
        }
    }

    // Dynamic relocation type numbers, per architecture. The link-time
    // machinery is otherwise arch-neutral; only these values differ.
    pub fn r_relative(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_RELATIVE,
            Arch::Aarch64 => R_AARCH64_RELATIVE,
            Arch::Riscv64 => R_RISCV_RELATIVE,
        }
    }
    pub fn r_glob_dat(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_GLOB_DAT,
            Arch::Aarch64 => R_AARCH64_GLOB_DAT,
            // riscv64 has no GLOB_DAT: a GOT entry for an imported symbol is
            // filled by a symbolic R_RISCV_64 dynamic relocation.
            Arch::Riscv64 => R_RISCV_64,
        }
    }
    pub fn r_jump_slot(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_JUMP_SLOT,
            Arch::Aarch64 => R_AARCH64_JUMP_SLOT,
            Arch::Riscv64 => R_RISCV_JUMP_SLOT,
        }
    }
    pub fn r_abs64(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_64,
            Arch::Aarch64 => R_AARCH64_ABS64,
            Arch::Riscv64 => R_RISCV_64,
        }
    }
    pub fn r_copy(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_COPY,
            Arch::Aarch64 => R_AARCH64_COPY,
            Arch::Riscv64 => R_RISCV_COPY,
        }
    }
    pub fn r_irelative(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_IRELATIVE,
            Arch::Aarch64 => R_AARCH64_IRELATIVE,
            Arch::Riscv64 => R_RISCV_IRELATIVE,
        }
    }
    /// Dynamic relocation writing a symbol's thread-pointer-relative offset
    /// into a GOT slot (initial-exec against an imported thread-local).
    pub fn r_tpoff64(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_TPOFF64,
            Arch::Aarch64 => R_AARCH64_TLS_TPREL64,
            Arch::Riscv64 => R_RISCV_TLS_TPREL64,
        }
    }
    /// Dynamic relocation that resolves a 16-byte TLS descriptor (the loader
    /// installs a resolver returning the TP-relative offset). riscv64 has no
    /// TLSDESC in the base ABI; this is unused there.
    pub fn r_tlsdesc(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_TLSDESC,
            Arch::Aarch64 => R_AARCH64_TLSDESC,
            Arch::Riscv64 => R_RISCV_TLSDESC,
        }
    }
    /// Dynamic relocation writing the module id half of a general-dynamic
    /// tls_index GOT entry.
    pub fn r_dtpmod(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_DTPMOD64,
            Arch::Aarch64 => R_AARCH64_TLS_DTPMOD64,
            Arch::Riscv64 => R_RISCV_TLS_DTPMOD64,
        }
    }
    /// Dynamic relocation writing the in-block-offset half of a tls_index.
    pub fn r_dtpoff(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_DTPOFF64,
            Arch::Aarch64 => R_AARCH64_TLS_DTPREL64,
            Arch::Riscv64 => R_RISCV_TLS_DTPREL64,
        }
    }
    /// Bias applied to a DTV-relative TLS offset.
    ///
    /// RISC-V stores in-block offsets biased by 0x800 (the psABI's
    /// TLS_DTV_OFFSET), and its `__tls_get_addr` adds the bias back, so an
    /// unbiased offset lands 2 KiB past the variable. GNU ld writes -0x800
    /// for the first variable in a block; x86-64 and aarch64 have no bias.
    pub fn dtv_bias(self) -> u64 {
        match self {
            Arch::X86_64 | Arch::Aarch64 => 0,
            Arch::Riscv64 => 0x800,
        }
    }
    /// Size of PLT0 (the resolver trampoline). Per-entry stubs are 16 bytes on
    /// all three. x86-64's PLT0 is 16 bytes; aarch64's and riscv64's are 32.
    pub fn plt0_size(self) -> u64 {
        match self {
            Arch::X86_64 => 16,
            Arch::Aarch64 | Arch::Riscv64 => 32,
        }
    }
    /// Number of reserved leading .got.plt entries. x86-64/aarch64 reserve 3
    /// (&_DYNAMIC, link_map, resolver); riscv64 reserves 2 (resolver,
    /// link_map — both loader-filled, so its .got.plt[0] is not &_DYNAMIC).
    pub fn got_plt_reserved(self) -> u64 {
        match self {
            Arch::X86_64 | Arch::Aarch64 => 3,
            Arch::Riscv64 => 2,
        }
    }
}

// Section types
pub const SHT_NULL: u32 = 0;
pub const SHT_PROGBITS: u32 = 1;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_RELA: u32 = 4;
/// Relocations without addends. None of bald's architectures use these for
/// code, but LLVM's call-graph profile section names its symbols with one.
pub const SHT_REL: u32 = 9;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_NOTE: u32 = 7;
pub const SHT_GROUP: u32 = 17;
/// Tables of function pointers the runtime walks before and after main.
pub const SHT_INIT_ARRAY: u32 = 14;
pub const SHT_FINI_ARRAY: u32 = 15;
pub const SHT_PREINIT_ARRAY: u32 = 16;
/// Extended section indices: a u32 per symtab entry, consulted when a
/// symbol's st_shndx is SHN_XINDEX (objects with more than ~65k sections).
pub const SHT_SYMTAB_SHNDX: u32 = 18;
pub const SHT_LLVM_ADDRSIG: u32 = 0x6fff_4c03;
/// A list of libraries the object asks the link to include, from
/// `#pragma comment(lib, ...)`. bald resolves against the link line, so it
/// reports these rather than obeying them.
pub const SHT_LLVM_DEPENDENT_LIBRARIES: u32 = 0x6fff_4c04;

// Section flags
pub const SHF_WRITE: u64 = 1 << 0;
pub const SHF_ALLOC: u64 = 1 << 1;
pub const SHF_EXECINSTR: u64 = 1 << 2;
pub const SHF_MERGE: u64 = 1 << 4;
pub const SHF_STRINGS: u64 = 1 << 5;
pub const SHF_INFO_LINK: u64 = 1 << 6;
pub const SHF_GROUP: u64 = 1 << 9;
pub const SHF_TLS: u64 = 1 << 10;
/// The section's output order must follow the order of the sections its
/// `sh_link` points at — how `-fpatchable-function-entry` keeps its table
/// parallel to the functions it describes.
pub const SHF_LINK_ORDER: u64 = 1 << 7;
/// Excluded from a final link — the section exists for a tool that reads
/// the object, not for the image.
pub const SHF_EXCLUDE: u64 = 0x8000_0000;
pub const SHF_COMPRESSED: u64 = 1 << 11;

// Compression header (Elf64_Chdr) ch_type values.
pub const ELFCOMPRESS_ZLIB: u32 = 1;
pub const ELFCOMPRESS_ZSTD: u32 = 2;

// Section group flags
pub const GRP_COMDAT: u32 = 1;

// Special section indexes
pub const SHN_UNDEF: u16 = 0;
pub const SHN_LORESERVE: u16 = 0xff00;
pub const SHN_ABS: u16 = 0xfff1;
pub const SHN_COMMON: u16 = 0xfff2;
pub const SHN_XINDEX: u16 = 0xffff;

// Symbol binding
pub const STB_LOCAL: u8 = 0;
pub const STB_GLOBAL: u8 = 1;
pub const STB_WEAK: u8 = 2;

// Symbol types
pub const STT_NOTYPE: u8 = 0;
pub const STT_OBJECT: u8 = 1;
pub const STT_FUNC: u8 = 2;
pub const STT_SECTION: u8 = 3;
pub const STT_FILE: u8 = 4;
pub const STT_COMMON: u8 = 5;
pub const STT_TLS: u8 = 6;
pub const STT_GNU_IFUNC: u8 = 10;
/// Index of EI_OSABI in e_ident, and the value GNU's tools stamp on any
/// object that uses a GNU extension (STT_GNU_IFUNC, STB_GNU_UNIQUE). Readers
/// decode those OS-specific values only when the object claims this ABI.
pub const EI_OSABI: usize = 7;
pub const ELFOSABI_GNU: u8 = 3;

// Dynamic section types
pub const SHT_HASH: u32 = 5;
pub const SHT_DYNAMIC: u32 = 6;
pub const SHT_DYNSYM: u32 = 11;
pub const SHT_GNU_HASH: u32 = 0x6fff_fff6;
pub const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;
pub const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
pub const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;

// Version index sentinels for .gnu.version entries.
pub const VER_NDX_LOCAL: u16 = 0;
pub const VER_NDX_GLOBAL: u16 = 1;
pub const VERSYM_HIDDEN: u16 = 0x8000;
pub const VER_FLG_BASE: u16 = 1;
pub const DT_VERDEF: i64 = 0x6fff_fffc;
pub const DT_VERDEFNUM: i64 = 0x6fff_fffd;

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

// Dynamic tags
pub const DT_NULL: i64 = 0;
pub const DT_NEEDED: i64 = 1;
pub const DT_PLTRELSZ: i64 = 2;
pub const DT_PLTGOT: i64 = 3;
pub const DT_HASH: i64 = 4;
pub const DT_STRTAB: i64 = 5;
pub const DT_SYMTAB: i64 = 6;
pub const DT_RELA: i64 = 7;
// RELR compact relative relocations (DT_RELR / .relr.dyn).
pub const DT_RELR: i64 = 0x24;
pub const DT_RELRSZ: i64 = 0x23;
pub const DT_RELRENT: i64 = 0x25;
pub const SHT_RELR: u32 = 19;
/// Android's spellings of the same thing, from before the generic ABI
/// adopted RELR. `--use-android-relr-tags` asks for these instead.
pub const SHT_ANDROID_RELR: u32 = 0x6fff_ff00;
pub const DT_ANDROID_RELR: i64 = 0x6fff_e000;
pub const DT_ANDROID_RELRSZ: i64 = 0x6fff_e001;
pub const DT_ANDROID_RELRENT: i64 = 0x6fff_e003;
/// The note Android's loader reads to decide whether to run a program with
/// memory tagging, and how.
pub const NT_ANDROID_TYPE_MEMTAG: u32 = 4;

/// STB_GNU_UNIQUE: a definition the loader must keep unique across every
/// object in the process, however many times it is defined.
pub const STB_GNU_UNIQUE: u8 = 10;

/// `--no-gnu-unique`: write such a symbol as an ordinary global. The
/// once-only rule is what keeps a `dlclose`d library's static data alive, so
/// dropping it is a request, never a default.
#[inline]
pub fn plain_binding(st_info: u8, gnu_unique: bool) -> u8 {
    if !gnu_unique && (st_info >> 4) == STB_GNU_UNIQUE {
        (STB_GLOBAL << 4) | (st_info & 0xf)
    } else {
        st_info
    }
}
/// LLVM's call-graph profile: 8-byte call counts whose caller and callee are
/// named by a pair of relocations against the section.
pub const SHT_LLVM_CALL_GRAPH_PROFILE: u32 = 0x6fff_4c09;
pub const DT_RELASZ: i64 = 8;
pub const DT_RELAENT: i64 = 9;
pub const DT_STRSZ: i64 = 10;
pub const DT_SYMENT: i64 = 11;
pub const DT_INIT: i64 = 12;
pub const DT_FINI: i64 = 13;
pub const DT_SONAME: i64 = 14;
pub const DT_RUNPATH: i64 = 29;
/// Filtee/auxiliary-filtee libraries (`--filter`, `--auxiliary`): the loader
/// looks in the named object for a symbol before (auxiliary) or instead of
/// (filter) this one's own definition.
pub const DT_FILTER: i64 = 0x7fff_ffff;
pub const DT_AUXILIARY: i64 = 0x7fff_fffd;
/// Audit libraries the loader must load for this object (`--audit`) and for
/// its dependencies (`--depaudit`).
pub const DT_AUDIT: i64 = 0x6fff_fefc;
pub const DT_DEPAUDIT: i64 = 0x6fff_fefb;
pub const DT_RPATH: i64 = 15;
pub const DT_INIT_ARRAY: i64 = 25;
pub const DT_FINI_ARRAY: i64 = 26;
pub const DT_INIT_ARRAYSZ: i64 = 27;
pub const DT_FINI_ARRAYSZ: i64 = 28;
pub const DT_PLTREL: i64 = 20;
pub const DT_DEBUG: i64 = 21;
pub const DT_JMPREL: i64 = 23;
pub const DT_FLAGS: i64 = 30;
pub const DT_GNU_HASH: i64 = 0x6fff_fef5;
pub const DT_VERSYM: i64 = 0x6fff_fff0;
pub const DT_VERNEED: i64 = 0x6fff_fffe;
pub const DT_VERNEEDNUM: i64 = 0x6fff_ffff;
pub const DT_FLAGS_1: i64 = 0x6fff_fffb;
pub const DF_SYMBOLIC: u64 = 0x2;
pub const DT_RELACOUNT: i64 = 0x6fff_fff9;
pub const DF_BIND_NOW: u64 = 0x8;
pub const DF_STATIC_TLS: u64 = 0x10;
/// DF_1_NOW duplicates DF_BIND_NOW in the DT_FLAGS_1 word. glibc honours
/// either, but hardening scanners read this one, so a binary that resolves
/// eagerly and says so only in DT_FLAGS reads as lazy-binding to them.
pub const DF_1_NOW: u64 = 0x0000_0001;
pub const DF_1_PIE: u64 = 0x0800_0000;
/// The DT_FLAGS_1 bits a link line can ask for by name (`-z nodelete` and
/// friends). Each is a promise to the loader about this object's lifetime or
/// binding, so the linker's only job is to carry the request through.
pub const DF_1_GLOBAL: u64 = 0x0000_0002;
pub const DF_1_GROUP: u64 = 0x0000_0004;
pub const DF_1_NODELETE: u64 = 0x0000_0008;
pub const DF_1_LOADFLTR: u64 = 0x0000_0010;
pub const DF_1_INITFIRST: u64 = 0x0000_0020;
pub const DF_1_NOOPEN: u64 = 0x0000_0040;
pub const DF_1_ORIGIN: u64 = 0x0000_0080;
pub const DF_1_INTERPOSE: u64 = 0x0000_0400;
pub const DF_1_NODEFLIB: u64 = 0x0000_0800;
pub const DF_1_NODUMP: u64 = 0x0000_1000;
/// DT_FLAGS: `$ORIGIN` processing is required for this object.
pub const DF_ORIGIN: u64 = 0x0000_0001;

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C)]
pub struct Dyn {
    pub d_tag: i64,
    pub d_val: u64,
}

// Program header types
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_PHDR: u32 = 6;
pub const PT_TLS: u32 = 7;
pub const PT_NOTE: u32 = 4;
pub const NT_GNU_BUILD_ID: u32 = 3;
/// `.note.package`, the freedesktop.org packaging-metadata note: owner
/// "FDO", descriptor the distribution's JSON.
pub const NT_FDO_PACKAGING_METADATA: u32 = 0xcafe_1a7e;
pub const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
pub const PT_GNU_STACK: u32 = 0x6474_e551;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;
pub const PT_GNU_PROPERTY: u32 = 0x6474_e553;

// .note.gnu.property program properties.
pub const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
pub const GNU_PROPERTY_UINT32_AND_LO: u32 = 0xb000_0000;
pub const GNU_PROPERTY_UINT32_AND_HI: u32 = 0xb000_7fff;
pub const GNU_PROPERTY_UINT32_OR_LO: u32 = 0xb000_8000;
pub const GNU_PROPERTY_UINT32_OR_HI: u32 = 0xb000_ffff;
/// x86 processor-specific AND properties (GNU_PROPERTY_X86_FEATURE_1_AND =
/// 0xc0000002 carries the CET bits: IBT, SHSTK).
pub const GNU_PROPERTY_X86_AND_LO: u32 = 0xc000_0000;
pub const GNU_PROPERTY_X86_AND_HI: u32 = 0xc000_7fff;
/// x86 NEEDED (0xc0008000..) and USED (0xc0010000..) properties both merge
/// with OR.
pub const GNU_PROPERTY_X86_OR_LO: u32 = 0xc000_8000;
pub const GNU_PROPERTY_X86_OR_HI: u32 = 0xc001_ffff;

// Program header flags
pub const PF_X: u32 = 1 << 0;
pub const PF_W: u32 = 1 << 1;
pub const PF_R: u32 = 1 << 2;

// x86-64 relocation types
pub const R_X86_64_NONE: u32 = 0;
pub const R_X86_64_64: u32 = 1;
pub const R_X86_64_PC32: u32 = 2;
pub const R_X86_64_GOT32: u32 = 3;
pub const R_X86_64_PLT32: u32 = 4;
pub const R_X86_64_COPY: u32 = 5;
pub const R_X86_64_GLOB_DAT: u32 = 6;
pub const R_X86_64_JUMP_SLOT: u32 = 7;
pub const R_X86_64_GOTPCREL: u32 = 9;
pub const R_X86_64_DTPMOD64: u32 = 16;
pub const R_X86_64_DTPOFF64: u32 = 17;
pub const R_X86_64_TPOFF64: u32 = 18;
pub const R_X86_64_TLSGD: u32 = 19;
pub const R_X86_64_TLSLD: u32 = 20;
pub const R_X86_64_DTPOFF32: u32 = 21;
pub const R_X86_64_GOTTPOFF: u32 = 22;
pub const R_X86_64_TPOFF32: u32 = 23;
pub const R_X86_64_GOTPC32_TLSDESC: u32 = 34;
pub const R_X86_64_TLSDESC_CALL: u32 = 35;
pub const R_X86_64_TLSDESC: u32 = 36;
pub const R_X86_64_32: u32 = 10;
pub const R_X86_64_32S: u32 = 11;
pub const R_X86_64_16: u32 = 12;
pub const R_X86_64_PC16: u32 = 13;
pub const R_X86_64_8: u32 = 14;
pub const R_X86_64_PC8: u32 = 15;
pub const R_X86_64_PC64: u32 = 24;
pub const R_X86_64_RELATIVE: u32 = 8;
pub const R_X86_64_IRELATIVE: u32 = 37;
pub const R_X86_64_GOTPC32: u32 = 26;
// Large code model (-mcmodel=large): 64-bit GOT-relative forms.
pub const R_X86_64_GOTOFF64: u32 = 25; // S + A - GOT
pub const R_X86_64_GOT64: u32 = 27; // G + A (64-bit GOT slot offset)
pub const R_X86_64_GOTPC64: u32 = 29; // GOT + A - P
pub const R_X86_64_PLTOFF64: u32 = 31; // L + A - GOT
pub const R_X86_64_GOTPCRELX: u32 = 41;
pub const R_X86_64_REX_GOTPCRELX: u32 = 42;

// aarch64 relocation types (static subset — dynamic/GOT/TLS arrive later).
pub const R_AARCH64_NONE: u32 = 0;
pub const R_AARCH64_ABS64: u32 = 257;
pub const R_AARCH64_ABS32: u32 = 258;
pub const R_AARCH64_ABS16: u32 = 259;
pub const R_AARCH64_PREL64: u32 = 260;
pub const R_AARCH64_PREL32: u32 = 261;
pub const R_AARCH64_PREL16: u32 = 262;
pub const R_AARCH64_MOVW_UABS_G0: u32 = 263;
pub const R_AARCH64_MOVW_UABS_G0_NC: u32 = 264;
pub const R_AARCH64_MOVW_UABS_G1: u32 = 265;
pub const R_AARCH64_MOVW_UABS_G1_NC: u32 = 266;
pub const R_AARCH64_MOVW_UABS_G2: u32 = 267;
pub const R_AARCH64_MOVW_UABS_G2_NC: u32 = 268;
pub const R_AARCH64_MOVW_UABS_G3: u32 = 269;
pub const R_AARCH64_ADR_PREL_LO21: u32 = 274;
pub const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
pub const R_AARCH64_ADR_PREL_PG_HI21_NC: u32 = 276;
pub const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
pub const R_AARCH64_LDST8_ABS_LO12_NC: u32 = 278;
pub const R_AARCH64_TSTBR14: u32 = 279;
pub const R_AARCH64_CONDBR19: u32 = 280;
pub const R_AARCH64_JUMP26: u32 = 282;
pub const R_AARCH64_CALL26: u32 = 283;
pub const R_AARCH64_LDST16_ABS_LO12_NC: u32 = 284;
pub const R_AARCH64_LDST32_ABS_LO12_NC: u32 = 285;
pub const R_AARCH64_LDST64_ABS_LO12_NC: u32 = 286;
pub const R_AARCH64_LDST128_ABS_LO12_NC: u32 = 299;
// GOT-relative (position-independent code loads addresses from the GOT).
pub const R_AARCH64_ADR_GOT_PAGE: u32 = 311;
pub const R_AARCH64_LD64_GOT_LO12_NC: u32 = 312;
/// GOT slot offset from the GOT's *page*, 15 bits, scaled by 8: the second
/// half of an `adrp`/`ldr` pair that addresses the GOT itself rather than the
/// symbol. GCC emits it for ordinary GOT access, so refusing it rejects
/// perfectly normal aarch64 objects.
pub const R_AARCH64_LD64_GOTPAGE_LO15: u32 = 313;
// TLS initial-exec: load the symbol's TP-relative offset from a GOT slot.
pub const R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21: u32 = 541;
pub const R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC: u32 = 542;
// TLS local-exec: the TP-relative offset is a link-time constant patched
// directly into ADD immediates (hi/lo 12-bit halves).
pub const R_AARCH64_TLSLE_ADD_TPREL_HI12: u32 = 549;
pub const R_AARCH64_TLSLE_ADD_TPREL_LO12: u32 = 550;
pub const R_AARCH64_TLSLE_ADD_TPREL_LO12_NC: u32 = 551;
// TLS general-dynamic via TLSDESC: an adrp/ldr/add/blr sequence that loads
// a 16-byte descriptor's address, kept in shared objects and relaxed to
// initial- or local-exec in executables.
pub const R_AARCH64_TLSDESC_ADR_PAGE21: u32 = 562;
pub const R_AARCH64_TLSDESC_LD64_LO12: u32 = 563;
pub const R_AARCH64_TLSDESC_ADD_LO12: u32 = 564;
pub const R_AARCH64_TLSDESC_CALL: u32 = 569;
// Dynamic relocation types (loader-applied).
pub const R_AARCH64_COPY: u32 = 1024;
pub const R_AARCH64_GLOB_DAT: u32 = 1025;
pub const R_AARCH64_JUMP_SLOT: u32 = 1026;
pub const R_AARCH64_RELATIVE: u32 = 1027;
pub const R_AARCH64_TLS_DTPMOD64: u32 = 1028;
pub const R_AARCH64_TLS_DTPREL64: u32 = 1029;
pub const R_AARCH64_TLS_TPREL64: u32 = 1030;
pub const R_AARCH64_TLSDESC: u32 = 1031;
pub const R_AARCH64_IRELATIVE: u32 = 1032;

// riscv64 relocations (github.com/riscv-non-isa/riscv-elf-psabi-doc).
pub const R_RISCV_NONE: u32 = 0;
pub const R_RISCV_32: u32 = 1;
pub const R_RISCV_64: u32 = 2;
pub const R_RISCV_RELATIVE: u32 = 3;
pub const R_RISCV_COPY: u32 = 4;
pub const R_RISCV_JUMP_SLOT: u32 = 5;
pub const R_RISCV_TLS_DTPMOD64: u32 = 7;
pub const R_RISCV_TLS_DTPREL64: u32 = 9;
pub const R_RISCV_TLS_TPREL64: u32 = 11;
pub const R_RISCV_TLSDESC: u32 = 12;
pub const R_RISCV_BRANCH: u32 = 16;
pub const R_RISCV_JAL: u32 = 17;
pub const R_RISCV_CALL: u32 = 18;
pub const R_RISCV_CALL_PLT: u32 = 19;
pub const R_RISCV_GOT_HI20: u32 = 20;
pub const R_RISCV_TLS_GOT_HI20: u32 = 21;
pub const R_RISCV_TLS_GD_HI20: u32 = 22;
pub const R_RISCV_PCREL_HI20: u32 = 23;
pub const R_RISCV_PCREL_LO12_I: u32 = 24;
pub const R_RISCV_PCREL_LO12_S: u32 = 25;
pub const R_RISCV_HI20: u32 = 26;
pub const R_RISCV_LO12_I: u32 = 27;
pub const R_RISCV_LO12_S: u32 = 28;
pub const R_RISCV_TPREL_HI20: u32 = 29;
pub const R_RISCV_TPREL_LO12_I: u32 = 30;
pub const R_RISCV_TPREL_LO12_S: u32 = 31;
pub const R_RISCV_TPREL_ADD: u32 = 32;
pub const R_RISCV_ADD8: u32 = 33;
pub const R_RISCV_ADD16: u32 = 34;
pub const R_RISCV_ADD32: u32 = 35;
pub const R_RISCV_ADD64: u32 = 36;
pub const R_RISCV_SUB8: u32 = 37;
pub const R_RISCV_SUB16: u32 = 38;
pub const R_RISCV_SUB32: u32 = 39;
pub const R_RISCV_SUB64: u32 = 40;
pub const R_RISCV_ALIGN: u32 = 43;
pub const R_RISCV_RVC_BRANCH: u32 = 44;
pub const R_RISCV_RVC_JUMP: u32 = 45;
pub const R_RISCV_RELAX: u32 = 51;
pub const R_RISCV_SUB6: u32 = 52;
pub const R_RISCV_SET6: u32 = 53;
pub const R_RISCV_SET8: u32 = 54;
pub const R_RISCV_SET16: u32 = 55;
pub const R_RISCV_SET32: u32 = 56;
pub const R_RISCV_32_PCREL: u32 = 57;
pub const R_RISCV_IRELATIVE: u32 = 58;
pub const R_RISCV_SET_ULEB128: u32 = 60;
pub const R_RISCV_SUB_ULEB128: u32 = 61;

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

/// Elf64_Chdr: the compression header prepended to a `SHF_COMPRESSED`
/// section's content. `ch_size`/`ch_addralign` are the section's ORIGINAL
/// (uncompressed) size and alignment, so a loader/reader can allocate and
/// place the inflated bytes; the compressed stream follows immediately.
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
        (self.r_info >> 32) as u32
    }
    #[inline]
    pub fn rtype(&self) -> u32 {
        self.r_info as u32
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

/// Classic SysV ELF hash (used by .hash buckets and Vernaux version hashes).
pub fn elf_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &b in name {
        h = (h << 4).wrapping_add(b as u32);
        let g = h & 0xf000_0000;
        h ^= g >> 24;
        h &= !g;
    }
    h
}

/// GNU hash (djb2 variant), used by .gnu.hash buckets, bloom filter, chains.
pub fn gnu_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 5381;
    for &b in name {
        h = h.wrapping_mul(33).wrapping_add(b as u32);
    }
    h
}

pub fn rtype_name(rtype: u32) -> String {
    match rtype {
        R_X86_64_NONE => "R_X86_64_NONE".into(),
        R_X86_64_64 => "R_X86_64_64".into(),
        R_X86_64_PC32 => "R_X86_64_PC32".into(),
        R_X86_64_GOT32 => "R_X86_64_GOT32".into(),
        R_X86_64_PLT32 => "R_X86_64_PLT32".into(),
        R_X86_64_GOTPCREL => "R_X86_64_GOTPCREL".into(),
        R_X86_64_32 => "R_X86_64_32".into(),
        R_X86_64_32S => "R_X86_64_32S".into(),
        R_X86_64_16 => "R_X86_64_16".into(),
        R_X86_64_PC16 => "R_X86_64_PC16".into(),
        R_X86_64_8 => "R_X86_64_8".into(),
        R_X86_64_PC8 => "R_X86_64_PC8".into(),
        R_X86_64_PC64 => "R_X86_64_PC64".into(),
        R_X86_64_GOTPC32 => "R_X86_64_GOTPC32".into(),
        R_X86_64_GOTOFF64 => "R_X86_64_GOTOFF64".into(),
        R_X86_64_GOT64 => "R_X86_64_GOT64".into(),
        R_X86_64_GOTPC64 => "R_X86_64_GOTPC64".into(),
        R_X86_64_PLTOFF64 => "R_X86_64_PLTOFF64".into(),
        R_X86_64_GOTPCRELX => "R_X86_64_GOTPCRELX".into(),
        R_X86_64_REX_GOTPCRELX => "R_X86_64_REX_GOTPCRELX".into(),
        R_X86_64_DTPOFF64 => "R_X86_64_DTPOFF64".into(),
        R_X86_64_TPOFF64 => "R_X86_64_TPOFF64".into(),
        R_X86_64_TLSGD => "R_X86_64_TLSGD".into(),
        R_X86_64_TLSLD => "R_X86_64_TLSLD".into(),
        R_X86_64_DTPOFF32 => "R_X86_64_DTPOFF32".into(),
        R_X86_64_GOTTPOFF => "R_X86_64_GOTTPOFF".into(),
        R_X86_64_TPOFF32 => "R_X86_64_TPOFF32".into(),
        R_X86_64_GOTPC32_TLSDESC => "R_X86_64_GOTPC32_TLSDESC".into(),
        R_X86_64_TLSDESC_CALL => "R_X86_64_TLSDESC_CALL".into(),
        n => format!("R_X86_64_<{n}>"),
    }
}

/// Encode a set of relative-relocation target ADDRESSES into the RELR
/// (DT_RELR) bitmap stream, as a Vec of 64-bit little-endian words.
///
/// RELR replaces `n` full RELATIVE entries (24 bytes each) with a compact
/// stream: an "address" word (LSB=0) sets a cursor and applies a reloc
/// there; a following "bitmap" word (LSB=1) applies relocs at the next 63
/// 8-byte slots per set bit. The loader adds the load bias to whatever the
/// slot already holds, so the linker must have written the link-time value
/// in place (bald's apply does — R_*_64 writes S+A even in PIE).
///
/// `addrs` must be the relocation site addresses; they are sorted here.
/// Every address MUST be 8-byte aligned (RELR relocates pointer slots);
/// a misaligned address is a caller bug and is asserted in debug builds.
/// The encoded WORD COUNT is invariant under a uniform shift of every
/// address (it depends only on the gaps between consecutive sites), which
/// is what lets the linker size `.relr.dyn` before final addresses exist.
pub fn encode_relr(addrs: &mut [u64]) -> Vec<u64> {
    addrs.sort_unstable();
    let mut out: Vec<u64> = Vec::new();
    let mut i = 0usize;
    while i < addrs.len() {
        let base = addrs[i];
        debug_assert!(base % 8 == 0, "RELR address {base:#x} not 8-aligned");
        // Emit the address word; it consumes addrs[i] and sets the cursor
        // to the slot AFTER it.
        out.push(base);
        i += 1;
        let mut cursor = base + 8;
        // Greedily pack following addresses into bitmap words. Each bitmap
        // covers [cursor, cursor + 63*8). Bit b (0-based over the 63 data
        // bits) → cursor + b*8.
        loop {
            let mut bitmap: u64 = 0;
            let window_end = cursor + 63 * 8;
            while i < addrs.len() && addrs[i] < window_end {
                let a = addrs[i];
                debug_assert!(a % 8 == 0, "RELR address {a:#x} not 8-aligned");
                let bit = (a - cursor) / 8;
                bitmap |= 1u64 << bit;
                i += 1;
            }
            if bitmap != 0 {
                // Tag the bitmap word (LSB=1); the 63 data bits shift up.
                out.push((bitmap << 1) | 1);
                cursor = window_end;
            } else {
                // No address in this window: stop bitmapping, the next
                // address (if any) starts a fresh address word.
                break;
            }
        }
    }
    out
}

/// Reference decoder used only to prove `encode_relr` correct in tests:
/// replays the RELR stream the way a loader would, returning the set of
/// relocated addresses (without applying the bias).
#[cfg(test)]
fn decode_relr(words: &[u64]) -> Vec<u64> {
    let mut out = Vec::new();
    let mut cursor = 0u64;
    for &w in words {
        if w & 1 == 0 {
            // address word
            cursor = w;
            out.push(cursor);
            cursor += 8;
        } else {
            let mut bits = w >> 1;
            let mut b = 0u64;
            while bits != 0 {
                if bits & 1 != 0 {
                    out.push(cursor + b * 8);
                }
                bits >>= 1;
                b += 1;
            }
            cursor += 63 * 8;
        }
    }
    out
}

#[cfg(test)]
mod relr_tests {
    use super::*;

    fn roundtrip(mut addrs: Vec<u64>) {
        let mut sorted = addrs.clone();
        sorted.sort_unstable();
        sorted.dedup();
        let words = encode_relr(&mut addrs);
        let mut decoded = decode_relr(&words);
        decoded.sort_unstable();
        decoded.dedup();
        assert_eq!(
            decoded, sorted,
            "RELR roundtrip mismatch for {sorted:?} -> {words:x?}"
        );
    }

    #[test]
    fn empty() {
        assert!(encode_relr(&mut []).is_empty());
    }

    #[test]
    fn single() {
        roundtrip(vec![0x4000]);
    }

    #[test]
    fn dense_run() {
        // 100 consecutive pointer slots — should pack into ~2 words.
        let v: Vec<u64> = (0..100).map(|i| 0x4000 + i * 8).collect();
        roundtrip(v.clone());
        let mut a = v.clone();
        let words = encode_relr(&mut a);
        assert!(
            words.len() < 10,
            "dense run did not compress: {} words",
            words.len()
        );
    }

    #[test]
    fn sparse() {
        roundtrip(vec![0x4000, 0x8000, 0x10000, 0x100000]);
    }

    #[test]
    fn gap_at_window_boundary() {
        // Addresses straddling the 63*8 window edge exercise the multi-
        // bitmap-word path off one address word.
        let mut v = vec![0x4000];
        for k in 1..130u64 {
            v.push(0x4000 + k * 8);
        }
        v.push(0x4000 + 63 * 8); // duplicate-ish boundary slot
        roundtrip(v);
    }

    #[test]
    fn shift_invariant_size() {
        // The core property the linker relies on: encoded word count is the
        // same after a uniform shift of every address.
        let base: Vec<u64> = vec![0x4000, 0x4008, 0x4010, 0x9000, 0x9040, 0x20000];
        let mut a = base.clone();
        let n0 = encode_relr(&mut a).len();
        for shift in [0x1000u64, 0x100000, 0x8, 0x800000] {
            let mut b: Vec<u64> = base.iter().map(|x| x + shift).collect();
            assert_eq!(
                encode_relr(&mut b).len(),
                n0,
                "size changed under shift {shift:#x}"
            );
        }
    }

    #[test]
    fn unsorted_input() {
        roundtrip(vec![0x20000, 0x4000, 0x4010, 0x8000, 0x4008]);
    }

    #[test]
    fn always_smaller_than_rela_for_runs() {
        // A realistic clustered set: RELR bytes must beat 24*n RELA bytes.
        let mut v: Vec<u64> = Vec::new();
        for cluster in 0..50u64 {
            for k in 0..40u64 {
                v.push(0x10000 + cluster * 0x1000 + k * 8);
            }
        }
        let n = v.len();
        let words = encode_relr(&mut v);
        assert!(
            words.len() * 8 < n * 24 / 4,
            "RELR not compact: {} words for {n} relocs",
            words.len()
        );
    }
}

/// Fill padding inside an executable section with no-ops.
///
/// Zeroes are not padding in a code section: a disassembler walking the
/// bytes decodes them (`add %al,(%rax)` on x86-64) and, when the gap is not
/// a multiple of that instruction's length, walks off the end of it and
/// desynchronises from the real instructions that follow. The kernel's
/// objtool reads `vmlinux.o` exactly that way and reported "can't find
/// starting instruction" for the first function after such a gap. ld fills
/// with the architecture's no-ops, and so does this.
pub fn code_fill(arch: Arch, dst: &mut [u8]) {
    match arch {
        // The multi-byte no-ops binutils emits, longest first. Ten is the
        // longest form it uses, and a 13-byte gap comes out as 10 + 3 —
        // which is what ld writes.
        Arch::X86_64 => {
            const NOPS: [&[u8]; 10] = [
                &[0x90],
                &[0x66, 0x90],
                &[0x0f, 0x1f, 0x00],
                &[0x0f, 0x1f, 0x40, 0x00],
                &[0x0f, 0x1f, 0x44, 0x00, 0x00],
                &[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
                &[0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
                &[0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
                &[0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
                &[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
            ];
            let mut at = 0;
            while at < dst.len() {
                let take = (dst.len() - at).min(NOPS.len());
                let nop = NOPS[take - 1];
                dst[at..at + nop.len()].copy_from_slice(nop);
                at += nop.len();
            }
        }
        // Fixed-width instructions: a whole number of no-ops, and anything
        // left over (which a 4-byte-aligned section never has) stays zero.
        Arch::Aarch64 | Arch::Riscv64 => {
            let nop: [u8; 4] = match arch {
                Arch::Aarch64 => 0xd503_201fu32.to_le_bytes(),
                _ => 0x0000_0013u32.to_le_bytes(),
            };
            let mut chunks = dst.chunks_exact_mut(4);
            for c in &mut chunks {
                c.copy_from_slice(&nop);
            }
            // riscv has a two-byte no-op; aarch64 has nothing to say here.
            let tail = chunks.into_remainder();
            if arch == Arch::Riscv64 && tail.len() >= 2 {
                tail[..2].copy_from_slice(&[0x01, 0x00]);
            }
        }
    }
}
