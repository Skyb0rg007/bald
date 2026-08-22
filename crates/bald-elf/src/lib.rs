//! Zero-copy ELF64 little-endian definitions.
//!
//! Input files are mmapped and these `Pod` structs are cast directly onto the
//! mapped bytes — no parsing into intermediate representations, no copies.

#![allow(dead_code)]

use bytemuck::{Pod, Zeroable};

pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
pub const ELFCLASS32: u8 = 1;
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EV_CURRENT: u8 = 1;

pub const ET_REL: u16 = 1;
pub const ET_DYN: u16 = 3;
pub const ET_EXEC: u16 = 2;

pub const EM_386: u16 = 3;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;

/// Target architecture of the link, inferred from the input objects.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arch {
    X86_64,
    Aarch64,
    Riscv64,
    /// 32-bit x86 (EM_386): the only ELFCLASS32 target, which is why so many
    /// of the answers below are asked of the architecture at all.
    X86,
}

impl Arch {
    pub fn from_machine(m: u16) -> Option<Arch> {
        match m {
            EM_X86_64 => Some(Arch::X86_64),
            EM_AARCH64 => Some(Arch::Aarch64),
            EM_RISCV => Some(Arch::Riscv64),
            EM_386 => Some(Arch::X86),
            _ => None,
        }
    }
    pub fn e_machine(self) -> u16 {
        match self {
            Arch::X86_64 => EM_X86_64,
            Arch::Aarch64 => EM_AARCH64,
            Arch::Riscv64 => EM_RISCV,
            Arch::X86 => EM_386,
        }
    }
    /// Whether the target's ELF is ELFCLASS32: half-width addresses, and a
    /// different size for every structure the linker writes.
    pub const fn is_32bit(self) -> bool {
        matches!(self, Arch::X86)
    }
    /// The width of a machine word in the output: what a GOT slot holds, and
    /// what an absolute relocation writes.
    pub const fn word_size(self) -> u64 {
        if self.is_32bit() { 4 } else { 8 }
    }
    /// Where a non-PIE executable is loaded when nothing says otherwise.
    /// i386 has its own historical base, and ld still uses it.
    pub fn default_image_base(self) -> u64 {
        match self {
            Arch::X86 => 0x0804_8000,
            _ => 0x40_0000,
        }
    }
    /// Default maximum page size (segment alignment). aarch64 images use
    /// 64 KiB so they load on kernels with any of the 4/16/64 KiB page sizes;
    /// riscv64 uses 4 KiB like x86-64.
    pub fn default_max_page_size(self) -> u64 {
        match self {
            Arch::X86_64 | Arch::Riscv64 | Arch::X86 => 0x1000,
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
            Arch::X86 => R_386_RELATIVE,
        }
    }
    pub fn r_glob_dat(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_GLOB_DAT,
            Arch::Aarch64 => R_AARCH64_GLOB_DAT,
            // riscv64 has no GLOB_DAT: a GOT entry for an imported symbol is
            // filled by a symbolic R_RISCV_64 dynamic relocation.
            Arch::Riscv64 => R_RISCV_64,
            Arch::X86 => R_386_GLOB_DAT,
        }
    }
    pub fn r_jump_slot(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_JUMP_SLOT,
            Arch::Aarch64 => R_AARCH64_JUMP_SLOT,
            Arch::Riscv64 => R_RISCV_JUMP_SLOT,
            Arch::X86 => R_386_JMP_SLOT,
        }
    }
    pub fn r_abs64(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_64,
            Arch::Aarch64 => R_AARCH64_ABS64,
            Arch::Riscv64 => R_RISCV_64,
            Arch::X86 => R_386_32,
        }
    }
    pub fn r_copy(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_COPY,
            Arch::Aarch64 => R_AARCH64_COPY,
            Arch::Riscv64 => R_RISCV_COPY,
            Arch::X86 => R_386_COPY,
        }
    }
    pub fn r_irelative(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_IRELATIVE,
            Arch::Aarch64 => R_AARCH64_IRELATIVE,
            Arch::Riscv64 => R_RISCV_IRELATIVE,
            Arch::X86 => R_386_IRELATIVE,
        }
    }
    /// Dynamic relocation writing a symbol's thread-pointer-relative offset
    /// into a GOT slot (initial-exec against an imported thread-local).
    pub fn r_tpoff64(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_TPOFF64,
            Arch::Aarch64 => R_AARCH64_TLS_TPREL64,
            Arch::Riscv64 => R_RISCV_TLS_TPREL64,
            Arch::X86 => R_386_TLS_TPOFF,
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
            Arch::X86 => R_386_TLS_DESC,
        }
    }
    /// Dynamic relocation writing the module id half of a general-dynamic
    /// tls_index GOT entry.
    pub fn r_dtpmod(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_DTPMOD64,
            Arch::Aarch64 => R_AARCH64_TLS_DTPMOD64,
            Arch::Riscv64 => R_RISCV_TLS_DTPMOD64,
            Arch::X86 => R_386_TLS_DTPMOD32,
        }
    }
    /// Dynamic relocation writing the in-block-offset half of a tls_index.
    pub fn r_dtpoff(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_DTPOFF64,
            Arch::Aarch64 => R_AARCH64_TLS_DTPREL64,
            Arch::Riscv64 => R_RISCV_TLS_DTPREL64,
            Arch::X86 => R_386_TLS_DTPOFF32,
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
            Arch::X86_64 | Arch::Aarch64 | Arch::X86 => 0,
            Arch::Riscv64 => 0x800,
        }
    }
    /// Size of PLT0 (the resolver trampoline). Per-entry stubs are 16 bytes on
    /// all three. x86-64's PLT0 is 16 bytes; aarch64's and riscv64's are 32.
    pub fn plt0_size(self) -> u64 {
        match self {
            Arch::X86_64 | Arch::X86 => 16,
            Arch::Aarch64 | Arch::Riscv64 => 32,
        }
    }
    /// Number of reserved leading .got.plt entries. x86-64/aarch64 reserve 3
    /// (&_DYNAMIC, link_map, resolver); riscv64 reserves 2 (resolver,
    /// link_map — both loader-filled, so its .got.plt[0] is not &_DYNAMIC).
    pub fn got_plt_reserved(self) -> u64 {
        match self {
            Arch::X86_64 | Arch::Aarch64 | Arch::X86 => 3,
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
/// RISC-V psABI object attributes (`.riscv.attributes`).
pub const SHT_RISCV_ATTRIBUTES: u32 = 0x7000_0003;

// RISC-V ELF header flags. RVC and TSO describe capabilities and merge by
// union; the remaining public ABI fields must agree across every input.
pub const EF_RISCV_RVC: u32 = 0x0001;
pub const EF_RISCV_FLOAT_ABI: u32 = 0x0006;
pub const EF_RISCV_RVE: u32 = 0x0008;
pub const EF_RISCV_TSO: u32 = 0x0010;
pub const EF_RISCV_RV64ILP32: u32 = 0x0020;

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
/// The REL family, which is what a 32-bit image's dynamic relocations are.
pub const DT_REL: i64 = 17;
pub const DT_RELSZ: i64 = 18;
pub const DT_RELENT: i64 = 19;
pub const DT_RELCOUNT: i64 = 0x6fff_fffa;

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
// i386 relocations (the psABI's numbering). The 32-bit target uses REL —
// relocations with the addend in the section content — so every one of these
// reads its addend from the bytes it is about to overwrite.
pub const R_386_NONE: u32 = 0;
pub const R_386_32: u32 = 1;
pub const R_386_PC32: u32 = 2;
pub const R_386_GOT32: u32 = 3;
pub const R_386_PLT32: u32 = 4;
pub const R_386_COPY: u32 = 5;
pub const R_386_GLOB_DAT: u32 = 6;
pub const R_386_JMP_SLOT: u32 = 7;
pub const R_386_RELATIVE: u32 = 8;
pub const R_386_GOTOFF: u32 = 9;
pub const R_386_GOTPC: u32 = 10;
pub const R_386_32PLT: u32 = 11;
pub const R_386_TLS_TPOFF: u32 = 14;
pub const R_386_TLS_IE: u32 = 15;
pub const R_386_TLS_GOTIE: u32 = 16;
pub const R_386_TLS_LE: u32 = 17;
pub const R_386_TLS_GD: u32 = 18;
pub const R_386_TLS_LDM: u32 = 19;
pub const R_386_16: u32 = 20;
pub const R_386_PC16: u32 = 21;
pub const R_386_8: u32 = 22;
pub const R_386_PC8: u32 = 23;
pub const R_386_TLS_GD_32: u32 = 24;
pub const R_386_TLS_GD_PUSH: u32 = 25;
pub const R_386_TLS_GD_CALL: u32 = 26;
pub const R_386_TLS_GD_POP: u32 = 27;
pub const R_386_TLS_LDM_32: u32 = 28;
pub const R_386_TLS_LDM_PUSH: u32 = 29;
pub const R_386_TLS_LDM_CALL: u32 = 30;
pub const R_386_TLS_LDM_POP: u32 = 31;
pub const R_386_TLS_LDO_32: u32 = 32;
pub const R_386_TLS_IE_32: u32 = 33;
pub const R_386_TLS_LE_32: u32 = 34;
pub const R_386_TLS_DTPMOD32: u32 = 35;
pub const R_386_TLS_DTPOFF32: u32 = 36;
pub const R_386_TLS_TPOFF32: u32 = 37;
pub const R_386_SIZE32: u32 = 38;
pub const R_386_TLS_GOTDESC: u32 = 39;
pub const R_386_TLS_DESC_CALL: u32 = 40;
pub const R_386_TLS_DESC: u32 = 41;
pub const R_386_IRELATIVE: u32 = 42;
pub const R_386_GOT32X: u32 = 43;

/// Width of the implicit addend stored at an i386 REL relocation site.
/// Instruction-marker relocations do not occupy a field of their own.
pub fn i386_rel_addend_width(rtype: u32) -> Option<usize> {
    Some(match rtype {
        R_386_NONE | R_386_TLS_DESC_CALL | R_386_TLS_GD_PUSH | R_386_TLS_GD_POP
        | R_386_TLS_LDM_PUSH | R_386_TLS_LDM_POP => return None,
        R_386_8 | R_386_PC8 => 1,
        R_386_16 | R_386_PC16 => 2,
        _ => 4,
    })
}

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

/// The ELF32 header structures. bald computes in 64-bit throughout — one
/// layout, one set of writers — and converts at the single point where the
/// bytes go out, which is what these are for.
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Ehdr32 {
    pub e_ident: [u8; 16],
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u32,
    pub e_phoff: u32,
    pub e_shoff: u32,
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
pub struct Shdr32 {
    pub sh_name: u32,
    pub sh_type: u32,
    pub sh_flags: u32,
    pub sh_addr: u32,
    pub sh_offset: u32,
    pub sh_size: u32,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u32,
    pub sh_entsize: u32,
}

/// Note the field order: ELF32's program header puts the sizes before the
/// flags, where ELF64 puts the flags right after the type. Getting this
/// wrong produces a header every tool reads as garbage.
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Phdr32 {
    pub p_type: u32,
    pub p_offset: u32,
    pub p_vaddr: u32,
    pub p_paddr: u32,
    pub p_filesz: u32,
    pub p_memsz: u32,
    pub p_flags: u32,
    pub p_align: u32,
}

/// And the symbol's, which puts value and size before info/other/shndx.
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Sym32 {
    pub st_name: u32,
    pub st_value: u32,
    pub st_size: u32,
    pub st_info: u8,
    pub st_other: u8,
    pub st_shndx: u16,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Rel32 {
    pub r_offset: u32,
    pub r_info: u32,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Rela32 {
    pub r_offset: u32,
    pub r_info: u32,
    pub r_addend: i32,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Dyn32 {
    pub d_tag: i32,
    pub d_val: u32,
}

pub const EHDR32_SIZE: u64 = 52;
pub const PHDR32_SIZE: u64 = 32;
pub const SHDR32_SIZE: u64 = 40;
pub const SYM32_SIZE: u64 = 16;
pub const REL32_SIZE: u64 = 8;
pub const RELA32_SIZE: u64 = 12;
pub const DYN32_SIZE: u64 = 8;

/// The narrowing conversions, in one place. Every one of them is a
/// truncation the layout has already made safe: a 32-bit link's addresses,
/// offsets and sizes are all below 4 GiB because its address space is.
impl From<&Ehdr> for Ehdr32 {
    fn from(e: &Ehdr) -> Ehdr32 {
        let mut ident = e.e_ident;
        ident[4] = ELFCLASS32;
        Ehdr32 {
            e_ident: ident,
            e_type: e.e_type,
            e_machine: e.e_machine,
            e_version: e.e_version,
            e_entry: e.e_entry as u32,
            e_phoff: e.e_phoff as u32,
            e_shoff: e.e_shoff as u32,
            e_flags: e.e_flags,
            e_ehsize: EHDR32_SIZE as u16,
            e_phentsize: if e.e_phnum == 0 {
                0
            } else {
                PHDR32_SIZE as u16
            },
            e_phnum: e.e_phnum,
            e_shentsize: if e.e_shentsize == 0 {
                0
            } else {
                SHDR32_SIZE as u16
            },
            e_shnum: e.e_shnum,
            e_shstrndx: e.e_shstrndx,
        }
    }
}

impl From<&Shdr> for Shdr32 {
    fn from(s: &Shdr) -> Shdr32 {
        Shdr32 {
            sh_name: s.sh_name,
            sh_type: s.sh_type,
            sh_flags: s.sh_flags as u32,
            sh_addr: s.sh_addr as u32,
            sh_offset: s.sh_offset as u32,
            sh_size: s.sh_size as u32,
            sh_link: s.sh_link,
            sh_info: s.sh_info,
            sh_addralign: s.sh_addralign as u32,
            sh_entsize: s.sh_entsize as u32,
        }
    }
}

impl From<&Phdr> for Phdr32 {
    fn from(p: &Phdr) -> Phdr32 {
        Phdr32 {
            p_type: p.p_type,
            p_offset: p.p_offset as u32,
            p_vaddr: p.p_vaddr as u32,
            p_paddr: p.p_paddr as u32,
            p_filesz: p.p_filesz as u32,
            p_memsz: p.p_memsz as u32,
            p_flags: p.p_flags,
            p_align: p.p_align as u32,
        }
    }
}

impl From<&Sym> for Sym32 {
    fn from(s: &Sym) -> Sym32 {
        Sym32 {
            st_name: s.st_name,
            st_value: s.st_value as u32,
            st_size: s.st_size as u32,
            st_info: s.st_info,
            st_other: s.st_other,
            st_shndx: s.st_shndx,
        }
    }
}

impl From<&Dyn> for Dyn32 {
    fn from(d: &Dyn) -> Dyn32 {
        Dyn32 {
            d_tag: d.d_tag as i32,
            d_val: d.d_val as u32,
        }
    }
}

/// A 64-bit RELA becomes a 32-bit REL: i386's relocations carry their addend
/// in the section content, which is where it came from when the input was
/// widened and where it still is.
impl From<&Rela> for Rel32 {
    fn from(r: &Rela) -> Rel32 {
        Rel32 {
            r_offset: r.r_offset as u32,
            r_info: (r.sym() << 8) | (r.rtype() & 0xff),
        }
    }
}

impl Rel32 {
    pub fn new(offset: u64, sym: u32, ty: u32) -> Rel32 {
        Rel32 {
            r_offset: offset as u32,
            r_info: (sym << 8) | (ty & 0xff),
        }
    }
    pub fn sym(&self) -> u32 {
        self.r_info >> 8
    }
    pub fn rel_type(&self) -> u32 {
        self.r_info & 0xff
    }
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

/// An ELF64 section table is an array of complete `Elf64_Shdr` records.
/// Keep the primitive form usable by the archive summary scanner, which reads
/// the ELF header bytewise rather than casting an `Ehdr`.
#[inline]
pub fn valid_section_header_entsize(shoff: u64, shentsize: u16) -> bool {
    (shoff == 0) | (shentsize as usize == std::mem::size_of::<Shdr>())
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

/// An i386 relocation's name. The numbers overlap x86-64's — `R_386_32` is
/// 1, which is `R_X86_64_64` — so a diagnostic that used the wrong table
/// named a relocation the object does not contain.
pub fn rtype_name_i386(rtype: u32) -> String {
    match rtype {
        R_386_NONE => "R_386_NONE",
        R_386_32 => "R_386_32",
        R_386_PC32 => "R_386_PC32",
        R_386_GOT32 => "R_386_GOT32",
        R_386_PLT32 => "R_386_PLT32",
        R_386_COPY => "R_386_COPY",
        R_386_GLOB_DAT => "R_386_GLOB_DAT",
        R_386_JMP_SLOT => "R_386_JMP_SLOT",
        R_386_RELATIVE => "R_386_RELATIVE",
        R_386_GOTOFF => "R_386_GOTOFF",
        R_386_GOTPC => "R_386_GOTPC",
        R_386_32PLT => "R_386_32PLT",
        R_386_TLS_TPOFF => "R_386_TLS_TPOFF",
        R_386_TLS_IE => "R_386_TLS_IE",
        R_386_TLS_GOTIE => "R_386_TLS_GOTIE",
        R_386_TLS_LE => "R_386_TLS_LE",
        R_386_TLS_GD => "R_386_TLS_GD",
        R_386_TLS_LDM => "R_386_TLS_LDM",
        R_386_16 => "R_386_16",
        R_386_PC16 => "R_386_PC16",
        R_386_8 => "R_386_8",
        R_386_PC8 => "R_386_PC8",
        R_386_TLS_GD_32 => "R_386_TLS_GD_32",
        R_386_TLS_LDM_32 => "R_386_TLS_LDM_32",
        R_386_TLS_LDO_32 => "R_386_TLS_LDO_32",
        R_386_TLS_IE_32 => "R_386_TLS_IE_32",
        R_386_TLS_LE_32 => "R_386_TLS_LE_32",
        R_386_TLS_DTPMOD32 => "R_386_TLS_DTPMOD32",
        R_386_TLS_DTPOFF32 => "R_386_TLS_DTPOFF32",
        R_386_TLS_TPOFF32 => "R_386_TLS_TPOFF32",
        R_386_SIZE32 => "R_386_SIZE32",
        R_386_TLS_GOTDESC => "R_386_TLS_GOTDESC",
        R_386_TLS_DESC_CALL => "R_386_TLS_DESC_CALL",
        R_386_TLS_DESC => "R_386_TLS_DESC",
        R_386_IRELATIVE => "R_386_IRELATIVE",
        R_386_GOT32X => "R_386_GOT32X",
        other => return format!("relocation type {other}"),
    }
    .into()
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
        debug_assert!(base.is_multiple_of(8), "RELR address {base:#x} not 8-aligned");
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
                debug_assert!(a.is_multiple_of(8), "RELR address {a:#x} not 8-aligned");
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
        Arch::X86_64 | Arch::X86 => {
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
