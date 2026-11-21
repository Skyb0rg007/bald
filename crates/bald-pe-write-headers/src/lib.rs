//! PE image and section header emission.

use bald_coff_types::{IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA};
use bald_error::{Diagnostic, ErrorKind};
use bald_pe_write_plan::OutSec;
use bald_pe_write_types::OutputSectionId;

// DOS stub code and message; the "MZ" header is written separately.
pub(crate) const DOS_STUB: &[u8] = &[
    0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21, b'T', b'h', b'i', b's', b' ',
    b'p', b'r', b'o', b'g', b'r', b'a', b'm', b' ', b'c', b'a', b'n', b'n', b'o', b't', b' ', b'b', b'e', b' ', b'r',
    b'u', b'n', b' ', b'i', b'n', b' ', b'D', b'O', b'S', b' ', b'm', b'o', b'd', b'e', b'.', b'\r', b'\r', b'\n',
    b'$', 0, 0, 0, 0, 0, 0, 0,
];

const LLD_DOS_STUB: &[u8] =
    b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21This program cannot be run in DOS mode.$\0\0";

pub struct HeaderInputs<'a> {
    pub options: HeaderOptions,
    /// lld-link's `/STUB`: the DOS program, header included, that replaces
    /// Bald's own.
    pub dos_stub: Option<&'a [u8]>,
    pub output_sections: &'a [OutSec],
    pub section_order: &'a [OutputSectionId],
    /// GNU ld: outputs only script data statements fill, which
    /// SizeOfInitializedData leaves out (`Prepared::statement_only`).
    pub statement_only: &'a [bool],
    /// The output that inherited `.text`, including /MERGE renames.
    pub text_section: Option<OutputSectionId>,
    pub entry_rva: u64,
    pub image_end: u64,
    pub headers_size: u64,
    pub reloc_rva: u64,
    pub reloc_size: u64,
    // [import_dir_rva, import_dir_size, iat_rva, iat_size]
    pub import_dirs: [u64; 4],
    // [exception_table_rva, size]
    pub exception_dir: [u64; 2],
    // [export_table_rva, size]
    pub export_dir: [u64; 2],
    // [tls_directory_rva, size]
    pub tls_dir: [u64; 2],
    // [IMAGE_DEBUG_DIRECTORY rva, size]
    pub debug_dir: [u64; 2],
    pub delay_dir: [u64; 2],
    pub load_config_dir: [u64; 2],
    pub resource_dir: [u64; 2],
}

#[derive(Clone, Copy)]
pub struct HeaderOptions {
    /// GNU ld 2.44 header versions and aggregate section-size policy.
    pub gnu_ld: bool,
    pub coff: CoffOptions,
    pub optional: OptionalHeaderOptions,
}

#[derive(Clone, Copy)]
pub struct CoffOptions {
    pub timestamp: u32,
    pub machine: u16,
    pub large_address_aware: bool,
    pub dll: bool,
    pub fixed: bool,
    /// Further Characteristics bits: UP_SYSTEM_ONLY and the run-from-swap
    /// flags.
    pub characteristics: u16,
}

#[derive(Clone, Copy)]
pub struct OptionalHeaderOptions {
    pub guard_cf: bool,
    pub dynamic_base: bool,
    pub nx_compat: bool,
    pub high_entropy_va: bool,
    /// Further DllCharacteristics bits (Terminal Server, binding, isolation,
    /// AppContainer, WDM driver, forced integrity).
    pub dll_characteristics: u16,
    pub image_base: u64,
    pub subsystem: u16,
    pub file_alignment: u32,
    pub section_alignment: u32,
    pub stack_reserve: u64,
    pub stack_commit: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
    pub os_version: (u16, u16),
    pub image_version: (u16, u16),
    pub subsystem_version: (u16, u16),
}

#[cfg(test)]
impl Default for HeaderOptions {
    fn default() -> Self {
        Self {
            gnu_ld: false,
            coff: CoffOptions {
                timestamp: 0,
                machine: bald_coff_types::IMAGE_FILE_MACHINE_AMD64,
                large_address_aware: true,
                dll: false,
                fixed: false,
                characteristics: 0,
            },
            optional: OptionalHeaderOptions {
                guard_cf: false,
                dynamic_base: true,
                nx_compat: true,
                high_entropy_va: true,
                dll_characteristics: 0,
                image_base: 0x1_4000_0000,
                subsystem: 3,
                file_alignment: 0x200,
                section_alignment: 0x1000,
                stack_reserve: 0x10_0000,
                stack_commit: 0x1000,
                heap_reserve: 0x10_0000,
                heap_commit: 0x1000,
                os_version: (6, 0),
                image_version: (0, 0),
                subsystem_version: (6, 0),
            },
        }
    }
}

struct EncodedSection {
    output_index: OutputSectionId,
    virtual_size: u32,
    rva: u32,
    raw_size: u32,
    file_offset: u32,
}

type DiagnosticResult<T> = std::result::Result<T, Diagnostic>;

#[cold]
fn invariant(message: impl Into<String>) -> Diagnostic {
    Diagnostic::new(ErrorKind::InternalInvariant, message)
}

fn u32_field(value: u64, field: &str) -> DiagnosticResult<u32> {
    u32::try_from(value).map_err(|_| invariant(format!("PE {field} value {value:#x} exceeds u32")))
}

fn checked_align_up(value: u64, alignment: u64, field: &str) -> DiagnosticResult<u64> {
    if alignment == 0 {
        return Err(invariant(format!("PE {field} alignment must be nonzero")));
    }
    bald_arithmetic::checked_align_up(value, alignment)
        .ok_or_else(|| invariant(format!("PE {field} value {value:#x} overflows while aligning")))
}

fn encoded_directory(directory: [u64; 2], name: &str) -> DiagnosticResult<[u32; 2]> {
    if directory[1] == 0 {
        return Ok([0, 0]);
    }
    Ok([
        u32::try_from(directory[0])
            .map_err(|_| invariant(format!("PE {name} directory RVA value {:#x} exceeds u32", directory[0])))?,
        u32::try_from(directory[1])
            .map_err(|_| invariant(format!("PE {name} directory size value {:#x} exceeds u32", directory[1])))?,
    ])
}

pub fn write_headers(file: &mut [u8], inputs: &HeaderInputs<'_>) -> bald_error::Result<()> {
    write_headers_inner(file, inputs)
        .map_err(|diagnostic| bald_error::categorize(ErrorKind::InternalInvariant, diagnostic))
}

fn write_headers_inner(file: &mut [u8], inputs: &HeaderInputs<'_>) -> DiagnosticResult<()> {
    let &HeaderInputs {
        options: opts,
        dos_stub,
        output_sections: outsecs,
        section_order: order,
        statement_only,
        text_section,
        entry_rva,
        image_end,
        headers_size,
        reloc_rva,
        reloc_size,
        import_dirs,
        exception_dir,
        export_dir,
        tls_dir,
        debug_dir,
        delay_dir,
        load_config_dir,
        resource_dir,
    } = inputs;
    let file_align = u64::from(opts.optional.file_alignment);
    let put16 = |f: &mut [u8], o: usize, v: u16| f[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let put32 = |f: &mut [u8], o: usize, v: u32| f[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let put64 = |f: &mut [u8], o: usize, v: u64| f[o..o + 8].copy_from_slice(&v.to_le_bytes());

    let pe_off = pe_offset_for(dos_stub, opts.gnu_ld);
    let pe_offset = u32::try_from(pe_off).map_err(|_| invariant("PE header offset exceeds u32"))?;
    let section_count =
        u16::try_from(order.len()).map_err(|_| invariant(format!("PE section count {} exceeds u16", order.len())))?;
    let coff = pe_off + 4;
    let opt = coff + 20;
    // A 32-bit x86 image's PE32 optional header: a 32-bit image base after
    // BaseOfData, 32-bit stack and heap sizes, 16 bytes shorter.
    let pe32 = opts.coff.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    let optional_size: usize = if pe32 { 224 } else { 240 };
    let wide = if pe32 { 0 } else { 16 };
    let required_size = opt
        .checked_add(240)
        .and_then(|size| order.len().checked_mul(40).and_then(|headers| size.checked_add(headers)))
        .ok_or_else(|| invariant("PE header size overflows usize"))?;
    if file.len() < required_size {
        return Err(invariant(format!("PE output is {} bytes, but its headers require {required_size}", file.len())));
    }

    let encoded_entry_rva = u32_field(entry_rva, "entry RVA")?;
    let encoded_image_end = u32_field(image_end, "image size")?;
    let encoded_headers_size = u32_field(headers_size, "headers size")?;
    let encoded_reloc = encoded_directory([reloc_rva, reloc_size], "base relocation")?;
    let encoded_import = encoded_directory([import_dirs[0], import_dirs[1]], "import")?;
    // GNU ld and lld leave an empty IAT out of the directory.
    let encoded_iat = if import_dirs[1] == 0 || import_dirs[3] == 0 {
        [0, 0]
    } else {
        [u32_field(import_dirs[2], "IAT directory RVA")?, u32_field(import_dirs[3], "IAT directory size")?]
    };
    let encoded_exception = encoded_directory(exception_dir, "exception")?;
    let encoded_export = encoded_directory(export_dir, "export")?;
    let encoded_tls = encoded_directory(tls_dir, "TLS")?;
    let encoded_debug = encoded_directory(debug_dir, "debug")?;
    let encoded_resource = encoded_directory(resource_dir, "resource")?;
    let encoded_load_config = encoded_directory(load_config_dir, "load configuration")?;
    let encoded_delay = encoded_directory(delay_dir, "delay import")?;

    let direct_mapping =
        opts.optional.section_alignment < 0x1000 && u64::from(opts.optional.section_alignment) >= file_align;
    let mut encoded_sections = Vec::with_capacity(order.len());
    let mut size_code = 0u64;
    let mut size_init = 0u64;
    let mut size_uninit = 0u64;
    let mut base_of_code = 0u64;
    for &index in order {
        let os = outsecs.get(index.index()).ok_or_else(|| {
            invariant(format!(
                "PE section order references index {}, but only {} sections exist",
                index.index(),
                outsecs.len()
            ))
        })?;
        let aligned_size = checked_align_up(os.raw_size(), file_align, "section")?;
        // LLD's getSizeOfInitializedData sums the raw size of every section
        // flagged CNT_INITIALIZED_DATA (code sections included, flagless ones
        // not); SizeOfCode is the `.text` section's raw size.
        if !opts.gnu_ld && os.chars & IMAGE_SCN_CNT_INITIALIZED_DATA != 0 {
            size_init = size_init
                .checked_add(aligned_size)
                .ok_or_else(|| invariant("PE aggregate section size overflows u64"))?;
        }
        let total = if !opts.gnu_ld {
            (text_section == Some(index) && os.chars & IMAGE_SCN_CNT_CODE != 0).then(|| {
                if base_of_code == 0 {
                    base_of_code = os.rva;
                }
                &mut size_code
            })
        } else if os.chars & IMAGE_SCN_CNT_CODE != 0 {
            if opts.gnu_ld || text_section == Some(index) {
                if base_of_code == 0 {
                    base_of_code = os.rva;
                }
                Some(&mut size_code)
            } else {
                None
            }
        } else if os.chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            // LLD's writeHeader never sets SizeOfUninitializedData.
            opts.gnu_ld.then_some(&mut size_uninit)
        } else if opts.gnu_ld
            && (os.name.starts_with(b".debug")
                || os.name.starts_with(b".zdebug")
                || os.name.starts_with(b".stab")
                || statement_only.get(index.index()).copied().unwrap_or(false))
        {
            None
        } else {
            Some(&mut size_init)
        };
        let aggregate_size = if os.chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            checked_align_up(os.size, file_align, "section")?
        } else {
            aligned_size
        };
        if let Some(total) = total {
            *total = total
                .checked_add(aggregate_size)
                .ok_or_else(|| invariant("PE aggregate section size overflows u64"))?;
        }
        encoded_sections.push(EncodedSection {
            output_index: index,
            virtual_size: u32_field(os.size, "section virtual size")?,
            rva: u32_field(os.rva, "section RVA")?,
            raw_size: if os.raw_size() != 0 { u32_field(aligned_size, "section raw size")? } else { 0 },
            file_offset: if os.raw_size() != 0 || direct_mapping {
                u32_field(os.file_off, "section file offset")?
            } else {
                0
            },
        });
    }
    let encoded_size_code = u32_field(size_code, "code size")?;
    let encoded_size_init = u32_field(size_init, "initialized-data size")?;
    let encoded_size_uninit = u32_field(size_uninit, "uninitialized-data size")?;
    let encoded_base_of_code = u32_field(base_of_code, "base of code")?;

    // Validate every on-disk field before mutating the image, so callers never
    // receive a partially rewritten header after a range error.
    if let Some(stub) = dos_stub {
        // As link.exe and lld-link do, whatever e_lfanew the stub holds.
        file[..stub.len()].copy_from_slice(stub);
        file[stub.len()..pe_off].fill(0);
    } else {
        file[0] = b'M';
        file[1] = b'Z';
        // As lld-link: the DOS program's size (last-page bytes and pages),
        // its 4-paragraph header and relocation table offset, so DOS loads
        // the stub's code at CS:0 rather than running the header.
        let stub = if opts.gnu_ld { DOS_STUB } else { LLD_DOS_STUB };
        if opts.gnu_ld {
            // bfd's fixed fields (peXXigen.c): 0x90 bytes in the last of 3
            // pages, the largest extra allocation, and SP 0xb8.
            put16(file, 2, 0x90);
            put16(file, 4, 3);
            put16(file, 0x0c, 0xffff);
            put16(file, 0x10, 0xb8);
        } else {
            let dos_size = 64 + stub.len();
            put16(file, 2, (dos_size % 512) as u16);
            put16(file, 4, dos_size.div_ceil(512) as u16);
        }
        put16(file, 8, 4);
        put16(file, 0x18, 64);
        file[64..64 + stub.len()].copy_from_slice(stub);
    }
    put32(file, 0x3C, pe_offset);

    // PE signature + COFF file header.
    file[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    put16(file, coff, opts.coff.machine);
    put16(file, coff + 2, section_count);
    put32(file, coff + 4, opts.coff.timestamp); // TimeDateStamp
    put32(file, coff + 8, 0); // PointerToSymbolTable
    put32(file, coff + 12, 0); // NumberOfSymbols
    put16(file, coff + 16, optional_size as u16); // SizeOfOptionalHeader
    // Characteristics: EXECUTABLE_IMAGE, optional LARGE_ADDRESS_AWARE, plus DLL.
    let mut characteristics = 0x0002 | u16::from(opts.coff.fixed) | opts.coff.characteristics;
    if opts.coff.large_address_aware {
        characteristics |= 0x0020;
    }
    if opts.coff.dll {
        characteristics |= 0x2000; // IMAGE_FILE_DLL
    }
    if pe32 {
        characteristics |= 0x0100; // IMAGE_FILE_32BIT_MACHINE
    }
    put16(file, coff + 18, characteristics);

    // Optional header (PE32+, or PE32).
    put16(file, opt, if pe32 { 0x10b } else { 0x20b });
    file[opt + 2] = if opts.gnu_ld { 2 } else { 14 }; // MajorLinkerVersion
    file[opt + 3] = if opts.gnu_ld { 44 } else { 0 }; // MinorLinkerVersion
    put32(file, opt + 4, encoded_size_code);
    put32(file, opt + 8, encoded_size_init);
    put32(file, opt + 12, encoded_size_uninit);
    put32(file, opt + 16, encoded_entry_rva);
    put32(file, opt + 20, encoded_base_of_code);
    if pe32 {
        // BFD names .data specifically; LLD leaves this PE32 field zero.
        let base_of_data = if opts.gnu_ld {
            encoded_sections
                .iter()
                .find(|encoded| outsecs[encoded.output_index.index()].name == b".data")
                .map_or(0, |encoded| encoded.rva)
        } else {
            0
        };
        let image_base =
            u32::try_from(opts.optional.image_base).map_err(|_| invariant("a 32-bit image's base exceeds u32"))?;
        put32(file, opt + 24, base_of_data);
        put32(file, opt + 28, image_base);
    } else {
        put64(file, opt + 24, opts.optional.image_base);
    }
    put32(file, opt + 32, opts.optional.section_alignment);
    put32(file, opt + 36, opts.optional.file_alignment);
    put16(file, opt + 40, opts.optional.os_version.0);
    put16(file, opt + 42, opts.optional.os_version.1);
    put16(file, opt + 44, opts.optional.image_version.0);
    put16(file, opt + 46, opts.optional.image_version.1);
    put16(file, opt + 48, opts.optional.subsystem_version.0);
    put16(file, opt + 50, opts.optional.subsystem_version.1);
    put32(file, opt + 52, 0); // Win32VersionValue
    put32(file, opt + 56, encoded_image_end); // SizeOfImage
    put32(file, opt + 60, encoded_headers_size); // SizeOfHeaders
    put32(file, opt + 64, 0); // CheckSum
    put16(file, opt + 68, opts.optional.subsystem);
    // DllCharacteristics: HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT, and
    // whatever else the options asked for.
    put16(
        file,
        opt + 70,
        opts.optional.dll_characteristics
            | if opts.optional.high_entropy_va { 0x0020 } else { 0 }
            | if opts.optional.dynamic_base { 0x0040 } else { 0 }
            | if opts.optional.nx_compat { 0x0100 } else { 0 }
            | if opts.optional.guard_cf { 0x4000 } else { 0 },
    );
    if pe32 {
        let narrow =
            |value: u64| u32::try_from(value).map_err(|_| invariant("a 32-bit image's stack or heap size exceeds u32"));
        put32(file, opt + 72, narrow(opts.optional.stack_reserve)?);
        put32(file, opt + 76, narrow(opts.optional.stack_commit)?);
        put32(file, opt + 80, narrow(opts.optional.heap_reserve)?);
        put32(file, opt + 84, narrow(opts.optional.heap_commit)?);
    } else {
        put64(file, opt + 72, opts.optional.stack_reserve);
        put64(file, opt + 80, opts.optional.stack_commit);
        put64(file, opt + 88, opts.optional.heap_reserve);
        put64(file, opt + 96, opts.optional.heap_commit);
    }
    put32(file, opt + 88 + wide, 0); // LoaderFlags
    put32(file, opt + 92 + wide, 16); // NumberOfRvaAndSizes
    // Data directories (16 x 8 bytes). Absent optional directories leave
    // their existing bytes untouched.
    let dd = opt + 96 + wide;
    let put_dir = |file: &mut [u8], index: usize, [rva, size]: [u32; 2]| {
        put32(file, dd + index * 8, rva);
        put32(file, dd + index * 8 + 4, size);
    };
    if reloc_size > 0 {
        put_dir(file, 5, encoded_reloc);
    }
    if import_dirs[1] > 0 {
        put_dir(file, 1, encoded_import);
        put_dir(file, 12, encoded_iat);
    }
    if exception_dir[1] > 0 {
        put_dir(file, 3, encoded_exception);
    }
    if export_dir[1] > 0 {
        put_dir(file, 0, encoded_export);
    }
    if tls_dir[1] > 0 {
        put_dir(file, 9, encoded_tls);
    }
    if debug_dir[1] > 0 {
        put_dir(file, 6, encoded_debug);
    }
    put_dir(file, 2, encoded_resource);
    put_dir(file, 10, encoded_load_config);
    put_dir(file, 13, encoded_delay);

    // Section headers.
    let mut sh = opt + optional_size;
    for encoded in encoded_sections {
        let os = &outsecs[encoded.output_index.index()];
        let mut nm = [0u8; 8];
        let n = os.name.len().min(8);
        nm[..n].copy_from_slice(&os.name[..n]);
        file[sh..sh + 8].copy_from_slice(&nm);
        put32(file, sh + 8, encoded.virtual_size); // VirtualSize
        put32(file, sh + 12, encoded.rva); // VirtualAddress
        put32(file, sh + 16, encoded.raw_size); // SizeOfRawData
        put32(file, sh + 20, encoded.file_offset); // PointerToRawData
        put32(file, sh + 24, 0); // PointerToRelocations
        put32(file, sh + 28, 0); // PointerToLinenumbers
        put16(file, sh + 32, 0);
        put16(file, sh + 34, 0);
        put32(file, sh + 36, section_flags(os)); // Characteristics
        sh += 40;
    }
    Ok(())
}

/// The PE header's offset in an image: after the DOS program, Bald's own
/// or `/STUB`'s padded to 8 bytes, as lld-link places it.
pub fn pe_offset(dos_stub: Option<&[u8]>) -> usize {
    pe_offset_for(dos_stub, false)
}

pub fn pe_offset_for(dos_stub: Option<&[u8]>, gnu_ld: bool) -> usize {
    dos_stub
        .map_or(64 + if gnu_ld { DOS_STUB.len() } else { LLD_DOS_STUB.len() }, |stub| stub.len().next_multiple_of(8))
}

/// The PE header's offset `file` records (`e_lfanew`).
fn recorded_pe_offset(file: &[u8]) -> usize {
    u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize
}

/// The PE header options `opts` set; `no_seh` adds NO_SEH.
pub fn header_options(opts: &bald_pe_write_plan::PeOptions, no_seh: bool) -> HeaderOptions {
    HeaderOptions {
        gnu_ld: opts.gnu_ld,
        coff: CoffOptions {
            timestamp: opts.timestamp,
            machine: opts.machine,
            large_address_aware: opts.large_address_aware,
            dll: opts.dll,
            fixed: opts.fixed,
            characteristics: opts.file_characteristics,
        },
        optional: OptionalHeaderOptions {
            image_base: opts.image_base,
            subsystem: opts.subsystem,
            guard_cf: opts.guard_cf,
            dynamic_base: opts.dynamic_base,
            nx_compat: opts.nx_compat,
            high_entropy_va: opts.high_entropy_va,
            dll_characteristics: opts.dll_characteristics | if no_seh { 0x0400 } else { 0 },
            file_alignment: opts.file_alignment,
            section_alignment: opts.section_alignment,
            stack_reserve: opts.stack_reserve,
            stack_commit: opts.stack_commit,
            heap_reserve: opts.heap_reserve,
            heap_commit: opts.heap_commit,
            os_version: opts.os_version,
            image_version: opts.image_version,
            subsystem_version: opts.subsystem_version,
        },
    }
}

/// `/Brepro`: replace the COFF header's timestamp, and each debug directory
/// entry's (`debug_entries`: file offsets of 28-byte entries), with a hash
/// of the image, as lld-link does.
pub fn write_reproducible_timestamp(file: &mut [u8], debug_entries: &[usize]) {
    let stamp = twox_hash::XxHash3_128::oneshot(file) as u32;
    let stamp = stamp.to_le_bytes();
    let pe = recorded_pe_offset(file);
    file[pe + 8..pe + 12].copy_from_slice(&stamp);
    for &entry in debug_entries {
        if let Some(field) = file.get_mut(entry + 4..entry + 8) {
            field.copy_from_slice(&stamp);
        }
    }
}

pub const MISSING_GUARD_CONFIG_WARNING: &str = "Control Flow Guard is enabled but '_load_config_used' is missing";

pub const MISSING_LOAD_CONFIG_WARNING: &str = "_load_config_used not found, /dependentloadflag will have no effect";
pub const SMALL_LOAD_CONFIG_WARNING: &str = "'_load_config_used' structure too small to include DependentLoadFlags";

pub fn dependent_load_warning(size: Option<u32>, pe32: bool) -> Option<String> {
    match size {
        None => Some(MISSING_LOAD_CONFIG_WARNING.into()),
        Some(size) if size < if pe32 { 0x38 } else { 0x50 } => Some(SMALL_LOAD_CONFIG_WARNING.into()),
        Some(_) => None,
    }
}

/// `/DEPENDENTLOADFLAG`: set the load configuration's DependentLoadFlags
/// (offset 0x4E, or 0x36 in a 32-bit image's), given the structure's file
/// offset. Returns lld-link's warning when there is nothing to set it in.
pub fn write_dependent_load_flags(
    file: &mut [u8],
    load_config: Option<usize>,
    flags: u16,
    pe32: bool,
) -> Option<String> {
    let Some(at) = load_config else {
        return dependent_load_warning(None, pe32);
    };
    let size = file.get(at..at + 4).map_or(0, |size| u32::from_le_bytes(size.try_into().unwrap()));
    let offset = if pe32 { 0x36 } else { 0x4e };
    match file.get_mut(at + offset..at + offset + 2) {
        Some(field) if size as usize >= offset + 2 => {
            if flags != 0 {
                field.copy_from_slice(&flags.to_le_bytes());
            }
            None
        }
        _ => dependent_load_warning(Some(0), pe32),
    }
}

/// `/RELEASE`: the optional header's CheckSum, by the PE format's algorithm
/// (a folded 16-bit one's-complement sum of the image, plus its length).
/// Call it last: it covers every other byte.
pub fn write_checksum(file: &mut [u8]) {
    let at = recorded_pe_offset(file) + 4 + 20 + 64;
    file[at..at + 4].fill(0);
    // Sum wide words in u128, retaining carries across 64-bit additions.
    // Modulo 65535, every 16-bit lane has the same weight. This avoids four
    // widening additions per u64 while preserving the PE one's-complement sum.
    let mut sum: u128 = 0;
    let (wide, tail) = file.as_chunks::<8>();
    for word in wide {
        sum += u128::from(u64::from_le_bytes(*word));
    }
    let (words, tail) = tail.as_chunks::<2>();
    for word in words {
        sum += u128::from(u16::from_le_bytes(*word));
    }
    if let [byte] = tail {
        sum += u128::from(*byte);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = (sum as u32).wrapping_add(file.len() as u32);
    file[at..at + 4].copy_from_slice(&checksum.to_le_bytes());
}

/// Map accumulated content/permission bits to a PE section's Characteristics.
/// The permissions are the inputs' (or /SECTION's) as they stand, as in
/// lld-link: adding any here would undo a /SECTION that removed them.
fn section_flags(os: &OutSec) -> u32 {
    section_characteristics(os.chars) | (os.chars & 0x00f00000)
}

/// Canonical PE header flags for accumulated contribution content/permissions.
pub fn section_characteristics(chars: u32) -> u32 {
    // MEM_* perms. Bit 24 is IMAGE_SCN_LNK_NRELOC_OVFL, an object's
    // extended-relocation marker: in an image header it would make readers
    // take a relocation count from offset 0 (lld-link masks it too).
    let mut f = chars & 0xFE00_0000;
    let code = chars & IMAGE_SCN_CNT_CODE;
    f |= code;
    if chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
        f |= IMAGE_SCN_CNT_UNINITIALIZED_DATA;
    }
    if chars & IMAGE_SCN_CNT_INITIALIZED_DATA != 0 {
        f |= IMAGE_SCN_CNT_INITIALIZED_DATA;
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_readonly_contents_need_no_data_type_bit() {
        assert_eq!(section_characteristics(0x40000000), 0x40000000);
        assert_eq!(section_characteristics(0x60000020), 0x60000020);
        assert_eq!(section_characteristics(0xc0000040), 0xc0000040);
    }

    fn inputs<'a>(
        options: HeaderOptions,
        output_sections: &'a [OutSec],
        section_order: &'a [OutputSectionId],
    ) -> HeaderInputs<'a> {
        HeaderInputs {
            dos_stub: None,
            options,
            output_sections,
            section_order,
            statement_only: &[],
            text_section: output_sections
                .iter()
                .position(|section| section.name == b".text")
                .map(OutputSectionId::from_usize_unchecked),
            entry_rva: 0x1000,
            image_end: 0x2000,
            headers_size: 0x200,
            reloc_rva: 0,
            reloc_size: 0,
            import_dirs: [0; 4],
            exception_dir: [0; 2],
            export_dir: [0; 2],
            tls_dir: [0; 2],
            debug_dir: [0; 2],
            delay_dir: [0; 2],
            load_config_dir: [0; 2],
            resource_dir: [0; 2],
        }
    }

    #[test]
    fn checksum_matches_the_pe_algorithm() {
        let mut file = vec![0u8; 0x201];
        write_headers(&mut file, &inputs(HeaderOptions::default(), &[], &[])).unwrap();
        file[0x200] = 0x7f;
        write_checksum(&mut file);
        let at = pe_offset(None) + 88;
        let stored = u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
        // Recompute independently, with the CheckSum field zeroed.
        let mut copy = file.clone();
        copy[at..at + 4].fill(0);
        let mut sum = 0u32;
        for chunk in copy.chunks(2) {
            sum += u32::from(chunk[0]) | chunk.get(1).map_or(0, |&b| u32::from(b) << 8);
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(stored, sum + copy.len() as u32);
        // Re-running over the stored checksum gives the same value.
        write_checksum(&mut file);
        assert_eq!(u32::from_le_bytes(file[at..at + 4].try_into().unwrap()), stored);
    }

    #[test]
    fn flat_mapped_bss_header_retains_its_rva_pointer_without_raw_bytes() {
        let sections = [OutSec {
            name: b".bss".to_vec(),
            chars: IMAGE_SCN_CNT_UNINITIALIZED_DATA,
            align: 4,
            size: 1024,
            rva: 0x600,
            file_off: 0x600,
            has_raw: false,
            initialized_size: None,
        }];
        for (alignment, pointer) in [(0x200, 0x600u32), (0x1000, 0)] {
            let mut options = HeaderOptions::default();
            options.optional.section_alignment = alignment;
            options.optional.file_alignment = 0x200;
            let mut file = vec![0u8; 0x200];
            write_headers(&mut file, &inputs(options, &sections, &[OutputSectionId::default()])).unwrap();
            let section_header = recorded_pe_offset(&file) + 24 + 240;
            assert_eq!(u32::from_le_bytes(file[section_header + 16..section_header + 20].try_into().unwrap()), 0);
            assert_eq!(u32::from_le_bytes(file[section_header + 20..section_header + 24].try_into().unwrap()), pointer);
        }
    }

    #[test]
    fn writes_a_minimal_header() {
        let options = HeaderOptions::default();
        let mut file = vec![0u8; 0x200];
        write_headers(&mut file, &inputs(options, &[], &[])).unwrap();
        assert_eq!(&file[..2], b"MZ");
        let pe = recorded_pe_offset(&file);
        assert_eq!(&file[pe..pe + 4], b"PE\0\0");
    }

    #[test]
    fn range_errors_do_not_partially_write_the_header() {
        let options = HeaderOptions::default();
        let mut file = vec![0xa5; 0x200];
        let before = file.clone();
        let mut header = inputs(options, &[], &[]);
        header.entry_rva = u64::from(u32::MAX) + 1;
        let error = write_headers(&mut file, &header).unwrap_err();
        assert!(error.to_string().contains("entry RVA"), "{error}");
        assert_eq!(file, before);
    }

    #[test]
    fn rejects_unencodable_section_counts() {
        let options = HeaderOptions::default();
        let order = vec![OutputSectionId::default(); usize::from(u16::MAX) + 1];
        let error = write_headers(&mut [], &inputs(options, &[], &order)).unwrap_err();
        assert!(error.to_string().contains("section count"), "{error}");
    }

    #[test]
    fn rejects_unencodable_section_and_aggregate_sizes() {
        let options = HeaderOptions::default();
        let oversized = [OutSec {
            name: b".text".to_vec(),
            chars: IMAGE_SCN_CNT_CODE,
            align: 1,
            size: u64::from(u32::MAX) + 1,
            rva: 0x1000,
            file_off: 0x200,
            has_raw: true,
            initialized_size: None,
        }];
        let error = write_headers(&mut vec![0u8; 0x200], &inputs(options, &oversized, &[OutputSectionId::default()]))
            .unwrap_err();
        assert!(error.to_string().contains("section virtual size"), "{error}");

        let sections: Vec<OutSec> = (0..2)
            .map(|_| OutSec {
                name: b".text".to_vec(),
                chars: IMAGE_SCN_CNT_CODE,
                align: 1,
                size: 0x8000_0000,
                rva: 0x1000,
                file_off: 0x200,
                has_raw: true,
                initialized_size: None,
            })
            .collect();
        let error = write_headers(
            &mut vec![0u8; 0x200],
            &inputs(
                // GNU aggregates all code outputs. LLD has one canonical
                // text output, so duplicate names are not multiple textSec's.
                HeaderOptions { gnu_ld: true, ..options },
                &sections,
                &[OutputSectionId::from_usize_unchecked(0), OutputSectionId::from_usize_unchecked(1)],
            ),
        )
        .unwrap_err();
        assert!(error.to_string().contains("code size"), "{error}");
    }

    #[test]
    fn rejects_short_output_and_oversized_directories() {
        let options = HeaderOptions::default();
        let error = write_headers(&mut [], &inputs(options, &[], &[])).unwrap_err();
        assert!(error.to_string().contains("headers require"), "{error}");

        let mut file = vec![0u8; 0x200];
        let mut header = inputs(options, &[], &[]);
        header.debug_dir = [u64::from(u32::MAX) + 1, 28];
        let error = write_headers(&mut file, &header).unwrap_err();
        assert!(error.to_string().contains("debug directory RVA"), "{error}");
    }
}
