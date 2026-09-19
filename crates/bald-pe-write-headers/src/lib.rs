//! PE image and section header emission.

use bald_coff_types::IMAGE_SCN_CNT_CODE;
use bald_coff_types::IMAGE_SCN_CNT_INITIALIZED_DATA;
use bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA;
use bald_coff_types::IMAGE_SCN_MEM_EXECUTE;
use bald_coff_types::IMAGE_SCN_MEM_READ;
use bald_coff_types::IMAGE_SCN_MEM_WRITE;
use bald_error::{Diagnostic, ErrorKind};
use bald_pe_write_plan::OutSec;
use bald_pe_write_types::OutputSectionId;

// A tiny DOS stub: "MZ" header handled separately; this is the code + message.
pub const DOS_STUB: &[u8] = &[
    0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21, b'T', b'h',
    b'i', b's', b' ', b'p', b'r', b'o', b'g', b'r', b'a', b'm', b' ', b'c', b'a', b'n', b'n', b'o',
    b't', b' ', b'b', b'e', b' ', b'r', b'u', b'n', b' ', b'i', b'n', b' ', b'D', b'O', b'S', b' ',
    b'm', b'o', b'd', b'e', b'.', b'\r', b'\r', b'\n', b'$', 0, 0, 0, 0, 0, 0, 0,
];

pub struct HeaderInputs<'a> {
    pub options: HeaderOptions,
    pub output_sections: &'a [OutSec],
    pub section_order: &'a [OutputSectionId],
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
}

#[derive(Clone, Copy)]
pub struct OptionalHeaderOptions {
    pub guard_cf: bool,
    pub dynamic_base: bool,
    pub nx_compat: bool,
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
            coff: CoffOptions {
                timestamp: 0,
                machine: bald_coff_types::IMAGE_FILE_MACHINE_AMD64,
                large_address_aware: true,
                dll: false,
                fixed: false,
            },
            optional: OptionalHeaderOptions {
                guard_cf: false,
                dynamic_base: true,
                nx_compat: true,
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
    bald_arithmetic::checked_align_up(value, alignment).ok_or_else(|| {
        invariant(format!(
            "PE {field} value {value:#x} overflows while aligning"
        ))
    })
}

fn encoded_directory(directory: [u64; 2], name: &str) -> DiagnosticResult<[u32; 2]> {
    if directory[1] == 0 {
        return Ok([0, 0]);
    }
    Ok([
        u32::try_from(directory[0]).map_err(|_| {
            invariant(format!(
                "PE {name} directory RVA value {:#x} exceeds u32",
                directory[0]
            ))
        })?,
        u32::try_from(directory[1]).map_err(|_| {
            invariant(format!(
                "PE {name} directory size value {:#x} exceeds u32",
                directory[1]
            ))
        })?,
    ])
}

pub fn write_headers(file: &mut [u8], inputs: &HeaderInputs<'_>) -> bald_error::Result<()> {
    write_headers_inner(file, inputs)
        .map_err(|diagnostic| bald_error::categorize(ErrorKind::InternalInvariant, diagnostic))
}

fn write_headers_inner(file: &mut [u8], inputs: &HeaderInputs<'_>) -> DiagnosticResult<()> {
    let &HeaderInputs {
        options: opts,
        output_sections: outsecs,
        section_order: order,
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

    let pe_off = 64 + DOS_STUB.len();
    let pe_offset = u32::try_from(pe_off).map_err(|_| invariant("PE header offset exceeds u32"))?;
    let section_count = u16::try_from(order.len())
        .map_err(|_| invariant(format!("PE section count {} exceeds u16", order.len())))?;
    let coff = pe_off + 4;
    let opt = coff + 20;
    let required_size = opt
        .checked_add(240)
        .and_then(|size| {
            order
                .len()
                .checked_mul(40)
                .and_then(|headers| size.checked_add(headers))
        })
        .ok_or_else(|| invariant("PE header size overflows usize"))?;
    if file.len() < required_size {
        return Err(invariant(format!(
            "PE output is {} bytes, but its headers require {required_size}",
            file.len()
        )));
    }

    let encoded_entry_rva = u32_field(entry_rva, "entry RVA")?;
    let encoded_image_end = u32_field(image_end, "image size")?;
    let encoded_headers_size = u32_field(headers_size, "headers size")?;
    let encoded_reloc = encoded_directory([reloc_rva, reloc_size], "base relocation")?;
    let encoded_import = encoded_directory([import_dirs[0], import_dirs[1]], "import")?;
    let encoded_iat = if import_dirs[1] == 0 {
        [0, 0]
    } else {
        [
            u32_field(import_dirs[2], "IAT directory RVA")?,
            u32_field(import_dirs[3], "IAT directory size")?,
        ]
    };
    let encoded_exception = encoded_directory(exception_dir, "exception")?;
    let encoded_export = encoded_directory(export_dir, "export")?;
    let encoded_tls = encoded_directory(tls_dir, "TLS")?;
    let encoded_debug = encoded_directory(debug_dir, "debug")?;
    let encoded_resource = encoded_directory(resource_dir, "resource")?;
    let encoded_load_config = encoded_directory(load_config_dir, "load configuration")?;
    let encoded_delay = encoded_directory(delay_dir, "delay import")?;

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
        let aligned_size = checked_align_up(os.size, file_align, "section")?;
        let total = if os.chars & IMAGE_SCN_CNT_CODE != 0 {
            if base_of_code == 0 {
                base_of_code = os.rva;
            }
            &mut size_code
        } else if os.chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            &mut size_uninit
        } else {
            &mut size_init
        };
        *total = total
            .checked_add(aligned_size)
            .ok_or_else(|| invariant("PE aggregate section size overflows u64"))?;
        encoded_sections.push(EncodedSection {
            output_index: index,
            virtual_size: u32_field(os.size, "section virtual size")?,
            rva: u32_field(os.rva, "section RVA")?,
            raw_size: if os.has_raw {
                u32_field(aligned_size, "section raw size")?
            } else {
                0
            },
            file_offset: if os.has_raw {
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
    file[0] = b'M';
    file[1] = b'Z';
    file[64..64 + DOS_STUB.len()].copy_from_slice(DOS_STUB);
    put32(file, 0x3C, pe_offset);

    // PE signature + COFF file header.
    file[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    put16(file, coff, opts.coff.machine);
    put16(file, coff + 2, section_count);
    put32(file, coff + 4, opts.coff.timestamp); // TimeDateStamp
    put32(file, coff + 8, 0); // PointerToSymbolTable
    put32(file, coff + 12, 0); // NumberOfSymbols
    put16(file, coff + 16, 240); // SizeOfOptionalHeader
    // Characteristics: EXECUTABLE_IMAGE, optional LARGE_ADDRESS_AWARE, plus DLL.
    let mut characteristics = 0x0002 | u16::from(opts.coff.fixed);
    if opts.coff.large_address_aware {
        characteristics |= 0x0020;
    }
    if opts.coff.dll {
        characteristics |= 0x2000; // IMAGE_FILE_DLL
    }
    put16(file, coff + 18, characteristics);

    // Optional header (PE32+).
    put16(file, opt, 0x20b); // PE32+ magic
    file[opt + 2] = 14; // MajorLinkerVersion
    file[opt + 3] = 0;
    put32(file, opt + 4, encoded_size_code);
    put32(file, opt + 8, encoded_size_init);
    put32(file, opt + 12, encoded_size_uninit);
    put32(file, opt + 16, encoded_entry_rva);
    put32(file, opt + 20, encoded_base_of_code);
    put64(file, opt + 24, opts.optional.image_base);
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
    // DllCharacteristics: HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT.
    put16(
        file,
        opt + 70,
        0x0020
            | if opts.optional.dynamic_base {
                0x0040
            } else {
                0
            }
            | if opts.optional.nx_compat { 0x0100 } else { 0 }
            | if opts.optional.guard_cf { 0x4000 } else { 0 },
    );
    put64(file, opt + 72, opts.optional.stack_reserve);
    put64(file, opt + 80, opts.optional.stack_commit);
    put64(file, opt + 88, opts.optional.heap_reserve);
    put64(file, opt + 96, opts.optional.heap_commit);
    put32(file, opt + 104, 0); // LoaderFlags
    put32(file, opt + 108, 16); // NumberOfRvaAndSizes
    // Data directories (16 × 8 bytes) start at opt + 112; all zero except
    // BASE_RELOCATION (index 5) which points at .reloc.
    let dd = opt + 112;
    if reloc_size > 0 {
        put32(file, dd + 5 * 8, encoded_reloc[0]);
        put32(file, dd + 5 * 8 + 4, encoded_reloc[1]);
    }
    // IMPORT directory (index 1) and IAT directory (index 12).
    if import_dirs[1] > 0 {
        put32(file, dd + 8, encoded_import[0]);
        put32(file, dd + 12, encoded_import[1]);
        put32(file, dd + 12 * 8, encoded_iat[0]);
        put32(file, dd + 12 * 8 + 4, encoded_iat[1]);
    }
    // EXCEPTION directory (index 3) → .pdata, for SEH / C++ unwinding.
    if exception_dir[1] > 0 {
        put32(file, dd + 3 * 8, encoded_exception[0]);
        put32(file, dd + 3 * 8 + 4, encoded_exception[1]);
    }
    // EXPORT directory (index 0) → .edata, for DLL exports.
    if export_dir[1] > 0 {
        put32(file, dd, encoded_export[0]);
        put32(file, dd + 4, encoded_export[1]);
    }
    // TLS directory (index 9) → _tls_used, for __declspec(thread) data.
    if tls_dir[1] > 0 {
        put32(file, dd + 9 * 8, encoded_tls[0]);
        put32(file, dd + 9 * 8 + 4, encoded_tls[1]);
    }
    // DEBUG directory (index 6) → one IMAGE_DEBUG_DIRECTORY / RSDS record.
    if debug_dir[1] > 0 {
        put32(file, dd + 6 * 8, encoded_debug[0]);
        put32(file, dd + 6 * 8 + 4, encoded_debug[1]);
    }

    put32(file, dd + 2 * 8, encoded_resource[0]);
    put32(file, dd + 2 * 8 + 4, encoded_resource[1]);
    put32(file, dd + 10 * 8, encoded_load_config[0]);
    put32(file, dd + 10 * 8 + 4, encoded_load_config[1]);
    put32(file, dd + 13 * 8, encoded_delay[0]);
    put32(file, dd + 13 * 8 + 4, encoded_delay[1]);

    // Section headers.
    let mut sh = opt + 240;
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

/// Map accumulated content/permission bits to a PE section's Characteristics.
pub fn section_flags(os: &OutSec) -> u32 {
    let mut f = os.chars & 0xFF00_0000; // MEM_* perms
    if os.chars & IMAGE_SCN_CNT_CODE != 0 {
        f |= IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    }
    if os.chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
        f |= IMAGE_SCN_CNT_UNINITIALIZED_DATA;
    } else {
        f |= IMAGE_SCN_CNT_INITIALIZED_DATA;
    }
    f |= IMAGE_SCN_MEM_READ;
    // .idata holds the IAT, which the loader fills in — keep it writable.
    if os.name == b".data" || os.name == b".bss" || os.name == b".idata" {
        f |= IMAGE_SCN_MEM_WRITE;
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs<'a>(
        options: HeaderOptions,
        output_sections: &'a [OutSec],
        section_order: &'a [OutputSectionId],
    ) -> HeaderInputs<'a> {
        HeaderInputs {
            options,
            output_sections,
            section_order,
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
    fn writes_a_minimal_header() {
        let options = HeaderOptions::default();
        let mut file = vec![0u8; 0x200];
        write_headers(&mut file, &inputs(options, &[], &[])).unwrap();
        assert_eq!(&file[..2], b"MZ");
        assert_eq!(&file[128..132], b"PE\0\0");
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
        }];
        let error = write_headers(
            &mut vec![0u8; 0x200],
            &inputs(options, &oversized, &[OutputSectionId::default()]),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("section virtual size"),
            "{error}"
        );

        let sections: Vec<OutSec> = (0..2)
            .map(|_| OutSec {
                name: b".text".to_vec(),
                chars: IMAGE_SCN_CNT_CODE,
                align: 1,
                size: 0x8000_0000,
                rva: 0x1000,
                file_off: 0x200,
                has_raw: true,
            })
            .collect();
        let error = write_headers(
            &mut vec![0u8; 0x200],
            &inputs(
                options,
                &sections,
                &[
                    OutputSectionId::from_usize_unchecked(0),
                    OutputSectionId::from_usize_unchecked(1),
                ],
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
