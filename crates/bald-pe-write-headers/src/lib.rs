//! PE image and section header emission.

use bald_coff::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};
use bald_pe_write_plan::{OutSec, PeOptions, align_up};

// A tiny DOS stub: "MZ" header handled separately; this is the code + message.
pub const DOS_STUB: &[u8] = &[
    0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21, b'T', b'h',
    b'i', b's', b' ', b'p', b'r', b'o', b'g', b'r', b'a', b'm', b' ', b'c', b'a', b'n', b'n', b'o',
    b't', b' ', b'b', b'e', b' ', b'r', b'u', b'n', b' ', b'i', b'n', b' ', b'D', b'O', b'S', b' ',
    b'm', b'o', b'd', b'e', b'.', b'\r', b'\r', b'\n', b'$', 0, 0, 0, 0, 0, 0, 0,
];

pub struct HeaderInputs<'a> {
    pub options: &'a PeOptions,
    pub output_sections: &'a [OutSec],
    pub section_order: &'a [usize],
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
}

pub fn write_headers(file: &mut [u8], inputs: &HeaderInputs<'_>) {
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
    } = inputs;
    let file_align = opts.file_alignment as u64;
    let put16 = |f: &mut [u8], o: usize, v: u16| f[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let put32 = |f: &mut [u8], o: usize, v: u32| f[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let put64 = |f: &mut [u8], o: usize, v: u64| f[o..o + 8].copy_from_slice(&v.to_le_bytes());

    // DOS header: "MZ" + e_lfanew at 0x3C pointing to the PE signature.
    file[0] = b'M';
    file[1] = b'Z';
    let pe_off = 64 + DOS_STUB.len();
    file[64..64 + DOS_STUB.len()].copy_from_slice(DOS_STUB);
    put32(file, 0x3C, pe_off as u32);

    // PE signature + COFF file header.
    file[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    let coff = pe_off + 4;
    put16(file, coff, opts.machine);
    put16(file, coff + 2, order.len() as u16);
    put32(file, coff + 4, 0); // TimeDateStamp
    put32(file, coff + 8, 0); // PointerToSymbolTable
    put32(file, coff + 12, 0); // NumberOfSymbols
    put16(file, coff + 16, 240); // SizeOfOptionalHeader
    // Characteristics: EXECUTABLE_IMAGE, optional LARGE_ADDRESS_AWARE, plus DLL.
    let mut characteristics = 0x0002;
    if opts.large_address_aware {
        characteristics |= 0x0020;
    }
    if opts.dll {
        characteristics |= 0x2000; // IMAGE_FILE_DLL
    }
    put16(file, coff + 18, characteristics);

    // Optional header (PE32+).
    let opt = coff + 20;
    let mut size_code = 0u64;
    let mut size_init = 0u64;
    let mut size_uninit = 0u64;
    let mut base_of_code = 0u64;
    for &i in order {
        let os = &outsecs[i];
        if os.chars & IMAGE_SCN_CNT_CODE != 0 {
            size_code += align_up(os.size, file_align);
            if base_of_code == 0 {
                base_of_code = os.rva;
            }
        } else if os.chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            size_uninit += align_up(os.size, file_align);
        } else {
            size_init += align_up(os.size, file_align);
        }
    }
    put16(file, opt, 0x20b); // PE32+ magic
    file[opt + 2] = 14; // MajorLinkerVersion
    file[opt + 3] = 0;
    put32(file, opt + 4, size_code as u32);
    put32(file, opt + 8, size_init as u32);
    put32(file, opt + 12, size_uninit as u32);
    put32(file, opt + 16, entry_rva as u32);
    put32(file, opt + 20, base_of_code as u32);
    put64(file, opt + 24, opts.image_base);
    put32(file, opt + 32, opts.section_alignment);
    put32(file, opt + 36, opts.file_alignment);
    put16(file, opt + 40, opts.os_version.0);
    put16(file, opt + 42, opts.os_version.1);
    put16(file, opt + 44, opts.image_version.0);
    put16(file, opt + 46, opts.image_version.1);
    put16(file, opt + 48, opts.subsystem_version.0);
    put16(file, opt + 50, opts.subsystem_version.1);
    put32(file, opt + 52, 0); // Win32VersionValue
    put32(file, opt + 56, image_end as u32); // SizeOfImage
    put32(file, opt + 60, headers_size as u32); // SizeOfHeaders
    put32(file, opt + 64, 0); // CheckSum
    put16(file, opt + 68, opts.subsystem);
    // DllCharacteristics: HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT.
    put16(file, opt + 70, 0x0020 | 0x0040 | 0x0100);
    put64(file, opt + 72, opts.stack_reserve);
    put64(file, opt + 80, opts.stack_commit);
    put64(file, opt + 88, opts.heap_reserve);
    put64(file, opt + 96, opts.heap_commit);
    put32(file, opt + 104, 0); // LoaderFlags
    put32(file, opt + 108, 16); // NumberOfRvaAndSizes
    // Data directories (16 × 8 bytes) start at opt + 112; all zero except
    // BASE_RELOCATION (index 5) which points at .reloc.
    let dd = opt + 112;
    if reloc_size > 0 {
        put32(file, dd + 5 * 8, reloc_rva as u32);
        put32(file, dd + 5 * 8 + 4, reloc_size as u32);
    }
    // IMPORT directory (index 1) and IAT directory (index 12).
    if import_dirs[1] > 0 {
        put32(file, dd + 8, import_dirs[0] as u32);
        put32(file, dd + 12, import_dirs[1] as u32);
        put32(file, dd + 12 * 8, import_dirs[2] as u32);
        put32(file, dd + 12 * 8 + 4, import_dirs[3] as u32);
    }
    // EXCEPTION directory (index 3) → .pdata, for SEH / C++ unwinding.
    if exception_dir[1] > 0 {
        put32(file, dd + 3 * 8, exception_dir[0] as u32);
        put32(file, dd + 3 * 8 + 4, exception_dir[1] as u32);
    }
    // EXPORT directory (index 0) → .edata, for DLL exports.
    if export_dir[1] > 0 {
        put32(file, dd, export_dir[0] as u32);
        put32(file, dd + 4, export_dir[1] as u32);
    }
    // TLS directory (index 9) → _tls_used, for __declspec(thread) data.
    if tls_dir[1] > 0 {
        put32(file, dd + 9 * 8, tls_dir[0] as u32);
        put32(file, dd + 9 * 8 + 4, tls_dir[1] as u32);
    }
    // DEBUG directory (index 6) → one IMAGE_DEBUG_DIRECTORY / RSDS record.
    if debug_dir[1] > 0 {
        put32(file, dd + 6 * 8, debug_dir[0] as u32);
        put32(file, dd + 6 * 8 + 4, debug_dir[1] as u32);
    }

    // Section headers.
    let mut sh = opt + 240;
    for &i in order {
        let os = &outsecs[i];
        let mut nm = [0u8; 8];
        let n = os.name.len().min(8);
        nm[..n].copy_from_slice(&os.name[..n]);
        file[sh..sh + 8].copy_from_slice(&nm);
        put32(file, sh + 8, os.size as u32); // VirtualSize
        put32(file, sh + 12, os.rva as u32); // VirtualAddress
        let raw = if os.has_raw {
            align_up(os.size, file_align)
        } else {
            0
        };
        put32(file, sh + 16, raw as u32); // SizeOfRawData
        put32(file, sh + 20, os.file_off as u32); // PointerToRawData
        put32(file, sh + 24, 0); // PointerToRelocations
        put32(file, sh + 28, 0); // PointerToLinenumbers
        put16(file, sh + 32, 0);
        put16(file, sh + 34, 0);
        put32(file, sh + 36, section_flags(os)); // Characteristics
        sh += 40;
    }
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
