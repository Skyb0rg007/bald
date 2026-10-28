use bald_macho_dylib::parse_dylib_bytes;
use bald_macho_types::{
    CPU_TYPE_ARM64, CPU_TYPE_X86_64, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY,
    LC_ID_DYLIB, LC_SYMTAB, MH_DYLIB, MH_MAGIC_64, MachHeader64, N_ABS, N_EXT, Nlist64,
    SymtabCommand,
};

fn header(size: u32) -> Vec<u8> {
    bytemuck::bytes_of(&MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: CPU_TYPE_ARM64,
        cpusubtype: 0,
        filetype: MH_DYLIB,
        ncmds: 1,
        sizeofcmds: size,
        flags: 0,
        reserved: 0,
    })
    .to_vec()
}

fn trie(terminal: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0, 1, b'f', b'o', b'o', 0, 7, terminal.len() as u8];
    bytes.extend_from_slice(terminal);
    bytes.push(0);
    bytes
}

fn image(blob: &[u8]) -> Vec<u8> {
    let mut bytes = header(16);
    for word in [LC_DYLD_EXPORTS_TRIE, 16, 48, blob.len() as u32] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.extend_from_slice(blob);
    bytes
}

#[test]
fn reads_modern_export_tries_and_all_terminal_kinds() {
    for terminal in [
        &[0, 42][..],
        &[1, 42],
        &[2, 42],
        &[0x10, 42, 43],
        &[8, 1, b'b', 0],
    ] {
        let bytes = image(&trie(terminal));
        let library = parse_dylib_bytes("test", &bytes, CPU_TYPE_ARM64, None).unwrap();
        assert_eq!(library.exports, [b"foo".to_vec()]);
    }
    let bytes = image(&trie(&[4, 42]));
    assert_eq!(
        parse_dylib_bytes("weak", &bytes, CPU_TYPE_ARM64, None)
            .unwrap()
            .weak_exports,
        [b"foo".to_vec()]
    );
}

#[test]
fn siblings_restore_their_prefix_and_keep_depth_first_order() {
    let blob = [
        0, 2, b'a', 0, 8, b'b', 0, 19, 2, 0, 1, 1, b'x', 0, 15, 2, 0, 2, 0, 2, 0, 3, 0,
    ];
    let library = parse_dylib_bytes("branches", &image(&blob), CPU_TYPE_ARM64, None).unwrap();
    assert_eq!(
        library.exports,
        [b"a".to_vec(), b"ax".to_vec(), b"b".to_vec()]
    );
}

#[test]
fn terminal_fields_cannot_escape_their_declared_size() {
    for terminal in [&[0][..], &[0x80], &[8, 1], &[8, 1, b'x'], &[0x10, 42]] {
        let bytes = image(&trie(terminal));
        assert!(
            parse_dylib_bytes("bad", &bytes, CPU_TYPE_ARM64, None).is_err(),
            "accepted {terminal:?}"
        );
    }
}

#[test]
fn binary_dylibs_must_match_the_requested_cpu() {
    let bytes = image(&trie(&[0, 42]));
    assert!(parse_dylib_bytes("wrong-arch", &bytes, CPU_TYPE_X86_64, None).is_err());
}

#[test]
fn absolute_definitions_are_exported_by_the_symbol_table_fallback() {
    let mut bytes = header(24);
    bytes.extend_from_slice(bytemuck::bytes_of(&SymtabCommand {
        cmd: LC_SYMTAB,
        cmdsize: 24,
        symoff: 56,
        nsyms: 1,
        stroff: 72,
        strsize: 7,
    }));
    bytes.extend_from_slice(bytemuck::bytes_of(&Nlist64 {
        n_strx: 1,
        n_type: N_ABS | N_EXT,
        n_sect: 0,
        n_desc: 0,
        n_value: 42,
    }));
    bytes.extend_from_slice(b"\0value\0");
    assert_eq!(
        parse_dylib_bytes("absolute", &bytes, CPU_TYPE_ARM64, None)
            .unwrap()
            .exports,
        [b"value".to_vec()]
    );
}

#[test]
fn empty_export_commands_are_authoritative_over_the_symbol_table() {
    for command in [LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_DYLD_EXPORTS_TRIE] {
        for blob in [&[][..], &[0, 0]] {
            let command_size = if command == LC_DYLD_EXPORTS_TRIE {
                16
            } else {
                48
            };
            let symbol_at = 32 + command_size + 24;
            let trie_at = symbol_at + 16 + 7;
            let mut bytes = header(command_size + 24);
            bytes[16..20].copy_from_slice(&2u32.to_le_bytes());
            let mut words = vec![command, command_size];
            if command != LC_DYLD_EXPORTS_TRIE {
                words.extend_from_slice(&[0; 8]);
            }
            words.extend_from_slice(&[trie_at, blob.len() as u32]);
            for word in words {
                bytes.extend_from_slice(&word.to_le_bytes());
            }
            bytes.extend_from_slice(bytemuck::bytes_of(&SymtabCommand {
                cmd: LC_SYMTAB,
                cmdsize: 24,
                symoff: symbol_at,
                nsyms: 1,
                stroff: symbol_at + 16,
                strsize: 7,
            }));
            bytes.extend_from_slice(bytemuck::bytes_of(&Nlist64 {
                n_strx: 1,
                n_type: N_ABS | N_EXT,
                n_sect: 0,
                n_desc: 0x80, // weak definition must not leak into weak exports either
                n_value: 42,
            }));
            bytes.extend_from_slice(b"\0value\0");
            bytes.extend_from_slice(blob);
            let library = parse_dylib_bytes("empty", &bytes, CPU_TYPE_ARM64, None).unwrap();
            assert!(library.exports.is_empty(), "{command:#x}: {blob:?}");
            assert!(library.weak_exports.is_empty());
        }
    }
}

#[test]
fn declared_load_command_regions_are_checked_for_dylibs() {
    for size in [0u32, 8, u32::MAX] {
        let mut bytes = image(&trie(&[0, 42]));
        bytes[20..24].copy_from_slice(&size.to_le_bytes());
        assert!(
            parse_dylib_bytes("bad", &bytes, CPU_TYPE_ARM64, None).is_err(),
            "sizeofcmds={size}"
        );
    }
}

#[test]
fn install_names_cannot_point_inside_the_command_header() {
    let mut bytes = header(32);
    for word in [LC_ID_DYLIB, 32, 0, 0, 0x10000, 0x10000, 0, 0] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    assert!(parse_dylib_bytes("bad-name", &bytes, CPU_TYPE_ARM64, None).is_err());
}

#[test]
fn deep_export_tries_do_not_use_the_call_stack() {
    let count = 3000usize;
    let mut blob = Vec::new();
    for node in 0..count {
        blob.extend_from_slice(&[0, 1, b'x', 0]);
        let offset = (node + 1) * 8;
        for shift in [0, 7, 14, 21] {
            let mut byte = ((offset >> shift) & 127) as u8;
            if shift != 21 {
                byte |= 128;
            }
            blob.push(byte);
        }
    }
    blob.extend_from_slice(&[2, 0, 42, 0]);
    let library = parse_dylib_bytes("deep", &image(&blob), CPU_TYPE_ARM64, None).unwrap();
    assert_eq!(library.exports, [vec![b'x'; count]]);
}

#[test]
fn fixed_command_payloads_cannot_read_the_next_command() {
    for command in [LC_ID_DYLIB, LC_SYMTAB, LC_DYLD_EXPORTS_TRIE] {
        let mut bytes = header(16);
        bytes[16..20].copy_from_slice(&2u32.to_le_bytes());
        for word in [command, 8, 0, 8] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes.extend_from_slice(&[0; 64]);
        assert!(parse_dylib_bytes("short-command", &bytes, CPU_TYPE_ARM64, None).is_err());
    }
}

#[test]
fn trailing_load_command_padding_is_permitted() {
    let mut bytes = image(&trie(&[0, 42]));
    bytes[20..24].copy_from_slice(&24u32.to_le_bytes());
    assert!(parse_dylib_bytes("padded", &bytes, CPU_TYPE_ARM64, None).is_ok());
}
