use bald_input_format::{Detection, InputFormat, detect_with_elf_arch};
use std::path::PathBuf;

fn discover(paths: &[PathBuf]) -> Option<InputFormat> {
    let names: Vec<_> = paths.iter().map(|path| path.to_str().unwrap()).collect();
    let args = bald_args::parse(names.into_iter())
        .unwrap()
        .continue_value()
        .unwrap();
    match detect_with_elf_arch(None, &args.common.inputs, &[]).0 {
        Detection::Recognized(format) => Some(format),
        Detection::Unknown { .. } | Detection::AmbiguousBitcode { .. } => None,
        Detection::Unreadable(_) => panic!("fixture was not readable"),
    }
}

fn archive(members: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = b"!<arch>\n".to_vec();
    for (index, member) in members.iter().enumerate() {
        let header = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            format!("m{index}.o/"),
            0,
            0,
            0,
            "100644",
            member.len()
        );
        assert_eq!(header.len(), 60);
        bytes.extend_from_slice(header.as_bytes());
        bytes.extend_from_slice(member);
        if member.len() % 2 != 0 {
            bytes.push(b'\n');
        }
    }
    bytes
}

#[test]
fn weak_evidence_never_overrides_concrete_loose_or_archive_headers() {
    let dir = tempfile::tempdir().unwrap();
    let mut elf = vec![0u8; 64];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    let mut coff = vec![0u8; 20];
    coff[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    let macho = 0xfeed_facfu32.to_le_bytes().to_vec();
    let mut weak = vec![
        b"SECTIONS {}\n".to_vec(),
        b"BC\xc0\xde".to_vec(),
        b"\xde\xc0\x17\x0b".to_vec(),
    ];
    for size in [0, 1, 2, 4, 19, 20, 21, 64, 127, 4096] {
        weak.push(vec![0; size]);
    }
    for prefix in [b"\x64\x86".as_slice(), b"BC\xc0\xde", b"\x7fEL"] {
        for size in 0..prefix.len() {
            weak.push(prefix[..size].to_vec());
        }
    }
    for (control, expected) in [
        (elf, InputFormat::Elf),
        (coff, InputFormat::Coff),
        (macho, InputFormat::Macho),
    ] {
        let object = dir.path().join("valid.o");
        std::fs::write(&object, &control).unwrap();
        for (index, bytes) in weak.iter().enumerate() {
            let suspect = dir.path().join("suspect");
            std::fs::write(&suspect, bytes).unwrap();
            for paths in [
                vec![suspect.clone(), object.clone()],
                vec![object.clone(), suspect.clone()],
            ] {
                assert_eq!(discover(&paths), Some(expected), "weak case {index}");
                assert_eq!(discover(&paths), Some(expected), "repeat {index}");
            }
            for members in [
                vec![bytes.clone(), control.clone()],
                vec![control.clone(), bytes.clone()],
            ] {
                let library = dir.path().join("input.a");
                std::fs::write(&library, archive(&members)).unwrap();
                assert_eq!(discover(&[library]), Some(expected), "archive {index}");
            }
        }
    }
}
