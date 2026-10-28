//! F1039/F1041: MinGW build IDs and COFF symbols follow the pinned LLD driver.
use bald_test_support_base::fs::make_file_link;
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, read_u32, run, tools};
use std::{fs, path::Path, process::Command};

fn summary(image: &Path) -> (u32, Option<Vec<u8>>) {
    let bytes = fs::read(image).unwrap();
    let pe = read_u32(&bytes, 60) as usize;
    let symbols = read_u32(&bytes, pe + 16);
    let optional = pe + 24;
    let directories = if bytes[optional..optional + 2] == [0x0b, 0x02] {
        optional + 112
    } else {
        optional + 96
    };
    let debug_rva = read_u32(&bytes, directories + 6 * 8);
    let debug_size = read_u32(&bytes, directories + 6 * 8 + 4) as usize;
    if debug_rva == 0 {
        return (symbols, None);
    }
    let optional_size = u16::from_le_bytes(bytes[pe + 20..pe + 22].try_into().unwrap());
    let section_table = optional + usize::from(optional_size);
    let section_count = u16::from_le_bytes(bytes[pe + 6..pe + 8].try_into().unwrap());
    let debug_offset = (0..usize::from(section_count))
        .find_map(|i| {
            let section = section_table + i * 40;
            let rva = read_u32(&bytes, section + 12);
            let raw_size = read_u32(&bytes, section + 16);
            (debug_rva >= rva && debug_rva - rva < raw_size)
                .then(|| (read_u32(&bytes, section + 20) + debug_rva - rva) as usize)
        })
        .unwrap();
    let record = (debug_offset..debug_offset + debug_size)
        .step_by(28)
        .find_map(|directory| {
            if read_u32(&bytes, directory + 12) != 2 {
                return None;
            }
            let start = read_u32(&bytes, directory + 24) as usize;
            let size = read_u32(&bytes, directory + 16) as usize;
            Some(bytes[start..start + size].to_vec())
        });
    (symbols, record)
}

fn bald_lld(t: &P) -> Command {
    let executable = t.path(&format!("ld.lld{}", std::env::consts::EXE_SUFFIX));
    if !executable.exists() {
        make_file_link(bald_test_support_base::bald_executable(), &executable).unwrap();
    }
    let mut command = Command::new(executable);
    command.args(["--no-fork", "--threads=1"]);
    command
}

#[test]
fn build_id_and_symbol_table_matrix_matches_lld() {
    if !tools() {
        return;
    }
    let t = P::new();
    for (target, emulation, entry) in [
        ("x86_64-windows-gnu", "i386pep", "start"),
        ("i686-windows-gnu", "i386pe", "_start"),
        ("aarch64-windows-gnu", "arm64pe", "start"),
    ] {
        let object = t.cc_flags(target, "main.c", "int start(void){return 42;}\n", &[]);
        for (flags, want_record, want_symbols) in [
            (vec![], true, true),
            (vec!["-s"], false, false),
            (vec!["-S"], false, true),
            (vec!["--build-id=none"], true, true),
            (vec!["-s", "--build-id=none"], false, false),
            (vec!["-S", "--build-id=none"], false, true),
            (vec!["--build-id"], true, true),
            (vec!["--build-id", "-s"], true, false),
            (vec!["-s", "--build-id"], true, false),
            (vec!["--build-id", "-S"], true, true),
            (vec!["-S", "--build-id"], true, true),
            (vec!["--build-id", "--build-id=none"], true, true),
            (vec!["--build-id=none", "--build-id"], true, true),
            (vec!["--build-id=sha1", "--build-id=none"], true, true),
            (vec!["--build-id=none", "--build-id=sha1"], true, true),
            (vec!["--build-id=sha1"], true, true),
            (vec!["--build-id=0x1234"], true, true),
            (vec!["--build-id=invalid"], true, true),
        ] {
            for reference in [true, false] {
                let image = t.path("matrix.exe");
                let mut command = if reference {
                    reference_lld(Flavor::LdLld)
                } else {
                    bald_lld(&t)
                };
                run(command
                    .args(["-m", emulation, "-e", entry, "-o"])
                    .arg(&image)
                    .args(&flags)
                    .arg(&object));
                let (symbols, record) = summary(&image);
                assert_eq!(symbols != 0, want_symbols, "{reference} {target} {flags:?}");
                assert_eq!(
                    record.is_some(),
                    want_record,
                    "{reference} {target} {flags:?}"
                );
                if let Some(record) = record {
                    if flags.last() == Some(&"--build-id=none") {
                        assert_eq!(record, vec![0; 25]);
                        continue;
                    }
                    assert_eq!(&record[..4], b"RSDS", "{reference} {target} {flags:?}");
                    assert_ne!(&record[4..20], &[0; 16]);
                    assert_eq!(read_u32(&record, 20), 1);
                    assert_eq!(&record[24..], &[0]);
                }
            }
        }
    }
}

#[test]
fn pdb_replaces_symtab_unless_strip_debug_requests_both() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.cc_flags(
        "x86_64-windows-gnu",
        "main.c",
        "int start(void){return 42;}\n",
        &["-gcodeview"],
    );
    for flags in [vec![], vec!["-S"], vec!["-s"], vec!["--build-id=none"]] {
        for reference in [true, false] {
            let image = t.path("debug.exe");
            let pdb = t.path("debug.pdb");
            for path in [&image, &pdb] {
                if path.exists() {
                    fs::remove_file(path).unwrap();
                }
            }
            let mut command = if reference {
                reference_lld(Flavor::LdLld)
            } else {
                bald_lld(&t)
            };
            run(command
                .args(["-m", "i386pep", "-e", "start", "-o"])
                .arg(&image)
                .arg(format!("--pdb={}", pdb.display()))
                .args(&flags)
                .arg(&object));
            let (symbols, record) = summary(&image);
            assert_eq!(symbols != 0, flags.contains(&"-S"), "{reference} {flags:?}");
            let record = record.unwrap();
            assert_eq!(&record[..4], b"RSDS");
            assert_ne!(&record[4..20], &[0; 16]);
            assert_eq!(read_u32(&record, 20), 1);
            assert!(record[24..].ends_with(b"debug.pdb\0"));
            assert!(pdb.exists());
        }
    }
}

#[test]
fn mingw_build_id_is_deterministic_and_tracks_content_and_policy() {
    if !tools() {
        return;
    }
    let t = P::new();
    let image = t.path("identity.exe");
    let mut ids = Vec::new();
    for (value, flags) in [
        (42, vec![]),
        (42, vec![]),
        (43, vec![]),
        (43, vec!["--nxcompat"]),
    ] {
        let object = t.cc_flags(
            "x86_64-windows-gnu",
            "identity.c",
            &format!("int start(void){{return {value};}}\n"),
            &[],
        );
        run(bald_lld(&t)
            .args(["-m", "i386pep", "-e", "start", "--disable-nxcompat", "-o"])
            .arg(&image)
            .args(&flags)
            .arg(&object));
        let record = summary(&image).1.unwrap();
        ids.push(record[4..20].to_vec());
    }
    assert_eq!(ids[0], ids[1]);
    assert_ne!(ids[1], ids[2]);
    assert_ne!(ids[2], ids[3]);
}
