//! `S_CONSTANT` records with REAL16 and integer numeric leaves reach the
//! PDB intact through fresh and cached links, as their values change.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;
use bald_test_support_pe::pe::pdb_stream;
use std::process::Command;

fn constants(pdb: &[u8]) -> Vec<(u32, u16, u16, Vec<u8>)> {
    let dbi = pdb_stream(pdb, 3);
    let records = pdb_stream(pdb, usize::from(u16::from_le_bytes([dbi[20], dbi[21]])));
    let mut found = Vec::new();
    let mut cursor = 0;
    while cursor < records.len() {
        let size = usize::from(u16::from_le_bytes([records[cursor], records[cursor + 1]]));
        assert!(size >= 2);
        let record = &records[cursor..cursor + size + 2];
        if record[2..4] == [0x07, 0x11] {
            let half = |at: usize| u16::from_le_bytes([record[at], record[at + 1]]);
            let name = &record[12..];
            let ty = u32::from_le_bytes(record[4..8].try_into().unwrap());
            found.push((ty, half(8), half(10), name[..name.iter().position(|&byte| byte == 0).unwrap()].to_vec()));
        }
        cursor += size + 2;
    }
    found
}

#[test]
fn real16_and_integer_constants_survive_pdb_links_and_value_edits() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let [lld, _] = t.lld_pair(Flavor::LldLink);
    let bald = t.bald("bald");
    let flags = ["/entry:main", "/subsystem:console", "/nodefaultlib", "/safeseh:no", "/debug:full"];
    for arch in ["x86_64", "i686", "aarch64"] {
        let prefix = if arch == "i686" { "_" } else { "" };
        for (leaf, ty, values, name) in
            [(0x801c, 0x46, [0x3c00, 0x4000, 0x3c00], "half"), (0x8001, 0x11, [42, 43, 42], "integer")]
        {
            for value in values {
                let source = format!(
                    ".text\n.globl {prefix}main\n{prefix}main: ret\n\
                     .section .debug$S,\"dr\"\n.long 4\n.long 0xf1\n.long finish-symbols\nsymbols:\n\
                     constant:\n.short end_constant-constant-2\n.short 0x1107\n\
                     .long {ty}\n.short {leaf}\n.short {value}\n.asciz \"{name}\"\n.p2align 2\nend_constant:\nfinish:\n"
                );
                let obj = t.obj_for("constant", &format!("{arch}-windows-msvc"), &[], &source);
                for cache in [t.path(&format!("cache-{arch}")).into_os_string(), "0".into()] {
                    let output = Command::new(&bald)
                        .args(["-flavor", "link", "--no-fork", "--threads=1"])
                        .args(flags)
                        .args(["/incremental", "/opt:noref,noicf", "/pdb:constant.pdb", "/out:constant.exe", &obj])
                        .current_dir(t.path(""))
                        .env("BALD_CACHE", &cache)
                        .output()
                        .unwrap();
                    assert!(
                        output.status.success(),
                        "{arch} {name} {value}: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                    let pdb = std::fs::read(t.path("constant.pdb")).unwrap();
                    assert_eq!(
                        constants(&pdb),
                        [(ty, leaf, value, name.as_bytes().to_vec())],
                        "{arch} {value} {cache:?}"
                    );
                }
                // LLVM's symbol-name reader crashes on the REAL16 leaf, which
                // the format supports; lld-link links the integer control.
                if leaf == 0x8001 {
                    t.run_ok(&lld, &[&flags[..], &["/pdb:reference.pdb", "/out:reference.exe", &obj]].concat());
                }
            }
        }
    }
}
