//! Size repairs must resolve SHN_XINDEX before choosing relaxation coordinates.
use bald_elf_types::SHT_SYMTAB;
use bald_test_support_incremental::{compile, fixture, fresh_equal, link};

fn low_symtab(path: &std::path::Path) {
    let mut bytes = std::fs::read(path).unwrap();
    let view = bald_elf64_view::Elf64View::parse(&bytes).unwrap();
    let count = view.section_count();
    assert_eq!(
        view.section_name(view.section(65535).unwrap()),
        Some(b".text.foo".as_slice())
    );
    let table = view.section_table_bytes();
    let headers = table.as_ptr() as usize - bytes.as_ptr() as usize;
    let symbol_table = (0..count)
        .find(|&i| view.section(i).unwrap().section_type() == SHT_SYMTAB)
        .unwrap();
    // The compact patch header needs a low symtab index. Swap its header
    // with an empty, unreferenced pad; all code indices remain extended.
    for j in 0..64 {
        bytes.swap(headers + 3 * 64 + j, headers + symbol_table * 64 + j);
    }
    for i in 0..count {
        let at = headers + i * 64 + 40;
        if u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize == symbol_table {
            bytes[at..at + 4].copy_from_slice(&3u32.to_le_bytes());
        }
    }
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn extended_symbols_use_their_own_sections_size_and_relaxation() {
    let padding: String = (0..65532)
        .map(|i| format!(".section .pad,\"\",@progbits,unique,{i}\n"))
        .collect();
    for shared in [false, true] {
        let temp = fixture();
        let dir = temp.path();
        let mut args = vec![
            "--no-fork",
            "--threads=1",
            "--stats",
            "--incremental",
            "-e",
            "foo",
            "entry.o",
        ];
        if shared {
            args.extend(["-shared", "-Bsymbolic"]);
        }
        for (step, size) in [32, 36, 40, 32].into_iter().enumerate() {
            compile(
                dir,
                "riscv64-linux-gnu",
                "entry",
                &format!(
                    "{padding}.section .text.foo,\"ax\",@progbits\n\
                     .globl foo\n.type foo,@function\nfoo: ret\n\
                     .space 32-(.-foo)\n.byte {step}\n.space 64-(.-foo)\n.size foo,{size}\n\
                     .section .text.bar,\"ax\",@progbits\n\
                     .globl bar\n.type bar,@function\nbar: call bar\n\
                     .space 40-(.-bar)\n.byte {step}\n.space 64-(.-bar)\n.size bar,{size}\n",
                ),
                false,
            );
            low_symtab(&dir.join("entry.o"));
            let log = link(dir, &args, false);
            fresh_equal(dir, &args);
            if step > 0 {
                assert!(log.contains("patch-link:"), "{log}");
            }
            assert!(link(dir, &args, false).contains("null-link:"));
        }
    }
}

#[test]
fn unencodable_patch_geometry_still_records_parse_and_null_cache() {
    let padding: String = (0..65532)
        .map(|i| format!(".section .pad,\"\",@progbits,unique,{i}\n"))
        .collect();
    let temp = fixture();
    let dir = temp.path();
    let args = [
        "--no-fork",
        "--threads=1",
        "--stats",
        "--incremental",
        "-e",
        "foo",
        "entry.o",
    ];
    for value in [7, 9, 7] {
        compile(
            dir,
            "riscv64-linux-gnu",
            "entry",
            &format!(
                "{padding}.section .text.foo,\"ax\",@progbits\n\
                 .globl foo\n.type foo,@function\nfoo: li a0,{value}; ret\n.size foo,.-foo\n",
            ),
            false,
        );
        // Leave the symtab above the compact patch header's u16 limit.
        link(dir, &args, false);
        fresh_equal(dir, &args);
        assert!(link(dir, &args, false).contains("null-link:"));
    }
}
