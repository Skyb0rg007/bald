//! Size repairs follow emitted definitions and relaxed coordinates.
use bald_test_support_incremental::{compile, fixture, fresh_equal, link};

fn assert_sizes(dir: &std::path::Path, expected: &[(&str, u64)]) {
    let bytes = std::fs::read(dir.join("out")).unwrap();
    let view = bald_elf64_view::Elf64View::parse(&bytes).unwrap();
    for (name, size) in expected {
        let mut found = 0;
        for table in (0..view.section_count()).filter_map(|i| view.section(i)) {
            if !matches!(
                table.section_type(),
                bald_elf_types::SHT_SYMTAB | bald_elf_types::SHT_DYNSYM
            ) {
                continue;
            }
            let strings = view.section(table.link() as usize).unwrap();
            let strings = &bytes[strings.file_range(bytes.len()).unwrap()];
            for entry in bytes[table.file_range(bytes.len()).unwrap()]
                .as_chunks::<24>()
                .0
            {
                let at = u32::from_le_bytes(entry[..4].try_into().unwrap()) as usize;
                if strings[at..].split(|&b| b == 0).next() == Some(name.as_bytes()) {
                    assert_eq!(
                        u64::from_le_bytes(entry[16..24].try_into().unwrap()),
                        *size,
                        "{name}"
                    );
                    found += 1;
                }
            }
        }
        assert!(found > 0, "missing {name}");
    }
}

#[test]
fn defsym_aliases_keep_zero_sizes_while_their_definitions_change() {
    for shared in [false, true] {
        let temp = fixture();
        let dir = temp.path();
        let mut args = vec![
            "--no-fork",
            "--threads=1",
            "--stats",
            "--incremental",
            "--defsym=alias=foo",
            "--defsym=other=foo",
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
                "x86_64-linux-gnu",
                "entry",
                &format!(
                    ".text\n.globl foo\n.type foo,@function\nfoo: mov ${step},%eax; ret\n\
                 .space 64-(.-foo)\n.size foo,{size}\n"
                ),
                false,
            );
            let log = link(dir, &args, false);
            if step != 0 {
                assert!(log.contains("patch-link:"), "{log}");
            }
            fresh_equal(dir, &args);
            assert_sizes(dir, &[("foo", size), ("alias", 0), ("other", 0)]);
            assert!(link(dir, &args, false).contains("null-link:"));
        }
    }
}

#[test]
fn relaxed_symbol_size_repairs_use_output_coordinates() {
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
            // The call contracts from eight bytes to four. Keep symbol values
            // and relocation windows fixed while changing code and st_size.
            compile(
                dir,
                "riscv64-linux-gnu",
                "entry",
                &format!(
                    ".option nopic\n.text\n.globl foo\n.type foo,@function\n\
                 foo: call foo\n.space 32-(.-foo)\n.globl bar\nbar: .byte {step}\n\
                 .space 64-(.-foo)\n.size foo,{size}\n.size bar,{}\n",
                    size - 28
                ),
                false,
            );
            let log = link(dir, &args, false);
            if step != 0 {
                assert!(log.contains("patch-link:"), "{log}");
            }
            fresh_equal(dir, &args);
            assert_sizes(dir, &[("foo", size - 4), ("bar", size - 28)]);
            assert!(link(dir, &args, false).contains("null-link:"));
        }
    }
}
