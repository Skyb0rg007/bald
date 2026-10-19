//! Extended section indices are symbol metadata, even in a small object.
#![cfg(not(windows))]
use bald_elf_types::{SHN_XINDEX, SHT_SYMTAB, SHT_SYMTAB_SHNDX};
use bald_test_support_incremental::{checked, compile, fixture, fresh_equal, link};
use std::process::Command;

fn extended_symbol(base: &[u8], second: bool) -> Vec<u8> {
    let view = bald_elf64_view::Elf64View::parse(base).unwrap();
    let symtab = (0..view.section_count())
        .find(|&i| view.section(i).unwrap().section_type() == SHT_SYMTAB)
        .unwrap();
    let table = view.section(symtab).unwrap();
    let symbols = table.file_range(base.len()).unwrap();
    let strings = view.section(table.link() as usize).unwrap();
    let strings = &base[strings.file_range(base.len()).unwrap()];
    let symbol = base[symbols.clone()]
        .as_chunks::<24>()
        .0
        .iter()
        .position(|entry| {
            let name = u32::from_le_bytes(entry[..4].try_into().unwrap()) as usize;
            strings[name..].starts_with(b"foo\0")
        })
        .unwrap();
    let at = symbols.start + symbol * 24;
    let first = u16::from_le_bytes(base[at + 6..at + 8].try_into().unwrap());
    let target = u32::from(first) + u32::from(second);
    let mut data = base.to_vec();
    data[at + 6..at + 8].copy_from_slice(&SHN_XINDEX.to_le_bytes());
    let offset = data.len();
    let mut indices = vec![0; symbols.len() / 24 * 4];
    indices[symbol * 4..symbol * 4 + 4].copy_from_slice(&target.to_le_bytes());
    data.extend_from_slice(&indices);
    data.resize(data.len().next_multiple_of(8), 0);
    let headers = data.len();
    data.extend_from_slice(view.section_table_bytes());
    let mut header = [0u8; 64];
    header[4..8].copy_from_slice(&SHT_SYMTAB_SHNDX.to_le_bytes());
    header[24..32].copy_from_slice(&(offset as u64).to_le_bytes());
    header[32..40].copy_from_slice(&(indices.len() as u64).to_le_bytes());
    header[40..44].copy_from_slice(&(symtab as u32).to_le_bytes());
    header[48..56].copy_from_slice(&4u64.to_le_bytes());
    header[56..64].copy_from_slice(&4u64.to_le_bytes());
    data.extend_from_slice(&header);
    data[40..48].copy_from_slice(&(headers as u64).to_le_bytes());
    data[60..62].copy_from_slice(&((view.section_count() + 1) as u16).to_le_bytes());
    data
}

#[test]
fn extended_index_edits_rebind_references_in_unchanged_code() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl _start\n_start: call foo; mov %eax,%edi; mov $60,%eax; syscall\n\
         .section .text.first,\"ax\",@progbits\n.globl foo\n.type foo,@function\n\
         foo: mov $7,%eax; ret\n.section .text.second,\"ax\",@progbits\nmov $9,%eax; ret\n",
        false,
    );
    let base = std::fs::read(dir.join("entry.o")).unwrap();
    let view = bald_elf64_view::Elf64View::parse(&base).unwrap();
    let second_body = (0..view.section_count())
        .find_map(|i| {
            let section = view.section(i)?;
            (view.section_name(section) == Some(b".text.second".as_slice()))
                .then(|| section.file_range(base.len()).unwrap().start)
        })
        .unwrap();
    for (incremental, archive, gc) in [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, true, true),
    ] {
        let mut args = vec!["--no-fork", "--threads=1", "--stats", "entry.o"];
        if archive {
            args.pop();
            args.push("entry.a");
        }
        if incremental {
            args.push("--incremental");
        }
        if gc {
            args.push("--gc-sections");
        }
        for second in [false, true, false, true] {
            std::fs::write(dir.join("entry.o"), extended_symbol(&base, second)).unwrap();
            if archive {
                checked(
                    Command::new("llvm-ar")
                        .current_dir(dir)
                        .args(["rcs", "entry.a", "entry.o"]),
                );
            }
            link(dir, &args, false);
            fresh_equal(dir, &args);
            if cfg!(all(target_arch = "x86_64", target_os = "linux")) {
                assert_eq!(
                    Command::new(dir.join("out")).status().unwrap().code(),
                    Some(if second { 9 } else { 7 })
                );
            }
            assert!(link(dir, &args, false).contains("null-link:"));
        }
        // Keeping the index table fixed must still admit ordinary body edits.
        let mut edited = extended_symbol(&base, true);
        edited[second_body + 1] = 11;
        std::fs::write(dir.join("entry.o"), edited).unwrap();
        if archive {
            checked(
                Command::new("llvm-ar")
                    .current_dir(dir)
                    .args(["rcs", "entry.a", "entry.o"]),
            );
        }
        let log = link(dir, &args, false);
        assert!(log.contains("patch-link:"), "{log}");
        fresh_equal(dir, &args);
    }
}
