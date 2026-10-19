//! Associative contributions need identities for both sibling order and ancestry.
use bald_test_support_incremental::{checked, compile, fixture};
use bald_test_support_pe::pe::{export_rva, read_at_rva};
use std::path::Path;
use std::process::Command;

fn duplicate_names(path: &Path) {
    let mut bytes = std::fs::read(path).unwrap();
    let count = u16::from_le_bytes(bytes[2..4].try_into().unwrap()) as usize;
    for index in 0..count {
        let name = &mut bytes[20 + index * 40..28 + index * 40];
        for (old, new) in [(b".rdata$b", b".rdata$a"), (b".data$b\0", b".data$a\0")] {
            if name == old {
                name.copy_from_slice(new);
            }
        }
    }
    std::fs::write(path, bytes).unwrap();
}

fn values(image: &Path) -> [u32; 2] {
    let pointers = read_at_rva(image, export_rva(image, "pointers"), 16);
    std::array::from_fn(|index| {
        let address = u64::from_le_bytes(pointers[index * 8..index * 8 + 8].try_into().unwrap());
        let bytes = read_at_rva(image, address - 0x140000000, 4);
        u32::from_le_bytes(bytes.try_into().unwrap())
    })
}

fn exercise(forward: bool, archive: bool) {
    let temp = fixture();
    let dir = temp.path();
    for (step, value) in [7, 8, 9, 7].into_iter().enumerate() {
        let contributions = if forward {
            format!(
                ".section .data$a,\"dw\",associative,parent_a\nfirst: .long {value}\n\
                 .section .data$b,\"dw\",associative,parent_b\nsecond: .long 19\n\
                 .section .rdata$a,\"dr\",associative,entry\nparent_a: .long 1\n\
                 .section .rdata$b,\"dr\",associative,other\nparent_b: .long 2\n"
            )
        } else {
            format!(
                ".section .rdata$a,\"dr\",associative,entry\nfirst: .long {value}\n\
                 .section .rdata$b,\"dr\",associative,entry\nsecond: .long 19\n"
            )
        };
        compile(
            dir,
            "x86_64-pc-windows-msvc",
            "edit",
            &format!(
                "{contributions}\n.section .text$e,\"xr\",discard,entry\n.globl entry\nentry: retq\n\
             .section .text$o,\"xr\",discard,other\n.globl other\nother: retq\n\
             .data\n.globl pointers\npointers: .quad first,second\n"
            ),
            false,
        );
        duplicate_names(&dir.join("edit.o"));
        if archive {
            checked(
                Command::new("llvm-ar")
                    .current_dir(dir)
                    .args(["rcs", "input.lib", "edit.o"]),
            );
        }
        let args = [
            "--no-fork",
            "--threads=1",
            "--stats",
            "/incremental",
            "/nodefaultlib",
            "/entry:entry",
            "/subsystem:console",
            "/opt:noref",
            "/timestamp:0",
            "/export:pointers",
            if archive { "input.lib" } else { "edit.o" },
        ];
        let mut log = String::new();
        for fresh in [false, true] {
            let result = checked(
                Command::new(bald_test_support_base::bald_executable())
                    .current_dir(dir)
                    .args(args)
                    .args(["-o", if fresh { "scratch/out.exe" } else { "out.exe" }])
                    .env(
                        "BALD_CACHE",
                        bald_test_support_incremental::cache(dir, fresh),
                    ),
            );
            if !fresh {
                log = result;
            }
        }
        assert_eq!(values(&dir.join("out.exe")), [value, 19], "{log}");
        assert_eq!(values(&dir.join("scratch/out.exe")), [value, 19]);
        if step > 0 {
            assert!(log.contains("patch-link:"), "{log}");
        }
    }
}

#[test]
fn equally_named_siblings_keep_distinct_slots() {
    exercise(false, false);
}
#[test]
fn archived_siblings_keep_distinct_slots() {
    exercise(false, true);
}
#[test]
fn forward_chains_keep_distinct_roots() {
    exercise(true, false);
}
#[test]
fn archived_forward_chains_keep_distinct_roots() {
    exercise(true, true);
}
