#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::fmt::Write as _;
use std::process::Command;

#[test]
fn speculative_root_parse_errors_only_matter_for_selected_members() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let mut first_source = ".text\n.globl foo\nfoo: call baz\n ret\n".to_owned();
    // A partitioned archive namespace exercises the ordered/preparse route.
    for index in 0..16_384 {
        writeln!(first_source, ".globl pad_{index}\n.set pad_{index},1").unwrap();
    }
    let first = t.obj("first.s", &first_source, &[]);
    let unused = t.obj("unused.s", ".data\n.globl bar\nbar: .quad missing\n", &[]);
    let last = t.obj(
        "last.s",
        ".text\n.globl baz,bar\nbaz: ret\nbar: mov $60,%eax\n mov $37,%edi\n syscall\n",
        &[],
    );
    for object in [&first, &unused] {
        std::fs::OpenOptions::new()
            .write(true)
            .open(object)
            .unwrap()
            .set_len(8 << 20)
            .unwrap();
    }
    let archive = t.archive("providers.a", &[&first, &unused, &last], "crsT");
    // Leave the thin archive's symbol map and ELF summary readable, but
    // invalidate a relocation payload that only a full object parse reads.
    let mut bytes = std::fs::read(&unused).unwrap();
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let count = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    let relocation = (0..count)
        .map(|index| shoff + index * 64)
        .find(|&offset| u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap()) == 4)
        .unwrap();
    bytes[relocation + 24..relocation + 32].copy_from_slice(&u64::MAX.to_le_bytes());
    std::fs::write(&unused, bytes).unwrap();
    let linker = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    for threads in [1, 4, 16] {
        for fork in ["--fork", "--no-fork"] {
            let image = t.path(&format!("image-{threads}-{fork}"));
            // Explicit -u foo precedes the entry root bar. foo pulls baz,
            // whose member defines bar before that entry root is settled.
            output_ok(
                Command::new(&linker)
                    .env("BALD_CACHE", "0")
                    .arg(fork)
                    .arg(format!("--threads={threads}"))
                    .args(["-u", "foo", "-e", "bar", "-o"])
                    .arg(&image)
                    .arg(&archive),
                "link with unselected malformed root provider",
            );
            assert_eq!(Command::new(&image).status().unwrap().code(), Some(37));
        }
    }
    let required = Command::new(&linker)
        .env("BALD_CACHE", "0")
        .args(["--no-fork", "-u", "bar", "-o"])
        .arg(t.path("required"))
        .arg(&archive)
        .output()
        .unwrap();
    assert!(
        !required.status.success(),
        "a selected malformed provider must still fail"
    );
}
