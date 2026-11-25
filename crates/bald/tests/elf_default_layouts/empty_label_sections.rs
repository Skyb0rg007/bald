#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

fn run(command: &mut Command, context: &str) -> Output {
    let output = command.env("BALD_CACHE", "0").output().expect("spawn tool");
    assert!(output.status.success(), "{context}: {}", String::from_utf8_lossy(&output.stderr));
    output
}

fn symbol(dir: &Path, image: &str, name: &str) -> u64 {
    let output = run(Command::new("nm").current_dir(dir).arg(image), "nm");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() == 3 && fields[2] == name).then(|| u64::from_str_radix(fields[0], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("{name} missing from {image}"))
}

/// GNU ld 2.44 removes an output section that ends up empty (no bytes, no
/// `KEEP`, no assignment) without moving `.`, also when the section came from
/// an `INSERT` script and has an output `ALIGN`: with `SECTIONS { .hooks :
/// ALIGN(0x10000) { *(.hooks) } } INSERT AFTER .data;` and an empty `.hooks`
/// input, `.bss` stays right after `.data` (`buffer` = 0x402020, one RW LOAD
/// with filesz 4) and only the label `hooks_start` reads 0x410000. The same
/// happens on ARM (`arm-linux-gnueabihf` glibc static: `.bss` at 0x80000
/// instead of right after `.data`).
#[test]
fn gnu_insert_of_an_empty_aligned_label_section_does_not_move_bss() {
    for tool in ["gcc", "nm"] {
        if !have(tool) {
            eprintln!("skipping: {tool} is not available");
            return;
        }
    }
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path();
    std::fs::write(
        dir.join("f.c"),
        "__attribute__((section(\".hooks\"), used)) const char hooks_start[0];\n\
         int counter = 1;\nchar buffer[64];\n\
         void _start(void) { for (;;) buffer[counter]++; }\n",
    )
    .unwrap();
    std::fs::write(dir.join("h.ld"), "SECTIONS { .hooks : ALIGN(0x10000) { *(.hooks) } } INSERT AFTER .data;\n")
        .unwrap();
    run(
        Command::new("gcc").current_dir(dir).args([
            "-O1",
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
            "-c",
            "f.c",
            "-o",
            "f.o",
        ]),
        "gcc -c",
    );
    std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).unwrap();
    let link = ["-static", "-T", "h.ld", "f.o", "-o"];
    run(Command::new(dir.join("ld")).current_dir(dir).args(link).arg("bald.out"), "bald ld");
    let hooks = symbol(dir, "bald.out", "hooks_start");
    let counter = symbol(dir, "bald.out", "counter");
    let buffer = symbol(dir, "bald.out", "buffer");
    assert_eq!(hooks, 0x41_0000, "the label keeps the removed section's aligned address");
    let gnu = Path::new("/opt/bald-test/binutils-2.44/bin/ld");
    if gnu.exists() {
        run(Command::new(gnu).current_dir(dir).args(link).arg("gnu.out"), "GNU ld 2.44");
        assert_eq!(buffer, symbol(dir, "gnu.out", "buffer"), "GNU ld 2.44 keeps .bss after .data");
    }
    assert!(
        buffer < hooks && buffer < counter + 0x1000,
        ".bss must stay right after .data (counter {counter:#x}), not at the removed \
         section's ALIGN: buffer {buffer:#x}"
    );
}
