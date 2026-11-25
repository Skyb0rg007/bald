#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-12 sweep of the round-11 repairs (GNU script relocation/note/
//! reserved-symbol ownership, `--verbose` script contents, ...) across
//! neighbouring output kinds, script shapes and personalities. Expected
//! behaviour is GNU ld 2.44's.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn tools() -> bool {
    let ok = ["gcc", "readelf", "nm"].iter().all(|t| have(t));
    if !ok {
        eprintln!("skipping: needs gcc, readelf and nm");
    }
    ok
}

/// A directory holding bald as `ld`, for `gcc -B`.
fn driver_dir(t: &TestDir) -> PathBuf {
    let dir = t.path("bald-bin");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).expect("symlink bald");
    }
    dir
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let output = command.output().unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(output.status.success(), "{what} failed: {}", String::from_utf8_lossy(&output.stderr));
    output
}

fn stdout(command: &mut Command, what: &str) -> String {
    String::from_utf8_lossy(&run_ok(command, what).stdout).into_owned()
}

/// glibc 2.37's `Makerules` recipe for `shlib.lds` (the script libc.so and
/// every other glibc shared object are linked with, glibc 2.3 through 2.37):
/// the linker's own `-shared --verbose` script, edited by sed. Besides the
/// `.hash` and `*(.jcr)` edits, it appends three statements to the line that
/// holds `*(.dynbss)`, so that `__libc_freeres_ptrs` is collected into
/// `.bss` between two PROVIDEd bounds.
fn glibc_237_shlib_lds(verbose: &str) -> String {
    let mut inside = false;
    let mut script = String::new();
    for line in verbose.lines() {
        // -e '/^=========/,/^=========/!d;/^=========/d'
        if line.starts_with("==========") {
            inside = !inside;
            continue;
        }
        if !inside {
            continue;
        }
        // -e 's/^.*\.hash[ \t]*:.*$/  .note.ABI-tag : { *(.note.ABI-tag) } &/'
        if line.find(".hash").is_some_and(|at| line[at + 5..].trim_start_matches([' ', '\t']).starts_with(':')) {
            script.push_str("  .note.ABI-tag : { *(.note.ABI-tag) } ");
        }
        script.push_str(line);
        // -e 's/^.*\*(\.dynbss).*$/& \
        //      PROVIDE(__start___libc_freeres_ptrs = .); \
        //      *(__libc_freeres_ptrs) \
        //      PROVIDE(__stop___libc_freeres_ptrs = .);/'
        if line.contains("*(.dynbss)") {
            script.push_str(
                " \n\t PROVIDE(__start___libc_freeres_ptrs = .); \n\t *(__libc_freeres_ptrs) \n\t \
                 PROVIDE(__stop___libc_freeres_ptrs = .);",
            );
        }
        // -e 's@^.*\*(\.jcr).*$@& \ PROVIDE(__start___libc_subfreeres = .); ...@'
        if line.contains("*(.jcr)") {
            script.push_str(
                " \n\t PROVIDE(__start___libc_subfreeres = .);\n\t __libc_subfreeres : { *(__libc_subfreeres) }\n\t \
                 PROVIDE(__stop___libc_subfreeres = .);\n\t PROVIDE(__start___libc_atexit = .);\n\t \
                 __libc_atexit : { *(__libc_atexit) }\n\t PROVIDE(__stop___libc_atexit = .);\n\t \
                 PROVIDE(__start___libc_IO_vtables = .);\n\t __libc_IO_vtables : { *(__libc_IO_vtables) }\n\t \
                 PROVIDE(__stop___libc_IO_vtables = .);\n\t /DISCARD/ : { *(.gnu.glibc-stub.*) }",
            );
        }
        script.push('\n');
    }
    assert!(script.contains("SECTIONS"), "no script in --verbose output:\n{verbose}");
    script
}

/// Severity: rejection. Input: real-project:glibc 2.37 (`Makerules`
/// `shlib.lds` recipe, used for libc.so, libm.so and every other glibc
/// shared object up to and including 2.37: Debian 12 ships 2.36, Ubuntu
/// 22.04 2.35), compiler-generated objects.
///
/// glibc builds its shared objects with a script made from the linker's own
/// `-shared --verbose` output; one sed edit appends
/// `PROVIDE(__start___libc_freeres_ptrs = .); *(__libc_freeres_ptrs)
/// PROVIDE(__stop___libc_freeres_ptrs = .);` to the line containing
/// `*(.dynbss)`. GNU ld prints `.bss` over several lines with `*(.dynbss)` on
/// a line of its own inside the braces, so the appended input description
/// lands inside `.bss` and GNU ld 2.44 links the result. The round-11 repair
/// (7c85ae491) added `*(.dynbss)` to bald's printed default script but on the
/// one-line `.bss : { *(.dynbss) *(.bss ...) *(COMMON) }` statement, so the
/// edit now puts `*(__libc_freeres_ptrs)` after `.bss`'s closing brace, at
/// `SECTIONS` level, and every glibc <= 2.37 shared-object link fails:
/// "failed to parse linker script shlib.lds: expected a name ... near
/// `(__libc_freeres_ptrs)`" (GNU ld itself rejects bald's edited script the
/// same way). Before the repair the edit matched nothing.
#[test]
fn glibc_237_shlib_lds_from_verbose_parses() {
    if !tools() {
        return;
    }
    let t = TestDir::new();
    let verbose = Command::new(driver_dir(&t).join("ld"))
        .env("BALD_CACHE", "0")
        .args(["-shared", "-O1", "-z", "relro", "--verbose"])
        .output()
        .expect("run bald --verbose");
    std::fs::write(t.path("shlib.lds"), glibc_237_shlib_lds(&String::from_utf8_lossy(&verbose.stdout))).unwrap();
    std::fs::write(
        t.path("freeres.c"),
        "__attribute__((section(\"__libc_freeres_ptrs\"), used)) static void *saved_buffer;\n\
         extern void *__start___libc_freeres_ptrs[] __attribute__((visibility(\"hidden\")));\n\
         extern void *__stop___libc_freeres_ptrs[] __attribute__((visibility(\"hidden\")));\n\
         void keep(void *p) { saved_buffer = p; }\n\
         long freeres_count(void) { return __stop___libc_freeres_ptrs - __start___libc_freeres_ptrs; }\n",
    )
    .unwrap();
    run_ok(
        Command::new("gcc").current_dir(t.path("")).args(["-O1", "-fPIC", "-c", "freeres.c", "-o", "freeres.o"]),
        "compile freeres.c",
    );
    let link = Command::new("gcc")
        .current_dir(t.path(""))
        .env("BALD_CACHE", "0")
        .arg(format!("-B{}/", driver_dir(&t).display()))
        .args(["-shared", "-nostdlib", "-Wl,-O1", "-Wl,-z,relro", "-Wl,-T,shlib.lds", "freeres.o", "-o", "libfr.so"])
        .output()
        .expect("run gcc");
    assert!(
        link.status.success(),
        "GNU ld 2.44 links glibc 2.37's shlib.lds made from its own --verbose; bald rejects the one made from its own:\n{}\n{}",
        String::from_utf8_lossy(&link.stderr),
        std::fs::read_to_string(t.path("shlib.lds")).unwrap()
    );
    let symbols = stdout(Command::new("nm").arg(t.path("libfr.so")), "nm");
    assert!(symbols.contains("__start___libc_freeres_ptrs"), "{symbols}");
}

/// Severity: wrong-output. Input: realistic hand-written script (a
/// firmware/kernel-style `.notes` statement that collects the build ID
/// first: `.notes : { KEEP(*(.note.gnu.build-id)) KEEP(*(.note.*)) }`),
/// compiler-generated objects, `--build-id`.
///
/// GNU ld types an output section from the first input section the script
/// assigns to it, and linker-created inputs count: here that is the
/// `--build-id` note (SHT_NOTE), so `.notes` is SHT_NOTE, GNU ld 2.44 writes
/// a PT_NOTE for it, and `readelf -n`/`file`/debuginfod see the build ID.
/// The round-11 repair (7c85ae491, "script note type uses the first input")
/// looks only at object inputs: the first one is gcc's empty PROGBITS
/// `.note.GNU-stack` (matched by `*(.note.*)`), so bald types `.notes`
/// SHT_PROGBITS and writes no PT_NOTE; the build ID is in the file but no
/// note consumer can find it (`readelf -n` prints nothing). With a script
/// that puts the build ID in an output section of its own both linkers
/// agree.
#[test]
fn script_note_output_led_by_build_id_stays_a_note() {
    if !tools() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("main.c"),
        "void _start(void) {\n\
             __asm__ volatile(\"syscall\" ::\"a\"(60), \"D\"(0) : \"rcx\", \"r11\", \"memory\");\n\
             for (;;) {}\n\
         }\n",
    )
    .unwrap();
    run_ok(
        Command::new("gcc").current_dir(t.path("")).args([
            "-O1",
            "-ffreestanding",
            "-fno-pic",
            "-fcf-protection=none",
            "-c",
            "main.c",
            "-o",
            "main.o",
        ]),
        "compile main.c",
    );
    std::fs::write(
        t.path("n.ld"),
        "ENTRY(_start)\n\
         SECTIONS\n\
         {\n\
           . = 0x400000 + SIZEOF_HEADERS;\n\
           .notes : { __start_notes = .; KEEP(*(.note.gnu.build-id)) KEEP(*(.note.*)) __stop_notes = .; }\n\
           .text : { *(.text .text.*) }\n\
           .rodata : { *(.rodata .rodata.*) }\n\
         }\n",
    )
    .unwrap();
    run_ok(
        Command::new(bald_executable()).current_dir(t.path("")).env("BALD_CACHE", "0").args([
            "--build-id",
            "-T",
            "n.ld",
            "main.o",
            "-o",
            "image",
        ]),
        "bald link",
    );
    let image: &Path = &t.path("image");
    let sections = stdout(Command::new("readelf").arg("-SW").arg(image), "readelf -S");
    let segments = stdout(Command::new("readelf").arg("-lW").arg(image), "readelf -l");
    let notes = stdout(Command::new("readelf").arg("-n").arg(image), "readelf -n");
    let line = sections.lines().find(|line| line.contains(" .notes ")).expect(".notes kept");
    assert!(
        line.contains(" NOTE ")
            && segments.lines().any(|l| l.trim_start().starts_with("NOTE "))
            && notes.contains("Build ID"),
        "GNU ld types .notes from its first input, the build-id note (SHT_NOTE + PT_NOTE):\n{sections}\n{segments}\n{notes}"
    );
}

/// A freestanding program with read-only data and zero-initialised data but
/// no initialised writable data, whose start-up code checks the BSS bounds
/// it would clear the way bare-metal crt0s do (`memset(__bss_start, 0,
/// _end - __bss_start)`): exit 1 when `buf` lies below `__bss_start`, 2 when
/// `counter` (RISC-V: `.sbss`) does.
const BSS_BOUNDS: &str = "static const char msg[] = \"hi\";\n\
    unsigned counter;\n\
    unsigned buf[16];\n\
    extern char __bss_start[], _end[];\n\
    int check(void) {\n\
        for (int i = 0; i < 16; i++) buf[i] = msg[i & 1];\n\
        if ((char *)buf < __bss_start) return 1;\n\
        if ((char *)&counter < __bss_start) return 2;\n\
        return (char *)&counter >= _end ? 3 : 0;\n\
    }\n";

fn symbol(image: &Path, name: &str) -> u64 {
    let symbols = stdout(Command::new("nm").arg(image), "nm");
    let line = symbols.lines().find(|line| line.ends_with(&format!(" {name}"))).unwrap_or_else(|| panic!("{name}"));
    u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap()
}

/// Severity: runtime. Input: compiler-generated (a freestanding program or
/// kernel with constant data and zero-initialised globals but no initialised
/// writable data, linked script-less as `ld -Ttext=0x100000 kernel.o` or
/// plain `ld -static`, whose entry code clears `[__bss_start, _end)`).
///
/// GNU ld evaluates `_edata = .; __bss_start = .;` at the data cursor, which
/// with no data inputs is where `.bss` itself starts (x86-64 2.44:
/// `__bss_start` = `_edata` = `buf` = 0x403000; riscv64 2.44: `__bss_start` =
/// the `.sbss` start, `counter`). The round-11 repair for empty data
/// descriptions (eb0b96319, `virtual_empty_data` in
/// bald-layout-assign-symbols `prep.rs`) now derives both bounds from a
/// virtual cursor, `empty_data_cursor.bounds(..)`, in every script-less GNU
/// link without writable initialised data, even with no `-Tdata`, and that
/// cursor does not match where the layout really put `.bss`: x86-64
/// `__bss_start` = 0x403040 and `_edata` = 0x40303c while `.bss`/`buf` start
/// at 0x403000 (the same with `-Ttext=0x100000`: 0x102040 vs 0x102000);
/// riscv64 `__bss_start` is the `.bss` start, past `.sbss`'s `counter`.
/// Start-up code that zeroes `[__bss_start, _end)` leaves `buf` (RISC-V: all
/// small zero-initialised globals) holding whatever RAM contained.
#[test]
fn script_less_link_without_data_keeps_bss_start_at_bss() {
    if !tools() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("k.c"),
        format!(
            "{BSS_BOUNDS}void _start(void) {{\n\
                 __asm__ volatile(\"syscall\" ::\"a\"(60), \"D\"(check()) : \"rcx\", \"r11\", \"memory\");\n\
                 for (;;) {{}}\n\
             }}\n"
        ),
    )
    .unwrap();
    run_ok(
        Command::new("gcc").current_dir(t.path("")).args([
            "-O1",
            "-ffreestanding",
            "-fno-pic",
            "-fno-stack-protector",
            "-c",
            "k.c",
            "-o",
            "k.o",
        ]),
        "compile k.c",
    );
    let mut bad = Vec::new();
    for flags in [&["-static"][..], &["-Ttext=0x100000"]] {
        run_ok(
            Command::new(bald_executable())
                .current_dir(t.path(""))
                .env("BALD_CACHE", "0")
                .args(flags)
                .args(["k.o", "-o", "k"]),
            "bald link",
        );
        let image = t.path("k");
        let (start, edata, buf) = (symbol(&image, "__bss_start"), symbol(&image, "_edata"), symbol(&image, "buf"));
        if flags == ["-static"] {
            let status = Command::new(&image).status().expect("run program");
            if status.code() != Some(0) {
                bad.push(format!("{flags:?}: start-up bounds check exited {status:?}"));
            }
        }
        if start > buf || edata > buf {
            bad.push(format!("{flags:?}: __bss_start {start:#x}, _edata {edata:#x}, but .bss (buf) at {buf:#x}"));
        }
    }
    if have("riscv64-linux-gnu-gcc") {
        let source = format!("{BSS_BOUNDS}void _start(void) {{ check(); for (;;) {{}} }}\n");
        std::fs::write(t.path("r.c"), source).unwrap();
        run_ok(
            Command::new("riscv64-linux-gnu-gcc").current_dir(t.path("")).args([
                "-O1",
                "-ffreestanding",
                "-fno-pic",
                "-c",
                "r.c",
                "-o",
                "r.o",
            ]),
            "compile r.c",
        );
        run_ok(
            Command::new(bald_executable()).current_dir(t.path("")).env("BALD_CACHE", "0").args(["r.o", "-o", "r"]),
            "bald riscv64 link",
        );
        let image = t.path("r");
        let (start, counter) = (symbol(&image, "__bss_start"), symbol(&image, "counter"));
        if start > counter {
            bad.push(format!("riscv64: __bss_start {start:#x} lies past .sbss's counter at {counter:#x}"));
        }
    }
    assert!(bad.is_empty(), "GNU ld puts __bss_start/_edata at the start of the BSS:\n{}", bad.join("\n"));
}
