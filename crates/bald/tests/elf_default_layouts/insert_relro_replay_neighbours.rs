#![cfg(target_os = "linux")]
//! Round-34 audit: neighbours of the GNU INSERT/RELRO/data-bound and script
//! assignment replay repairs (778703326, 521de4e24, 140f72ec5, 2b500df9c).

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A scratch directory holding `ld`, a symlink to bald (GNU personality).
struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).unwrap();
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    /// Assemble `source` for `triple` with LLVM MC into `name`.o.
    fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        self.write(&format!("{name}.s"), source);
        let obj = format!("{name}.o");
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// Link with `linker` (bald's `ld` when `None`).
    fn link(&self, linker: Option<&Path>, args: &[&str]) {
        let program = linker.map_or_else(|| self.dir.join("ld"), Path::to_path_buf);
        let out = Command::new(&program).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap();
        assert!(out.status.success(), "{} {args:?}: {}", program.display(), String::from_utf8_lossy(&out.stderr));
    }

    /// Value of each global symbol `names` in `image` (`llvm-nm`).
    fn symbols(&self, image: &str, names: &[&str]) -> Vec<u64> {
        let out = Command::new("llvm-nm").arg(self.dir.join(image)).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        names
            .iter()
            .map(|name| {
                text.lines()
                    .find_map(|line| {
                        let mut parts = line.split_whitespace();
                        let value = parts.next()?;
                        let _kind = parts.next()?;
                        (parts.next()? == *name).then(|| u64::from_str_radix(value, 16).unwrap())
                    })
                    .unwrap_or_else(|| panic!("{name} missing from {image}:\n{text}"))
            })
            .collect()
    }
}

const AARCH64_KEEP: &str = "\
.text
.globl _start
_start:
  mov x8, #93
  mov x0, #0
  svc #0
.section .keep,\"aw\",@nobits
.balign 8
keep: .zero 16
.bss
.balign 8
zero: .zero 64
";

const ARM_KEEP: &str = "\
.syntax unified
.text
.globl _start
_start:
  mov r0, #0
  mov r7, #1
  svc #0
.section .keep,\"aw\",%nobits
.balign 8
keep: .zero 16
.bss
.balign 8
zero: .zero 64
";

/// Severity: wrong-output. Input: real-script (a `.noinit`-style NOLOAD
/// section an embedded-Linux project INSERTs before `.bss` so a
/// `[__bss_start, _end)` clear leaves it alone).
///
/// Rule (GNU ld 2.44 aarch64-linux-gnu, 2.42 arm-linux-gnueabihf): the
/// AArch64 and ARM default scripts end their data with `_edata = .;
/// PROVIDE (edata = .); . = .; __bss_start = .; __bss_start__ = .; .bss :`,
/// exactly like x86-64's, and `SECTIONS { .keep (NOLOAD) : { *(.keep) } }
/// INSERT BEFORE .bss;` lands ahead of `__bss_start`: GNU ld sets
/// `__bss_start`/`__bss_start__` to the end of `.keep` (0x4100d0 for a
/// 16-byte `.keep` at 0x4100c0, `-static`; the same with `-no-pie`/`-pie`
/// glibc programs).
///
/// bald: `__bss_start` = 0x4100c0, the start of `.keep`. 140f72ec5 moved
/// the `__bss_start` cut-off to `.bss` for x86/x86-64 only
/// (A34-FIXREGRESS11-02 covered x86-64); every other target whose script
/// assigns `__bss_start` directly before `.bss` still takes the `.sbss`
/// cut-off, so an output inserted before `.bss` falls after `__bss_start`.
/// Consequence: start-up or GC code clearing/scanning `[__bss_start, _end)`
/// wipes the section the script kept out of `.bss`.
///
/// Offender: `crates/bald-layout-insert-contract/src/bounds.rs` (`evaluate`
/// and `replay_assignments`, the x86-only `bss_rank`).
#[test]
fn a34_script_01_insert_before_bss_stays_below_bss_start_on_aarch64_and_arm() {
    if !have("llvm-mc") || !have("llvm-nm") {
        eprintln!("skipping: llvm-mc or llvm-nm missing");
        return;
    }
    let case = Case::new();
    case.write("keep.ld", "SECTIONS { .keep (NOLOAD) : { *(.keep) } } INSERT BEFORE .bss;\n");
    let reference = Path::new("/opt/bald-test/binutils-2.44-aarch64-linux-gnu/bin/aarch64-linux-gnu-ld");
    let mut failures = Vec::new();
    for (triple, source) in [("aarch64-linux-gnu", AARCH64_KEEP), ("armv7-linux-gnueabihf", ARM_KEEP)] {
        let obj = case.asm(triple, triple, source);
        for mode in ["-static", "-no-pie"] {
            let image = format!("{triple}{mode}.out");
            let linkers: &[Option<&Path>] =
                if triple.starts_with("aarch64") && reference.exists() { &[Some(reference), None] } else { &[None] };
            for linker in linkers {
                case.link(*linker, &[mode, "-T", "keep.ld", "-o", &image, &obj]);
                let [keep, bss_start, alias] = case.symbols(&image, &["keep", "__bss_start", "__bss_start__"])[..]
                else {
                    unreachable!()
                };
                let who = if linker.is_some() { "GNU ld 2.44" } else { "bald" };
                if bss_start < keep + 16 || alias != bss_start {
                    failures.push(format!(
                        "{who} {triple} {mode}: keep={keep:#x} __bss_start={bss_start:#x} __bss_start__={alias:#x} \
                         (GNU ld: __bss_start = end of .keep = {:#x})",
                        keep + 16
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

const X86_64_CALLER: &str = "\
.text
.globl _start, default_handler, board_handler
_start:
  call handler
  mov $60, %eax
  syscall
default_handler:
  mov $1, %edi
  ret
board_handler:
  mov $0, %edi
  ret
";

/// Severity: wrong-output (run time: the program calls the default handler
/// instead of the one the later statement selected). Input: real-script (a
/// project `defaults.ld` given as an input file next to a `-T` script, an
/// INSERT fragment or a full board script, and a build-system `--defsym`
/// override).
///
/// Rule (GNU ld 2.44, x86-64): an implicit script's statements keep their
/// command-line position among the `-T` scripts' and `--defsym`
/// statements (GNU only carries statements in front of an INSERT script
/// along with that INSERT slice). With `defaults.ld` = `handler =
/// default_handler;` / `PROVIDE(handler = board_handler);`, the INSERT
/// fragment `extra.ld` and full scripts `app.ld` (`handler =
/// board_handler;` inside `SECTIONS`), `app0.ld` (no assignment) and
/// `appp.ld` (`PROVIDE(handler = default_handler);`), every link below
/// binds `handler` to `board_handler`: the later plain assignment or
/// `--defsym` wins, and the earlier PROVIDE wins over a later one.
///
/// bald: `handler` == `default_handler` in each case: the implicit script's
/// assignments are replayed after the `--defsym`/`-T` statements that
/// follow them (and its PROVIDE after the `-T` script's PROVIDE). Fuzzer
/// seeds that matched GNU ld in round 29 now diverge this way (r29 qN
/// 271042 aarch64 PIE, r25-native 1540/1662 shared-library programs, and
/// most of a fresh sfz29 run); the INSERT forms are regressions from
/// 2b500df9c, which moved each INSERT slice's source start past the
/// CLI/implicit assignments in front of it.
///
/// Offender: `crates/bald-args-defsym-order/src/implicit.rs` (`finish`).
#[test]
fn a34_script_02_implicit_script_assignments_keep_their_position_against_t_scripts() {
    if !have("llvm-mc") || !have("llvm-nm") {
        eprintln!("skipping: llvm-mc or llvm-nm missing");
        return;
    }
    let case = Case::new();
    let obj = case.asm("x86_64-linux-gnu", "start", X86_64_CALLER);
    case.write("extra.ld", "SECTIONS\n{\n  .text.extra : { *(.text.extra) }\n}\nINSERT AFTER .text;\n");
    case.write(
        "extrap.ld",
        "SECTIONS { .text.extra : { *(.text.extra) } PROVIDE_HIDDEN(handler = default_handler); } INSERT AFTER .text;\n",
    );
    let body = ". = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } .data : { *(.data) }";
    case.write("app.ld", &format!("SECTIONS {{ {body} handler = board_handler; }}\n"));
    case.write("app0.ld", &format!("SECTIONS {{ {body} }}\n"));
    case.write("appp.ld", &format!("SECTIONS {{ {body} PROVIDE(handler = default_handler); }}\n"));
    case.write("defaults.ld", "handler = default_handler;\n");
    case.write("provide.ld", "PROVIDE(handler = board_handler);\n");
    let defsym = "--defsym=handler=board_handler";
    let cases: [&[&str]; 6] = [
        &[&obj, "-T", "extra.ld", "defaults.ld", defsym],
        &[&obj, "defaults.ld", "-T", "app.ld"],
        &[&obj, "defaults.ld", defsym, "-T", "app0.ld"],
        &["provide.ld", "-T", "extrap.ld", &obj],
        &[&obj, "provide.ld", "-T", "extrap.ld"],
        &[&obj, "provide.ld", "-T", "appp.ld"],
    ];
    let reference = Path::new("/opt/bald-test/binutils-2.44/bin/ld");
    let linkers: &[Option<&Path>] = if reference.exists() { &[Some(reference), None] } else { &[None] };
    let mut failures = Vec::new();
    for linker in linkers {
        let who = if linker.is_some() { "GNU ld 2.44" } else { "bald" };
        for inputs in cases {
            let mut args = vec!["-o", "a.out"];
            args.extend(inputs);
            case.link(*linker, &args);
            let [handler, default, board] = case.symbols("a.out", &["handler", "default_handler", "board_handler"])[..]
            else {
                unreachable!()
            };
            if handler != board {
                failures.push(format!(
                    "{who} {inputs:?}: handler={handler:#x} (default_handler={default:#x}, \
                     board_handler={board:#x}); GNU ld 2.44: handler == board_handler"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

const X86_64_PROVIDE_CHAIN_START: &str = "\
.text
.globl _start
_start:
  call handler
  mov %eax, %edi
  mov $60, %eax
  syscall
";

/// Severity: wrong-output (run time: the program runs the archive's
/// `fallback` instead of the script's chosen `generic` handler). Input:
/// real-script (an implicit script chaining defaults, `PROVIDE(handler =
/// fallback); PROVIDE(fallback = generic);`, ahead of a support archive
/// that also has a `fallback` member).
///
/// Rule (GNU ld 2.44, x86-64 and aarch64): `handler` is referenced and
/// undefined, so its PROVIDE is active, and its expression references
/// `fallback`; that reference activates the next PROVIDE, which defines
/// `fallback = generic` before the archive is scanned, so `libsupport.a`'s
/// `fallback.o` is never extracted (only `generic.o` is, for the script's
/// reference): `handler` == `fallback` == `generic`, exit 0. Two separate
/// implicit scripts in that order behave the same. Round-27 PROVIDE fuzzer
/// seed 272007 (aarch64, `gcc -flto`), which matched GNU ld in round 29,
/// reduced.
///
/// bald: extracts `fallback.o` and binds `handler` to its `fallback`
/// (exit 1): the second PROVIDE is not activated by the first one's
/// expression.
///
/// Likely: the GNU PROVIDE readiness replay (`bald-resolve-extract-expressions`
/// / `bald-resolve-script-opening` / `bald-script-early`).
#[test]
fn a34_script_03_provide_activated_by_an_earlier_provide_expression_skips_the_archive_member() {
    if !have("llvm-mc") || !have("llvm-nm") || !have("ar") {
        eprintln!("skipping: llvm-mc, llvm-nm or ar missing");
        return;
    }
    let case = Case::new();
    let start = case.asm("x86_64-linux-gnu", "start", X86_64_PROVIDE_CHAIN_START);
    case.asm("x86_64-linux-gnu", "generic", ".text\n.globl generic\ngeneric:\n  mov $0, %eax\n  ret\n");
    case.asm("x86_64-linux-gnu", "fallback", ".text\n.globl fallback\nfallback:\n  mov $1, %eax\n  ret\n");
    let ar = Command::new("ar")
        .args(["rcs", "libsupport.a", "generic.o", "fallback.o"])
        .current_dir(&case.dir)
        .output()
        .unwrap();
    assert!(ar.status.success(), "ar: {}", String::from_utf8_lossy(&ar.stderr));
    case.write("defaults.ld", "PROVIDE(handler = fallback);\nPROVIDE(fallback = generic);\n");
    let reference = Path::new("/opt/bald-test/binutils-2.44/bin/ld");
    let linkers: &[Option<&Path>] = if reference.exists() { &[Some(reference), None] } else { &[None] };
    let mut failures = Vec::new();
    for linker in linkers {
        let who = if linker.is_some() { "GNU ld 2.44" } else { "bald" };
        case.link(*linker, &["-o", "a.out", &start, "defaults.ld", "libsupport.a"]);
        let [handler, generic] = case.symbols("a.out", &["handler", "generic"])[..] else { unreachable!() };
        let status = Command::new(case.dir.join("a.out")).status().unwrap().code();
        if handler != generic || status != Some(0) {
            failures.push(format!(
                "{who}: handler={handler:#x} generic={generic:#x}, exit {status:?}; GNU ld 2.44: handler == generic \
                 (fallback.o not extracted), exit 0"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Severity: wrong-output. Input: real-script (a script feature test
/// `have_puts = DEFINED(puts) ? 1 : 2;` in an implicit script of an
/// ordinary dynamically linked glibc program).
///
/// Rule (GNU ld 2.44, x86-64 and aarch64): `DEFINED(sym)` is true for a
/// symbol a linked shared library defines (here glibc's `puts`, which the
/// program calls), whatever the script's position (before or after the
/// objects and the library) and also through `--defsym`: `have_puts` = 1.
/// Round-25 PROVIDE fuzzer seed 250140 (`PROVIDE(p1 = DEFINED(t2) ? t2 :
/// t0)` with `t2` from a DSO), which matched GNU ld in round 29, reduced.
///
/// bald: `have_puts` = 2 for every placement (and the fuzzer's PROVIDE
/// binds the program's call to the fallback): a dynamic definition no
/// longer counts as defined in script expressions.
///
/// Likely: `crates/bald-script-early/src/lib.rs` `with_dso_definitions` /
/// `crates/bald-layout-script-state` (DSO definitions in DEFINED facts).
#[test]
fn a34_script_04_defined_is_true_for_a_shared_library_definition() {
    if !have("gcc") || !have("llvm-nm") {
        eprintln!("skipping: gcc or llvm-nm missing");
        return;
    }
    let case = Case::new();
    case.write("main.c", "#include <stdio.h>\nint main(void) { puts(\"hi\"); return 0; }\n");
    case.write("feature.ld", "have_puts = DEFINED(puts) ? 1 : 2;\n");
    let cc = Command::new("gcc").args(["-O1", "-c", "main.c"]).current_dir(&case.dir).output().unwrap();
    assert!(cc.status.success(), "gcc: {}", String::from_utf8_lossy(&cc.stderr));
    let reference = Path::new("/opt/bald-test/binutils-2.44/bin/ld");
    let gnu = case.dir.join("gnu");
    let mut drivers = vec![("bald", case.dir.clone())];
    if reference.exists() {
        std::fs::create_dir(&gnu).unwrap();
        std::os::unix::fs::symlink(reference, gnu.join("ld")).unwrap();
        drivers.insert(0, ("GNU ld 2.44", gnu));
    }
    let mut failures = Vec::new();
    for (who, dir) in &drivers {
        for inputs in [
            &["main.o", "feature.ld"][..],
            &["feature.ld", "main.o"],
            &["main.o", "-Wl,--no-as-needed", "-lc", "feature.ld"],
            &["main.o", "-Wl,--defsym=have_puts=DEFINED(puts)?1:2"],
            &["main.o", "-Wl,--no-as-needed", "-lc", "-Wl,--defsym=have_puts=DEFINED(puts)?1:2"],
        ] {
            let out = Command::new("gcc")
                .arg(format!("-B{}", dir.display()))
                .args(inputs)
                .args(["-o", "a.out"])
                .current_dir(&case.dir)
                .env("BALD_CACHE", "0")
                .output()
                .unwrap();
            assert!(out.status.success(), "gcc {inputs:?}: {}", String::from_utf8_lossy(&out.stderr));
            let program = Command::new(case.dir.join("a.out")).output().unwrap();
            assert!(program.status.success(), "{who} {inputs:?}: {}", String::from_utf8_lossy(&program.stderr));
            assert_eq!(program.stdout, b"hi\n", "{who} {inputs:?}");
            let [value] = case.symbols("a.out", &["have_puts"])[..] else { unreachable!() };
            if value != 1 {
                failures
                    .push(format!("{who} {inputs:?}: have_puts = {value} (GNU ld 2.44: 1, glibc's puts is defined)"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Severity: crash. Input: real-script (two component INSERT fragments
/// that each `PROVIDE` the same default, given before the project's own
/// `-T` linker script).
///
/// Rule (GNU ld 2.44): `ld start.o -T a.ld -T b.ld -T main.ld`, with `a.ld`
/// = `SECTIONS { PROVIDE(v = 1); } INSERT BEFORE .data;`, `b.ld` =
/// `SECTIONS { PROVIDE(v = 2); } INSERT AFTER .data;` and `main.ld` a plain
/// `SECTIONS { .text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) } }`
/// (or a copy of the default script from `ld --verbose`), links; the first
/// PROVIDE defines `v` = 1. An `INSERT` fragment with `v = 1;
/// PROVIDE(v = 2);`, or with two PROVIDEs of one name, before the main
/// script does the same (sfz29 fuzzer seeds 3403, 3482, 3519, 3529, 3570,
/// reduced; x86-64 and AArch64).
///
/// bald: panics, `range end index 5 out of range for slice of length 4` at
/// `crates/bald-args-defsym-order/src/implicit.rs:392` (exit 101), in the
/// INSERT source-slice replay that 2b500df9c changed.
#[test]
fn a34_script_05_insert_fragments_providing_one_name_before_the_main_script_link() {
    if !have("llvm-mc") || !have("llvm-nm") {
        eprintln!("skipping: llvm-mc or llvm-nm missing");
        return;
    }
    let case = Case::new();
    let obj = case.asm("x86_64-linux-gnu", "start", ".text\n.globl _start\n_start:\n  ret\n.data\n.quad v\n");
    case.write("a.ld", "SECTIONS { PROVIDE(v = 1); } INSERT BEFORE .data;\n");
    case.write("b.ld", "SECTIONS { PROVIDE(v = 2); } INSERT AFTER .data;\n");
    case.write("main.ld", "SECTIONS { .text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) } }\n");
    let reference = Path::new("/opt/bald-test/binutils-2.44/bin/ld");
    let linkers: &[Option<&Path>] = if reference.exists() { &[Some(reference), None] } else { &[None] };
    for linker in linkers {
        case.link(*linker, &["-o", "a.out", &obj, "-T", "a.ld", "-T", "b.ld", "-T", "main.ld"]);
        let [v] = case.symbols("a.out", &["v"])[..] else { unreachable!() };
        assert_eq!(v, 1, "{linker:?}: the first PROVIDE defines v (GNU ld 2.44: 1)");
    }
}

/// Severity: crash (hang). Input: real-script (the overridable-default
/// idiom `__stack_size = DEFINED(__stack_size) ? __stack_size : N;` used by
/// both a vendor INSERT fragment that reserves the stack and the project's
/// implicit `defaults.ld`).
///
/// Rule (GNU ld 2.44, x86-64 and AArch64): `ld start.o -T stack.ld
/// defaults.ld`, with `stack.ld` = `SECTIONS { __stack_size =
/// DEFINED(__stack_size) ? __stack_size : 0x4000; .stack (NOLOAD) : { . =
/// ALIGN(16); . += __stack_size; } } INSERT AFTER .bss;` and `defaults.ld`
/// = `__stack_size = DEFINED(__stack_size) ? __stack_size : 0x2000;`,
/// links at once: the top-level default runs first (0x2000) and the
/// fragment keeps it, `.stack` is 0x2000 bytes. `defaults.ld -T stack.ld`
/// and a `--defsym` of the same expression give the same. Without the
/// `.stack` section GNU ld also gives `__stack_size` = 0x2000. Reduced from
/// sfz29 fuzzer seeds 3493/3510/3560 (there a "symbols do not settle"
/// rejection).
///
/// bald: never finishes (spins at 100% CPU; the test stops it after 20 s);
/// without the `.stack` section it links but `__stack_size` = 0. A self
/// `DEFINED` in the INSERT slice and the earlier top-level one each observe
/// the other's value from the previous layout pass, so the values never
/// settle.
///
/// Likely: `crates/bald-layout-script-state/src/lib.rs` (`DEFINED(self)`
/// observing values "already written this pass", f2238889b/89fca9b4e).
#[test]
fn a34_script_06_two_self_defaults_across_an_insert_fragment_settle() {
    if !have("llvm-mc") || !have("llvm-nm") {
        eprintln!("skipping: llvm-mc or llvm-nm missing");
        return;
    }
    let case = Case::new();
    let obj = case.asm("x86_64-linux-gnu", "start", ".text\n.globl _start\n_start:\n  ret\n.data\n.long 1\n");
    case.write(
        "stack.ld",
        "SECTIONS\n{\n  __stack_size = DEFINED(__stack_size) ? __stack_size : 0x4000;\n  \
         .stack (NOLOAD) : { . = ALIGN(16); . += __stack_size; }\n}\nINSERT AFTER .bss;\n",
    );
    case.write(
        "plain.ld",
        "SECTIONS\n{\n  __stack_size = DEFINED(__stack_size) ? __stack_size : 0x4000;\n}\nINSERT AFTER .text;\n",
    );
    case.write("defaults.ld", "__stack_size = DEFINED(__stack_size) ? __stack_size : 0x2000;\n");
    let reference = Path::new("/opt/bald-test/binutils-2.44/bin/ld");
    let mut linkers = vec![case.dir.join("ld")];
    if reference.exists() {
        linkers.insert(0, reference.to_path_buf());
    }
    let mut failures = Vec::new();
    for linker in &linkers {
        for script in ["stack.ld", "plain.ld"] {
            let _ = std::fs::remove_file(case.dir.join("a.out"));
            let mut child = Command::new(linker)
                .args(["-o", "a.out", &obj, "-T", script, "defaults.ld"])
                .current_dir(&case.dir)
                .env("BALD_CACHE", "0")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let started = std::time::Instant::now();
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break Some(status);
                }
                if started.elapsed() > std::time::Duration::from_secs(20) {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    break None;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            };
            let who = linker.display();
            match status {
                None => failures
                    .push(format!("{who} -T {script} defaults.ld: still running after 20 s (GNU ld 2.44: links)")),
                Some(status) if !status.success() => failures.push(format!("{who} -T {script}: {status}")),
                Some(_) => {
                    let [size] = case.symbols("a.out", &["__stack_size"])[..] else { unreachable!() };
                    if size != 0x2000 {
                        failures.push(format!("{who} -T {script}: __stack_size = {size:#x} (GNU ld 2.44: 0x2000)"));
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
