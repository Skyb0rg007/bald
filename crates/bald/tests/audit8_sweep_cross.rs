#![cfg(target_os = "linux")]
//! Round-8 repair sweep of the round-6/7 cross-architecture findings: the
//! same rules checked on sibling architectures, ABIs and stub kinds, with
//! programs cross-compiled by GCC, linked by bald's GNU and ld.lld
//! personalities and compared with GNU ld (`<triple>-ld`) and LLD 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::available;

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(
        out.status.success(),
        "{what} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// `<compiler> -c` of `source`, written as `name` in `dir`.
fn compile(dir: &Path, compiler: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    run_ok(Command::new(compiler).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj), compiler);
    obj
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn bald_ok(dir: &Path, personality: &str, args: &[&str]) -> Output {
    run_ok(
        Command::new(bald_as(dir, personality)).env("BALD_CACHE", "0").current_dir(dir).args(args),
        &format!("bald ({personality}) {args:?}"),
    )
}

/// The big-endian ELFv1 cross compiler (Ubuntu ships it only versioned).
fn elfv1_gcc() -> Option<&'static str> {
    ["powerpc64-linux-gnu-gcc", "powerpc64-linux-gnu-gcc-13"].into_iter().find(|gcc| available(gcc))
}

/// `(start, end)` of every FDE in `file`, from `readelf --debug-dump=frames`.
fn fde_ranges(file: &Path) -> Vec<(u64, u64)> {
    let readelf = bald_test_support_base::elf_tools::readelf();
    let out = run_ok(Command::new(readelf).arg("--debug-dump=frames").arg(file), readelf);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains(" FDE "))
        .filter_map(|line| {
            let range = line.split("pc=").nth(1)?.trim();
            let (start, end) = range.split_once("..")?;
            Some((u64::from_str_radix(start, 16).ok()?, u64::from_str_radix(end, 16).ok()?))
        })
        .collect()
}

/// Value of the `.symtab` symbol `name`, from `nm`.
fn symbol_value(nm: &str, file: &Path, name: &str) -> Option<u64> {
    let out = run_ok(Command::new(nm).arg(file), nm);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find(|line| line.split_whitespace().nth(2) == Some(name))
        .and_then(|line| u64::from_str_radix(line.split_whitespace().next()?, 16).ok())
}

/// `(address, size)` of the section called `name`, from `readelf -SW`.
fn section_range(file: &Path, name: &str) -> Option<(u64, u64)> {
    let readelf = bald_test_support_base::elf_tools::readelf();
    let out = run_ok(Command::new(readelf).arg("-SW").arg(file), readelf);
    String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
        let parts: Vec<&str> = line.split_once(']')?.1.split_whitespace().collect();
        (parts.first() == Some(&name))
            .then(|| Some((u64::from_str_radix(parts.get(2)?, 16).ok()?, u64::from_str_radix(parts.get(4)?, 16).ok()?)))
            .flatten()
    })
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// Incomplete repair of round 6's `ppc64_lazy_glink_resolver_has_an_unwind_fde`
/// on the other PowerPC64 ABI. Any big-endian ELFv1 (Debian ppc64, older
/// RHEL/SLES ppc64) shared library or program calling into a shared
/// library. GNU ld (`powerpc64-linux-gnu-ld`, default
/// `--ld-generated-unwind-info`) gives the ELFv1 lazy-binding resolver
/// `__glink_PLTresolve` (`mflr r12; bcl 20,31,.+4; mflr r11; mtlr r12`,
/// which clobbers LR) its own `.eh_frame` FDE ("r65 in r12"), exactly as on
/// ELFv2. bald's repair (crates/bald-plt-unwind/src/lib.rs dispatches only
/// `Arch::Ppc64 | Arch::Ppc64Be` to `ppc64::attach`) skips `Ppc64V1`, so
/// bald's ELFv1 `.glink` has no FDE and no `.eh_frame_hdr` entry: a
/// libgcc/gdb/perf unwinder sampling a PC inside the resolver finds no CFI
/// (or uses the clobbered LR). Found comparing the FDE counts of ELFv1
/// libraries linked by GNU ld and bald (one fewer per output).
#[test]
fn ppc64_elfv1_lazy_glink_resolver_has_an_unwind_fde() {
    let Some(gcc) = elfv1_gcc() else {
        eprintln!("skipping: no powerpc64-linux-gnu-gcc");
        return;
    };
    if !tools(&["powerpc64-linux-gnu-nm"]) {
        return;
    }
    let nm = "powerpc64-linux-gnu-nm";
    let dir = tempfile::tempdir().expect("temp dir");
    let obj =
        compile(dir.path(), gcc, "api.c", "int ext(int);\nint api(int x) { return ext(x) + 1; }\n", &["-O2", "-fPIC"]);
    let obj = obj.to_str().unwrap();
    let covered =
        |file: &Path, address: u64| fde_ranges(file).iter().any(|&(start, end)| start <= address && address < end);
    if available("powerpc64-linux-gnu-ld") {
        let reference = dir.path().join("reference.so");
        run_ok(Command::new("powerpc64-linux-gnu-ld").args(["-shared", obj, "-o"]).arg(&reference), "GNU ld");
        let resolver = symbol_value(nm, &reference, "__glink_PLTresolve").expect("GNU ld names its resolver");
        assert!(covered(&reference, resolver), "GNU ld gives the ELFv1 __glink_PLTresolve an FDE");
    }
    bald_ok(dir.path(), "ld", &["-m", "elf64ppc", "-shared", obj, "-o", "bald.so"]);
    let output = dir.path().join("bald.so");
    let (glink, size) = section_range(&output, ".glink").expect("bald writes .glink");
    let described = fde_ranges(&output).iter().any(|&(start, end)| start < glink + size && glink < end);
    assert!(
        described,
        "GNU ld's default --ld-generated-unwind-info describes the ELFv1 glink resolver in .eh_frame, as on \
         ELFv2; no FDE of bald's output covers its .glink [{glink:#x}, {:#x}): {:x?}",
        glink + size,
        fde_ranges(&output)
    );
}

/// `bl` target labels inside the function `function`, from `objdump -d`.
fn bl_labels(objdump: &str, file: &Path, function: &str) -> Vec<String> {
    let out = run_ok(Command::new(objdump).arg("-d").arg(file), objdump);
    let header = format!("<{function}>:");
    let mut inside = false;
    let mut labels = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if line.ends_with(">:") {
            inside = line.ends_with(&header);
        } else if inside && line.contains("\tbl ") {
            labels.push(line.rsplit('<').next().unwrap_or_default().trim_end_matches('>').to_string());
        }
    }
    labels
}

const FAR_SOURCE: &str = "__attribute__((section(\".text.far\"), noinline)) int far_fn(int x) { return x * 3; }\n\
                          __attribute__((noinline)) int caller(int x) { return far_fn(x) + 1; }\n\
                          int _start(void) { return caller(2); }\n";

/// Code at 0x10000000, a far text region 512 MiB above (beyond `bl`'s
/// ±32 MiB), as large ppc64 programs or firmware layouts need.
const FAR_SCRIPT: &str = "SECTIONS {
  . = 0x10000000;
  .text : { *(.text .text.startup .text.unlikely) }
  .toc : { *(.toc) }
  .got : { *(.got) }
  .data : { *(.data*) }
  . = 0x30000000;
  .fartext : { *(.text.far) }
}
";

const IFUNC_SOURCE: &str = "static int impl(int x) { return x + 1; }\n\
                            static void *resolve(void) { return (void *)impl; }\n\
                            __attribute__((visibility(\"hidden\"))) int fast_op(int) __attribute__((ifunc(\"resolve\")));\n\
                            int call_op(int x) { return fast_op(x) + 1; }\n";

/// Severity: wrong-output. Input: compiler-generated.
///
/// Incomplete repair of round 7's `ppc64le_plt_call_stubs_are_labelled_with_their_own_imports`
/// (and the sibling of round 7's AArch64 veneer-symbol repair): the new
/// ppc64 stub symbols (crates/bald-arm-mapping/src/wide.rs, `ppc_symbols`)
/// are generated only from the dynamic PLT's `plt_syms`, but bald writes
/// two other kinds of ppc64 call stub that both references name:
/// - range-extension (long-branch) stubs for a `bl` beyond ±32 MiB, which
///   every ppc64le program with more than 32 MiB of text gets: GNU ld names
///   them `<group>.long_branch.far_fn` / `.plt_branch.far_fn`, LLD 23
///   `__long_branch_far_fn` (FUNC, sized);
/// - IFUNC call stubs (the `.iplt` path): a library calling its own hidden
///   IFUNC, and every call to glibc's IFUNC'd string functions in a
///   `-static` ppc64le program: GNU ld names them `<group>.plt_call.fast_op`,
///   LLD 23 `__plt_fast_op`.
///
/// bald (both personalities) leaves these stubs unnamed, so `objdump -d`
/// and gdb attribute them to the preceding function: `caller`'s call is
/// shown as `bl <_start+0x1c>` and `call_op`'s as `bl <call_op+0x70>`, and a
/// backtrace or perf sample inside the stub names the wrong function.
/// Found disassembling a `-static` ppc64le program (every `memcpy`/`strlen`
/// call labelled `<__gcc_personality_v0+0x570>`-style) and a far-text layout.
#[test]
fn ppc64le_long_branch_and_ifunc_call_stubs_are_named_for_their_targets() {
    let (gcc, objdump) = ("powerpc64le-linux-gnu-gcc", "powerpc64le-linux-gnu-objdump");
    if !tools(&[gcc, objdump]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let far = compile(dir.path(), gcc, "far.c", FAR_SOURCE, &["-O2", "-fno-pie"]);
    let ifunc = compile(dir.path(), gcc, "ifunc.c", IFUNC_SOURCE, &["-O2", "-fPIC"]);
    let script = dir.path().join("far.lds");
    std::fs::write(&script, FAR_SCRIPT).expect("write script");
    let (far, ifunc, script) = (far.to_str().unwrap(), ifunc.to_str().unwrap(), script.to_str().unwrap());
    let named = |label: &str, target: &str| label.contains(target) && !label.contains('+');
    if available("powerpc64le-linux-gnu-ld") {
        let exe = dir.path().join("ref.out");
        let so = dir.path().join("ref.so");
        run_ok(Command::new("powerpc64le-linux-gnu-ld").args(["-T", script, far, "-o"]).arg(&exe), "GNU ld far");
        run_ok(Command::new("powerpc64le-linux-gnu-ld").args(["-shared", ifunc, "-o"]).arg(&so), "GNU ld ifunc");
        let (calls, ifunc_calls) = (bl_labels(objdump, &exe, "caller"), bl_labels(objdump, &so, "call_op"));
        assert!(calls.iter().all(|label| named(label, "far_fn")) && !calls.is_empty(), "GNU ld: {calls:?}");
        assert!(
            ifunc_calls.iter().all(|label| named(label, "fast_op")) && !ifunc_calls.is_empty(),
            "GNU ld: {ifunc_calls:?}"
        );
    }
    let mut bad = Vec::new();
    for (personality, emulation) in [("ld", &["-m", "elf64lppc"][..]), ("ld.lld", &[][..])] {
        let exe = format!("far-{personality}.out");
        let so = format!("ifunc-{personality}.so");
        bald_ok(dir.path(), personality, &[emulation, &["-T", script, far, "-o", &exe]].concat());
        bald_ok(dir.path(), personality, &[emulation, &["-shared", ifunc, "-o", &so]].concat());
        for (file, function, target) in [(exe, "caller", "far_fn"), (so, "call_op", "fast_op")] {
            let labels = bl_labels(objdump, &dir.path().join(&file), function);
            assert!(!labels.is_empty(), "{personality}: no bl in {function}");
            if !labels.iter().all(|label| named(label, target)) {
                bad.push(format!("{personality}: {function}'s stub call is labelled {labels:?}"));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "GNU ld (`.long_branch.far_fn`, `.plt_call.fast_op`) and LLD 23 (`__long_branch_far_fn`, \
         `__plt_fast_op`) name ppc64 long-branch and IFUNC call stubs; bald leaves them unnamed:\n{}",
        bad.join("\n")
    );
}
