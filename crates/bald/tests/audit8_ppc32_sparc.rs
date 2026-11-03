#![cfg(target_os = "linux")]
//! Round-8 audit of bald's 32-bit PowerPC (secure-PLT SysV ABI) and SPARC V9
//! ELF backends: GCC/Clang-compiled objects linked by bald's GNU and ld.lld
//! personalities and compared with GNU ld 2.42 (`powerpc64-linux-gnu-ld -m
//! elf32ppclinux --secure-plt`) and LLD 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld};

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

/// A GCC that emits 32-bit PowerPC secure-PLT code: Debian/Ubuntu's
/// `powerpc-linux-gnu-gcc`, or the biarch powerpc64 compiler with `-m32`.
fn ppc32_gcc() -> Option<(&'static str, &'static [&'static str])> {
    if available("powerpc-linux-gnu-gcc") {
        return Some(("powerpc-linux-gnu-gcc", &[]));
    }
    ["powerpc64-linux-gnu-gcc", "powerpc64-linux-gnu-gcc-13"]
        .into_iter()
        .find(|gcc| available(gcc))
        .map(|gcc| (gcc, &["-m32"][..]))
}

/// `<gcc> -c` of `source`, written as `name` in `dir`.
fn compile(dir: &Path, gcc: (&str, &[&str]), name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    run_ok(Command::new(gcc.0).args(gcc.1).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj), gcc.0);
    obj
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_ok(dir: &Path, personality: &str, args: &[&str]) -> Output {
    let link = dir.join(personality);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    run_ok(
        Command::new(&link).env("BALD_CACHE", "0").current_dir(dir).args(args),
        &format!("bald ({personality}) {args:?}"),
    )
}

/// GNU ld for 32-bit PowerPC, with the secure PLT the compiler's code uses.
fn gnu_ppc32_ld() -> Option<Command> {
    if available("powerpc-linux-gnu-ld") {
        return Some(Command::new("powerpc-linux-gnu-ld"));
    }
    available("powerpc64-linux-gnu-ld").then(|| {
        let mut command = Command::new("powerpc64-linux-gnu-ld");
        command.args(["-m", "elf32ppclinux", "--secure-plt"]);
        command
    })
}

fn ppc_objdump() -> Option<&'static str> {
    ["powerpc-linux-gnu-objdump", "powerpc64-linux-gnu-objdump"].into_iter().find(|tool| available(tool))
}

/// `(function, bl target label)` for every `bl` inside a `<call_*>` function
/// of `objdump -d`.
fn call_labels(objdump: &str, file: &Path) -> Vec<(String, String)> {
    let out = run_ok(Command::new(objdump).arg("-d").arg(file), objdump);
    let mut function = String::new();
    let mut calls = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(name) = line.split_once(" <").and_then(|(_, rest)| rest.strip_suffix(">:")) {
            function = name.to_string();
        } else if line.contains("\tbl ") && function.starts_with("call_") {
            let label = line.rsplit('<').next().unwrap_or_default().trim_end_matches('>');
            calls.push((function.clone(), label.to_string()));
        }
    }
    calls
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// The 32-bit PowerPC counterpart of round 7's ppc64 PLT-label finding
/// (`audit7_s390_ppc::ppc64le_plt_call_stubs_are_labelled_with_their_own_imports`),
/// whose repair (`bald-arm-mapping` `wide::ppc_symbols`) only runs for
/// AArch64 and ppc64. Any `-fPIC` ppc32 library calling into another shared
/// library: GNU ld 2.42 and LLD 23 both name each PLT call stub with a local
/// `.symtab` symbol (`00008000.got2.plt_pic32.lib_add`), so `objdump -d`
/// and gdb show each call as `bl <...plt_pic32.lib_add>`. bald (both the
/// `ld` and `ld.lld` personalities) emits no stub symbols for its `.glink`
/// entries, and objdump has no synthetic `@plt` names for them either, so
/// every call is labelled relative to an unrelated symbol (`bl <tls_g+0x4a0>`
/// or `<call_add-0x24>`) and no import name appears in the disassembly or a
/// debugger's backtrace through the stub. Found disassembling a ppc32 C
/// library linked with bald next to its GNU-linked build.
#[test]
fn ppc32_plt_call_stubs_are_labelled_with_their_own_imports() {
    let Some(gcc) = ppc32_gcc() else {
        eprintln!("skipping: no 32-bit PowerPC gcc");
        return;
    };
    let Some(objdump) = ppc_objdump() else {
        eprintln!("skipping: no PowerPC objdump");
        return;
    };
    let dir = tempfile::tempdir().expect("temp dir");
    let lib = compile(
        dir.path(),
        gcc,
        "lib.c",
        "int lib_add(int a, int b) { return a + b; }\nint lib_sub(int a, int b) { return a - b; }\n",
        &["-O2", "-fPIC"],
    );
    let user = compile(
        dir.path(),
        gcc,
        "use.c",
        "int lib_add(int, int);\nint lib_sub(int, int);\n\
         int call_add(int x) { return lib_add(x, 1) + 1; }\n\
         int call_sub(int x) { return lib_sub(x, 1) + 1; }\n",
        &["-O2", "-fPIC"],
    );
    let (lib, user) = (lib.to_str().unwrap(), user.to_str().unwrap());
    bald_ok(dir.path(), "ld", &["-m", "elf32ppclinux", "-shared", lib, "-soname", "liblib.so", "-o", "liblib.so"]);
    let expect_named = |what: &str, calls: &[(String, String)]| {
        assert_eq!(calls.len(), 2, "{what}: {calls:?}");
        for (function, label) in calls {
            let import = format!("lib_{}", &function[5..]);
            assert!(
                label.contains(&import) && !label.contains('+') && !label.contains('-'),
                "{what}: objdump labels {function}'s call stub `{label}`; GNU ld and LLD name it after \
                 {import} (`00008000.got2.plt_pic32.{import}`)"
            );
        }
    };
    if let Some(mut gnu) = gnu_ppc32_ld() {
        let reference = dir.path().join("gnu.so");
        run_ok(gnu.current_dir(dir.path()).args(["-shared", user, "liblib.so", "-o"]).arg(&reference), "GNU ld");
        expect_named("GNU ld", &call_labels(objdump, &reference));
    }
    let reference = dir.path().join("lld.so");
    run_ok(
        reference_lld(Flavor::LdLld).current_dir(dir.path()).args(["-shared", user, "liblib.so", "-o"]).arg(&reference),
        "LLD",
    );
    expect_named("LLD", &call_labels(objdump, &reference));
    for personality in ["ld", "ld.lld"] {
        let out = format!("use-{personality}.so");
        bald_ok(dir.path(), personality, &["-m", "elf32ppclinux", "-shared", user, "liblib.so", "-o", &out]);
        expect_named(&format!("bald ({personality})"), &call_labels(objdump, &dir.path().join(&out)));
    }
}

/// `(start, end)` of every FDE in `file`'s `.eh_frame`.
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

/// `(address, size)` of the first section called `name`, from `readelf -SW`.
fn section(file: &Path, name: &str) -> Option<(u64, u64)> {
    let readelf = bald_test_support_base::elf_tools::readelf();
    let out = run_ok(Command::new(readelf).arg("-SW").arg(file), readelf);
    String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
        let line = line.split_once(']')?.1;
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.first() != Some(&name) {
            return None;
        }
        Some((u64::from_str_radix(parts.get(2)?, 16).ok()?, u64::from_str_radix(parts.get(4)?, 16).ok()?))
    })
}

/// Address of `symbol` in `file`'s `.symtab`.
fn symbol(file: &Path, name: &str) -> Option<u64> {
    let readelf = bald_test_support_base::elf_tools::readelf();
    let out = run_ok(Command::new(readelf).arg("-sW").arg(file), readelf);
    String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        (parts.len() == 8 && parts[7] == name).then(|| u64::from_str_radix(parts[1], 16).ok()).flatten()
    })
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// The 32-bit PowerPC counterpart of round 6's ppc64 finding
/// (`audit6_cross::ppc64_lazy_glink_resolver_has_an_unwind_fde`), whose
/// repair (`bald-plt-unwind` `ppc64::attach`) only covers ppc64: the generic
/// path returns early for everything but x86. GNU ld defaults to
/// `--ld-generated-unwind-info`, and for a secure-PLT ppc32 library it
/// appends an FDE covering its PLT stubs and `__glink_PLTresolve` ("r65 in
/// r0" across the resolver's `mflr r0; bcl 20,31,.+4; ...; mtlr r0`), so
/// libgcc's `_Unwind_Backtrace`, perf and gdb can step out of a PC sampled
/// in the PLT. bald's `.glink` has no FDE at all (nor an `.eh_frame_hdr`
/// entry), although every one of its self-locating PLT entries clobbers LR
/// with the same `mflr r0; bcl 20,31` sequence: an unwinder interrupting a
/// lazy-binding call there finds no CFI and stops, or takes the clobbered LR
/// as the return address. Found comparing the `.eh_frame` of a ppc32 C
/// library linked by GNU ld and by bald (one FDE fewer).
#[test]
fn ppc32_glink_has_an_unwind_fde() {
    let Some(gcc) = ppc32_gcc() else {
        eprintln!("skipping: no 32-bit PowerPC gcc");
        return;
    };
    if !tools(&[bald_test_support_base::elf_tools::readelf()]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let obj = compile(
        dir.path(),
        gcc,
        "api.c",
        "int ext(int);\nint api(int x) { return ext(x) + 1; }\n",
        &["-O2", "-fPIC", "-fasynchronous-unwind-tables"],
    );
    let obj = obj.to_str().unwrap();
    let covered =
        |file: &Path, address: u64| fde_ranges(file).iter().any(|&(start, end)| start <= address && address < end);
    if let Some(mut gnu) = gnu_ppc32_ld() {
        let reference = dir.path().join("reference.so");
        run_ok(gnu.args(["-shared", obj, "-o"]).arg(&reference), "GNU ld");
        if let Some(resolver) = symbol(&reference, "__glink_PLTresolve") {
            assert!(covered(&reference, resolver), "GNU ld gives __glink_PLTresolve an FDE");
        }
    }
    bald_ok(dir.path(), "ld", &["-m", "elf32ppclinux", "-shared", obj, "-o", "bald.so"]);
    let output = dir.path().join("bald.so");
    let (glink, size) = section(&output, ".glink").expect("bald writes .glink");
    let uncovered: Vec<u64> = (glink..glink + size).step_by(4).filter(|&pc| !covered(&output, pc)).collect();
    assert!(
        uncovered.is_empty(),
        "GNU ld's default --ld-generated-unwind-info describes the ppc32 PLT stubs and resolver in \
         .eh_frame; bald's .glink at {glink:#x} (size {size:#x}) has no FDE for {} of its words: {:x?}",
        uncovered.len(),
        fde_ranges(&output)
    );
}
