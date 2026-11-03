#![cfg(target_os = "linux")]
//! Round-6 audit findings from realistic C/C++ programs cross-compiled for
//! aarch64, riscv64, 32-bit ARM, ppc64le and s390x glibc targets, linked by
//! bald's GNU and ld.lld personalities and compared with GNU ld and LLD 23.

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
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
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

fn bald(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(bald_as(dir, personality))
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run bald")
}

/// `(low_pc, length)` of every DIE with a non-zero `DW_AT_low_pc` followed by
/// a length-form `DW_AT_high_pc`, from `objdump --dwarf=info`.
fn die_ranges(objdump: &str, file: &Path) -> Vec<(u64, u64)> {
    let out = run_ok(Command::new(objdump).arg("--dwarf=info").arg(file), objdump);
    let text = String::from_utf8_lossy(&out.stdout);
    let value = |line: &str| -> Option<u64> {
        let field = line.rsplit(':').next()?.trim();
        let field = field.strip_prefix("0x").unwrap_or(field);
        u64::from_str_radix(field, 16).ok()
    };
    let mut ranges = Vec::new();
    let mut low = None;
    for line in text.lines() {
        if line.contains("DW_AT_low_pc") {
            low = value(line);
        } else if line.contains("DW_AT_high_pc") {
            if let (Some(start), Some(length)) = (low.take(), value(line))
                && start != 0
            {
                ranges.push((start, length));
            }
        } else if line.contains("DW_AT_") {
            low = None;
        }
    }
    ranges
}

/// `(value, size, name)` of every sized function symbol, from `nm -S`.
fn functions(nm: &str, file: &Path) -> Vec<(u64, u64, String)> {
    let out = run_ok(Command::new(nm).args(["-S", "--defined-only"]).arg(file), nm);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() != 4 || !matches!(parts[2], "t" | "T" | "W" | "w") {
                return None;
            }
            let value = u64::from_str_radix(parts[0], 16).ok()?;
            let size = u64::from_str_radix(parts[1], 16).ok()?;
            Some((value, size, parts[3].to_string()))
        })
        .collect()
}

/// DIE ranges that do not fit inside the function they start in.
fn overhanging_ranges(objdump: &str, nm: &str, file: &Path) -> Vec<String> {
    let functions = functions(nm, file);
    die_ranges(objdump, file)
        .into_iter()
        .filter_map(|(low, length)| {
            let (value, size, name) = functions.iter().find(|(value, size, _)| low >= *value && low < value + size)?;
            (low + length > value + size)
                .then(|| format!("[{low:#x}, {:#x}) overhangs {name} [{value:#x}, {:#x})", low + length, value + size))
        })
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// GNU ld lets a debug section's reference into a discarded COMDAT copy name
/// the kept copy only when the two are the same size *after relaxation*
/// (`_bfd_elf_check_kept_section` compares the discarded section's size
/// with the kept section's final size); otherwise the field is 0. On
/// RISC-V the kept copy of an inline function that makes a call shrinks when
/// `call` relaxes to `jal`, so riscv64-linux-gnu-ld 2.44 writes 0 for the
/// losing unit's `DW_AT_low_pc`/`DW_AT_high_pc` and line-table rows (with
/// `--no-relax` it redirects, as the sizes then agree). bald's GNU
/// personality compares the input sizes (`bald-comdat-twins`), so it still
/// redirects: the losing unit's subprogram DIEs and line rows are rebased
/// onto the relaxed kept copy with the unrelaxed offsets and length, so the
/// DIE's range runs past the end of the function into its neighbour and
/// debuggers attribute the neighbour's code to the wrong function. Found
/// with a generated C++ project (`ModErr : std::runtime_error` thrown from
/// two units, `-O2 -g`) built with riscv64-linux-gnu-g++.
#[test]
fn riscv_kept_comdat_twin_for_debug_needs_the_relaxed_size_to_match() {
    let (gxx, objdump, nm) = ("riscv64-linux-gnu-g++", "riscv64-linux-gnu-objdump", "riscv64-linux-gnu-nm");
    if !tools(&[gxx, objdump, nm]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let source = |maker: &str| {
        format!(
            "void release(void *);\nstruct Holder {{\n  void *p;\n  Holder(void *q) : p(q) {{}}\n  \
             virtual ~Holder() {{ release(p); }}\n}};\nHolder *{maker}(void *q) {{ return new Holder(q); }}\n"
        )
    };
    let flags = ["-O2", "-g", "-fPIC"];
    let first = compile(dir.path(), gxx, "first.cpp", &source("make_first"), &flags);
    let second = compile(dir.path(), gxx, "second.cpp", &source("make_second"), &flags);
    let (first, second) = (first.to_str().unwrap(), second.to_str().unwrap());

    let reference = Path::new("/opt/bald-test/binutils-2.44-riscv64-linux-gnu/bin/riscv64-linux-gnu-ld");
    if reference.is_file() {
        let out = dir.path().join("reference.so");
        run_ok(Command::new(reference).args(["-shared", first, second, "-o"]).arg(&out), "GNU ld 2.44");
        assert_eq!(overhanging_ranges(objdump, nm, &out), Vec::<String>::new(), "GNU ld reference");
    }

    let out = bald(dir.path(), "ld", &["-m", "elf64lriscv", "-shared", first, second, "-o", "bald.so"]);
    assert!(out.status.success(), "bald: {}", String::from_utf8_lossy(&out.stderr));
    let bad = overhanging_ranges(objdump, nm, &dir.path().join("bald.so"));
    assert!(
        bad.is_empty(),
        "GNU ld writes 0 for debug references into a discarded COMDAT copy whose kept twin \
         changed size under relaxation; bald rebased them onto the relaxed copy: {bad:?}"
    );
}

/// Severity: runtime. Input: compiler-generated.
///
/// In a fixed-address RISC-V executable (`-static` or `-no-pie`), an IFUNC
/// whose address is stored in data (`int (*tab[])(int) = { fast_op };`, an
/// `R_RISCV_64` word) gets a canonical `.iplt` entry, and GNU ld then fills
/// every `GOT_HI20` slot of that IFUNC with the same canonical address, so
/// `tab[0] == (void *)fast_op` taken in `-fPIC` code holds (riscv64-linux-gnu-ld
/// 2.42 and 2.44 alike; AArch64, ARM, ppc64le and s390x bald match). bald
/// routes the `GOT_HI20` load to the resolver-result `IRELATIVE` slot (the
/// F2211 repair, right only when no canonical entry exists), so the GOT
/// yields the implementation while the data word holds the `.iplt` stub:
/// function-pointer equality fails at run time. Found with a dispatch-table
/// program (IFUNCs in a `-fPIC` library object, tables in the executable)
/// linked `-static` and `-no-pie`.
#[test]
fn riscv_fixed_executable_got_load_of_ifunc_uses_its_canonical_entry() {
    let (gcc, qemu) = ("riscv64-linux-gnu-gcc", "qemu-riscv64-static");
    if !tools(&[gcc]) || !available_qemu(qemu) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let source = "#include <stdio.h>\n\
                  static int impl(int x) { return x + 1; }\n\
                  static void *resolve(void) { return (void *)impl; }\n\
                  int fast_op(int) __attribute__((ifunc(\"resolve\")));\n\
                  int (*op_table[])(int) = { fast_op };\n\
                  __attribute__((noinline)) void *address_of_op(void) { return (void *)fast_op; }\n\
                  int main(void) {\n\
                  \x20 printf(\"%d %d\\n\", op_table[0] == (void *)address_of_op(), op_table[0](1));\n\
                  \x20 return 0;\n\
                  }\n";
    let obj = compile(dir.path(), gcc, "table.c", source, &["-O2", "-fPIC"]);
    bald_as(dir.path(), "ld");
    let program = dir.path().join("table");
    let link = Command::new(gcc)
        .env("BALD_CACHE", "0")
        .arg(format!("-B{}/", dir.path().display()))
        .arg("-static")
        .arg(&obj)
        .arg("-o")
        .arg(&program)
        .output()
        .expect("run gcc");
    assert!(link.status.success(), "bald link: {}", String::from_utf8_lossy(&link.stderr));
    let run = run_ok(&mut Command::new(qemu).arg(&program), "qemu");
    assert_eq!(
        String::from_utf8_lossy(&run.stdout),
        "1 2\n",
        "GNU ld gives the IFUNC's GOT slot its canonical .iplt address once a data word needs it; \
         bald's GOT load yields the resolver result, breaking pointer equality"
    );
}

fn available_qemu(qemu: &str) -> bool {
    let ok = Command::new(qemu).arg("--version").output().is_ok_and(|out| out.status.success());
    if !ok {
        eprintln!("skipping: {qemu} is not available");
    }
    ok
}

/// `.dynsym` names defined (not `UND`) in `file`.
fn exported(file: &Path) -> Vec<String> {
    let readelf = bald_test_support_base::elf_tools::readelf();
    let out = run_ok(Command::new(readelf).args(["--dyn-syms", "-W"]).arg(file), readelf);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            (parts.len() == 8 && parts[6] != "UND" && parts[6] != "Ndx").then(|| parts[7].to_string())
        })
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// s390x-linux-gnu-ld exports a definition that a dynamic executable reaches
/// through an address GOT slot (`dv` below), but not one reached only
/// through an initial-exec TLS GOT slot (`R_390_TLS_IEENT`, what gcc emits
/// for an `extern __thread` in `-fPIE`/`-fno-pie` code): bfd's s390
/// `allocate_dynrelocs` takes the IE-to-static-TPOFF path for those without
/// recording a dynamic symbol. The F1882 repair (RISC-V's backend does
/// export TLS GOT symbols) also applied the TLS rule to s390x, so bald puts
/// `tv` in the executable's `.dynsym`. A plugin that `dlopen`s later and
/// references `tv` then binds to the executable's copy instead of the
/// library's, and `dlsym(RTLD_DEFAULT, "tv")` succeeds: found when a
/// program linking a TLS-using library statically gave a different answer
/// from its dlopened plugin than the GNU-linked build (`plug 83 1` vs
/// `plug 82 0`).
#[test]
fn s390x_initial_exec_tls_definition_is_not_exported_from_an_executable() {
    let gcc = "s390x-linux-gnu-gcc";
    if !tools(&[gcc]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let user = compile(
        dir.path(),
        gcc,
        "user.c",
        "extern __thread int tv;\nextern int dv;\nint main(void) { return tv + dv; }\n",
        &["-O2", "-fPIE"],
    );
    let defs = compile(dir.path(), gcc, "defs.c", "__thread int tv = 3;\nint dv = 4;\n", &["-O2", "-fPIE"]);
    bald_as(dir.path(), "ld");
    let link = |program: &Path, prefix: Option<&Path>| {
        let mut command = Command::new(gcc);
        command.env("BALD_CACHE", "0");
        if let Some(prefix) = prefix {
            command.arg(format!("-B{}/", prefix.display()));
        }
        run_ok(command.arg("-pie").arg(&user).arg(&defs).arg("-o").arg(program), "s390x link");
    };
    if available("s390x-linux-gnu-ld") {
        let reference = dir.path().join("reference");
        link(&reference, None);
        let names = exported(&reference);
        assert!(names.contains(&"dv".to_string()) && !names.contains(&"tv".to_string()), "GNU ld: {names:?}");
    }
    let program = dir.path().join("bald");
    link(&program, Some(dir.path()));
    let names = exported(&program);
    assert!(names.contains(&"dv".to_string()), "GOT-referenced dv is exported as by GNU ld: {names:?}");
    assert!(
        !names.contains(&"tv".to_string()),
        "s390x-linux-gnu-ld does not export a TLS definition reached only through an IE GOT slot; bald: {names:?}"
    );
}

/// `(start, end)` of every FDE in `file`, from `readelf --debug-dump=frames`.
fn fde_ranges(readelf: &str, file: &Path) -> Vec<(u64, u64)> {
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

/// Address of the first section called `name`, from `readelf -SW`.
fn section_address(readelf: &str, file: &Path, name: &str) -> Option<u64> {
    let out = run_ok(Command::new(readelf).arg("-SW").arg(file), readelf);
    String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
        let line = line.split_once(']')?.1;
        let parts: Vec<&str> = line.split_whitespace().collect();
        (parts.first() == Some(&name)).then(|| u64::from_str_radix(parts.get(2)?, 16).ok()).flatten()
    })
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// GNU ld defaults to `--ld-generated-unwind-info`, and on ELFv2 PowerPC64
/// that gives the lazy-binding glink code (`__glink_PLTresolve`, which
/// clobbers LR with `mflr r0; bcl 20,31,.+4` before `mtlr r0`) and the glink
/// stubs their own `.eh_frame` FDE ("r65 in r0" while LR is saved), so
/// libgcc/perf/gdb CFI unwinding from a PC inside `.glink` finds the caller.
/// bald implements the rule for the x86 PLTs only: its ppc64 `.glink` has
/// no FDE (and `.eh_frame_hdr` no entry), so an unwinder sampling there
/// stops or uses the clobbered LR. Found comparing the `.eh_frame` of every
/// library in a ppc64le C++ project build (one FDE fewer per output).
#[test]
fn ppc64_lazy_glink_resolver_has_an_unwind_fde() {
    let (gcc, readelf) = ("powerpc64le-linux-gnu-gcc", "powerpc64le-linux-gnu-readelf");
    if !tools(&[gcc, readelf]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let obj =
        compile(dir.path(), gcc, "api.c", "int ext(int);\nint api(int x) { return ext(x) + 1; }\n", &["-O2", "-fPIC"]);
    let obj = obj.to_str().unwrap();
    let covered = |file: &Path, address: u64| {
        fde_ranges(readelf, file).iter().any(|&(start, end)| start <= address && address < end)
    };
    if available("powerpc64le-linux-gnu-ld") {
        let reference = dir.path().join("reference.so");
        run_ok(Command::new("powerpc64le-linux-gnu-ld").args(["-shared", obj, "-o"]).arg(&reference), "GNU ld");
        let nm = run_ok(Command::new("powerpc64le-linux-gnu-nm").arg(&reference), "nm");
        let resolver = String::from_utf8_lossy(&nm.stdout)
            .lines()
            .find(|line| line.ends_with(" __glink_PLTresolve"))
            .and_then(|line| u64::from_str_radix(line.split_whitespace().next()?, 16).ok());
        if let Some(resolver) = resolver {
            assert!(covered(&reference, resolver), "GNU ld gives __glink_PLTresolve an FDE");
        }
    }
    let out = bald(dir.path(), "ld", &["-m", "elf64lppc", "-shared", obj, "-o", "bald.so"]);
    assert!(out.status.success(), "bald: {}", String::from_utf8_lossy(&out.stderr));
    let output = dir.path().join("bald.so");
    let glink = section_address(readelf, &output, ".glink").expect("bald writes .glink");
    assert!(
        covered(&output, glink),
        "GNU ld's default --ld-generated-unwind-info describes the ppc64 glink resolver in .eh_frame; \
         bald's .glink at {glink:#x} has no FDE: {:x?}",
        fde_ranges(readelf, &output)
    );
}
