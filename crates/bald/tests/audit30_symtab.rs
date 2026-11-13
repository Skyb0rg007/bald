#![cfg(target_os = "linux")]
//! Round-30 audit: `.symtab` insertion order in the ld.lld personality and
//! GNU linker-defined markers in `.dynsym`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld_path};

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
    let out = command.output().expect("spawn tool");
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    link
}

/// The address of `name` in `.symtab`.
fn symbol_address(file: &Path, name: &str) -> String {
    let out = run_ok(Command::new("nm").arg(file), "nm");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let line = text.lines().find(|line| line.split_whitespace().nth(2) == Some(name)).expect("symbol in nm output");
    format!("0x{}", line.split_whitespace().next().expect("address"))
}

/// The `.symtab` order of the non-local symbols in `names`.
fn symtab_order(file: &Path, names: &[&str]) -> Vec<String> {
    let out = run_ok(Command::new("readelf").args(["-sW"]).arg(file), "readelf -s");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let symtab = text.split("Symbol table '.symtab'").nth(1).expect(".symtab present");
    symtab
        .lines()
        .filter(|line| line.split_whitespace().nth(4) != Some("LOCAL"))
        .filter_map(|line| line.split_whitespace().nth(7))
        .filter(|name| names.contains(name))
        .map(str::to_owned)
        .collect()
}

/// Links with LLD 23 and with bald's ld.lld personality through clang, then
/// returns, per linker, the `.symtab` order of `names` and the name
/// llvm-symbolizer gives the address of `names[0]`.
fn link_and_symbolize(dir: &Path, extra: &[&str], names: &[&str]) -> Vec<(Vec<String>, String)> {
    let bald = bald_as(dir, "ld.lld");
    let mut results = Vec::new();
    for (linker, output) in [(reference_lld_path(Flavor::LdLld), "ref"), (bald, "bald")] {
        run_ok(
            Command::new("clang")
                .current_dir(dir)
                .env("BALD_CACHE", "0")
                .arg("-fuse-ld=lld")
                .arg(format!("--ld-path={}", linker.display()))
                .args(extra)
                .args(["-o", output]),
            output,
        );
        let file = dir.join(output);
        let address = symbol_address(&file, names[0]);
        let out = run_ok(
            Command::new("llvm-symbolizer").arg(format!("--obj={}", file.display())).arg(&address),
            "llvm-symbolizer",
        );
        let name = String::from_utf8_lossy(&out.stdout).lines().next().unwrap_or_default().to_owned();
        results.push((symtab_order(&file, names), name));
    }
    results
}

/// Severity: wrong-output. Input: compiler-generated (clang -O1 C, glibc's
/// strong/weak alias pattern in a static archive, as in `clang -static`
/// glibc programs). Several global names alias one function, so
/// llvm-symbolizer, which names an address after the last same-sized alias
/// in `.symtab`, must print one of them. Which one is cosmetic
/// (docs/output-order-policy.md): LLD 23 prints `_IO_pub` here, after its
/// lazy insertion order, and bald may print another alias. The output must
/// be the same whatever the thread count.
#[test]
fn archive_alias_symbolization_names_a_defining_alias_deterministically() {
    if !tools(&["clang", "nm", "readelf", "llvm-symbolizer", "llvm-ar"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    std::fs::write(
        dir.join("m1.c"),
        "int impl(int x) { return x * 3; }\n\
         int pub(int) __attribute__((weak, alias(\"impl\")));\n\
         int _IO_pub(int) __attribute__((weak, alias(\"impl\")));\n",
    )
    .expect("write m1.c");
    std::fs::write(dir.join("m2.c"), "int _IO_pub(int);\nint use(int x) { return _IO_pub(x) + 1; }\n")
        .expect("write m2.c");
    std::fs::write(dir.join("main.c"), "int use(int);\nint main(int c, char **v) { return use(c); }\n")
        .expect("write main.c");
    for name in ["m1", "m2", "main"] {
        run_ok(
            Command::new("clang").current_dir(dir).args([
                "-O1",
                "-c",
                &format!("{name}.c"),
                "-o",
                &format!("{name}.o"),
            ]),
            "clang -c",
        );
    }
    run_ok(Command::new("llvm-ar").current_dir(dir).args(["rcs", "lib.a", "m1.o", "m2.o"]), "llvm-ar");
    let names = ["impl", "pub", "_IO_pub"];
    for extra in [
        vec!["main.o", "lib.a"],
        vec!["main.o", "-Wl,--start-group", "lib.a", "-Wl,--end-group"],
        vec!["main.o", "-Wl,--start-lib", "m1.o", "m2.o", "-Wl,--end-lib"],
        vec!["main.o", "-Wl,--start-lib", "m2.o", "m1.o", "-Wl,--end-lib"],
    ] {
        let results = link_and_symbolize(dir, &extra, &names);
        assert!(names.contains(&results[1].1.as_str()), "{extra:?}: symbolized as {:?}", results[1].1);
    }
    let mut previous: Option<Vec<u8>> = None;
    for threads in ["-Wl,--threads=1", "-Wl,--threads=4", "-Wl,--threads=8"] {
        link_and_symbolize(dir, &["main.o", "lib.a", threads], &names);
        let bytes = std::fs::read(dir.join("bald")).unwrap();
        if let Some(previous) = &previous {
            assert!(&bytes == previous, "{threads} changed the output");
        }
        previous = Some(bytes);
    }
}

/// ThinLTO preserves every alias and its binding, but symbol-table order and
/// the symbolizer's choice among equivalent aliases intentionally follow
/// Bald's deterministic input order (docs/output-order-policy.md).
#[test]
fn lld_thin_lto_alias_symbolization_preserves_identity_and_determinism() {
    if !tools(&["clang", "nm", "readelf", "llvm-symbolizer"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    std::fs::write(dir.join("la.c"), "int alias_z(int);\nint api(int c) { return alias_z(c); }\n").expect("write la.c");
    std::fs::write(
        dir.join("lb.c"),
        "int impl(int x) { return x * 7; }\n\
         int alias_a(int) __attribute__((alias(\"impl\")));\n\
         int alias_z(int) __attribute__((alias(\"impl\")));\n",
    )
    .expect("write lb.c");
    std::fs::write(
        dir.join("caller.c"),
        "int api(int), impl(int), alias_a(int), alias_z(int);\n\
         int main(void) { return api(4) != 28 || impl(5) != 35 || alias_a(6) != 42 || alias_z(7) != 49; }\n",
    )
    .expect("write caller.c");
    run_ok(Command::new("clang").current_dir(dir).args(["-c", "caller.c", "-o", "caller.o"]), "compile caller");
    for name in ["la", "lb"] {
        run_ok(
            Command::new("clang").current_dir(dir).args([
                "-fPIC",
                "-O1",
                "-flto=thin",
                "-c",
                &format!("{name}.c"),
                "-o",
                &format!("{name}.o"),
            ]),
            "clang -c",
        );
    }
    let names = ["impl", "api", "alias_z", "alias_a"];
    let check = |results: &[(Vec<String>, String)]| {
        let mut expected = names.map(str::to_owned);
        expected.sort();
        for ((order, symbolized), image) in results.iter().zip(["ref", "bald"]) {
            let mut actual = order.clone();
            actual.sort();
            assert_eq!(actual, expected, "{image}: all aliases survive");
            assert!(["impl", "alias_a", "alias_z"].contains(&symbolized.as_str()), "{image}: {symbolized}");
            let path = dir.join(image);
            for alias in ["alias_a", "alias_z"] {
                assert_eq!(symbol_address(&path, alias), symbol_address(&path, "impl"), "{image}: {alias}");
            }
            run_ok(
                Command::new("clang").current_dir(dir).args([
                    "caller.o",
                    &format!("./{image}"),
                    "-Wl,-rpath,$ORIGIN",
                    "-o",
                    "caller",
                ]),
                "link alias caller",
            );
            run_ok(&mut Command::new(dir.join("caller")).current_dir(dir), "alias calls and pointer identity");
        }
    };
    let results = link_and_symbolize(dir, &["-shared", "la.o", "lb.o"], &names);
    assert_eq!(results[0].0, ["api", "alias_z", "impl", "alias_a"], "LLD 23 behaviour changed");
    assert_eq!(results[0].1, "alias_a", "LLD 23 behaviour changed");
    check(&results);
    let reversed = link_and_symbolize(dir, &["-shared", "lb.o", "la.o"], &names);
    check(&reversed);
    for name in ["la", "lb"] {
        let path = dir.join(format!("{name}.o"));
        let bytes = std::fs::read(&path).unwrap();
        let stripped =
            bald_llvm_irsymtab::bitstream::without_symbol_tables(&bytes).unwrap().expect("serialized tables");
        std::fs::write(path, stripped).unwrap();
    }
    let mut previous = None;
    for threads in ["-Wl,--threads=1", "-Wl,--threads=4", "-Wl,--threads=8"] {
        let results = link_and_symbolize(dir, &["-shared", "la.o", "lb.o", threads], &names);
        check(&results);
        let bytes = std::fs::read(dir.join("bald")).unwrap();
        if let Some(previous) = &previous {
            assert_eq!(&bytes, previous);
        }
        previous = Some(bytes);
    }
}

fn dynamic_symbol_names(file: &Path) -> Vec<String> {
    let out = run_ok(Command::new("readelf").args(["--dyn-syms", "-W"]).arg(file), "readelf --dyn-syms");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() >= 8 && fields[0].ends_with(':')).then(|| fields[7].to_string())
        })
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated (C program that finds
/// its own `.eh_frame_hdr` through `__GNU_EH_FRAME_HDR`, as in-process
/// unwinders and profilers do).
/// GNU ld defines `__GNU_EH_FRAME_HDR` as a forced-local symbol, so even on
/// riscv64 and s390x, whose backends export the definitions behind GOT
/// references in an executable, GNU ld 2.44 (riscv64) / 2.42 (s390x) leaves
/// it out of `.dynsym`. 738eb2a91 hides a fixed list of image-internal
/// markers (`__ehdr_start`, `_DYNAMIC`, the array and IRELATIVE bounds)
/// before the GOT export scan, but not `__GNU_EH_FRAME_HDR`: bald writes it
/// LOCAL in `.symtab` and still exports it GLOBAL from the `-pie` executable,
/// publishing an image-internal marker other modules can bind to.
#[test]
fn gnu_got_referenced_eh_frame_hdr_marker_stays_out_of_the_riscv_and_s390x_dynamic_symbol_table() {
    let mut ran = false;
    for triple in ["riscv64-linux-gnu", "s390x-linux-gnu"] {
        let gcc = format!("{triple}-gcc");
        if !available(&gcc) || !available("readelf") {
            if tools(&["clang", "readelf"]) {
                pic_eh_frame_hdr(triple);
                ran = true;
            }
            continue;
        }
        let tmp = tempfile::tempdir().expect("temp dir");
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(&bin).expect("bin dir");
        for name in ["ld".to_string(), format!("{triple}-ld")] {
            std::os::unix::fs::symlink(bald_executable(), bin.join(name)).expect("symlink bald");
        }
        let source = tmp.path().join("main.c");
        std::fs::write(
            &source,
            "#include <stdio.h>\n\
             extern const unsigned char __GNU_EH_FRAME_HDR[];\n\
             int main(void) { printf(\"eh_frame_hdr version %d\\n\", __GNU_EH_FRAME_HDR[0]); return 0; }\n",
        )
        .expect("write main.c");
        let exe = tmp.path().join("main");
        run_ok(
            Command::new(&gcc)
                .env("BALD_CACHE", "0")
                .arg(format!("-B{}/", bin.display()))
                .args(["-O1", "-pie", "-fPIE"])
                .arg(&source)
                .arg("-o")
                .arg(&exe),
            "link",
        );
        let names = dynamic_symbol_names(&exe);
        assert!(
            !names.iter().any(|name| name == "__GNU_EH_FRAME_HDR"),
            "{triple}: GNU ld keeps __GNU_EH_FRAME_HDR out of .dynsym; bald exports {names:?}"
        );
        ran = true;
    }
    if !ran {
        eprintln!("skipping: no riscv64/s390x cross toolchain");
    }
}

fn pic_eh_frame_hdr(triple: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::write(
        dir.join("probe.c"),
        "extern const unsigned char __GNU_EH_FRAME_HDR[]; const void *_start(void){return __GNU_EH_FRAME_HDR;}\n",
    )
    .unwrap();
    run_ok(
        Command::new("clang")
            .args([
                &format!("--target={triple}"),
                "-fPIC",
                "-ffreestanding",
                "-fasynchronous-unwind-tables",
                "-c",
                "probe.c",
                "-o",
                "probe.o",
            ])
            .current_dir(dir),
        "cross clang",
    );
    let variable = if triple.starts_with("riscv64") { "BALD_REFERENCE_RISCV64_LD" } else { "BALD_REFERENCE_S390X_LD" };
    let reference =
        std::env::var_os(variable).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(format!("{triple}-ld")));
    let mut linkers = vec![bald_as(dir, "ld")];
    if available(reference.to_str().unwrap()) {
        linkers.push(reference);
    }
    for linker in linkers {
        for export in [false, true] {
            let output = dir.join("out");
            let mut command = Command::new(&linker);
            command.args(["--eh-frame-hdr", "-pie", "--dynamic-linker=/lib/ld.so"]);
            if export {
                command.arg("--export-dynamic");
            }
            run_ok(command.arg(dir.join("probe.o")).arg("-o").arg(&output).env("BALD_CACHE", "0"), "PIC header marker");
            assert!(
                !dynamic_symbol_names(&output).iter().any(|name| name == "__GNU_EH_FRAME_HDR"),
                "{triple}: {}",
                linker.display()
            );
        }
    }
}
