#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_dynamic::elf_dynamic::gcc_lto_plugin_path;
use std::path::PathBuf;
use std::process::Command;

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

/// Why native GCC cannot run an LTO link here, if it cannot.
fn gcc_lto_missing() -> Option<String> {
    let probe = |arg: &str| {
        Command::new("gcc").arg(arg).output().ok().map(|out| PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()))
    };
    if !Command::new("gcc").arg("--version").output().is_ok_and(|out| out.status.success()) {
        return Some("gcc not found".into());
    }
    if !probe("-print-prog-name=lto1").is_some_and(|path| path.is_file()) {
        return Some("gcc has no lto1".into());
    }
    if gcc_lto_plugin_path().is_none() {
        return Some("gcc has no liblto_plugin.so".into());
    }
    if !Command::new("ar").arg("--version").output().is_ok_and(|out| out.status.success()) {
        return Some("ar not found".into());
    }
    None
}

impl Case {
    fn new() -> Option<Self> {
        if let Some(why) = gcc_lto_missing() {
            eprintln!("skipping: {why}");
            return None;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        // BALD_A34_GCCLTORES_LD names another linker (e.g. GNU ld 2.44) to
        // check the expected outputs against the reference.
        let linker = std::env::var_os("BALD_A34_GCCLTORES_LD").map_or_else(bald_bfd_executable, PathBuf::from);
        bald_test_support_lld::stage_elf_linker(linker, dir.join("ld")).unwrap();
        Some(Self { _tmp: tmp, dir })
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn gcc(&self, args: &[&str]) {
        let out = Command::new("gcc")
            .arg(format!("-B{}/", self.dir.display()))
            .args(args)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(out.status.success(), "gcc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn ar(&self, archive: &str, members: &[&str]) {
        let out = Command::new("ar").arg("rcs").arg(archive).args(members).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "ar: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Link with `gcc -O2 -flto <args> -o <out>` and run the program.
    fn link_and_run(&self, out: &str, args: &[&str]) -> String {
        let rpath = format!("-Wl,-rpath,{}", self.dir.display());
        let mut all = vec!["-O2", "-flto"];
        all.extend_from_slice(args);
        all.extend_from_slice(&[rpath.as_str(), "-o", out]);
        self.gcc(&all);
        let run = Command::new(self.dir.join(out)).current_dir(&self.dir).output().unwrap();
        assert!(run.status.success(), "{out}: {}", String::from_utf8_lossy(&run.stderr));
        String::from_utf8_lossy(&run.stdout).into_owned()
    }
}

/// GNU ld looks inside an IR archive member to see whether it
/// defines a name that is currently COMMON (`n1.o`'s `s0`); the member
/// (`ai.o`, which has only a COMMON `s0` itself, so it is not extracted) is
/// then claimed by the plugin only as a probe. Its other definitions do not
/// take part in symbol resolution: GNU ld 2.44 (and 2.42) answers
/// `PREVAILING_DEF_IRONLY s1` for `m.o`'s weak `s1` and `PREEMPTED_IR s1`
/// for the probed member's strong one, and the program prints `1010`
/// (without LTO the member is not loaded at all and the result is the same).
#[test]
fn gnu_gcc_lto_probed_archive_member_does_not_override_a_loaded_ir_weak_definition() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\n__attribute__((weak)) long s1[1] = { 1010 };\nvoid pull_an(void);\n\
         int main(void) { pull_an(); printf(\"%ld\\n\", s1[0]); return 0; }\n",
    );
    case.write("n1.c", "__attribute__((common)) long s0[2];\n");
    case.write("ai.c", "__attribute__((common)) long s0[4];\nlong s1[1] = { 77 };\n");
    case.write("an.c", "void pull_an(void) {}\n");
    case.write("an_weak.c", "__attribute__((weak)) long s1[2] = { 6010 };\nvoid pull_an(void) {}\n");
    case.gcc(&["-O2", "-flto", "-c", "m.c", "ai.c"]);
    case.gcc(&["-O2", "-c", "n1.c", "an.c", "an_weak.c"]);
    case.ar("libA.a", &["ai.o", "an.o"]);
    case.ar("libW.a", &["ai.o", "an_weak.o"]);
    let plain = case.link_and_run("plain", &["-no-pie", "m.o", "n1.o", "libA.a"]);
    let weak = case.link_and_run("weak", &["-no-pie", "m.o", "n1.o", "libW.a"]);
    assert_eq!(
        (plain.as_str(), weak.as_str()),
        ("1010\n", "1010\n"),
        "the probed member's s1 must not displace m.o's (GNU ld 2.44: 1010 both)"
    );
}

/// GNU ld adds an `--as-needed` library's definitions only when
/// something already linked needs one of them when the library is read. A
/// COMMON that comes later on the command line does not make the library
/// needed (so it stays a regular COMMON), and a hidden COMMON is never
/// displaced by a library definition. GNU ld 2.44 (and 2.42, with or without
/// LTO for the native cases) leaves `libd.so` out of `DT_NEEDED` in all three
/// links below, so `x` is the program's own zeroed COMMON and the weak
/// `d_fn` stays null: each program prints `0 -1`. For the IR COMMON the
/// resolution file reads `PREVAILING_DEF_IRONLY x`.
#[test]
fn gnu_gcc_lto_as_needed_library_is_not_kept_for_a_later_or_hidden_common() {
    let Some(case) = Case::new() else { return };
    case.write("d.c", "long x[4] = { 7 };\nint d_fn(void) { return 42; }\n");
    case.write(
        "m.c",
        "#include <stdio.h>\nlong getx(void);\nint d_fn(void) __attribute__((weak));\n\
         int main(void) { printf(\"%ld %d\\n\", getx(), d_fn ? d_fn() : -1); return 0; }\n",
    );
    case.write("c.c", "__attribute__((common)) long x[2];\nlong getx(void) { return x[0]; }\n");
    case.write("h.c", "__attribute__((common, visibility(\"hidden\"))) long x[2];\nlong getx(void) { return x[0]; }\n");
    case.write("r.c", "extern long x[];\nlong rx(void) { return x[1]; }\n");
    case.write("u.c", "int unrelated(void) { return 1; }\n");
    case.gcc(&["-O2", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.gcc(&["-O2", "-c", "m.c", "c.c", "h.c", "r.c"]);
    case.gcc(&["-O2", "-flto", "-c", "c.c", "-o", "c_ir.o"]);
    case.gcc(&["-O2", "-flto", "-c", "u.c", "-o", "u_ir.o"]);
    let ir_common = case.link_and_run("ir_common", &["m.o", "-Wl,--as-needed", "libd.so", "c_ir.o"]);
    let later_common = case.link_and_run("later_common", &["m.o", "-Wl,--as-needed", "libd.so", "c.o", "u_ir.o"]);
    let hidden_common =
        case.link_and_run("hidden_common", &["m.o", "h.o", "-Wl,--as-needed", "libd.so", "r.o", "u_ir.o"]);
    assert_eq!(
        (ir_common.as_str(), later_common.as_str(), hidden_common.as_str()),
        ("0 -1\n", "0 -1\n", "0 -1\n"),
        "libd.so must not be needed (GNU ld 2.44: `0 -1` for each link)"
    );
}

/// GNU ld extracts an archive member that has a real definition of a name that
/// is currently COMMON. A shared library's definition does not displace a
/// hidden COMMON, so the hidden IR COMMON `s0` is still COMMON when `libA.a` is
/// read and `an.o` (`long s0[8] = { 6000 };`) is extracted: GNU ld 2.44 (and
/// 2.42) answers `RESOLVED_EXEC s0` and the program prints `6000`, with or
/// without `--as-needed` for the library.
#[test]
fn gnu_gcc_lto_hidden_ir_common_is_upgraded_by_an_archive_definition_despite_a_library() {
    let Some(case) = Case::new() else { return };
    case.write(
        "i1.c",
        "__attribute__((visibility(\"hidden\"), common)) long s0[4];\nlong get(void) { return s0[0]; }\n",
    );
    case.write("m.c", "#include <stdio.h>\nlong get(void);\nint main(void) { printf(\"%ld\\n\", get()); return 0; }\n");
    case.write("d.c", "long s0[1] = { 7000 };\n");
    case.write("an.c", "long s0[8] = { 6000 };\n");
    case.gcc(&["-O2", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.gcc(&["-O2", "-flto", "-c", "i1.c", "m.c"]);
    case.gcc(&["-O2", "-c", "an.c"]);
    case.ar("libA.a", &["an.o"]);
    let as_needed = case.link_and_run("as_needed", &["i1.o", "m.o", "libd.so", "libA.a"]);
    let needed = case.link_and_run("needed", &["i1.o", "m.o", "-Wl,--no-as-needed", "libd.so", "libA.a"]);
    assert_eq!(
        (as_needed.as_str(), needed.as_str()),
        ("6000\n", "6000\n"),
        "an.o must be extracted for the hidden COMMON (GNU ld 2.44: 6000)"
    );
}

/// GNU ld places the LTO output where the first claimed input
/// was and rescans the inputs after it. `libE.a` precedes `i1.o`, whose IR
/// COMMON `s4` makes the rescan extract `ane.o` (a real `s4`); `ane.o`'s
/// reference to `s0` is by then satisfied by `libd.so`, so the IR member
/// `aie.o` (`long s0 = 11;`) is never loaded. Without LTO `ane.o` is not
/// extracted at all. Either way every reader of `s0` sees the library's
/// `33`: GNU ld 2.44 (and 2.42) answers `RESOLVED_DYN s0` for `i2.o` and
/// the program prints `33` twice (and `0` for `s4`, which `lto1` has
/// internalized as `PREVAILING_DEF_IRONLY`).
#[test]
fn gnu_gcc_lto_common_upgrade_member_references_bind_to_a_later_library() {
    let Some(case) = Case::new() else { return };
    case.write("i2.c", "extern long s0[] __attribute__((weak));\nlong get_s0(void) { return s0 ? s0[0] : -1; }\n");
    case.write("aie.c", "long s0[1] = { 11 };\n");
    case.write("ane.c", "extern long s0[];\nlong s4[2] = { 22 };\nlong an_s0(void) { return s0[0]; }\n");
    case.write("i1.c", "__attribute__((common)) long s4[4];\nlong get_s4(void) { return s4[0]; }\n");
    case.write("n1.c", "extern long s0[];\nlong n1_s0(void) { return s0[0]; }\n");
    case.write("d.c", "long s0[1] = { 33 };\n");
    case.write(
        "main.c",
        "#include <stdio.h>\nlong get_s0(void); long n1_s0(void); long get_s4(void);\n\
         int main(void) { printf(\"%ld\\n%ld\\n%ld\\n\", get_s0(), n1_s0(), get_s4()); return 0; }\n",
    );
    case.gcc(&["-O2", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.gcc(&["-O2", "-flto", "-c", "i2.c", "aie.c", "i1.c"]);
    case.gcc(&["-O2", "-c", "ane.c", "n1.c", "main.c"]);
    case.ar("libE.a", &["aie.o", "ane.o"]);
    let out = case.link_and_run("prog", &["i2.o", "main.o", "libE.a", "i1.o", "n1.o", "libd.so"]);
    assert_eq!(out, "33\n33\n0\n", "late COMMON upgrades must preserve GNU's complete resolution output");
}

/// A hidden declaration or definition of a name anywhere in the
/// link makes the merged symbol hidden, so a shared library's definition
/// cannot take it over: GNU ld keeps the IR COMMON `s1` in the program
/// (`PREVAILING_DEF_IRONLY s1`, and `PREEMPTED_IR` for `m.o`'s weak hidden
/// copy) and the program prints `0 0`.
#[test]
fn gnu_gcc_lto_hidden_copy_keeps_an_ir_common_from_a_library_definition() {
    let Some(case) = Case::new() else { return };
    case.write("d.c", "long s1[4] = { 7010 };\n");
    case.write("i1.c", "__attribute__((common)) long s1[4];\nlong i1_s1(void) { return s1[0]; }\n");
    case.write(
        "m.c",
        "#include <stdio.h>\n__attribute__((weak, visibility(\"hidden\"))) long s1[4] = { 1010 };\nlong i1_s1(void);\n\
         int main(void) { printf(\"%ld %ld\\n\", s1[0], i1_s1()); return 0; }\n",
    );
    case.write("h.c", "extern long s1[] __attribute__((visibility(\"hidden\")));\nlong h_s1(void) { return s1[1]; }\n");
    case.write(
        "m2.c",
        "#include <stdio.h>\nlong i1_s1(void); long h_s1(void);\n\
         int main(void) { printf(\"%ld %ld\\n\", i1_s1(), h_s1()); return 0; }\n",
    );
    case.gcc(&["-O2", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.gcc(&["-O2", "-flto", "-c", "i1.c", "m.c"]);
    case.gcc(&["-O2", "-c", "h.c", "m2.c"]);
    let ir_hidden = case.link_and_run("ir_hidden", &["-no-pie", "m.o", "i1.o", "libd.so"]);
    let native_hidden = case.link_and_run("native_hidden", &["-no-pie", "m2.o", "h.o", "i1.o", "libd.so"]);
    assert_eq!((ir_hidden.as_str(), native_hidden.as_str()), ("0 0\n", "0 0\n"));
}

/// `libd.so` defines `s3` only as (BSS) COMMON storage. With `i2.o` (IR, strong
/// reference to `s3`) and then `n1.o` (native, weak reference) before it, GNU
/// ld 2.44 and 2.42 do not count the library as needed when it is read; the
/// strong `s3` reference later extracts the IR archive member `ai.o` (`long
/// s3[4] = { 5 };`), and `libd.so` is left out of `DT_NEEDED`: the program
/// prints `5 -1` (the weak `d_fn` stays null).
#[test]
fn gnu_gcc_lto_ir_strong_then_native_weak_reference_does_not_keep_an_as_needed_library() {
    let Some(case) = Case::new() else { return };
    case.write("d.c", "__attribute__((common)) long s3[4];\nint d_fn(void) { return 42; }\n");
    case.write("i2.c", "extern long s3[];\nlong get(void) { return s3[0]; }\n");
    case.write("n1.c", "extern long s3[] __attribute__((weak));\nlong *wn(void) { return s3; }\n");
    case.write("ai.c", "long s3[4] = { 5 };\n");
    case.write(
        "m.c",
        "#include <stdio.h>\nlong get(void);\nint d_fn(void) __attribute__((weak));\n\
         int main(void) { printf(\"%ld %d\\n\", get(), d_fn ? d_fn() : -1); return 0; }\n",
    );
    case.gcc(&["-O2", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.gcc(&["-O2", "-flto", "-c", "i2.c", "ai.c"]);
    case.gcc(&["-O2", "-c", "n1.c", "m.c"]);
    case.ar("libA.a", &["ai.o"]);
    case.gcc(&["-O2", "-c", "ai.c", "-o", "ai_native.o"]);
    case.ar("libN.a", &["ai_native.o"]);
    let out = case.link_and_run("prog", &["i2.o", "n1.o", "-Wl,--as-needed", "libd.so", "m.o", "libA.a"]);
    assert_eq!(out, "5 -1\n", "libd.so must not be needed (GNU ld 2.44 and 2.42: `5 -1`)");
    let native = case.link_and_run("native_provider", &["i2.o", "n1.o", "-Wl,--as-needed", "libd.so", "m.o", "libN.a"]);
    let weak_first = case.link_and_run("weak_first", &["n1.o", "i2.o", "-Wl,--as-needed", "libd.so", "m.o", "libA.a"]);
    let ir_only = case.link_and_run("ir_only", &["i2.o", "-Wl,--as-needed", "libd.so", "m.o", "libA.a"]);
    assert_eq!(native, "5 42\n", "a native fallback preserves the original IR dependency flag");
    assert_eq!((weak_first.as_str(), ir_only.as_str()), ("0 42\n", "0 42\n"));
}
