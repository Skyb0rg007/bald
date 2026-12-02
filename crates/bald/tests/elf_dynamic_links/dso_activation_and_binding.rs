#![cfg(target_os = "linux")]
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_elf::elf_script::system_ld;
use bald_test_support_lld::reference_lld_dir;
use std::path::{Path, PathBuf};
use std::process::Command;
struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}
impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        Self { dir: tmp.path().to_path_buf(), _tmp: tmp }
    }
    fn gcc(&self, args: &[&str]) {
        let r = Command::new("gcc").env("BALD_CACHE", "0").args(args).current_dir(&self.dir).output().unwrap();
        assert!(r.status.success(), "{args:?}: {}", String::from_utf8_lossy(&r.stderr));
    }
    fn cc(&self, name: &str, source: &str) {
        std::fs::write(self.dir.join(format!("{name}.c")), source).unwrap();
        self.gcc(&["-O1", "-fPIC", "-c", &format!("{name}.c")]);
    }
    fn shared(&self, name: &str, source: &str, deps: &[&str]) {
        self.cc(name, source);
        let soname = format!("-Wl,-soname,lib{name}.so");
        let output = format!("lib{name}.so");
        let object = format!("{name}.o");
        let mut args = vec![
            "-shared",
            "-fuse-ld=bfd",
            &soname,
            "-o",
            &output,
            &object,
            "-L.",
            "-Wl,--no-as-needed",
            "-Wl,-rpath,$ORIGIN",
        ];
        args.extend_from_slice(deps);
        self.gcc(&args);
    }
    fn archive(&self, name: &str, members: &[&str]) {
        assert!(
            Command::new("ar").args(["rcs", name]).args(members).current_dir(&self.dir).status().unwrap().success()
        );
    }
    fn link(&self, linker: &Path, lld: bool, label: &str, args: &[&str]) -> (String, String, String) {
        let bin = self.dir.join(format!("bin-{label}"));
        std::fs::create_dir(&bin).unwrap();
        bald_test_support_lld::stage_elf_linker(linker, bin.join(if lld { "ld.lld" } else { "ld" })).unwrap();
        let output = self.dir.join(label);
        let mut cmd = Command::new("gcc");
        cmd.env("BALD_CACHE", "0").arg(format!("-B{}/", bin.display()));
        if lld {
            cmd.arg("-fuse-ld=lld");
        }
        let r = cmd
            .args(["-L.", "-Wl,-rpath,$ORIGIN"])
            .args(args)
            .arg("-o")
            .arg(&output)
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(r.status.success(), "{label}: {}", String::from_utf8_lossy(&r.stderr));
        let r = Command::new(&output).current_dir(&self.dir).output().unwrap();
        assert!(r.status.success(), "{label}: {}", String::from_utf8_lossy(&r.stderr));
        let dynsym = Command::new("readelf").args(["-W", "--dyn-syms"]).arg(&output).output().unwrap();
        let dynamic = Command::new("readelf").args(["-W", "-d"]).arg(output).output().unwrap();
        assert!(dynsym.status.success() && dynamic.status.success());
        (
            String::from_utf8(r.stdout).unwrap(),
            String::from_utf8(dynsym.stdout).unwrap(),
            String::from_utf8(dynamic.stdout).unwrap(),
        )
    }
}
fn has_symbol(table: &str, name: &str) -> bool {
    table.lines().any(|line| line.split_whitespace().nth(7) == Some(name))
}
#[test]
fn gnu_dependency_exports_follow_the_undefined_check_policy() {
    let t = Case::new();
    t.shared("un", "int counter=7; int get_counter(void){return counter;}", &[]);
    t.shared("l2", "int get_counter(void); int l2_fn(void){return get_counter();}", &["-lun"]);
    t.cc("main", "#include <stdio.h>\nint counter=1; int l2_fn(void); int main(void){printf(\"%d\\n\",l2_fn());}");
    for (i, (needed, check, expected)) in [
        ("--as-needed", "--allow-shlib-undefined", "7\n"),
        ("--as-needed", "--no-allow-shlib-undefined", "1\n"),
        ("--no-as-needed", "--allow-shlib-undefined", "1\n"),
    ]
    .into_iter()
    .enumerate()
    {
        let flags = format!("-Wl,{needed},{check}");
        let args = ["main.o", &flags, "-ll2", "-lun"];
        for (arm, linker) in [
            ("reference", PathBuf::from(system_ld().expect("GNU reference required"))),
            ("bald", bald_bfd_executable()),
        ] {
            let (out, syms, _) = t.link(&linker, false, &format!("{arm}-{i}"), &args);
            assert_eq!(out, expected);
            assert_eq!(has_symbol(&syms, "counter"), expected == "1\n");
        }
    }
}
#[test]
fn gnu_copied_weak_and_strong_references_keep_distinct_dependencies() {
    let t = Case::new();
    t.shared("un", "int feature(void){return 5;}", &[]);
    t.shared("l2", "int l2_fn(void){return 2;}", &["-lun"]);
    std::fs::write(t.dir.join("weak.c"), "#include <stdio.h>\nint feature(void)__attribute__((weak)); int l2_fn(void); int main(void){printf(\"%d %d\\n\",l2_fn(),feature?feature():-1);}").unwrap();
    std::fs::write(t.dir.join("strong.c"), "#include <stdio.h>\nint feature(void); int l2_fn(void); int main(void){printf(\"%d %d\\n\",l2_fn(),feature());}").unwrap();
    for (i, (source, copy, expected, direct)) in [
        ("weak.c", "--copy-dt-needed-entries", "2 5\n", false),
        ("strong.c", "--copy-dt-needed-entries", "2 5\n", true),
        ("weak.c", "--no-copy-dt-needed-entries", "2 -1\n", false),
    ]
    .into_iter()
    .enumerate()
    {
        let flags = format!("-Wl,{copy},--allow-shlib-undefined");
        let args = ["-O2", "-fno-pic", "-no-pie", source, &flags, "-ll2"];
        for (arm, linker) in [
            ("reference", PathBuf::from(system_ld().expect("GNU reference required"))),
            ("bald", bald_bfd_executable()),
        ] {
            let (out, _, dynamic) = t.link(&linker, false, &format!("{arm}-{i}"), &args);
            assert_eq!(out, expected);
            assert_eq!(dynamic.contains("Shared library: [libun.so]"), direct);
        }
    }
}
#[test]
fn lld_first_shared_weak_and_strong_reference_order_is_preserved() {
    let t = Case::new();
    t.shared("def", "int hook(void){return 3;}", &[]);
    t.shared("weak", "int hook(void)__attribute__((weak)); int w_fn(void){return hook?hook():-1;}", &[]);
    t.shared("strong", "int hook(void); int s_fn(void){return hook();}", &["-ldef"]);
    t.cc("hook", "#include <stdio.h>\nint hook(void){return 2;} __attribute__((constructor))static void c(void){puts(\"member linked\");}");
    t.archive("libhook.a", &["hook.o"]);
    t.cc(
        "main",
        "#include <stdio.h>\nint w_fn(void);int s_fn(void);int main(void){printf(\"%d %d\\n\",w_fn(),s_fn());}",
    );
    let reference = reference_lld_dir().join("ld.lld");
    for (i, (first, second, expected)) in
        [("-lweak", "-lstrong", "3 3\n"), ("-lstrong", "-lweak", "member linked\n2 2\n")].into_iter().enumerate()
    {
        for archive_first in [false, true] {
            let args = if archive_first {
                vec!["main.o", "libhook.a", first, second, "-Wl,--allow-shlib-undefined"]
            } else {
                vec!["main.o", first, second, "libhook.a", "-Wl,--allow-shlib-undefined"]
            };
            for (arm, linker) in [("reference", reference.clone()), ("bald", bald_bfd_executable())] {
                let (out, _, _) = t.link(&linker, true, &format!("{arm}-{i}-{archive_first}"), &args);
                assert_eq!(out, if archive_first { "member linked\n2 2\n" } else { expected });
            }
        }
    }
}
#[test]
fn a_late_needed_group_library_publishes_its_archive_reference() {
    let t = Case::new();
    t.cc("a", "int f3(void);int f2(void){return f3();}");
    t.cc("b", "#include <stdio.h>\nint f1(void){return 9;}__attribute__((constructor))static void c(void){puts(\"b linked\");}");
    t.archive("liba.a", &["a.o"]);
    t.archive("libb.a", &["b.o"]);
    t.shared("d", "int f1(void);int f3(void){return f1();}", &[]);
    t.cc("main", "#include <stdio.h>\nint f2(void);int main(void){printf(\"%d\\n\",f2());}");
    std::fs::write(t.dir.join("group.ld"), "GROUP(liba.a libb.a libd.so main.o)\n").unwrap();
    for (i, args) in [
        vec!["-Wl,--as-needed,--start-group", "liba.a", "libb.a", "-ld", "main.o", "-Wl,--end-group"],
        vec!["-Wl,--as-needed", "group.ld"],
    ]
    .into_iter()
    .enumerate()
    {
        for (arm, linker) in [
            ("reference", PathBuf::from(system_ld().expect("GNU reference required"))),
            ("bald", bald_bfd_executable()),
        ] {
            let (out, _, _) = t.link(&linker, false, &format!("{arm}-{i}"), &args);
            assert_eq!(out, "b linked\n9\n");
        }
    }
}

#[test]
fn gnu_earlier_archive_definition_prevents_later_dso_activation() {
    let t = Case::new();
    t.cc("provider", "#include <stdio.h>\nint f1(void){return 1;}int f3(void){return 1;}__attribute__((constructor))static void c(void){puts(\"member linked\");}");
    t.archive("libearly.a", &["provider.o"]);
    t.cc("early", "int f1(void);int use_f1(void){return f1();}");
    t.cc("late", "int f1(void);int late_f1(void){return f1();}");
    t.cc(
        "main",
        "#include <stdio.h>\nint f3(void);int use_f1(void);int late_f1(void);int main(void){printf(\"%d %d %d\\n\",f3(),use_f1(),late_f1());}",
    );
    t.shared("d", "int f1(void){return 2;}int f3(void){return 2;}", &[]);
    for (arm, linker) in
        [("reference", PathBuf::from(system_ld().expect("GNU reference required"))), ("bald", bald_bfd_executable())]
    {
        let (out, _, dynamic) =
            t.link(&linker, false, arm, &["early.o", "libearly.a", "main.o", "-Wl,--as-needed", "-ld", "late.o"]);
        assert_eq!(out, "member linked\n1 1 1\n");
        assert!(!dynamic.contains("Shared library: [libd.so]"));
    }
}
