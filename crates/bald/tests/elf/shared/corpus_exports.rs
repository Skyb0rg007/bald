use super::*;

fn supported() -> bool {
    if elf_x86_64_host() && glibc_static_available() {
        true
    } else {
        eprintln!("skipping: requires x86-64 Linux and GCC/glibc");
        false
    }
}

fn check(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn exports(path: &Path, name: &str) -> bool {
    let output = check(
        Command::new(readelf())
            .args(["--dyn-syms", "--wide"])
            .arg(path),
    );
    String::from_utf8_lossy(&output.stdout).lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        fields.len() >= 8 && fields[6] != "UND" && fields[7] == name
    })
}

#[test]
fn export_dynamic_gc_keeps_unreferenced_tls_and_function() {
    if !supported() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile(
        "exports.c",
        r#"
#include <dlfcn.h>
__thread int exported_tls = 42;
int exported_function(void) { return 17; }
__attribute__((visibility("hidden"))) int hidden_function(void) { return 9; }
int main(void) {
    int *tls = dlsym(RTLD_DEFAULT, "exported_tls");
    int (*function)(void) = dlsym(RTLD_DEFAULT, "exported_function");
    return !tls || *tls != 42 || !function || function() != 17;
}
"#,
        &["-ffunction-sections", "-fdata-sections"],
    );
    let driver = bald_as_ld(&t);
    let output = t.path("gc.out");
    check(
        Command::new("gcc")
            .arg(format!("-B{}", driver.display()))
            .args(["-Wl,--export-dynamic,--gc-sections", "-o"])
            .arg(&output)
            .arg(object)
            .arg("-ldl"),
    );
    assert!(exports(&output, "exported_tls"));
    assert!(exports(&output, "exported_function"));
    assert!(!exports(&output, "hidden_function"));
    check(&mut Command::new(output));
}

#[test]
fn archive_before_dso_keeps_its_implementation() {
    if !supported() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.compile(
        "main.c",
        "int top(void); int main(void) { return top(); }",
        &[],
    );
    let top = t.compile(
        "top.c",
        "int collision(void); int top(void) { return collision(); }",
        &[],
    );
    let collision = t.compile("archive.c", "int collision(void) { return 42; }", &[]);
    let shared = t.compile("shared.c", "int collision(void) { return 17; }", &["-fPIC"]);
    let archive = t.path("libarchive.a");
    check(
        Command::new("ar")
            .arg("crs")
            .arg(&archive)
            .args([top, collision]),
    );
    let dso = t.path("libcollision.so");
    check(
        Command::new("gcc")
            .args(["-shared", "-o"])
            .arg(&dso)
            .arg(shared),
    );
    let driver = bald_as_ld(&t);
    for (first, expected) in [(true, 42), (false, 17)] {
        let output = t.path(if first { "archive-first" } else { "dso-first" });
        let mut command = Command::new("gcc");
        command
            .arg(format!("-B{}", driver.display()))
            .args(["-Wl,--export-dynamic,--no-as-needed", "-o"])
            .arg(&output)
            .arg(&main);
        command.args(if first {
            [&archive, &dso]
        } else {
            [&dso, &archive]
        });
        check(&mut command);
        assert_eq!(exports(&output, "collision"), first);
        assert_eq!(
            Command::new(&output).status().unwrap().code(),
            Some(expected)
        );
    }
}

#[test]
fn lto_definition_is_not_preempted_by_unselected_native_archive() {
    if !supported() {
        return;
    }
    let mut t = TestDir::new();
    let ir = t.compile(
        "ir.c",
        r#"
int collision(void) { return 42; }
int main(void) { return collision() - 42; }
"#,
        &["-O2", "-flto"],
    );
    let native = t.compile(
        "native.c",
        "__attribute__((visibility(\"hidden\"))) int collision(void) { return 17; }",
        &[],
    );
    let archive = t.path("libnative.a");
    check(Command::new("ar").arg("crs").arg(&archive).arg(native));
    let driver = bald_as_ld(&t);
    let output = t.path("lto.out");
    check(
        Command::new("gcc")
            .arg(format!("-B{}", driver.display()))
            .args(["-O2", "-flto", "-Wl,--export-dynamic", "-o"])
            .arg(&output)
            .args([ir, archive]),
    );
    assert!(exports(&output, "collision"));
    check(&mut Command::new(output));
}
