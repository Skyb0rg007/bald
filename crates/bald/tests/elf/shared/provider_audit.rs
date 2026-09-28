use super::*;

#[test]
fn repeated_dso_imports_keep_each_error_origin_and_accept_late_providers() {
    if !elf_x86_64_host() || !glibc_static_available() {
        return;
    }
    let mut t = TestDir::new();
    let importer = t.obj(
        "audit-import.s",
        ".text\n.globl audit_import\naudit_import: jmp audit_target@PLT\n",
        &[],
    );
    let target = t.obj(
        "audit-target.s",
        ".text\n.globl audit_target\naudit_target: mov $42,%eax\n ret\n",
        &[],
    );
    let main = t.obj(
        "audit-main.c",
        "extern int audit_import(void); int main(void) { return audit_import() != 42; }\n",
        &[],
    );
    // An unlisted DT_NEEDED provider defers these references to the later
    // shared-library audit rather than the positional demand check.
    let needed_obj = t.obj(
        "audit-needed.s",
        ".text\n.globl audit_unused\naudit_unused: ret\n",
        &[],
    );
    let needed = t.path("libaudit-needed.so");
    output_ok(
        Command::new(bald_executable())
            .args([
                "--no-fork",
                "-shared",
                "-soname",
                "libaudit-needed.so",
                "-o",
            ])
            .arg(&needed)
            .arg(&needed_obj),
        "bald",
    );
    let mut importers = Vec::new();
    for index in 0..=16 {
        let name = format!("libaudit{index}.so");
        let path = t.path(&name);
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "off")
                .args(["--no-fork", "-shared", "-soname", &name, "-o"])
                .arg(&path)
                .arg(if index == 16 { &target } else { &importer })
                .args(["--no-as-needed", "-rpath", "$ORIGIN"])
                .arg(&needed),
            "bald",
        );
        importers.push(path);
    }
    let provider = importers.pop().unwrap();
    for supplied in [false, true] {
        let exe = t.path(if supplied { "audit-good" } else { "audit-bad" });
        let mut link = with_bald("gcc", &t);
        link.env("BALD_CACHE", "off")
            .args([
                "-Wl,--no-fork",
                "-Wl,--no-as-needed",
                "-Wl,--no-allow-shlib-undefined",
                "-Wl,-rpath,$ORIGIN",
                "-o",
            ])
            .arg(&exe)
            .arg(&main)
            .args(&importers);
        if supplied {
            link.arg(&provider);
        }
        let linked = link.output().unwrap();
        let stderr = String::from_utf8_lossy(&linked.stderr);
        if supplied {
            assert!(linked.status.success(), "{stderr}");
            assert_eq!(run(&exe).status.code(), Some(0));
        } else {
            assert!(!linked.status.success());
            for index in 0..16 {
                assert!(
                    stderr.contains(&format!(
                        "libaudit{index}.so: undefined reference to `audit_target'"
                    )),
                    "{stderr}"
                );
            }
        }
    }
    // With a transitive dependency missing, the import may still be supplied
    // at run time, so there is no fatal warning.
    std::fs::remove_file(&needed).unwrap();
    output_ok(
        with_bald("gcc", &t)
            .env("BALD_CACHE", "off")
            .args([
                "-Wl,--no-fork",
                "-Wl,--no-as-needed",
                "-Wl,--fatal-warnings",
                "-Wl,--no-allow-shlib-undefined",
                "-Wl,-rpath,$ORIGIN",
                "-o",
            ])
            .arg(t.path("audit-incomplete"))
            .arg(&main)
            .args(&importers),
        "gcc",
    );
}
