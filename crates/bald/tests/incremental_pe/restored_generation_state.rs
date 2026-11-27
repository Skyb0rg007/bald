use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, tools};
use std::process::Command;

/// A byte-identical full image does not certify another cache's binding
/// proofs: a restored older `.pe-incr` cannot follow a newer full record.
#[test]
fn restored_old_state_cannot_follow_a_new_full_record() {
    if !tools() {
        return;
    }
    for target in ["i686", "x86_64"] {
        let t = P::new();
        let compile = |name: &str, code: &str| {
            t.cc_flags(
                &format!("{target}-pc-windows-msvc"),
                &format!("{name}.c"),
                code,
                &["-O0", "-ffunction-sections", "-fdata-sections"],
            );
        };
        let link = |replace: bool| {
            let mut command = Command::new(bald_executable());
            command.current_dir(t.dir.path()).env("BALD_CACHE", t.path("cache")).env("BALD_THREADS", "1");
            if !replace {
                command.env("BALD_INTERNAL_TEST_PE_REPLACE", "0");
            }
            let output = command
                .args(["--no-fork", "--stats", "/incremental", "/nodefaultlib", "/entry:entry", "/subsystem:console"])
                .args(["/safeseh:no", "/timestamp:0", "entry.obj", "dead.obj", "/out:out.exe"])
                .output()
                .unwrap();
            assert!(output.status.success(), "{target}: {}", String::from_utf8_lossy(&output.stderr));
            String::from_utf8_lossy(&output.stderr).into_owned()
        };
        let generation = || std::fs::read(t.path("cache")).unwrap()[44..60].to_vec();
        compile("entry", "int entry(void){return 7;}");
        compile("dead", "int dead_one(void){return 1;}");
        link(true);
        let image = std::fs::read(t.path("out.exe")).unwrap();
        let old = std::fs::read(t.path("cache.pe-incr")).unwrap();
        let first = generation();
        assert_ne!(first, [0; 16], "{target}");
        // Force a complete recording without changing any input or output
        // bytes. With no side outputs their proof is empty; invalidate the
        // required warning record instead.
        std::fs::write(t.path("cache.pe-warnings"), "force fresh warning metadata").unwrap();
        let log = link(true);
        assert!(!log.contains("null-link:") && !log.contains("patch-link:"), "{target}: {log}");
        let same_inputs = generation();
        assert_ne!(first, same_inputs, "{target}");
        assert_eq!(image, std::fs::read(t.path("out.exe")).unwrap(), "{target}");
        compile("dead", "int dead_two(void){return 1;}");
        let log = link(false);
        assert!(!log.contains("patch-link:"), "{target}: {log}");
        assert_eq!(image, std::fs::read(t.path("out.exe")).unwrap(), "{target}");
        assert_ne!(same_inputs, generation(), "{target}");
        std::fs::write(t.path("cache.pe-incr"), &old).unwrap();
        compile("entry", "int entry(void){__asm__ __volatile__(\".rept 800\\n nop\\n.endr\");return 9;}");
        let log = link(true);
        assert!(log.contains("generation") && !log.contains("patch-link:"), "{target}: {log}");
        assert!(link(true).contains("null-link:"), "{target}");
    }
}
