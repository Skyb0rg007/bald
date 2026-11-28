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
        let old_check = std::fs::read(t.path("cache.pe-incr-check")).unwrap();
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
        // Restored whole, its checksum with it: only the generation tells.
        std::fs::write(t.path("cache.pe-incr"), &old).unwrap();
        std::fs::write(t.path("cache.pe-incr-check"), &old_check).unwrap();
        compile("entry", "int entry(void){__asm__ __volatile__(\".rept 800\\n nop\\n.endr\");return 9;}");
        let log = link(true);
        assert!(log.contains("generation") && !log.contains("patch-link:"), "{target}: {log}");
        assert!(link(true).contains("null-link:"), "{target}");
    }
}

/// A re-placing state damaged on disk is not read: whichever byte the
/// damage is in, the relink is the image a link with no cache makes, not
/// one the damage chose, and the link does not crash.
#[test]
fn a_damaged_replacing_state_is_not_read() {
    if !tools() {
        return;
    }
    let t = P::new();
    let compile = |name: &str, code: &str| {
        t.cc_flags("x86_64-pc-windows-msvc", &format!("{name}.c"), code, &["-O1", "-ffunction-sections"]);
    };
    let link = |cache: &str, out: &str| {
        let output = Command::new(bald_executable())
            .current_dir(t.dir.path())
            .env("BALD_CACHE", t.path(cache))
            .env("RUST_BACKTRACE", "0")
            .args(["--no-fork", "--stats", "/incremental", "/nodefaultlib", "/entry:entry", "/subsystem:console"])
            .args(["/timestamp:0", "entry.obj", "other.obj", &format!("/out:{out}")])
            .output()
            .unwrap();
        (output.status.success(), String::from_utf8_lossy(&output.stderr).into_owned())
    };
    compile("other", "int bar(int x) { return x * 3; }");
    compile("entry", "extern int bar(int); int g2 = 2; int entry(void) { return bar(2) + g2; }");
    std::fs::rename(t.path("entry.obj"), t.path("second.obj")).unwrap();
    compile("entry", "extern int bar(int); int g1 = 1; int entry(void) { return bar(1) + g1; }");
    std::fs::rename(t.path("entry.obj"), t.path("first.obj")).unwrap();
    std::fs::copy(t.path("second.obj"), t.path("entry.obj")).unwrap();
    assert!(link("cold-cache", "cold.exe").0);
    let cold = std::fs::read(t.path("cold.exe")).unwrap();
    // A first link, then (with `damage`) its state damaged, and the relink.
    let relink = |damage: Option<usize>| {
        for entry in std::fs::read_dir(t.dir.path()).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            if (name == "out.exe" || name.starts_with("cache")) && t.path(&name).is_file() {
                std::fs::remove_file(t.path(&name)).unwrap();
            }
        }
        std::fs::copy(t.path("first.obj"), t.path("entry.obj")).unwrap();
        assert!(link("cache", "out.exe").0);
        let mut state = std::fs::read(t.path("cache.pe-incr")).unwrap();
        if let Some(at) = damage {
            *state.get_mut(at)? ^= 0x5a;
        }
        std::fs::write(t.path("cache.pe-incr"), &state).unwrap();
        std::fs::copy(t.path("second.obj"), t.path("entry.obj")).unwrap();
        let (linked, log) = link("cache", "out.exe");
        assert!(linked && !log.contains("panicked"), "byte {damage:?}: {log}");
        assert!(std::fs::read(t.path("out.exe")).unwrap() == cold, "byte {damage:?}: {log}");
        Some(log)
    };
    assert!(relink(None).unwrap().contains("patch-link"), "an undamaged state patches");
    for at in (0..).step_by(7) {
        let Some(log) = relink(Some(at)) else { break };
        // Read as it is, a damaged state would place code where the damage says.
        assert!(!log.contains("patch-link"), "byte {at}: a patch read the damaged state: {log}");
    }
}
