use bald_test_support::pe::*;
use std::{
    path::Path,
    process::{Command, Output},
};
fn link(t: &P, object: &Path, extra: &[&str]) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "--stats",
            "/incremental",
            "/entry:entry",
            "/nodefaultlib",
            "/debug:full",
        ])
        .arg(format!("/out:{}", t.path("app.exe").display()))
        .arg(format!("/pdb:{}", t.path("app.pdb").display()))
        .arg(object)
        .args(extra)
        .env_remove("BALD_CACHE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}
fn null(out: &Output) -> bool {
    String::from_utf8_lossy(&out.stderr).contains("null-link")
}
#[test]
fn null_touch_changed_input_and_side_output_recovery() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc("entry.c", "int entry(void){return 42;}");
    assert!(!null(&link(&t, &o, &[])));
    let image = std::fs::read(t.path("app.exe")).unwrap();
    let pdb = std::fs::read(t.path("app.pdb")).unwrap();
    let result = link(&t, &o, &[]);
    assert!(null(&result), "{}", String::from_utf8_lossy(&result.stderr));
    assert!(null(&link(&t, &o, &[])));
    std::fs::OpenOptions::new()
        .write(true)
        .open(&o)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(std::time::SystemTime::now()))
        .unwrap();
    assert!(null(&link(&t, &o, &[])));
    for name in [
        "app.pdb",
        "app.exe",
        "app.exe.bald-cache",
        "app.exe.bald-cache.pe-outputs",
    ] {
        std::fs::remove_file(t.path(name)).unwrap();
        assert!(!null(&link(&t, &o, &[])), "missing {name}");
        assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), image);
        assert_eq!(std::fs::read(t.path("app.pdb")).unwrap(), pdb);
        assert!(null(&link(&t, &o, &[])));
    }
    assert!(!null(&link(&t, &o, &["/subsystem:windows"])));
    assert!(null(&link(&t, &o, &["/subsystem:windows"])));
    t.cc("entry.c", "int entry(void){return 43;}");
    assert!(!null(&link(&t, &o, &[])));
    assert_ne!(std::fs::read(t.path("app.exe")).unwrap(), image);
}
#[test]
fn missing_library_candidate_appearing_invalidates_null() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o=t.cc("entry.c", "#pragma comment(linker, \"/defaultlib:helper\")\nint value(void); int entry(void){return value();}");
    let a = t.path("early");
    let b = t.path("late");
    std::fs::create_dir(&a).unwrap();
    std::fs::create_dir(&b).unwrap();
    let helper = t.cc("helper.c", "int value(void){return 42;}");
    let make_lib = |path: &Path| {
        let result = Command::new("llvm-ar")
            .args(["rcs"])
            .arg(path)
            .arg(&helper)
            .output()
            .unwrap();
        assert!(result.status.success());
    };
    make_lib(&b.join("helper.lib"));
    let dirs = [
        format!("/libpath:{}", a.display()),
        format!("/libpath:{}", b.display()),
    ];
    // /NODEFAULTLIB from the helper command is overridden for this test by
    // naming the searched archive explicitly instead of a directive.
    let args = [dirs[0].as_str(), dirs[1].as_str(), "-lhelper"];
    assert!(!null(&link(&t, &o, &args)));
    assert!(null(&link(&t, &o, &args)));
    make_lib(&a.join("helper.lib"));
    assert!(!null(&link(&t, &o, &args)));
    assert!(null(&link(&t, &o, &args)));
}

#[test]
fn code_edit_patches_image_and_pdb_identically_to_full_link() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc("entry.c", "int entry(void){return 42;}");
    link(&t, &o, &[]);
    t.cc("entry.c", "int entry(void){return 43;}");
    let out = link(&t, &o, &[]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("patch-link"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let image = std::fs::read(t.path("app.exe")).unwrap();
    let pdb = std::fs::read(t.path("app.pdb")).unwrap();
    assert!(null(&link(&t, &o, &[])));
    std::fs::remove_file(t.path("app.exe.bald-cache")).unwrap();
    link(&t, &o, &[]);
    assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), image);
    assert_eq!(std::fs::read(t.path("app.pdb")).unwrap(), pdb);
    if cfg!(windows) {
        assert_eq!(
            Command::new(t.path("app.exe")).status().unwrap().code(),
            Some(43)
        );
    }
}

#[test]
fn function_size_drift_without_debug_metadata_patches_within_slot() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc("entry.c", "int entry(int x){return x*3+7;}");
    link(&t, &o, &["/debug:none"]);
    t.cc("entry.c", "int entry(int x){return (x*3+7) ^ 19;}");
    let out = link(&t, &o, &["/debug:none"]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("patch-link"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = std::fs::read(t.path("app.exe")).unwrap();
    std::fs::remove_file(t.path("app.exe.bald-cache")).unwrap();
    link(&t, &o, &["/debug:none"]);
    assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), bytes);
}

#[test]
fn corrupted_patch_and_replaced_pdb_force_safe_full_link() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc("entry.c", "int entry(void){return 42;}");
    link(&t, &o, &[]);
    let path = t.path("app.pdb");
    let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
    let bytes = std::fs::read(&path).unwrap();
    std::fs::rename(&path, t.path("previous.pdb")).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(mtime))
        .unwrap();
    assert!(!null(&link(&t, &o, &[])));
    for broken in [vec![], b"BPEPAT01".to_vec(), vec![0xff; 300]] {
        std::fs::write(t.path("app.exe.bald-cache.pe-patch"), broken).unwrap();
        t.cc("entry.c", "int entry(void){return 43;}");
        let out = link(&t, &o, &[]);
        assert!(!String::from_utf8_lossy(&out.stderr).contains("patch-link"));
        std::fs::remove_file(t.path("app.exe.bald-cache")).unwrap();
        t.cc("entry.c", "int entry(void){return 42;}");
        link(&t, &o, &[]);
    }
}

#[test]
fn null_and_patch_keep_dependency_reports() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc("entry.c", "int entry(void){return 42;}");
    let option = format!("--dependency-file={}", t.path("app.d").display());
    link(&t, &o, &[&option]);
    let before = std::fs::read(t.path("app.d")).unwrap();
    assert!(null(&link(&t, &o, &[&option])));
    assert_eq!(std::fs::read(t.path("app.d")).unwrap(), before);
    t.cc("entry.c", "int entry(void){return 43;}");
    link(&t, &o, &[&option]);
    assert_eq!(std::fs::read(t.path("app.d")).unwrap(), before);
}

#[test]
fn arm64_fixed_size_edit_matches_fresh_pdb_and_image() {
    if !tools() {
        return;
    }
    let t = P::new();
    let o = t.cc_target(
        "aarch64-pc-windows-msvc",
        "entry.c",
        "int entry(void){return 42;}",
    );
    link(&t, &o, &["/machine:arm64"]);
    t.cc_target(
        "aarch64-pc-windows-msvc",
        "entry.c",
        "int entry(void){return 43;}",
    );
    let out = link(&t, &o, &["/machine:arm64"]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("patch-link"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let image = std::fs::read(t.path("app.exe")).unwrap();
    let pdb = std::fs::read(t.path("app.pdb")).unwrap();
    std::fs::remove_file(t.path("app.exe.bald-cache")).unwrap();
    link(&t, &o, &["/machine:arm64"]);
    assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), image);
    assert_eq!(std::fs::read(t.path("app.pdb")).unwrap(), pdb);
}

#[test]
fn relocating_code_preserves_applied_addresses_and_rejects_target_changes() {
    if !tools() {
        return;
    }
    let t = P::new();
    let source = |value: i32, target: &str| {
        format!(
            ".text\n.globl entry\nentry:\n leaq {target}(%rip), %rcx\n .fill 32,1,0x90\n movl ${value},%eax\n retq\n.data\nfirst: .quad 10\nsecond: .quad 20\n"
        )
    };
    let o = t.cc("entry.s", &source(42, "first"));
    link(&t, &o, &[]);
    t.cc("entry.s", &source(43, "first"));
    let out = link(&t, &o, &[]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("patch-link"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let image = std::fs::read(t.path("app.exe")).unwrap();
    std::fs::remove_file(t.path("app.exe.bald-cache")).unwrap();
    link(&t, &o, &[]);
    assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), image);
    t.cc("entry.s", &source(44, "second"));
    let out = link(&t, &o, &[]);
    assert!(!String::from_utf8_lossy(&out.stderr).contains("patch-link"));
    if cfg!(windows) {
        assert_eq!(
            Command::new(t.path("app.exe")).status().unwrap().code(),
            Some(44)
        );
    }
}

#[test]
fn data_that_controls_load_config_header_requires_full_relink() {
    if !tools() {
        return;
    }
    let t = P::new();
    let source = |size| {
        format!(
            "struct Config {{ unsigned size; unsigned bytes[7]; }}; struct Config _load_config_used = {{ {size}, {{0}} }}; int entry(void){{return 0;}}"
        )
    };
    let o = t.cc("entry.c", &source(16));
    link(&t, &o, &[]);
    t.cc("entry.c", &source(24));
    let out = link(&t, &o, &[]);
    assert!(!String::from_utf8_lossy(&out.stderr).contains("patch-link"));
    let image = std::fs::read(t.path("app.exe")).unwrap();
    std::fs::remove_file(t.path("app.exe.bald-cache")).unwrap();
    link(&t, &o, &[]);
    assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), image);
}
