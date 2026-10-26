use bald_args::parse_with_diagnostics_and_program;
use bald_args_common::InputKind;
use bald_args_diagnostics::Diagnostics;
use std::{ffi::OsStr, ops::ControlFlow, path::PathBuf};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "bald-startup-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn explicit_startup_search_and_duplicate_declarations() {
    let f = Fixture::new();
    let lib = f.0.join("lib");
    std::fs::create_dir(&lib).unwrap();
    let obj = lib.join("start.o");
    std::fs::write(&obj, b"object").unwrap();
    let script = f.0.join("one.ld");
    std::fs::write(&script, "STARTUP(start.o)").unwrap();
    let second = f.0.join("two.ld");
    std::fs::write(&second, "STARTUP(absent.o)").unwrap();
    let argv = [
        "-L".to_owned(),
        lib.to_str().unwrap().to_owned(),
        "-T".into(),
        script.to_str().unwrap().to_owned(),
        "a.o".into(),
    ];
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        argv.iter().map(String::as_str),
        Some(OsStr::new("ld")),
    )
    .unwrap() else {
        panic!()
    };
    assert!(
        matches!(&args.common.inputs[0].kind, InputKind::NativeFile(path) if path == &obj)
    );
    assert!(args.elf.script.startup_declared);
    let extra = [
        "-T",
        script.to_str().unwrap(),
        "-T",
        second.to_str().unwrap(),
        "a.o",
    ];
    let error = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        extra.into_iter(),
        Some(OsStr::new("ld")),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(error.contains("multiple STARTUP files"), "{error}");
    assert!(
        parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["-T", script.to_str().unwrap(), "a.o"].into_iter(),
            Some(OsStr::new("ld.lld"))
        )
        .is_err()
    );
}

#[cfg(unix)]
#[test]
fn quoted_native_startup_path_survives_search() {
    use std::os::unix::ffi::OsStrExt;
    let f = Fixture::new();
    let name = OsStr::from_bytes(b"start-\xff.o");
    let path = f.0.join(name);
    std::fs::write(&path, b"object").unwrap();
    let script = f.0.join("raw.ld");
    std::fs::write(&script, b"STARTUP(\"start-\xff.o\")").unwrap();
    let argv = [
        "-L",
        f.0.to_str().unwrap(),
        "-T",
        script.to_str().unwrap(),
        "a.o",
    ];
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        argv.into_iter(),
        Some(OsStr::new("ld")),
    )
    .unwrap() else {
        panic!()
    };
    assert!(
        matches!(&args.common.inputs[0].kind, InputKind::NativeFile(got) if got == &path)
    );
}
