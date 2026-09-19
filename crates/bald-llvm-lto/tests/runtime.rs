//! Exercise actual LLVM identity and process-global state, not just version text.
use bald_llvm_lto::native::NativeInput;
use bald_llvm_lto::Session;
use bald_llvm_lto_bridge::Compiler;
use bald_llvm_lto_types::{CompileOptions, NativeSymbols};
use std::{path::PathBuf, process::Command};

#[test]
#[ignore = "requires matching LLVM library, adapter and clang"]
fn shared_runtime_sessions_are_stable_and_mismatches_fail() {
    let library =
        PathBuf::from(std::env::var_os("BALD_TEST_LTO_LIBRARY").expect("BALD_TEST_LTO_LIBRARY"));
    if std::env::var_os("BALD_TEST_CONFIGURED_RUNTIME_CHILD").is_some() {
        let options = ["-inline-threshold=7".to_owned()];
        let first = Session::open_with_options(&library, &options).unwrap();
        let second = Session::open_with_options(&library, &options).unwrap();
        assert_eq!(first.version().unwrap(), second.version().unwrap());
        drop((first, second));
        Session::open_with_options(&library, &options).unwrap();
        assert!(Session::open(&library).is_err());
        return;
    }
    assert!(Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "shared_runtime_sessions_are_stable_and_mismatches_fail",
            "--ignored"
        ])
        .env("BALD_TEST_CONFIGURED_RUNTIME_CHILD", "1")
        .status()
        .unwrap()
        .success());
    let adapter =
        PathBuf::from(std::env::var_os("BALD_TEST_LTO_ADAPTER").expect("BALD_TEST_LTO_ADAPTER"));
    let clang = PathBuf::from(std::env::var_os("BALD_TEST_CLANG").expect("BALD_TEST_CLANG"));
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("answer.c");
    let bitcode = temp.path().join("answer.bc");
    std::fs::write(&source, "int answer(void) { return 42; }").unwrap();
    assert!(Command::new(&clang)
        .args(["--target=x86_64-pc-windows-msvc", "-flto=thin", "-c"])
        .arg(source)
        .arg("-o")
        .arg(&bitcode)
        .status()
        .unwrap()
        .success());
    {
        let session = Session::open(&library).unwrap();
        Compiler::open(&adapter, session.runtime()).unwrap();
        let same = Session::open_with_options(&library, &["-O3".into()]).unwrap();
        assert_eq!(session.version().unwrap(), same.version().unwrap());
        let error = Session::open_with_options(&library, &["-inline-threshold=7".into()])
            .err()
            .expect("conflicting options must fail");
        assert!(
            error.to_string().contains("already configured"),
            "{error:#}"
        );
        // A same-version library with its own static identity is not the runtime.
        if cfg!(target_os = "linux") {
            let fake = temp.path().join("fake.c");
            let shared = temp.path().join("fake.so");
            std::fs::write(
                &fake,
                format!(
                    "const char *bald_lto_runtime_identity(void) {{ return \"{}\"; }}",
                    session.version().unwrap()
                ),
            )
            .unwrap();
            assert!(Command::new(&clang)
                .args(["-shared", "-fPIC"])
                .arg(fake)
                .arg("-o")
                .arg(&shared)
                .status()
                .unwrap()
                .success());
            let handle = bald_dynamic_library::library::DynamicLibrary::open(&shared).unwrap();
            let error = session.runtime().check_helper(&handle).unwrap_err();
            assert!(
                error.to_string().contains("different loaded runtimes"),
                "{error:#}"
            );
        }
    }
    let bytes = std::fs::read(bitcode).unwrap();
    // Reopen after all previous Sessions drop, and concurrently request different
    // per-link optimization/scheduling. Global backend configuration stays fixed.
    std::thread::scope(|scope| {
        let mut tasks = Vec::new();
        for level in 0..4 {
            let library = &library;
            let adapter = &adapter;
            let bytes = &bytes;
            tasks.push(scope.spawn(move || {
                let backend = vec![format!("-O{level}")];
                let session = Session::open_with_options(library, &backend).unwrap();
                let input = NativeInput::new(bytes);
                assert!(input
                    .metadata(&session)
                    .unwrap()
                    .symbols
                    .iter()
                    .any(|(name, _)| name == b"answer"));
                let inputs = [&input];
                let mut link = session.native_link(
                    &inputs,
                    CompileOptions {
                        threads: level + 1,
                        cache_dir: None,
                        backend: &backend,
                    },
                );
                let visible = ["answer".to_owned()];
                let objects = link
                    .compile_adapter(
                        adapter,
                        NativeSymbols {
                            visible: &visible,
                            ..Default::default()
                        },
                        false,
                    )
                    .unwrap();
                assert!(!objects.is_empty());
            }));
        }
        for task in tasks {
            task.join().unwrap();
        }
    });
}
