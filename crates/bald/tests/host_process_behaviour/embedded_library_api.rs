use bald_elf_lib::LinkOptions;
use bald_lib::{
    ElfOptions, LinkInput, LinkOptions as RequestOptions, LinkRequest, LinkTarget, MachoArchitecture, MachoOptions,
    MachoOutput, MachoPlatform, MachoPlatformVersion, PeEntry, PeOptions, PeOutput, PeSubsystem, WasmEntry,
    WasmOptions,
};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Command;

type Link = fn(Vec<String>, &LinkOptions) -> bald_error_core::Result<()>;

fn compiler() -> PathBuf {
    let homebrew = Path::new("/opt/homebrew/opt/llvm/bin/clang");
    if homebrew.is_file() { homebrew.to_owned() } else { PathBuf::from("clang") }
}

fn object(root: &Path, format: &str) -> Option<PathBuf> {
    let target = match format {
        "elf" => "x86_64-unknown-linux-gnu",
        "riscv" => "riscv64-unknown-linux-gnu",
        "macho" => "arm64-apple-macos13",
        "pe" => "x86_64-pc-windows-msvc",
        _ => "wasm32-unknown-unknown",
    };
    let source = root.join("entry.c");
    std::fs::write(&source, "int entry(void) { return 0; }\n").unwrap();
    let output = root.join(format!("{format}.o"));
    let compiled = Command::new(compiler())
        .args(["-target", target, "-c", "-ffreestanding", "-fno-stack-protector"])
        .arg(&source)
        .arg("-o")
        .arg(&output)
        .output();
    match compiled {
        Ok(result) if result.status.success() => Some(output),
        other => {
            eprintln!("skipping {format}: compiler target unavailable: {other:?}");
            None
        }
    }
}

fn arguments(input: &Path, format: &str, output: &Path) -> Vec<String> {
    let flags = match format {
        "elf" | "riscv" => vec!["-e", "entry", "--fork", "--quick-exit"],
        "macho" => vec!["-static", "-arch", "arm64", "-e", "_entry", "-platform_version", "macos", "13.0", "13.0"],
        "pe" => vec!["/entry:entry", "/subsystem:console", "/nodefaultlib"],
        _ => vec!["--no-entry", "--export=entry"],
    };
    let mut args: Vec<String> = flags.into_iter().map(str::to_owned).collect();
    args.extend(["-o".to_owned(), output.display().to_string(), input.display().to_string()]);
    args
}

fn run(link: Link, args: &[String], options: &LinkOptions) -> bald_error_core::Result<()> {
    link(args.to_vec(), options)
}

fn wasm_link(args: Vec<String>, options: &LinkOptions) -> bald_error_core::Result<()> {
    bald_wasm_lib::link(args, options.host())
}

fn pe_image_fields(output: &Path) -> (bool, u32) {
    let image = std::fs::read(output).unwrap();
    let pe = u32::from_le_bytes(image[60..64].try_into().unwrap()) as usize;
    assert_eq!(&image[pe..pe + 4], b"PE\0\0");
    let characteristics = u16::from_le_bytes(image[pe + 22..pe + 24].try_into().unwrap());
    let entry_rva = u32::from_le_bytes(image[pe + 40..pe + 44].try_into().unwrap());
    (characteristics & 0x2000 != 0, entry_rva)
}

#[test]
fn typed_requests_link_all_formats_in_process_and_in_isolation() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let options = RequestOptions::default().with_max_threads(NonZeroUsize::new(2).unwrap());
    let isolated = options.clone().with_isolated_linker(env!("CARGO_BIN_EXE_bald"));

    let mut elf = ElfOptions::default();
    elf.entry = Some("entry".into());
    let mut macho = MachoOptions::new(
        MachoArchitecture::Arm64,
        MachoPlatformVersion { platform: MachoPlatform::Macos, minimum: (13, 0, 0), sdk: (13, 0, 0) },
    );
    macho.kind = MachoOutput::StaticExecutable;
    macho.entry = Some("_entry".into());
    let mut pe = PeOptions::default();
    pe.entry = PeEntry::Symbol("entry".into());
    pe.subsystem = Some(PeSubsystem::Console);
    pe.no_default_libraries = true;
    let mut wasm = WasmOptions::default();
    wasm.entry = WasmEntry::None;
    wasm.exports.push("entry".into());

    for (format, target, magic) in [
        ("elf", LinkTarget::Elf(elf), *b"\x7fELF"),
        ("macho", LinkTarget::Macho(macho), *b"\xcf\xfa\xed\xfe"),
        ("pe", LinkTarget::Pe(pe), *b"MZ\0\0"),
        ("wasm", LinkTarget::Wasm(wasm), *b"\0asm"),
    ] {
        let Some(input) = object(root, format) else { continue };
        let output_path = root.join("typed");
        let request = LinkRequest::new(&output_path, target, [LinkInput::File(input.clone())]);
        for options in [&options, &isolated] {
            bald_lib::link(&request, options).unwrap_or_else(|error| panic!("{format}: {error:#}"));
            let output = std::fs::read(&output_path).unwrap();
            let magic = if format == "pe" { &magic[..2] } else { &magic[..] };
            assert!(output.starts_with(magic), "{format}");
        }
        if format == "macho" || format == "pe" {
            let wrong_output_path = root.join("wrong-target");
            let wrong_target =
                LinkRequest::new(&wrong_output_path, LinkTarget::Elf(ElfOptions::default()), [LinkInput::File(input)]);
            for options in [&options, &isolated] {
                let error = bald_lib::link(&wrong_target, options).unwrap_err();
                assert_eq!(error.kind(), bald_error_core::ErrorKind::InvalidInvocation, "{error:#}");
                assert!(!wrong_output_path.exists());
            }
        }
    }
}

#[test]
fn isolated_worker_ceiling_can_exceed_the_cli_thread_limit() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let Some(input) = object(root, "elf") else { return };
    let maximum = NonZeroUsize::new(bald_env::MAX_THREADS + 1).unwrap();
    let options = RequestOptions::default().with_max_threads(maximum).with_isolated_linker(env!("CARGO_BIN_EXE_bald"));
    let mut elf = ElfOptions::default();
    elf.entry = Some("entry".into());
    let output = root.join("typed");
    let request = LinkRequest::new(&output, LinkTarget::Elf(elf), [LinkInput::File(input.clone())]);
    bald_lib::link(&request, &options).unwrap();
    assert!(std::fs::read(&output).unwrap().starts_with(b"\x7fELF"));

    let options = LinkOptions::default().with_max_threads(maximum).with_isolated_linker(env!("CARGO_BIN_EXE_bald"));
    let output = root.join("raw");
    run(bald_elf_lib::link, &arguments(&input, "elf", &output), &options).unwrap();
    assert!(std::fs::read(output).unwrap().starts_with(b"\x7fELF"));
}

#[test]
fn isolated_elf_library_keeps_its_output_format() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let Some(input) = object(root, "pe") else { return };
    let output = root.join("unexpected.exe");
    let mut args = vec!["-m", "i386pep", "-e", "entry", "--subsystem", "console", "-o"]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    args.extend([output.display().to_string(), input.display().to_string()]);
    let embedded = LinkOptions::default();
    let isolated = embedded.clone().with_isolated_linker(env!("CARGO_BIN_EXE_bald"));
    for options in [embedded, isolated] {
        let error = run(bald_elf_lib::link, &args, &options).unwrap_err();
        assert_eq!(error.kind(), bald_error_core::ErrorKind::InvalidInvocation);
        assert!(error.to_string().contains("links Elf inputs; detected Coff"), "{error:#}");
        assert!(!output.exists());
    }
}

#[test]
fn malformed_wasm_has_the_same_error_kind_in_process_and_in_isolation() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("malformed.o");
    let output = directory.path().join("output.wasm");
    std::fs::write(&input, b"not a WebAssembly object").unwrap();
    let args = ["--no-entry", "-o", output.to_str().unwrap(), input.to_str().unwrap()];
    let embedded = bald_wasm_lib::LinkOptions::default();
    let isolated = embedded.clone().with_isolated_linker(env!("CARGO_BIN_EXE_bald"));
    for options in [embedded, isolated] {
        let error = bald_wasm_lib::link(args, &options).unwrap_err();
        assert_eq!(error.kind(), bald_error_core::ErrorKind::InvalidInput, "{error:#}");
        assert!(!output.exists());
    }
}

#[cfg(unix)]
#[test]
fn argument_based_elf_links_ignore_the_embedding_executables_name() {
    use std::os::unix::process::CommandExt as _;
    const CHILD: &str = "BALD_TEST_EMBEDDED_PROGRAM_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .arg0("embedder-link")
            .args([
                "--exact",
                concat!(module_path!(), "::argument_based_elf_links_ignore_the_embedding_executables_name"),
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let Some(input) = object(root, "elf") else { return };
    let embedded = LinkOptions::default();
    let isolated = embedded.clone().with_isolated_linker(env!("CARGO_BIN_EXE_bald"));
    for (name, options) in [("embedded", embedded), ("isolated", isolated)] {
        let output = root.join(name);
        let args = arguments(&input, "elf", &output);
        run(bald_elf_lib::link, &args, &options).unwrap();
        assert!(std::fs::read(output).unwrap().starts_with(b"\x7fELF"));
    }
}

#[cfg(unix)]
#[test]
fn a_subprocess_that_returns_success_must_report_link_completion() {
    let Some(program) = ["/bin/true", "/usr/bin/true"].into_iter().find(|path| Path::new(path).is_file()) else {
        return;
    };
    let options = LinkOptions::default().with_isolated_linker(program);
    let error = bald_elf_lib::link(["-o", "missing-output", "input.o"], &options).unwrap_err();
    assert_eq!(error.kind(), bald_error_core::ErrorKind::Environment);
    assert!(error.to_string().contains("without a valid result"), "{error:#}");
}

#[test]
fn typed_pe_output_and_entry_choices() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let Some(input) = object(root, "pe") else { return };
    let output = root.join("image");
    let options = RequestOptions::default();
    let isolated = options.clone().with_isolated_linker(env!("CARGO_BIN_EXE_bald"));
    let request = |kind, entry| {
        let mut pe = PeOptions::default();
        pe.kind = kind;
        pe.entry = entry;
        pe.subsystem = Some(PeSubsystem::Console);
        pe.no_default_libraries = true;
        LinkRequest::new(&output, LinkTarget::Pe(pe), [LinkInput::File(input.clone())])
    };

    for options in [&options, &isolated] {
        for (kind, entry, has_entry) in [
            (PeOutput::Executable, PeEntry::Symbol("entry".into()), true),
            (PeOutput::Dll, PeEntry::Symbol("entry".into()), true),
            (PeOutput::Dll, PeEntry::None, false),
        ] {
            bald_lib::link(&request(kind, entry), options).unwrap();
            let (dll, entry_rva) = pe_image_fields(&output);
            assert_eq!(dll, kind == PeOutput::Dll);
            assert_eq!(entry_rva != 0, has_entry);
        }
        let error = bald_lib::link(&request(PeOutput::Executable, PeEntry::None), options).unwrap_err();
        assert_eq!(error.kind(), bald_error_core::ErrorKind::InvalidInvocation);
        let error = bald_lib::link(&request(PeOutput::Dll, PeEntry::Default), options).unwrap_err();
        assert_eq!(error.kind(), bald_error_core::ErrorKind::SymbolResolution);
        assert!(format!("{error:#}").contains("_DllMainCRTStartup"), "{error:#}");
    }
}

#[test]
fn typed_pe_uses_library_search_without_cli_environment_options() {
    const CHILD: &str = "BALD_TEST_TYPED_PE_ENV_CHILD";
    let linker = env!("CARGO_BIN_EXE_bald");
    let library = "typed-pe-entry";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let Some(input) = object(root, "pe") else { return };
        let libraries = root.join("libraries");
        std::fs::create_dir(&libraries).unwrap();
        std::fs::rename(input, libraries.join(format!("{library}.lib"))).unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "embedded_library_api::typed_pe_uses_library_search_without_cli_environment_options"])
            .current_dir(root)
            .env(CHILD, "1")
            .env("LIB", &libraries)
            .env("LINK", "/DLL")
            .env("_LINK_", "/DLL")
            .env("BALD_CACHE", "0")
            .status()
            .unwrap();
        assert!(status.success());
        assert!(root.join("cli.dll").is_file(), "the child test did not run");
        return;
    }

    let mut pe = PeOptions::default();
    pe.entry = PeEntry::Symbol("entry".into());
    pe.subsystem = Some(PeSubsystem::Console);
    pe.no_default_libraries = true;
    let embedded = RequestOptions::default();
    let isolated = embedded.clone().with_isolated_linker(linker);
    for (name, options) in [("embedded.exe", embedded), ("isolated.exe", isolated)] {
        let request = LinkRequest::new(name, LinkTarget::Pe(pe.clone()), [LinkInput::Library(library.into())]);
        bald_lib::link(&request, &options).unwrap();
        let (dll, entry_rva) = pe_image_fields(Path::new(name));
        assert!(!dll && entry_rva != 0, "{name}");
    }
    let embedded = LinkOptions::default().with_program("lld-link");
    let isolated = embedded.clone().with_isolated_linker(linker);
    for (name, options) in [("raw-embedded.exe", embedded), ("raw-isolated.exe", isolated)] {
        let args = [
            "/entry:entry".to_owned(),
            "/subsystem:console".to_owned(),
            "/nodefaultlib".to_owned(),
            format!("/out:{name}"),
            format!("{library}.lib"),
        ];
        bald_pe_lib::link(args, &options).unwrap();
        let (dll, entry_rva) = pe_image_fields(Path::new(name));
        assert!(!dll && entry_rva != 0, "{name}");
    }

    let status = Command::new(linker)
        .args(["-flavor", "link", "/out:cli.dll", "/entry:entry", "/subsystem:console", "/nodefaultlib"])
        .arg(format!("{library}.lib"))
        .status()
        .unwrap();
    assert!(status.success());
    assert!(pe_image_fields(Path::new("cli.dll")).0);
}

#[test]
fn typed_whole_archive_applies_to_one_input() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let Some(input) = object(root, "elf") else { return };
    let whole = root.join("whole.a");
    let Ok(status) = Command::new("ar").arg("cr").arg(&whole).arg(input).status() else { return };
    assert!(status.success());
    let lazy = root.join("liblazy.a");
    std::fs::copy(&whole, &lazy).unwrap();
    let mut elf = ElfOptions::default();
    elf.entry = Some("entry".into());
    let request = |second_input| {
        LinkRequest::new(
            root.join("scoped-archive"),
            LinkTarget::Elf(elf.clone()),
            [LinkInput::WholeArchive(whole.clone()), second_input],
        )
        .with_library_path(root)
    };
    let options = RequestOptions::default();
    bald_lib::link(&request(LinkInput::Library("lazy".into())), &options).unwrap();
    let error = bald_lib::link(&request(LinkInput::WholeArchive(lazy)), &options).unwrap_err();
    assert_eq!(error.kind(), bald_error_core::ErrorKind::SymbolResolution, "{error:#}");
}

#[cfg(unix)]
#[test]
fn typed_request_preserves_native_inputs_and_uses_the_request_target() {
    use std::os::unix::ffi::OsStrExt as _;

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let Some(input) = object(root, "elf") else { return };
    let literal = root.join(std::ffi::OsStr::from_bytes(b"@object-\xff.o"));
    let literal = match std::fs::rename(&input, &literal) {
        Ok(()) => literal,
        // APFS requires UTF-8. Still exercise the literal @ path and target selection.
        Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => {
            let literal = root.join("@object-é.o");
            std::fs::rename(&input, &literal).unwrap();
            literal
        }
        Err(error) => panic!("cannot create literal input: {error}"),
    };
    let mut elf = ElfOptions::default();
    elf.entry = Some("entry".into());
    let output = root.join("typed-native");
    let request = LinkRequest::new(&output, LinkTarget::Elf(elf), [LinkInput::File(literal)]);
    let options = RequestOptions::default();
    for options in [options.clone(), options.with_isolated_linker(env!("CARGO_BIN_EXE_bald"))] {
        bald_lib::link(&request, &options).unwrap();
        assert!(std::fs::read(&output).unwrap().starts_with(b"\x7fELF"));
    }
}

#[test]
fn all_frontends_support_repetition_concurrency_nested_pools_and_failure_recovery() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let options = LinkOptions::default().with_max_threads(NonZeroUsize::new(2).unwrap());
    let host = rayon::ThreadPoolBuilder::new().num_threads(3).build().unwrap();
    for (format, link) in [
        ("elf", bald_elf_lib::link::<Vec<String>, String> as Link),
        ("riscv", bald_elf_lib::link::<Vec<String>, String>),
        ("macho", bald_macho_lib::link::<Vec<String>, String>),
        ("pe", bald_pe_lib::link::<Vec<String>, String>),
        ("wasm", wasm_link),
    ] {
        let Some(input) = object(root, format) else {
            continue;
        };
        let output = root.join(format!("{format}-first"));
        let args = arguments(&input, format, &output);
        run(link, &args, &options).unwrap_or_else(|e| panic!("{format}: {e:#}"));
        assert!(std::fs::metadata(&output).unwrap().len() > 0);
        let mut failed = args.clone();
        *failed.last_mut().unwrap() = root.join("missing.o").display().to_string();
        assert!(run(link, &failed, &options).is_err());
        for _ in 0..2 {
            run(link, &args, &options).unwrap();
        }
        host.install(|| {
            let index = rayon::current_thread_index();
            run(link, &args, &options).unwrap();
            assert_eq!(rayon::current_thread_index(), index);
            assert_eq!(rayon::current_num_threads(), 3);
        });
        std::thread::scope(|threads| {
            for i in 0..3 {
                let args = arguments(&input, format, &root.join(format!("{format}-concurrent-{i}")));
                let options = &options;
                threads.spawn(move || run(link, &args, options).unwrap());
            }
        });
        let mut explicit = arguments(&input, format, &root.join(format!("{format}-explicit")));
        explicit.insert(0, "--threads=32".to_owned());
        run(link, &explicit, &options).unwrap();
        std::fs::remove_file(output).unwrap();
    }
}

#[test]
fn isolated_links_and_plugin_errors_return_control_to_the_host() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let Some(input) = object(root, "elf") else {
        return;
    };
    let mut args = arguments(&input, "elf", &root.join("isolated"));
    let options = LinkOptions::default()
        .with_max_threads(NonZeroUsize::new(2).unwrap())
        .with_isolated_linker(env!("CARGO_BIN_EXE_bald"));
    run(bald_elf_lib::link::<Vec<String>, String>, &args, &options).unwrap();
    // The child's error comes back with its own kind and message.
    let isolated = |extra: &[&str], input: &Path| {
        let mut args = arguments(input, "elf", &root.join("isolated-failure"));
        args.extend(extra.iter().map(|arg| (*arg).to_owned()));
        run(bald_elf_lib::link::<Vec<String>, String>, &args, &options).unwrap_err()
    };
    let error = isolated(&["--no-such-option"], &input);
    assert_eq!(error.kind(), bald_error_core::ErrorKind::InvalidInvocation);
    assert_eq!(error.to_string(), "unknown flag: --no-such-option");
    let error = isolated(&["--fatal-warnings", "-e", "nosuch"], &input);
    assert_eq!(error.kind(), bald_error_core::ErrorKind::FatalWarnings);
    let caller = root.join("caller.c");
    std::fs::write(&caller, "int missing(void);\nint entry(void) { return missing(); }\n").unwrap();
    let undefined = root.join("caller.o");
    let compiled = Command::new(compiler())
        .args(["-target", "x86_64-unknown-linux-gnu", "-c", "-ffreestanding", "-fno-stack-protector"])
        .arg(&caller)
        .arg("-o")
        .arg(&undefined)
        .status()
        .unwrap();
    assert!(compiled.success());
    let error = isolated(&[], &undefined);
    assert_eq!(error.kind(), bald_error_core::ErrorKind::SymbolResolution);
    assert!(error.to_string().contains("undefined symbol: missing"), "{error:#}");
    let bitcode = root.join("entry.bc");
    let compiled = Command::new(compiler())
        .args(["-target", "x86_64-unknown-linux-gnu", "-flto", "-c"])
        .arg(root.join("entry.c"))
        .arg("-o")
        .arg(&bitcode)
        .status()
        .unwrap();
    assert!(compiled.success());
    *args.last_mut().unwrap() = bitcode.display().to_string();
    args.splice(0..0, ["-plugin".to_owned(), root.join("missing-plugin.so").display().to_string()]);
    let gnu = LinkOptions::default().with_program("ld.bfd");
    let error = run(bald_elf_lib::link::<Vec<String>, String>, &args, &gnu).unwrap_err();
    assert_eq!(error.kind(), bald_error_core::ErrorKind::UnsupportedFeature);
    assert!(format!("{error:#}").contains("with_isolated_linker"));
    let error = run(bald_elf_lib::link::<Vec<String>, String>, &args, &options.with_program("ld.bfd")).unwrap_err();
    if cfg!(unix) {
        assert!(format!("{error:#}").contains("missing-plugin.so"), "{error:#}");
        assert!(!format!("{error:#}").contains("isolated linker"), "{error:#}");
    } else {
        // The isolated plugin host exists only on Unix; Windows says so.
        assert!(format!("{error:#}").contains("isolated GNU LTO plugins require Unix"), "{error:#}");
    }
    // A failed plugin load must not poison the next ordinary in-process link.
    args.drain(..2);
    *args.last_mut().unwrap() = input.display().to_string();
    run(bald_elf_lib::link::<Vec<String>, String>, &args, &LinkOptions::default()).unwrap();
}

#[cfg(unix)]
#[test]
fn embedded_umask_child() {
    if std::env::var_os("BALD_EMBEDDED_UMASK_CHILD").is_none() {
        return;
    }
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let Some(input) = object(root, "elf") else {
        return;
    };
    // This test runs alone in a child process, before its host worker starts.
    unsafe {
        libc::umask(0o077);
    }
    let done = Arc::new(AtomicBool::new(false));
    std::thread::scope(|threads| {
        let stop = done.clone();
        threads.spawn(move || {
            for index in 0..20_000 {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let path = root.join(format!("host-{index}"));
                let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o666).open(&path).unwrap();
                assert_eq!(file.metadata().unwrap().permissions().mode() & 0o077, 0);
                std::fs::remove_file(path).unwrap();
            }
        });
        for i in 0..8 {
            let output = root.join(format!("masked-{i}"));
            run(bald_elf_lib::link::<Vec<String>, String>, &arguments(&input, "elf", &output), &LinkOptions::default())
                .unwrap();
            assert_eq!(std::fs::metadata(output).unwrap().permissions().mode() & 0o777, 0o700);
        }
        done.store(true, Ordering::Release);
    });
    assert_eq!(unsafe { libc::umask(0o077) }, 0o077);
}

#[cfg(unix)]
#[test]
fn embedded_output_creation_preserves_the_hosts_umask() {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", concat!(module_path!(), "::embedded_umask_child"), "--nocapture"])
        .env("BALD_EMBEDDED_UMASK_CHILD", "1")
        .status()
        .unwrap();
    assert!(status.success());
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_elf_lto_reports_completion_after_publishing_side_outputs() {
    use bald_test_support_lto::{llvm_config_program, llvm_toolchain};
    if llvm_config_program().is_none() {
        return;
    }
    let (bin, library) = llvm_toolchain();
    let plugin = library.with_file_name("LLVMgold.so");
    if !plugin.is_file() || !bin.join("clang").is_file() {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let source = root.join("entry.c");
    std::fs::write(&source, "int entry(void) { return 7; }\n").unwrap();
    let options = LinkOptions::default().with_isolated_linker(env!("CARGO_BIN_EXE_bald"));
    for (mode, flag, artifact) in [
        ("-flto=thin", "--thinlto-index-only", "side-input.o.thinlto.bc"),
        ("-flto=thin", "--lto-emit-asm", "side-output.lto.side-input.s"),
        ("-flto", "--lto-emit-asm", "side-output.lto.s"),
        ("-flto", "--lto-emit-llvm", "side-output"),
    ] {
        let input = root.join("side-input.o");
        let compiled = Command::new(bin.join("clang"))
            .args(["-target", "x86_64-unknown-linux-gnu", mode, "-c"])
            .arg(&source)
            .arg("-o")
            .arg(&input)
            .output()
            .unwrap();
        assert!(compiled.status.success(), "{compiled:?}");
        let mut args = arguments(&input, "elf", &root.join("side-output"));
        args.extend([flag.to_owned(), format!("--plugin={}", plugin.display())]);
        run(bald_elf_lib::link::<Vec<String>, String>, &args, &options)
            .unwrap_or_else(|error| panic!("{flag}: {error:#}"));
        assert!(root.join(artifact).metadata().unwrap().len() > 0);
    }
}

#[test]
fn llvm_lto_sessions_are_repeatable_and_reject_process_owned_option_parsing() {
    use bald_test_support_lto::{helper::native_helper, llvm_toolchain};
    let Some(helper) = native_helper(Path::new(env!("CARGO_BIN_EXE_bald"))) else {
        return;
    };
    let (bin, library) = llvm_toolchain();
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let source = root.join("entry.c");
    std::fs::write(&source, "int entry(void) { return 7; }\n").unwrap();
    for (format, target, link) in [
        ("macho", "arm64-apple-macos13", bald_macho_lib::link::<Vec<String>, String> as Link),
        ("pe", "x86_64-pc-windows-msvc", bald_pe_lib::link::<Vec<String>, String>),
        ("wasm", "wasm32-unknown-unknown", wasm_link),
    ] {
        for mode in ["-flto", "-flto=thin"] {
            let input = root.join(format!("{format}.bc"));
            let compiled = Command::new(bin.join("clang"))
                .args(["-target", target, mode, "-c"])
                .arg(&source)
                .arg("-o")
                .arg(&input)
                .output()
                .unwrap();
            assert!(compiled.status.success(), "{compiled:?}");
            let mut args = arguments(&input, format, &root.join(format!("{format}-lto")));
            args.splice(
                0..0,
                [
                    if format == "macho" { "-lto_library" } else { "--lto-library" }.to_owned(),
                    library.display().to_string(),
                    "--lto-adapter".to_owned(),
                    helper.display().to_string(),
                ],
            );
            for maximum in [1, 2] {
                let options = LinkOptions::default().with_max_threads(NonZeroUsize::new(maximum).unwrap());
                run(link, &args, &options).unwrap_or_else(|e| panic!("{format} {mode}: {e:#}"));
            }
            std::thread::scope(|scope| {
                for (index, maximum) in [1, 2, 1].into_iter().enumerate() {
                    let mut args = args.clone();
                    let output = args.iter().position(|arg| arg == "-o").unwrap() + 1;
                    args[output] = root.join(format!("{format}-lto-concurrent-{index}")).display().to_string();
                    scope.spawn(move || {
                        let options = LinkOptions::default().with_max_threads(NonZeroUsize::new(maximum).unwrap());
                        run(link, &args, &options).unwrap_or_else(|e| panic!("concurrent {format} {mode}: {e:#}"));
                    });
                }
            });
            let mut invalid = args.clone();
            invalid.splice(0..0, ["-mllvm".to_owned(), "-bald-invalid-backend-option".to_owned()]);
            let error = run(link, &invalid, &LinkOptions::default()).unwrap_err();
            assert_eq!(error.kind(), bald_error_core::ErrorKind::UnsupportedFeature, "{error:#}");
            assert!(format!("{error:#}").contains("with_isolated_linker"));
            run(link, &args, &LinkOptions::default()).unwrap();
        }
    }
}

#[cfg(unix)]
#[test]
fn a_fatal_gnu_plugin_only_terminates_the_isolated_linker() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let Some(input) = object(root, "elf") else {
        return;
    };
    let bitcode = root.join("entry.bc");
    assert!(
        Command::new(compiler())
            .args(["-target", "x86_64-unknown-linux-gnu", "-flto", "-c"])
            .arg(root.join("entry.c"))
            .arg("-o")
            .arg(&bitcode)
            .status()
            .unwrap()
            .success()
    );
    let source = root.join("fatal.c");
    std::fs::write(
        &source,
        r#"
struct transfer { int tag; union { int value; void *pointer; } value; };
int onload(struct transfer *vector) {
    for (; vector->tag; ++vector) {
        if (vector->tag == 11) {
            int (*message)(int, const char *, ...) = vector->value.pointer;
            message(3, "embedded-test fatal plugin");
        }
    }
    return 0;
}
"#,
    )
    .unwrap();
    let plugin = root.join(if cfg!(target_os = "macos") { "fatal.dylib" } else { "fatal.so" });
    let mut compile = Command::new(compiler());
    compile.args(if cfg!(target_os = "macos") { vec!["-dynamiclib"] } else { vec!["-shared", "-fPIC"] });
    assert!(compile.arg(source).arg("-o").arg(&plugin).status().unwrap().success());
    let mut args = arguments(&bitcode, "elf", &root.join("plugin-output"));
    args.splice(0..0, ["-m".into(), "elf_x86_64".into()]);
    args.splice(0..0, ["-plugin".to_owned(), plugin.display().to_string()]);
    let in_process = LinkOptions::default().with_program("ld.bfd");
    let error = run(bald_elf_lib::link::<Vec<String>, String>, &args, &in_process).unwrap_err();
    assert_eq!(error.kind(), bald_error_core::ErrorKind::UnsupportedFeature);
    let isolated = in_process.with_isolated_linker(bald_test_support_base::bald_bfd_executable());
    let error = run(bald_elf_lib::link::<Vec<String>, String>, &args, &isolated).unwrap_err();
    // The plugin's message is on stderr, as for any link; the error says why it stopped.
    assert!(error.to_string().starts_with("the LTO plugin host exited"), "{error:#}");
    run(
        bald_elf_lib::link::<Vec<String>, String>,
        &arguments(&input, "elf", &root.join("after-fatal")),
        &LinkOptions::default(),
    )
    .unwrap();
}
