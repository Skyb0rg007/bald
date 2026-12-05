//! A portable fake llvm-config and compiler for build-driver regression tests.

use std::{path::PathBuf, process};

fn main() {
    let executable = std::env::current_exe().unwrap();
    let bin = executable.parent().unwrap();
    let root = bin.parent().unwrap();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if executable.file_stem().unwrap() == "llvm-config" {
        if args.first().is_some_and(|arg| arg == "--quote-paths") {
            args.remove(0);
        }
        let value = match args[0].as_str() {
            "--version" => "23.1.0".to_owned(),
            "--host-target" => std::env::var("BALD_MOCK_HOST").unwrap_or_else(|_| {
                if cfg!(windows) { "x86_64-pc-windows-msvc" } else if cfg!(target_os = "macos") {
                    "aarch64-apple-darwin"
                } else { "x86_64-unknown-linux-gnu" }.into()
            }),
            "--shared-mode" => {
                std::env::var("BALD_MOCK_SHARED").unwrap_or_else(|_| "shared".into())
            }
            "--bindir" => bin.display().to_string(),
            "--libdir" => root.join("lib").display().to_string(),
            "--includedir" => root.join("include").display().to_string(),
            "--libnames" => "LLVM-23.dll".to_owned(),
            "--system-libs" => "".to_owned(),
            "--cxxflags" => format!(
                "-I\"{}\" -L\"{}\" -lLLVM-23",
                root.join("include").display().to_string().replace('\\', "/"),
                root.join("lib").display().to_string().replace('\\', "/")
            ),
            other => panic!("unexpected llvm-config request {other}"),
        };
        println!("{value}");
        return;
    }
    if std::env::var_os("BALD_MOCK_CXX_FAIL").is_some() {
        eprintln!("mock compiler failed");
        process::exit(1);
    }
    // The sources must exist while the compiler runs, wherever they are.
    for source in args.iter().filter(|arg| arg.ends_with(".cpp")) {
        if !std::fs::read_to_string(source).is_ok_and(|text| text.contains("bald")) {
            eprintln!("mock compiler: cannot read {source}");
            process::exit(1);
        }
    }
    // The helper is compiled in several invocations: log them all.
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(std::env::var_os("BALD_MOCK_ARGS").unwrap())
        .unwrap();
    std::io::Write::write_all(&mut log, format!("{}\n", args.join("\n")).as_bytes()).unwrap();
    let index = args.iter().position(|arg| arg == "-o").unwrap();
    let output = PathBuf::from(&args[index + 1]);
    std::fs::copy(std::env::var_os("BALD_MOCK_HELPER").unwrap(), output).unwrap();
}
