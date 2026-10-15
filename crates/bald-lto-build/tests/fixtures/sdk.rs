//! A portable fake llvm-config and compiler for build-driver regression tests.

use std::{path::PathBuf, process};

fn main() {
    let executable = std::env::current_exe().unwrap();
    let bin = executable.parent().unwrap();
    let root = bin.parent().unwrap();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if executable.file_stem().unwrap() == "llvm-config" {
        let value = match args[0].as_str() {
            "--version" => "23.1.0".to_owned(),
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
                root.join("include").display(),
                root.join("lib").display()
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
    std::fs::write(std::env::var_os("BALD_MOCK_ARGS").unwrap(), args.join("\n")).unwrap();
    let index = args.iter().position(|arg| arg == "-o").unwrap();
    let output = PathBuf::from(&args[index + 1]);
    std::fs::copy(std::env::var_os("BALD_MOCK_HELPER").unwrap(), output).unwrap();
}
