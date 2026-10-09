//! Native LTO worker tests. Supply a worker built against llvm-config.
use std::{
    path::Path,
    process::{Command, Output},
};

use bald_test_support_lto::{HELPER_FILE_NAME, helper::native_helper, llvm_toolchain};

fn success(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {output:?}");
    output
}

#[test]
fn mixed_native_resolution_keeps_winners_and_restores_optimization() {
    let Some(worker) = native_helper(Path::new(env!("CARGO_BIN_EXE_bald"))) else {
        return;
    };
    let (bin, library) = llvm_toolchain();
    let sdk = cfg!(target_os = "macos").then(|| {
        String::from_utf8(success(Command::new("xcrun").arg("--show-sdk-path")).stdout)
            .unwrap()
            .trim()
            .to_owned()
    });
    for target in [
        "arm64-apple-macos11",
        "aarch64-pc-windows-msvc",
        "x86_64-pc-windows-msvc",
    ] {
        let t = tempfile::tempdir().unwrap();
        let path = |name: &str| t.path().join(name);
        let worker_name = HELPER_FILE_NAME;
        let executable_name = if cfg!(windows) { "bald.exe" } else { "bald" };
        let bare_bin = path("bare-bin");
        let modern_bin = path("modern-bin");
        for directory in [&bare_bin, &modern_bin] {
            std::fs::create_dir(directory).unwrap();
            std::fs::copy(env!("CARGO_BIN_EXE_bald"), directory.join(executable_name)).unwrap();
        }
        let installed_worker = modern_bin.join(worker_name);
        std::fs::copy(&worker, &installed_worker).unwrap();
        // A co-located SDK (the Windows one) keeps a helper beside libLTO,
        // where discovery would find it. Give the bare linker a mirror of
        // libLTO's libraries without one.
        let library_dir = library.parent().unwrap();
        let is_helper = |name: &std::ffi::OsStr| name.to_string_lossy().contains("bald-lto");
        let (bare_library, bare_path) = if std::fs::read_dir(library_dir)
            .unwrap()
            .flatten()
            .any(|entry| is_helper(&entry.file_name()))
        {
            let mirror = path("bare-lto");
            std::fs::create_dir(&mirror).unwrap();
            for entry in std::fs::read_dir(library_dir).unwrap().flatten() {
                let name = entry.file_name();
                if entry.path().extension() == library.extension() && !is_helper(&name) {
                    let target = mirror.join(&name);
                    if std::fs::hard_link(entry.path(), &target).is_err() {
                        std::fs::copy(entry.path(), &target).unwrap();
                    }
                }
            }
            (mirror.join(library.file_name().unwrap()), mirror)
        } else {
            (library.clone(), bin.clone())
        };
        let compile = |name: &str, source: &str, mode: &str| {
            let src = path(&format!("{name}.c"));
            let obj = path(&format!("{name}.o"));
            std::fs::write(&src, source).unwrap();
            success(
                Command::new(bin.join("clang"))
                    .args(["-target", target, "-O1", mode, "-c"])
                    .arg(src)
                    .arg("-o")
                    .arg(&obj),
            );
            obj
        };
        let main = compile(
            "main",
            "int a(void),b(void),c(void); int main(void){return a()+b()+c();}",
            "-fno-lto",
        );
        let mut ir = Vec::new();
        for (name, mode, value) in [
            ("a", "-flto=thin", 7),
            ("b", "-flto", 11),
            ("c", "-flto", 42),
        ] {
            ir.push(compile(name, &format!("__attribute__((weak)) int choose(void){{return {value};}} int {name}(void){{return choose();}}"), mode));
        }
        let macho = target.contains("apple");
        let command = |inputs: &[&Path], output: &Path, modern: bool| {
            let mut c =
                Command::new(if modern { &modern_bin } else { &bare_bin }.join(executable_name));
            c.env_remove("BALD_LTO_ADAPTER");
            c.env("PATH", if modern { &bin } else { &bare_path });
            c.env("BALD_CACHE", path("link-cache"));
            c.args(["--no-fork", "--stats", "-o"]).arg(output);
            if macho {
                c.arg("-lto_library");
            } else {
                c.args([
                    "/entry:main",
                    "/nodefaultlib",
                    "/subsystem:console",
                    "/incremental",
                    "--lto-library",
                ]);
            }
            c.arg(if modern { &library } else { &bare_library })
                .args(inputs);
            if macho {
                match &sdk {
                    Some(sdk) => c.args(["-syslibroot", sdk, "-lSystem"]),
                    // Without an SDK there is no libSystem to link, and an
                    // executable that links no dylib must say it is static.
                    None => c.arg("-static"),
                };
            }
            if modern {
                c.arg(if macho {
                    "-cache_path_lto"
                } else {
                    "--lto-cache-dir"
                })
                .arg(path("cache"));
            }
            if target == "aarch64-pc-windows-msvc" {
                c.arg("/align:16384");
            }
            c
        };
        let link = |inputs: &[&Path], output: &Path, modern: bool| {
            success(&mut command(inputs, output, modern))
        };
        let execute = |output: &Path, expected| {
            if cfg!(all(target_os = "macos", target_arch = "aarch64")) && macho {
                assert_eq!(
                    Command::new(output).status().unwrap().code(),
                    Some(expected)
                );
            }
            if target == "aarch64-pc-windows-msvc" {
                let loader = bald_test_support_pe::pe::P::new();
                if let Some(code) =
                    bald_test_support_pe::pe::run_arm64_pe_payload_on_macos(&loader, output)
                {
                    assert_eq!(code, expected);
                }
            }
        };
        for (n, order) in [[0, 1, 2], [1, 0, 2], [2, 0, 1]].iter().enumerate() {
            let inputs = [&*main, &*ir[order[0]], &*ir[order[1]], &*ir[order[2]]];
            let out = path(&format!("mixed-{n}"));
            link(&inputs, &out, true);
            execute(&out, [21, 33, 126][n]);
        }
        let unused = compile(
            "unused",
            "int missing(void); int unused(void){return missing();}",
            "-flto=thin",
        );
        for thin in [false, true] {
            let archive = path(if thin { "thin.a" } else { "regular.a" });
            success(
                Command::new(bin.join("llvm-ar"))
                    .arg(if thin { "crsT" } else { "crs" })
                    .arg(&archive)
                    .args([&ir[1], &unused]),
            );
            let out = path(if thin { "thin-out" } else { "archive-out" });
            link(&[&main, &ir[0], &ir[2], &archive], &out, true);
            execute(&out, 21);
        }
        let strong = compile("strong", "int choose(void){return 9;}", "-fno-lto");
        let out = path("native-override");
        link(&[&main, &ir[0], &ir[1], &ir[2], &strong], &out, true);
        execute(&out, 27);
        let strong_ir = compile("strong_ir", "int choose(void){return 10;}", "-flto");
        let out = path("ir-override");
        link(&[&main, &ir[0], &ir[1], &ir[2], &strong_ir], &out, true);
        execute(&out, 30);
        // Unequal tentative definitions must reserve the largest allocation.
        let small = compile(
            "small",
            "__attribute__((common)) char area[1]; int set(void){area[0]=7;return 0;}",
            "-flto",
        );
        let large = compile(
            "large",
            "__attribute__((common)) char area[32]; int set(void); int main(void){set();area[31]=35;return area[0]+area[31];}",
            "-flto=thin",
        );
        let out = path("commons");
        link(&[&small, &large], &out, true);
        execute(&out, 42);
        if !macho {
            let first = compile(
                "comdat1",
                "__declspec(selectany) int shared=7; int get(void){return shared;}",
                "-flto=thin",
            );
            let second = compile(
                "comdat2",
                "__declspec(selectany) int shared=11; int get(void); int main(void){return get()+shared;}",
                "-flto",
            );
            let out = path("comdat");
            link(&[&first, &second], &out, true);
            execute(&out, 14);
            // Non-ANY COMDATs reach the native section selector through the helper.
            let special: Vec<_> = [("comdat1", "-flto=thin"), ("comdat2", "-flto")]
                .into_iter()
                .map(|(name, mode)| {
                    let llvm_ir = path(&format!("{name}.ll"));
                    success(
                        Command::new(bin.join("clang"))
                            .args(["-target", target, "-S", "-emit-llvm"])
                            .arg(path(&format!("{name}.c")))
                            .arg("-o")
                            .arg(&llvm_ir),
                    );
                    let text = std::fs::read_to_string(&llvm_ir).unwrap();
                    assert!(text.contains("comdat any"));
                    std::fs::write(&llvm_ir, text.replace("comdat any", "comdat samesize"))
                        .unwrap();
                    let object = path(&format!("{name}-samesize.o"));
                    success(
                        Command::new(bin.join("clang"))
                            .args(["-target", target, mode, "-c"])
                            .arg(&llvm_ir)
                            .arg("-o")
                            .arg(&object),
                    );
                    object
                })
                .collect();
            let out = path("samesize");
            link(&[&special[0], &special[1]], &out, true);
            execute(&out, 14);
            // Isolated COMDAT codegen must respect optimization settings.
            for level in [0, 2] {
                success(
                    command(&[&special[0], &special[1]], &out, true).arg(format!("--lto-O{level}")),
                );
                execute(&out, 14);
            }
            let first = compile(
                "alias1",
                "static int local(void){return 20;} int first(void) __attribute__((weak,alias(\"local\")));",
                "-flto=thin",
            );
            let second = compile(
                "alias2",
                "static int local=22; extern int second __attribute__((weak,alias(\"local\")));",
                "-flto",
            );
            let caller = compile(
                "aliasmain",
                "int first(void); extern int second; int main(void){return first()+second;}",
                "-flto",
            );
            let out = path("aliases");
            link(&[&first, &second, &caller], &out, true);
            execute(&out, 42);
        }
        // Full-LTO modules sharing a weak definition.
        let helper = compile("helper", "int helper(int n){return n+1;}", "-flto");
        let caller = compile(
            "caller",
            "int helper(int); int main(void){return helper(41);}",
            "-flto",
        );
        let inputs = [&*caller, &*helper, &*ir[0], &*ir[1]];
        let modern = path("modern");
        let missing = command(&inputs, &modern, false).output().unwrap();
        if macho {
            // Mach-O falls back to libLTO's own code generators, the only
            // route to Xcode's libLTO.
            assert!(missing.status.success(), "{missing:?}");
            execute(&modern, 42);
        } else {
            assert!(!missing.status.success());
            assert!(String::from_utf8_lossy(&missing.stderr).contains("requires a shared helper"));
        }
        link(&inputs, &modern, true);
        execute(&modern, 42);
        let disassemble = |file: &Path| {
            String::from_utf8(
                success(
                    Command::new(bin.join("llvm-objdump"))
                        .args(["-d", "--no-show-raw-insn"])
                        .arg(file),
                )
                .stdout,
            )
            .unwrap()
        };
        let new = disassemble(&modern);
        let calls = |text: &str| {
            text.lines()
                .filter(|line| {
                    line.split_whitespace()
                        .nth(1)
                        .is_some_and(|op| matches!(op, "b" | "bl" | "callq" | "call" | "jmp"))
                })
                .count()
        };
        let unoptimized = path("modern-O0");
        success(command(&inputs, &unoptimized, true).arg("--lto-O0"));
        execute(&unoptimized, 42);
        let unoptimized = disassemble(&unoptimized);
        assert!(
            calls(&unoptimized) > calls(&new),
            "{target}: worker ignored optimization level\n{unoptimized}"
        );
        // Re-establish the proof after the differently configured O0 link.
        link(&inputs, &modern, true);
        let warm = link(&inputs, &modern, true);
        assert!(
            String::from_utf8_lossy(&warm.stderr).contains("null-link"),
            "{warm:?}"
        );
        let duplicate = compile("duplicate", "int helper(int n){return n+2;}", "-flto=thin");
        let failed = command(
            &[&caller, &helper, &duplicate],
            &path("duplicate-out"),
            true,
        )
        .output()
        .unwrap();
        assert!(
            !failed.status.success()
                && String::from_utf8_lossy(&failed.stderr).contains("duplicate LLVM symbol"),
            "{failed:?}"
        );
        #[cfg(unix)]
        {
            // The worker is a cache dependency, not just a command-line path.
            std::fs::write(&installed_worker, b"invalid shared library").unwrap();
            let original = std::fs::read(&modern).unwrap();
            let failed = command(&inputs, &modern, true).output().unwrap();
            assert!(!failed.status.success());
            assert_eq!(std::fs::read(&modern).unwrap(), original);
            let failed = command(&inputs, &modern, true)
                .arg("--lto-adapter")
                .arg(&installed_worker)
                .output()
                .unwrap();
            assert!(
                !failed.status.success()
                    && String::from_utf8_lossy(&failed.stderr).contains("cannot load"),
                "{failed:?}"
            );
            std::fs::copy(&worker, &installed_worker).unwrap();
            let restored = link(&inputs, &modern, true);
            assert_eq!(
                calls(&disassemble(&modern)),
                calls(&new),
                "{target}: {restored:?}\n{}",
                disassemble(&modern)
            );
            // Without a helper, Mach-O compiles through libLTO itself and
            // COFF fails; neither may reuse the helper's previous link.
            let without_helper = |out: std::process::Output| {
                if macho {
                    assert!(out.status.success(), "{out:?}");
                    assert!(!String::from_utf8_lossy(&out.stderr).contains("null-link"));
                    execute(&modern, 42);
                } else {
                    assert!(!out.status.success());
                }
            };
            std::fs::remove_file(&installed_worker).unwrap();
            without_helper(command(&inputs, &modern, true).output().unwrap());
            if !macho {
                assert_eq!(std::fs::read(&modern).unwrap(), original);
            }
            // Changing only the search environment must also invalidate reuse.
            let search_bin = path("search-bin");
            std::fs::create_dir(&search_bin).unwrap();
            let searched_worker = search_bin.join(worker_name);
            std::fs::copy(&worker, &searched_worker).unwrap();
            let search_path = std::env::join_paths([&search_bin, &bin]).unwrap();
            success(command(&inputs, &modern, true).env("PATH", &search_path));
            assert_eq!(calls(&disassemble(&modern)), calls(&new));
            without_helper(command(&inputs, &modern, true).output().unwrap());
            if !macho {
                assert_eq!(calls(&disassemble(&modern)), calls(&new));
            }
            success(command(&inputs, &modern, true).env("BALD_LTO_ADAPTER", &searched_worker));
            assert_eq!(calls(&disassemble(&modern)), calls(&new));
            without_helper(command(&inputs, &modern, true).output().unwrap());
            if !macho {
                assert_eq!(calls(&disassemble(&modern)), calls(&new));
            }
        }
    }
}
