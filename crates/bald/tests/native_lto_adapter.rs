//! Native LTO worker tests. Supply a worker built against llvm-config.
use std::{
    path::Path,
    process::{Command, Output},
};

use bald_test_support_lld::{Flavor, reference_lld};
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
            // A static-PIE bald runs LTO plugins in the dynamic host beside it.
            let host = Path::new(env!("CARGO_BIN_EXE_bald-dynamic"));
            std::fs::copy(host, directory.join(host.file_name().unwrap())).unwrap();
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
        // With no helper installed, the one embedded in Bald serves the
        // matching libLTO.
        success(&mut command(&inputs, &modern, false));
        execute(&modern, 42);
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
            // A discovered helper that cannot load (one built for another
            // build of this LLVM, say) is skipped for the embedded helper,
            // and --verbose says why. The worker is a cache dependency, not
            // just a command-line path, so the link is not reused.
            std::fs::write(&installed_worker, b"invalid shared library").unwrap();
            let skipped = command(&inputs, &modern, true)
                .arg("--verbose")
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&skipped.stderr);
            assert!(
                skipped.status.success()
                    && !stderr.contains("null-link")
                    && stderr.contains(&format!(
                        "skipping LTO helper {}: ",
                        installed_worker.display()
                    )),
                "{target}: {skipped:?}"
            );
            execute(&modern, 42);
            assert_eq!(calls(&disassemble(&modern)), calls(&new));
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
            // Without an installed helper the embedded one compiles, and the
            // link may not reuse the installed helper's previous link.
            let without_helper = |out: std::process::Output| {
                assert!(out.status.success(), "{out:?}");
                assert!(!String::from_utf8_lossy(&out.stderr).contains("null-link"));
                execute(&modern, 42);
            };
            std::fs::remove_file(&installed_worker).unwrap();
            without_helper(command(&inputs, &modern, true).output().unwrap());
            assert_eq!(calls(&disassemble(&modern)), calls(&new));
            // Changing only the search environment must also invalidate reuse.
            let search_bin = path("search-bin");
            std::fs::create_dir(&search_bin).unwrap();
            let searched_worker = search_bin.join(worker_name);
            std::fs::copy(&worker, &searched_worker).unwrap();
            let search_path = std::env::join_paths([&search_bin, &bin]).unwrap();
            success(command(&inputs, &modern, true).env("PATH", &search_path));
            assert_eq!(calls(&disassemble(&modern)), calls(&new));
            without_helper(command(&inputs, &modern, true).output().unwrap());
            assert_eq!(calls(&disassemble(&modern)), calls(&new));
            success(command(&inputs, &modern, true).env("BALD_LTO_ADAPTER", &searched_worker));
            assert_eq!(calls(&disassemble(&modern)), calls(&new));
            without_helper(command(&inputs, &modern, true).output().unwrap());
            assert_eq!(calls(&disassemble(&modern)), calls(&new));
        }
    }
}

/// Wasm, PE and Mach-O bitcode from the newer LLVM `BALD_TEST_NEWER_LLVM`
/// names, with that LLVM reachable only through `clang-<major>` on PATH.
/// LLVM reads only bitcode from its own release or an older one: bald used
/// to hand this to its build SDK's older libLTO, which refused it. That
/// libLTO has no helper beside it, so bald builds one into its cache.
#[cfg(unix)]
#[test]
fn bitcode_from_a_newer_llvm_selects_that_llvms_liblto_and_builds_its_helper() {
    let Some(llvm) = bald_test_support_lto::newer::NewerLlvm::find() else {
        return;
    };
    let t = tempfile::tempdir().unwrap();
    let path = |name: &str| t.path().join(name);
    let search = llvm.path_with_versioned_clang(&path("versioned"));
    std::fs::write(
        path("l.c"),
        "__attribute__((noinline)) int helper(int x){ return x + 2; }\nint lib(int x){ return helper(x); }\n",
    )
    .unwrap();
    std::fs::write(
        path("m.c"),
        "int lib(int); __attribute__((export_name(\"run\"))) int run(void){ return lib(40); }\nint main(void){ return run(); }\n",
    )
    .unwrap();
    let library = std::fs::canonicalize(llvm.root.join("lib/libLTO.so")).unwrap();
    // bald builds a helper only with that LLVM's development files.
    let buildable = ["bin/llvm-config", "bin/clang++", "include/llvm/LTO/LTO.h"]
        .iter()
        .all(|file| llvm.root.join(file).is_file());
    let mut built = false;
    for (target, flags) in [
        ("wasm32", &["--wasm", "--no-entry"][..]),
        (
            "x86_64-pc-windows-msvc",
            &[
                "--no-fork",
                "/machine:x64",
                "/entry:main",
                "/nodefaultlib",
                "/subsystem:console",
            ][..],
        ),
        (
            "arm64-apple-macos11",
            &[
                "--no-fork",
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11.0",
                "11.0",
                "-static",
                "-e",
                "_main",
            ][..],
        ),
    ] {
        for mode in ["-flto=full", "-flto=thin"] {
            let objects: Vec<_> = ["m", "l"]
                .iter()
                .map(|name| {
                    let object = path(&format!("{name}-{target}{mode}.o"));
                    success(
                        Command::new(llvm.tool("clang"))
                            .args(["-target", target, "-O2", mode, "-c"])
                            .arg(path(&format!("{name}.c")))
                            .arg("-o")
                            .arg(&object),
                    );
                    object
                })
                .collect();
            let output = path(&format!("out-{target}{mode}"));
            let link_objects = |search: &std::ffi::OsStr, objects: &[std::path::PathBuf]| {
                Command::new(env!("CARGO_BIN_EXE_bald"))
                    .env_remove("BALD_LTO_ADAPTER")
                    .env("BALD_CACHE", "0")
                    .env("XDG_CACHE_HOME", path("xdg"))
                    .env("PATH", search)
                    .args(flags)
                    .arg("--verbose")
                    .arg("-o")
                    .arg(&output)
                    .args(objects)
                    .output()
                    .unwrap()
            };
            let link = |search: &std::ffi::OsStr| link_objects(search, &objects);
            // The program returns 42, under node or wine where they run.
            let check_run = || {
                if target == "wasm32" {
                    let script = "const m = new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));\
                        console.log(new WebAssembly.Instance(m, {}).exports.run())";
                    if let Ok(out) = Command::new("node")
                        .args(["-e", script])
                        .arg(&output)
                        .output()
                    {
                        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "42");
                    }
                } else if !target.contains("apple")
                    && let Ok(out) = Command::new("wine").arg(&output).output()
                {
                    assert_eq!(out.status.code(), Some(42), "{out:?}");
                }
            };
            // The first link builds the helper for that libLTO into the
            // cache, once, however many links race for it.
            let results: Vec<_> = std::thread::scope(|scope| {
                let links: Vec<_> = (0..if built { 1 } else { 3 })
                    .map(|_| scope.spawn(|| link(&search)))
                    .collect();
                links.into_iter().map(|l| l.join().unwrap()).collect()
            });
            let builds = results
                .iter()
                .filter(|r| String::from_utf8_lossy(&r.stderr).contains("building the LTO helper"))
                .count();
            let result = &results[0];
            let stderr = String::from_utf8_lossy(&result.stderr);
            if target.contains("apple") || buildable {
                for result in &results {
                    assert!(result.status.success(), "{target}: {result:?}");
                }
                assert!(builds <= 1, "{target}: built the helper {builds} times");
                built |= !target.contains("apple");
                check_run();
                // Bitcode from the system clang beside it, in either order,
                // and from an archive member: the newest producer decides.
                if Command::new("clang").arg("--version").output().is_ok() {
                    let older = path(&format!("m-system-{target}{mode}.o"));
                    success(
                        Command::new("clang")
                            .args(["-target", target, "-O2", mode, "-c"])
                            .arg(path("m.c"))
                            .arg("-o")
                            .arg(&older),
                    );
                    let archive = path(&format!("l-{target}{mode}.a"));
                    success(
                        Command::new(llvm.tool("llvm-ar"))
                            .arg("crs")
                            .arg(&archive)
                            .arg(&objects[1]),
                    );
                    for mixed in [
                        vec![older.clone(), objects[1].clone()],
                        vec![objects[1].clone(), older.clone()],
                        vec![older.clone(), archive],
                    ] {
                        let result = link_objects(&search, &mixed);
                        assert!(result.status.success(), "{target} {mixed:?}: {result:?}");
                        check_run();
                    }
                }
            } else {
                // Without that LLVM's development files no helper can be
                // built, and the error says how to get one.
                assert!(!result.status.success(), "{target}: {stderr}");
                assert!(
                    stderr.contains(&format!(
                        "LTO requires a shared helper matching libLTO {}",
                        library.display()
                    )) && stderr.contains("bald cannot build one itself"),
                    "{target}: {stderr}"
                );
            }
            assert!(
                stderr.contains(&format!("using libLTO {}", llvm.root.join("lib").display()))
                    || stderr.contains(&format!(
                        "using libLTO {}",
                        library.parent().unwrap().display()
                    )),
                "{target}: {stderr}"
            );
            // Where nothing that new is installed, the error says what to do.
            if !llvm.installed_where_bald_looks() {
                let result = link(&std::env::var_os("PATH").unwrap_or_default());
                let stderr = String::from_utf8_lossy(&result.stderr);
                assert!(
                    !result.status.success()
                        && stderr.contains(&format!(
                            "LLVM {0} wrote this bitcode, which needs libLTO from LLVM {0} or newer",
                            llvm.major
                        )),
                    "{target}: {stderr}"
                );
            }
        }
    }
}

/// ld.lld's LTO options on a Mach-O link, as ld64.lld takes them:
/// `--thinlto-index-only` writes each module's index file (and the list
/// it names) and no image, `--lto-CGO` sets code generation's level, cache
/// policies and ld64's `-prune_*_lto` prune the ThinLTO cache, and an
/// option Mach-O LTO cannot honor is refused rather than dropped.
#[test]
fn macho_lld_lto_options_reach_the_helper() {
    let Some(worker) = native_helper(Path::new(env!("CARGO_BIN_EXE_bald"))) else {
        return;
    };
    let (bin, library) = llvm_toolchain();
    let t = tempfile::tempdir().unwrap();
    let path = |name: &str| t.path().join(name);
    let stub = path("libSystem.tbd");
    std::fs::write(
        &stub,
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
         install-name: '/usr/lib/libSystem.B.dylib'\nexports:\n  - targets: [ arm64-macos ]\n\
         \x20   symbols: [ dyld_stub_binder ]\n...\n",
    )
    .unwrap();
    let compile = |name: &str, source: &str| {
        let src = path(&format!("{name}.c"));
        let obj = path(&format!("{name}.o"));
        std::fs::write(&src, source).unwrap();
        success(
            Command::new(bin.join("clang"))
                .args(["-target", "arm64-apple-macos11", "-O1", "-flto=thin"])
                .args(["-fno-stack-protector", "-c"])
                .arg(src)
                .arg("-o")
                .arg(&obj),
        );
        obj
    };
    let main = compile(
        "main",
        "int sum(int *, int);\nint main(int argc, char **argv) { int a[64];\n\
         for (int i = 0; i < 64; i++) a[i] = argc + i; return sum(a, argc); }",
    );
    let sum = compile(
        "sum",
        "int sum(int *a, int n) { int s = 0; for (int i = 0; i < n; i++) s += a[i] * 3 + i;\n\
         return s; }",
    );
    let link = |output: &str, flags: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
        command
            .env("BALD_CACHE", "0")
            .args([
                "--no-fork",
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11.0",
                "11.0",
            ])
            .arg("-lto_library")
            .arg(&library)
            .arg("--lto-adapter")
            .arg(&worker)
            .arg("-o")
            .arg(path(output))
            .args([&main, &sum, &stub])
            .args(flags);
        command.output().unwrap()
    };
    // Index files, and the list of the native objects they stand for.
    let list = path("objects.txt");
    let flag = format!("--thinlto-index-only={}", list.display());
    let output = link("indexed", &[&flag, "--thinlto-emit-imports-files"]);
    assert!(output.status.success(), "{output:?}");
    assert!(!path("indexed").exists());
    for object in [&main, &sum] {
        for suffix in [".thinlto.bc", ".imports"] {
            let file = format!("{}{suffix}", object.display());
            assert!(Path::new(&file).is_file(), "{file}");
        }
    }
    let listed = std::fs::read_to_string(&list).unwrap();
    assert_eq!(listed.lines().count(), 2, "{listed}");
    // Code generation's own optimization level.
    let text = |output: &str, flags: &[&str]| {
        let result = link(output, flags);
        assert!(result.status.success(), "{flags:?}: {result:?}");
        let image = std::fs::read(path(output)).unwrap();
        bald_test_support_macho::image::section(&image, "__text")
            .unwrap()
            .size
    };
    assert!(text("cgo0", &["--lto-CGO0"]) > text("cgo3", &["--lto-CGO3"]));
    // A one-file cache keeps one of the two modules' objects.
    let cache = path("cache");
    let cache_flag = ["-cache_path_lto", cache.to_str().unwrap()];
    let entries = || {
        let mut count = 0;
        for namespace in std::fs::read_dir(&cache).unwrap().flatten() {
            for entry in std::fs::read_dir(namespace.path()).unwrap().flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                count += usize::from(name.starts_with("llvmcache-"));
            }
        }
        count
    };
    text("cached", &cache_flag);
    assert_eq!(entries(), 2);
    let policy = [&cache_flag[..], &["-prune_interval_lto", "0"]].concat();
    let policy = [&policy[..], &["--thinlto-cache-policy=cache_size_files=1"]].concat();
    text("pruned", &policy);
    assert_eq!(entries(), 1);
    for (flag, why) in [
        ("--lto-emit-asm", "ld64.lld does not take it"),
        ("--lto-obj-path=x.o", "-object_path_lto"),
        ("--lto-whole-program-visibility", "visibility"),
    ] {
        let output = link("refused", &[flag]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains(why),
            "{flag}: {stderr}"
        );
    }
}

/// lld's emitted LTO outputs, as LLD 23 writes them: `--lto-emit-llvm` on
/// Mach-O and `/lldemit:llvm` on PE make the optimized bitcode the output;
/// `/lldemit:asm` (and ld.lld's MinGW `--lto-emit-asm`) write each LTO
/// module's assembly beside the output, named as lld-link names it. No
/// image is linked. ld64.lld takes no `--lto-emit-asm`.
#[test]
fn lto_emit_writes_bitcode_or_assembly_as_lld_does() {
    let Some(worker) = native_helper(Path::new(env!("CARGO_BIN_EXE_bald"))) else {
        return;
    };
    let (bin, library) = llvm_toolchain();
    let t = tempfile::tempdir().unwrap();
    let path = |name: &str| t.path().join(name);
    let compile = |target: &str, mode: &str, name: &str, source: &str| {
        let src = path(&format!("{name}.c"));
        let obj = path(&format!("{name}.o"));
        std::fs::write(&src, source).unwrap();
        success(
            Command::new(bin.join("clang"))
                .args(["-target", target, "-O1", mode, "-fno-stack-protector", "-c"])
                .arg(src)
                .arg("-o")
                .arg(&obj),
        );
        obj
    };
    let main_source = "int sum(int);\nint main(int argc, char **argv) { return sum(argc); }";
    let sum_source = "__attribute__((noinline)) int sum(int n) { return n * 3; }";
    // The functions a bitcode file defines.
    let defined = |file: &Path| -> Vec<String> {
        let output = success(
            Command::new(bin.join("llvm-dis"))
                .arg(file)
                .arg("-o")
                .arg("-"),
        );
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let mut names: Vec<String> = (text.lines())
            .filter(|line| line.starts_with("define "))
            .filter_map(|line| Some(line.split('@').nth(1)?.split('(').next()?.to_owned()))
            .collect();
        names.sort();
        names
    };
    let is_bitcode = |file: &Path| {
        let bytes = std::fs::read(file).unwrap();
        bytes.starts_with(b"BC\xc0\xde") || bytes.starts_with(&[0xde, 0xc0, 0x17, 0x0b])
    };
    let lto = |command: &mut Command| {
        command
            .env("BALD_CACHE", "0")
            .arg("--lto-library")
            .arg(&library)
            .arg("--lto-adapter")
            .arg(&worker);
    };
    // Mach-O, full LTO: one module. (`--lto-library` would select PE.)
    let lto_macho = |command: &mut Command| {
        command
            .env("BALD_CACHE", "0")
            .arg("-lto_library")
            .arg(&library)
            .arg("--lto-adapter")
            .arg(&worker);
    };
    let stub = path("libSystem.tbd");
    std::fs::write(
        &stub,
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
         install-name: '/usr/lib/libSystem.B.dylib'\nexports:\n  - targets: [ arm64-macos ]\n\
         \x20   symbols: [ dyld_stub_binder ]\n...\n",
    )
    .unwrap();
    let main = compile("arm64-apple-macos11", "-flto=full", "mmain", main_source);
    let sum = compile("arm64-apple-macos11", "-flto=full", "msum", sum_source);
    let macho = [
        "-arch",
        "arm64",
        "-platform_version",
        "macos",
        "11.0",
        "11.0",
    ];
    let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
    lto_macho(&mut command);
    command
        .args(macho)
        .args([&main, &sum, &stub])
        .arg("--lto-emit-llvm")
        .arg("-o")
        .arg(path("m.bc"));
    success(&mut command);
    let reference = path("m-lld.bc");
    success(
        reference_lld(Flavor::Ld64Lld)
            .args(macho)
            .args([&main, &sum, &stub])
            .arg("--lto-emit-llvm")
            .arg("-o")
            .arg(&reference),
    );
    assert!(is_bitcode(&path("m.bc")));
    // The reference's newer bitcode is beyond this LLVM's llvm-dis.
    assert!(is_bitcode(&reference));
    assert_eq!(defined(&path("m.bc")), ["main", "sum"]);
    let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
    lto_macho(&mut command);
    let output = command
        .args(macho)
        .args([&main, &sum, &stub])
        .args(["--lto-emit-asm", "-o"])
        .arg(path("m.s"))
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    // PE, full and ThinLTO, in directories of their own as lld-link names
    // ThinLTO's assembly after its input's directory.
    for mode in ["-flto=full", "-flto=thin"] {
        for (linker, directory) in [("bald", "pe-bald"), ("lld", "pe-lld")] {
            let directory = path(&format!("{directory}{mode}"));
            std::fs::create_dir_all(&directory).unwrap();
            let inputs: Vec<_> = [("pmain", main_source), ("psum", sum_source)]
                .iter()
                .map(|(name, source)| {
                    let object = compile("x86_64-pc-windows-msvc", mode, name, source);
                    let moved = directory.join(format!("{name}.obj"));
                    std::fs::rename(object, &moved).unwrap();
                    moved
                })
                .collect();
            for (kind, out) in [("llvm", "app.bc"), ("asm", "app.exe")] {
                let mut command = if linker == "bald" {
                    let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
                    lto(&mut command);
                    command
                } else {
                    reference_lld(Flavor::LldLink)
                };
                command
                    .current_dir(&directory)
                    .args(["/entry:main", "/nodefaultlib", "/subsystem:console"])
                    .arg(format!("/lldemit:{kind}"))
                    .arg(format!("/out:{out}"))
                    .args(&inputs);
                success(&mut command);
            }
        }
        let listing = |directory: &str| -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(path(&format!("{directory}{mode}")))
                .unwrap()
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };
        assert_eq!(listing("pe-bald"), listing("pe-lld"), "{mode}");
        assert!(
            !listing("pe-bald").contains(&"app.exe".to_owned()),
            "{mode}"
        );
        let bitcode = path(&format!("pe-bald{mode}/app.bc"));
        assert!(is_bitcode(&bitcode), "{mode}");
        if mode == "-flto=full" {
            assert!(is_bitcode(&path(&format!("pe-lld{mode}/app.bc"))));
            assert_eq!(defined(&bitcode), ["main", "sum"]);
            let assembly =
                std::fs::read_to_string(path(&format!("pe-bald{mode}/app.exe.lto.s"))).unwrap();
            assert!(assembly.contains("main:"), "{assembly}");
        }
    }
    // ld.lld's MinGW driver: --lto-emit-asm is /lldemit:asm.
    let main = compile("x86_64-w64-windows-gnu", "-flto=thin", "gmain", main_source);
    let sum = compile("x86_64-w64-windows-gnu", "-flto=thin", "gsum", sum_source);
    let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
    lto(&mut command);
    command
        .args(["-m", "i386pep", "--entry", "main", "--lto-emit-asm", "-o"])
        .arg(path("g.exe"))
        .args([&main, &sum]);
    success(&mut command);
    for module in ["gmain", "gsum"] {
        assert!(path(&format!("g.exe.lto.{module}.s")).is_file(), "{module}");
    }
}

/// clang-cl passes /dwodir for LTO with -gsplit-dwarf. The backend must
/// publish the split units there and leave skeleton references in the image.
#[test]
fn pe_lto_places_split_dwarf_in_the_requested_directory() {
    let Some(worker) = native_helper(Path::new(env!("CARGO_BIN_EXE_bald"))) else {
        return;
    };
    let (bin, library) = llvm_toolchain();
    let t = tempfile::tempdir().unwrap();
    let source = t.path().join("entry.c");
    std::fs::write(
        &source,
        "int entry(int n) { int local = n * 3; return local + 1; }\n",
    )
    .unwrap();
    for mode in ["full", "thin"] {
        let object = t.path().join(format!("{mode}.obj"));
        success(
            Command::new(bin.join("clang"))
                .args([
                    "--target=x86_64-pc-windows-msvc",
                    "-O1",
                    "-g",
                    "-gdwarf-5",
                    "-gsplit-dwarf",
                    "-c",
                ])
                .arg(format!("-flto={mode}"))
                .arg(&source)
                .arg("-o")
                .arg(&object),
        );
        let mut names = Vec::new();
        for reference in [false, true] {
            let stem = format!("{mode}-{}", if reference { "lld" } else { "bald" });
            let directory = t.path().join(format!("{stem} dwarf"));
            let image = t.path().join(format!("{stem}.exe"));
            let mut command = if reference {
                reference_lld(Flavor::LldLink)
            } else {
                let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
                command
                    .arg("--no-fork")
                    .arg("--lto-library")
                    .arg(&library)
                    .arg("--lto-adapter")
                    .arg(&worker);
                command
            };
            success(
                command
                    .args([
                        "/entry:entry",
                        "/nodefaultlib",
                        "/subsystem:console",
                        "/debug:dwarf",
                    ])
                    .arg(&object)
                    .arg(format!("/dwodir:{}", directory.display()))
                    .arg(format!("/out:{}", image.display())),
            );
            let mut files: Vec<_> = std::fs::read_dir(&directory)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            files.sort();
            assert_eq!(files.len(), 1, "{stem}: {files:?}");
            for file in &files {
                success(
                    Command::new(bin.join("llvm-dwarfdump"))
                        .arg("--verify")
                        .arg(file),
                );
                let info = success(
                    Command::new(bin.join("llvm-dwarfdump"))
                        .arg("--debug-info")
                        .arg(file),
                );
                assert!(String::from_utf8_lossy(&info.stdout).contains("entry"));
            }
            let skeleton = success(
                Command::new(bin.join("llvm-dwarfdump"))
                    .arg("--debug-info")
                    .arg(&image),
            );
            let skeleton = String::from_utf8_lossy(&skeleton.stdout);
            assert!(skeleton.contains("DW_AT_dwo_name"), "{skeleton}");
            assert!(
                skeleton.contains(&directory.to_string_lossy().to_string()),
                "{skeleton}"
            );
            if !reference {
                for file in &files {
                    std::fs::remove_file(file).unwrap();
                }
                success(&mut command);
                assert!(
                    files.iter().all(|file| file.is_file()),
                    "a cached image must not suppress split DWARF output"
                );
            }
            names.push(
                files
                    .iter()
                    .map(|file| file.file_name().unwrap().to_owned())
                    .collect::<Vec<_>>(),
            );
        }
        assert_eq!(names[0], names[1], "{mode}");
    }
}

#[test]
fn pe_lto_saves_selected_stages_and_native_objects_as_lld_link_does() {
    let Some(worker) = native_helper(Path::new(env!("CARGO_BIN_EXE_bald"))) else {
        return;
    };
    let (bin, library) = llvm_toolchain();
    fn saved(root: &Path) -> Vec<std::path::PathBuf> {
        fn walk(root: &Path, dir: &Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    if path.file_name().unwrap() != "cache" {
                        walk(root, &path, out);
                    }
                } else {
                    let name = path.file_name().unwrap().to_string_lossy();
                    if name.ends_with(".bc")
                        || name.ends_with(".dot")
                        || name.ends_with(".resolution.txt")
                        || name.contains(".lto.")
                        || name.ends_with(".lto.obj")
                    {
                        out.push(path.strip_prefix(root).unwrap().to_owned());
                    }
                }
            }
        }
        let mut files = Vec::new();
        walk(root, root, &mut files);
        files.sort();
        files
    }
    for mode in ["full", "thin"] {
        for options in [
            vec!["/lldsavetemps"],
            vec!["/lldsavetemps", "/opt:lldltopartitions=2"],
            vec!["/lldsavetemps:preopt"],
            vec!["/lldsavetemps:prelink"],
            vec![
                "/lldsavetemps:resolution",
                "/lldsavetemps:opt",
                "/lldsavetemps:opt",
            ],
            vec!["/lldsavetemps:combinedindex"],
        ] {
            let mut snapshots = Vec::new();
            for reference in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let root = dir.path();
                let source_dir = root.join("input path");
                std::fs::create_dir(&source_dir).unwrap();
                let mut objects = Vec::new();
                for (name, source) in [
                    (
                        "helper",
                        "__declspec(noinline) int helper(int x) { return x + 2; }\n",
                    ),
                    (
                        "entry",
                        "int helper(int); int entry(void) { return helper(40) - 42; }\n",
                    ),
                ] {
                    let src = source_dir.join(format!("{name}.c"));
                    let obj = source_dir.join(format!("{name}.obj"));
                    std::fs::write(&src, source).unwrap();
                    success(
                        Command::new(bin.join("clang"))
                            .args(["-target", "x86_64-pc-windows-msvc", "-O1", "-c"])
                            .arg(format!("-flto={mode}"))
                            .arg(src)
                            .arg("-o")
                            .arg(&obj),
                    );
                    objects.push(obj);
                }
                let mut link = if reference {
                    reference_lld(Flavor::LldLink)
                } else {
                    let mut link = Command::new(env!("CARGO_BIN_EXE_bald"));
                    link.args(["--no-fork", "--lto-library"])
                        .arg(&library)
                        .arg("--lto-adapter")
                        .arg(&worker);
                    link
                };
                link.current_dir(root)
                    .args([
                        "/entry:entry",
                        "/nodefaultlib",
                        "/subsystem:console",
                        "/out:program.exe",
                        "/lldltocache:cache",
                    ])
                    .args(&objects)
                    .args(&options);
                success(&mut link);
                let files = saved(root);
                assert!(
                    !files.is_empty() || options == ["/lldsavetemps:combinedindex"],
                    "{mode}: {options:?}"
                );
                if !reference {
                    for file in &files {
                        let absolute = root.join(file);
                        if file.to_string_lossy().ends_with(".obj") {
                            success(
                                Command::new(bin.join("llvm-readobj"))
                                    .arg("--file-headers")
                                    .arg(&absolute),
                            );
                        } else if [
                            "preopt",
                            "promote",
                            "internalize",
                            "import",
                            "opt",
                            "precodegen",
                        ]
                        .iter()
                        .any(|stage| file.to_string_lossy().ends_with(&format!(".{stage}.bc")))
                        {
                            success(
                                Command::new(bin.join("llvm-dis"))
                                    .arg(&absolute)
                                    .args(["-o", "-"]),
                            );
                        }
                        std::fs::remove_file(absolute).unwrap();
                    }
                    success(&mut link);
                    assert_eq!(
                        saved(root),
                        files,
                        "missing regenerated {mode} stages: {options:?}"
                    );
                }
                snapshots.push(files);
            }
            assert_eq!(snapshots[0], snapshots[1], "{mode}: {options:?}");
        }
    }
}
