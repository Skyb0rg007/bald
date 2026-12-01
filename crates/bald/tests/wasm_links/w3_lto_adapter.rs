//! LTO through the native LLVM resolution helper: alias targets,
//! internalization, shared and partial links, helper discovery, resolution
//! controls and distributed ThinLTO, compared with wasm-ld.
#![cfg(target_os = "linux")]

use crate::harness::{
    W, clang_major, execute, files, lld_major, p, run_command, run_ok, tool, wide_flag, wide_target, widths,
};
use bald_test_support_base::bald_executable;
use bald_test_support_lto::helper::native_helper;
use bald_test_support_wasm_objects::{LINKERS, Linker};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;

const BALD: Linker = Linker::Bald;
const LLD: Linker = Linker::Lld;
const LTO_MODES: [&str; 2] = ["-flto=full", "-flto=thin"];

/// A scratch directory and the `--lto-adapter=` flag of the native helper.
fn setup(tools: &[&str]) -> Option<(W, String)> {
    let t = W::with(tools)?;
    let helper = native_helper(&bald_executable())?;
    Some((t, format!("--lto-adapter={}", helper.display())))
}

#[test]
fn lto_module_local_alias_targets() {
    let Some((t, adapter)) = setup(&[]) else { return };
    for mode in LTO_MODES {
        let a = t.obj(
            "local_function",
            "static int dummy(void){return 20;} int first(void) __attribute__((weak,alias(\"dummy\"),visibility(\"hidden\")));",
            &[mode],
        );
        let b = t.obj(
            "local_data",
            "static int dummy=22; extern int second __attribute__((weak,alias(\"dummy\"),visibility(\"hidden\")));",
            &[mode],
        );
        let caller =
            t.obj("alias_caller", "extern int first(void),second; int result(void){return first()+second;}", &[mode]);
        for archived in [false, true] {
            let archive;
            let inputs = if archived {
                archive = t.archive(&format!("{mode}.a"), &[&a, &b]);
                vec![&caller, &archive]
            } else {
                vec![&caller, &a, &b]
            };
            for (linker, flags) in [(BALD, &[][..]), (BALD, &[adapter.as_str()]), (LLD, &[])] {
                let out = t.link(&inputs, &[&["--export=result"], flags].concat(), linker);
                assert_eq!(execute(&out, "e.result()"), 42, "{mode} {archived} {linker:?} {flags:?}");
            }
        }
    }
}

#[test]
fn lto_internalizes_unused_definitions_and_links_empty_modules() {
    let Some((t, adapter)) = setup(&["llvm-dis"]) else { return };
    for mode in LTO_MODES {
        let ir = t.obj(
            "internalize_ir",
            "int needed(int x){return x*2;} int ir_result(void){return needed(20)+2;} int unused_unique(void){return 99;}",
            &[mode],
        );
        let native = t.obj(
            "internalize_native",
            "extern int needed(int),ir_result(void); int result(void){return needed(20)+ir_result()-40;}",
            &[],
        );
        let out = t.link(&[&ir, &native], &["--export=result", "--save-temps", &adapter], BALD);
        assert_eq!(execute(&out, "e.result()"), 42);
        let optimized = files(t.dir(), "", ".opt.bc");
        assert!(!optimized.is_empty());
        for path in optimized {
            let text = tool("llvm-dis", &[p(&path), "-o", "-"]).stdout;
            assert!(!text.lines().any(|l| l.starts_with("define") && l.contains("@unused_unique")), "{mode}");
        }
        let attributes = t.obj(
            "attributes_ir",
            "static int x; __attribute__((constructor)) static void init(void){x=42;} \
             __attribute__((export_name(\"answer\"))) int answer_impl(void){return x;}",
            &[mode],
        );
        let out = t.link(&[&attributes], &["--export=__wasm_call_ctors", &adapter], BALD);
        assert_eq!(execute(&out, "(e.__wasm_call_ctors(),e.answer())"), 42);
        for wide in widths() {
            let dead = t.obj("empty_ir", "int unused(void){return 42;}", &[&[mode], wide_target(wide)].concat());
            let out = t.link(&[&dead], &[&[adapter.as_str()], wide_flag(wide)].concat(), BALD);
            let functions = "WebAssembly.Module.exports(m).filter(x=>x.kind===\"function\").length";
            assert_eq!(execute(&out, functions), 0, "{mode} {wide}");
        }
    }
}

#[test]
fn lto_shared_modules_of_both_widths_directly_and_after_partial_links() {
    let Some((t, adapter)) = setup(&[]) else { return };
    for mode in LTO_MODES {
        for wide in widths() {
            let flags = [&[mode, "-fPIC"], wide_target(wide)].concat();
            let a = t.obj(
                "worker_pic_a",
                "extern int twice(int); int value=21; int *p=&value; int result(void){return twice(*p);}",
                &flags,
            );
            let b = t.obj("worker_pic_b", "int twice(int x){return x*2;}", &flags);
            for partial in [false, true] {
                for linker in LINKERS {
                    let mut controls = vec!["--lto-CGO3", "--lto-partitions=2", "--thinlto-jobs=2"];
                    controls.extend(wide_flag(wide));
                    if linker == BALD {
                        controls.push(&adapter);
                    }
                    let combined;
                    let inputs = if partial {
                        combined = t.partial(&[&a, &b], &controls, linker);
                        vec![&combined]
                    } else {
                        vec![&a, &b]
                    };
                    let out =
                        t.link(&inputs, &[&["--shared", "-Bsymbolic", "--export-all"], &controls[..]].concat(), linker);
                    assert_eq!(
                        t.shared_execute(&out, "a.result()", "{}", wide, 0),
                        42,
                        "{mode} {wide} {partial} {linker:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn lto_helper_discovery_skips_unloadable_helpers_and_failed_installs_keep_the_old_one() {
    let Some(t) = W::new() else { return };
    let Some(worker) = native_helper(&bald_executable()) else { return };
    let isolated = t.path("isolated");
    std::fs::create_dir(&isolated).unwrap();
    let executable = isolated.join("bald");
    // A copy, not a hard link: hard-link creation and removal change the
    // tested executable's ctime, which invalidates concurrent derived-cache
    // proofs.
    std::fs::copy(bald_executable(), &executable).unwrap();
    let wrong = isolated.join("libbald-lto.so");
    std::fs::write(&wrong, b"invalid shared library").unwrap();
    let matching = t.path("matching");
    std::fs::create_dir(&matching).unwrap();
    let installed = matching.join("libbald-lto.so");
    std::fs::copy(&worker, &installed).unwrap();
    let obj = t.obj("worker_discovery", "int result(void){return 42;}", &["-flto=thin"]);
    let out = t.path("discovery.wasm");
    let path = std::env::join_paths(
        std::iter::once(matching.clone()).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())),
    )
    .unwrap();
    let mut args = vec![
        "-flavor".to_owned(),
        "wasm".to_owned(),
        "--no-entry".to_owned(),
        "--export=result".to_owned(),
        "--lto-CGO2".to_owned(),
    ];
    args.extend([p(&obj).to_owned(), "-o".to_owned(), p(&out).to_owned()]);
    let command = |args: &[String], extra: &[&str], path: &std::ffi::OsStr, xdg: Option<&Path>| {
        let mut command = Command::new(&executable);
        command.env("BALD_CACHE", "0").env_remove("BALD_LTO_ADAPTER").env("PATH", path).args(args).args(extra);
        if let Some(xdg) = xdg {
            command.env("XDG_CACHE_HOME", xdg);
        }
        run_command(&mut command)
    };
    // Helpers beside libLTO take priority over executable and PATH
    // discovery, so this installation gets its own copy of the runtime.
    let probe = command(&args, &["--verbose", &format!("--lto-adapter={}", worker.display())], &path, None);
    assert!(probe.ok(), "{}", probe.stderr);
    assert_eq!(execute(&out, "e.result()"), 42);
    let runtime_line = probe.stderr.lines().find(|line| line.contains("using libLTO ")).unwrap();
    let runtime = PathBuf::from(runtime_line.split_once("using libLTO ").unwrap().1);
    let runtime_dir = t.path("runtime");
    std::fs::create_dir(&runtime_dir).unwrap();
    let library = runtime_dir.join(runtime.file_name().unwrap());
    std::fs::copy(&runtime, &library).unwrap();
    args.push(format!("--lto-library={}", library.display()));
    let result = command(&args, &[], &path, None);
    assert!(result.ok(), "{}", result.stderr);
    assert_eq!(execute(&out, "e.result()"), 42);
    // A discovered helper that cannot load is skipped, and --verbose says
    // why; with no other helper the embedded one serves.
    let result = command(&args, &["--verbose"], &path, None);
    assert!(result.ok(), "{}", result.stderr);
    assert!(result.stderr.contains(&format!("skipping LTO helper {}: ", wrong.display())), "{}", result.stderr);
    assert!(result.stderr.contains(&format!("using LTO helper {}", installed.display())), "{}", result.stderr);
    let xdg = t.path("xdg");
    let result = command(&args, &["--verbose"], &std::env::var_os("PATH").unwrap_or_default(), Some(&xdg));
    assert!(result.ok(), "{}", result.stderr);
    assert!(result.stderr.contains(&format!("skipping LTO helper {}: ", wrong.display())), "{}", result.stderr);
    assert!(result.stderr.contains(&format!("using LTO helper {}", xdg.display())), "{}", result.stderr);
    assert_eq!(execute(&out, "e.result()"), 42);
    let previous = std::fs::read(&out).unwrap();
    let result = command(&args, &[&format!("--lto-adapter={}", wrong.display())], &path, None);
    assert!(!result.ok());
    assert!(result.stderr.contains("cannot load"), "{}", result.stderr);
    assert_eq!(std::fs::read(&out).unwrap(), previous);
    std::fs::remove_file(&executable).unwrap();
    use std::os::unix::fs::MetadataExt;
    let inode = std::fs::metadata(&installed).unwrap().ino();
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let failed = run_command(
        Command::new("cargo")
            .args(["run", "--quiet", "--locked", "--manifest-path"])
            .arg(&manifest)
            .args(["-p", "bald-lto-build", "--", "--cxx", "/bin/false", "--output"])
            .arg(&installed),
    );
    assert!(!failed.ok());
    assert_eq!(std::fs::metadata(&installed).unwrap().ino(), inode);
    assert!(std::fs::read(&installed).unwrap() == std::fs::read(&worker).unwrap());
}

#[test]
fn lto_mixed_native_and_bitcode_definition_order() {
    let Some((t, adapter)) = setup(&[]) else { return };
    for mode in LTO_MODES {
        for (native_weak, ir_weak) in [(false, false), (true, true), (true, false), (false, true)] {
            let weak = |on: bool| if on { "__attribute__((weak)) " } else { "" };
            let native = t.obj("order_native", &format!("{}int value(void){{return 21;}}", weak(native_weak)), &[]);
            let ir = t.obj("order_ir", &format!("{}int value(void){{return 42;}}", weak(ir_weak)), &[mode]);
            let caller = t.obj("order_caller", "extern int value(void); int result(void){return value();}", &[mode]);
            for inputs in [[&native, &ir, &caller], [&ir, &native, &caller]] {
                for flag in ["--allow-multiple-definition", "--noinhibit-exec"] {
                    let expected = if native_weak != ir_weak {
                        if native_weak { 42 } else { 21 }
                    } else {
                        let last = flag == "--noinhibit-exec" && !native_weak;
                        if *inputs[if last { 1 } else { 0 }] == ir { 42 } else { 21 }
                    };
                    let reference = execute(&t.link(&inputs, &["--export=result", flag], LLD), "e.result()");
                    assert_eq!(reference, expected, "{mode} {native_weak} {ir_weak} {inputs:?} {flag}");
                    let actual = execute(&t.link(&inputs, &["--export=result", flag, &adapter], BALD), "e.result()");
                    assert_eq!(actual, expected, "{mode} {native_weak} {ir_weak} {inputs:?} {flag}");
                }
            }
        }
    }
}

#[test]
fn lto_duplicate_resolution_controls() {
    let Some((t, _)) = setup(&[]) else { return };
    for mode in LTO_MODES {
        let a = t.obj("lto_duplicate_a", "int result(void){return 21;}", &[mode]);
        let b = t.obj("lto_duplicate_b", "int result(void){return 42;}", &[mode]);
        for (flag, expected) in [("--allow-multiple-definition", 21), ("--noinhibit-exec", 42)] {
            let out = t.link(&[&a, &b], &["--export=result", flag], BALD);
            assert_eq!(execute(&out, "e.result()"), expected, "{mode} {flag}");
        }
        let out = t.path("protected.wasm");
        std::fs::write(&out, b"previous").unwrap();
        let args =
            ["--no-entry", "--export=result", "--noinhibit-exec", "--fatal-warnings", p(&a), p(&b), "-o", p(&out)];
        assert!(!t.run(BALD, &args).ok());
        assert_eq!(std::fs::read(&out).unwrap(), b"previous");
    }
}

fn label(linker: Linker) -> &'static str {
    if linker == BALD { "bald" } else { "lld" }
}

#[test]
fn distributed_thinlto_maps_paths_and_skips_unextracted_lazy_inputs() {
    let Some((t, _)) = setup(&["llvm-bcanalyzer"]) else { return };
    let a = t.obj("index_main", "int result(void){return 42;}", &["-flto=thin"]);
    let unused = t.obj("index_unused", "int unused(void){return 9;}", &["-flto=thin"]);
    for linker in LINKERS {
        let destination = t.path(&format!("{}.indexes", label(linker)));
        std::fs::create_dir(&destination).unwrap();
        let native = t.path("native");
        let listing = t.path(&format!("{}.listed", label(linker)));
        t.run_ok(
            linker,
            &[
                "--no-entry",
                "--export=result",
                &format!("--thinlto-index-only={}", p(&listing)),
                "--thinlto-emit-imports-files",
                "--thinlto-object-suffix-replace=.o;.native",
                &format!("--thinlto-prefix-replace={};{};{}", p(t.dir()), p(&destination), p(&native)),
                p(&a),
                "--start-lib",
                p(&unused),
                "--end-lib",
                "-o",
                p(&t.path("unused.wasm")),
            ],
        );
        for stem in ["index_main", "index_unused"] {
            let path = destination.join(format!("{stem}.native.thinlto.bc"));
            tool("llvm-bcanalyzer", &[p(&path)]);
            assert!(destination.join(format!("{stem}.native.imports")).exists(), "{linker:?} {stem}");
        }
        assert_eq!(
            std::fs::read_to_string(&listing).unwrap().lines().collect::<Vec<_>>(),
            [p(&native.join("index_main.native"))]
        );
    }
}

#[test]
fn lto_resolution_controls_save_temps_and_object_paths() {
    let Some((t, _)) = setup(&["llvm-bcanalyzer"]) else { return };
    for mode in LTO_MODES {
        let a = t.obj("worker_a", "extern int twice(int); int result(int x){return twice(x)+2;}", &[mode]);
        let b = t.obj("worker_b", "int twice(int x){return x*2;}", &[mode]);
        for linker in LINKERS {
            for cgo in [0, 3] {
                let native = format!("{}{mode}{cgo}.native", label(linker));
                let flags = [
                    "--export=result".to_owned(),
                    "--lto-O2".to_owned(),
                    format!("--lto-CGO{cgo}"),
                    "--lto-partitions=2".to_owned(),
                    "--thinlto-jobs=2".to_owned(),
                    "--save-temps".to_owned(),
                    format!("--lto-obj-path={}", p(&t.path(&native))),
                ];
                let out = t.link(&[&a, &b], &flags.iter().map(String::as_str).collect::<Vec<_>>(), linker);
                assert_eq!(execute(&out, "e.result(20)"), 42, "{mode} {linker:?} {cgo}");
                let saved = files(t.dir(), "", ".bc");
                assert!(!saved.is_empty());
                for bitcode in saved {
                    if std::fs::metadata(&bitcode).unwrap().len() > 0 {
                        tool("llvm-bcanalyzer", &[p(&bitcode)]);
                    }
                }
                let objects = files(t.dir(), &native, "");
                assert!(objects.len() >= 2, "{mode} {linker:?} {cgo}: {objects:?}");
                let out = t.link(&objects.iter().collect::<Vec<_>>(), &["--export=result"], linker);
                assert_eq!(execute(&out, "e.result(20)"), 42, "{mode} {linker:?} {cgo}");
            }
        }
    }
}

/// Counts the `llvmcache-*` files under `dir`.
fn cache_entries(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, |found| {
        found
            .flatten()
            .map(|entry| {
                let path = entry.path();
                if path.is_dir() {
                    cache_entries(&path)
                } else {
                    usize::from(path.file_name().unwrap().to_string_lossy().starts_with("llvmcache-"))
                }
            })
            .sum()
    })
}

#[test]
fn distributed_thinlto_index_files_and_cache_policy() {
    let Some((t, _)) = setup(&["llvm-bcanalyzer"]) else { return };
    let a = t.obj("distributed_a", "extern int twice(int); int result(int x){return twice(x)+2;}", &["-flto=thin"]);
    let b = t.obj("distributed_b", "int twice(int x){return x*2;}", &["-flto=thin"]);
    for linker in LINKERS {
        let cache = t.path(&format!("{}.cache", label(linker)));
        let cache_flag = format!("--thinlto-cache-dir={}", p(&cache));
        for _ in 0..2 {
            let flags = [
                "--export=result",
                "--thinlto-emit-index-files",
                "--thinlto-emit-imports-files",
                &cache_flag,
                "--thinlto-cache-policy=prune_interval=0s:cache_size_files=1",
            ];
            let out = t.link(&[&a, &b], &flags, linker);
            assert_eq!(execute(&out, "e.result(20)"), 42, "{linker:?}");
            assert!(cache_entries(&cache) <= 1, "{linker:?}");
            for obj in [&a, &b] {
                tool("llvm-bcanalyzer", &[&format!("{}.thinlto.bc", p(obj))]);
                assert!(PathBuf::from(format!("{}.imports", p(obj))).exists(), "{linker:?}");
            }
        }
        let listing = t.path(&format!("{}.objects", label(linker)));
        let protected = t.path("no-final-output.wasm");
        std::fs::write(&protected, b"preserve").unwrap();
        t.run_ok(
            linker,
            &[
                "--no-entry",
                "--export=result",
                &format!("--thinlto-index-only={}", p(&listing)),
                "--thinlto-emit-imports-files",
                p(&a),
                p(&b),
                "-o",
                p(&protected),
            ],
        );
        assert_eq!(std::fs::read(&protected).unwrap(), b"preserve");
        let mut listed: Vec<String> = std::fs::read_to_string(&listing).unwrap().lines().map(str::to_owned).collect();
        listed.sort();
        let mut expected = vec![p(&a).to_owned(), p(&b).to_owned()];
        expected.sort();
        assert_eq!(listed, expected);
        // Clang reads only the summary index versions its own LLVM writes; an
        // older one turns wasm-ld's index into an empty object.
        if linker == LLD && clang_major() != lld_major() {
            continue;
        }
        let generated: Vec<PathBuf> = [&a, &b]
            .iter()
            .map(|obj| {
                let native = obj.with_extension("native.o");
                run_ok(
                    Command::new("clang")
                        .args(["--target=wasm32-unknown-unknown", "-x", "ir", "-c"])
                        .arg(obj)
                        .arg(format!("-fthinlto-index={}.thinlto.bc", p(obj)))
                        .arg("-o")
                        .arg(&native),
                );
                native
            })
            .collect();
        let out = t.link(&generated.iter().collect::<Vec<_>>(), &["--export=result"], linker);
        assert_eq!(execute(&out, "e.result(20)"), json!(42), "{linker:?}");
    }
}
