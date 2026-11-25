#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::dylib_commands;
use bald_test_support_macho::macho::{Md, assert_success, have_clangxx, have_tools};
use bald_test_support_pe::pe::{P, has, run};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";

/// A libSystem stub exporting what thread-local variables need.
fn libsystem(t: &Md) -> PathBuf {
    let path = t.path("libSystem.tbd");
    std::fs::write(
        &path,
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             exports:\n  - targets: {TARGETS}\n    symbols: [ __tlv_bootstrap, dyld_stub_binder ]\n...\n"
        ),
    )
    .unwrap();
    path
}

fn ld64(linker: &Path, arch: &str, out: &Path, inputs: &[&Path]) -> Output {
    Command::new(linker)
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-o"])
        .arg(out)
        .args(inputs)
        .output()
        .unwrap()
}

/// clang emits the TLS init function `__ZTH11trace_depth` as a weak hidden
/// alias of the unit's `__tls_init`; the Mach-O writer drops the alias's
/// weakness, so the native object defines it as a strong private external while
/// the bitcode symbol table still says weak. ld64.lld 23 (and 18) lets the
/// native strong definition win and gives the bitcode copy to LTO as
/// non-prevailing (`-r=a.o,__ZTH11trace_depth,lx` in `-save-temps`), so the
/// generated object only references it and the link succeeds in either input
/// order. (Ordinary weak functions and variables survive the same misresolution
/// because their generated copies stay weak.)
#[test]
fn ld64_lto_weak_tls_init_alias_beside_a_native_strong_alias_links() {
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if !have_tools() || !have_clangxx() || !reference.is_file() {
        eprintln!("skipping: clang++, llvm tools or ld64.lld 23 missing");
        return;
    }
    let t = Md::new();
    let system = libsystem(&t);
    let library = "int next_id();\n\
                   __attribute__((weak)) thread_local int trace_depth = 1;\n\
                   thread_local int lib_id = next_id();\n\
                   int lib_value() { return trace_depth + lib_id; }\n";
    let app = "int next_id();\n\
               __attribute__((weak)) thread_local int trace_depth = 1;\n\
               thread_local int app_id = next_id();\n\
               int lib_value();\n\
               int next_id() { static int n; return ++n; }\n\
               int main() { return lib_value() + trace_depth + app_id; }\n";
    let bald = bald_executable();
    let mut wrong = Vec::new();
    let mut linked = 0;
    for arch in ["arm64", "x86_64"] {
        let triple = format!("{arch}-apple-macos11");
        let target = ["clang++", "-target", triple.as_str()];
        let native = t.compile(&target, &format!("app-{arch}.cpp"), app, &["-O1", "-fvisibility=hidden"]);
        for mode in ["-flto", "-flto=thin"] {
            let label = format!("{arch}{}", mode.replace('=', "-"));
            let ir = t.compile(&target, &format!("lib{label}.cpp"), library, &["-O1", "-fvisibility=hidden", mode]);
            for (order, inputs) in [("lib-app", [&ir, &native]), ("app-lib", [&native, &ir])] {
                let inputs = [inputs[0].as_path(), inputs[1].as_path(), system.as_path()];
                let lld = ld64(&reference, arch, &t.path(&format!("{label}-{order}.lld")), &inputs);
                if !lld.status.success() {
                    continue;
                }
                linked += 1;
                let ours = ld64(&bald, arch, &t.path(&format!("{label}-{order}.bald")), &inputs);
                if !ours.status.success() {
                    wrong.push(format!("{label} {order}: {}", String::from_utf8_lossy(&ours.stderr).trim()));
                }
            }
        }
    }
    assert!(linked > 0, "ld64.lld 23 linked none of the mixed programs");
    assert!(wrong.is_empty(), "ld64.lld 23 links these, bald refuses:\n{}", wrong.join("\n"));
}

/// Install names of the dylibs `image` loads (`LC_LOAD_DYLIB` and
/// `LC_LOAD_WEAK_DYLIB`).
fn loaded_dylibs(image: &Path) -> Vec<String> {
    let data = std::fs::read(image).unwrap();
    dylib_commands(&data).into_iter().filter(|command| command.cmd != 0xd).map(|command| command.name).collect()
}

/// ld64.lld 23 decides that a dylib is used from symbol resolution: the weak
/// default's undefined `x_log` resolved to `libx.dylib` before the
/// application's strong `report` coalesced the default away, so libx "supplied
/// symbols during the link" and keeps its `LC_LOAD_DYLIB`, in either input
/// order, arm64 and x86-64.
#[test]
fn ld64_dead_strip_dylibs_keeps_a_dylib_only_a_coalesced_weak_default_used() {
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if !have_tools() || !reference.is_file() {
        eprintln!("skipping: clang/llvm tools or ld64.lld 23 missing");
        return;
    }
    let t = Md::new();
    let mut tbds = Vec::new();
    for (file, install, symbols) in
        [("libSystem.tbd", "libSystem.B.dylib", "_puts, dyld_stub_binder"), ("libx.tbd", "libx.dylib", "_x_log")]
    {
        let path = t.path(file);
        std::fs::write(
            &path,
            format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/{install}'\n\
                 exports:\n  - targets: {TARGETS}\n    symbols: [ {symbols} ]\n...\n"
            ),
        )
        .unwrap();
        tbds.push(path);
    }
    let library = "void x_log(const char *);\n\
                   __attribute__((weak)) void report(const char *m) { x_log(m); }\n\
                   void lib_run(void) { report(\"run\"); }\n";
    let app = "int puts(const char *);\n\
               void report(const char *m) { puts(m); }\n\
               void lib_run(void);\n\
               int main(void) { lib_run(); return 0; }\n";
    let bald = bald_executable();
    let mut wrong = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let triple = format!("{arch}-apple-macos11");
        let target = ["clang", "-target", triple.as_str()];
        let library = t.compile(&target, &format!("lib-{arch}.c"), library, &["-O1"]);
        let app = t.compile(&target, &format!("app-{arch}.c"), app, &["-O1"]);
        for (order, objects) in [("lib-app", [&library, &app]), ("app-lib", [&app, &library])] {
            let mut loads = Vec::new();
            for (who, linker) in [("lld", &reference), ("bald", &bald)] {
                let out = t.path(&format!("{arch}-{order}.{who}"));
                let output = Command::new(linker)
                    .env("BALD_CACHE", "0")
                    .args(["-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-dead_strip_dylibs", "-o"])
                    .arg(&out)
                    .args(objects)
                    .args(&tbds)
                    .output()
                    .unwrap();
                assert_success(&output, &format!("{who} {arch} {order}"));
                loads.push(loaded_dylibs(&out));
            }
            assert!(
                loads[0].iter().any(|name| name == "/usr/lib/libx.dylib"),
                "ld64.lld 23 {arch} {order} keeps libx: {:?}",
                loads[0]
            );
            if loads[0] != loads[1] {
                wrong.push(format!("{arch} {order}: ld64.lld {:?}, bald {:?}", loads[0], loads[1]));
            }
        }
    }
    assert!(wrong.is_empty(), "-dead_strip_dylibs load commands differ:\n{}", wrong.join("\n"));
}

/// Compile C `source` (written to `name`) with clang for `target`.
fn cc_pe(t: &P, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new("clang")
        .arg(format!("--target={target}"))
        .args(["-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// MinGW `ld.lld -u plugin_name` reaches the COFF driver as
/// `-includeoptional:plugin_name`, which LLD applies only after every input has
/// been read, and only if the name is still lazy then (lld-link's own
/// `/includeoptional:` the same). `rm.o`'s reference to `lib_entry` has already
/// loaded the bitcode member defining `plugin_name`, so LLD 23 loads nothing
/// from `a0.a` and links, for both drivers, full and thin LTO.
#[test]
fn lld_optional_include_already_defined_by_a_bitcode_member_loads_nothing() {
    if !has("clang") || !has("llvm-ar") {
        eprintln!("skipping: clang or llvm-ar missing");
        return;
    }
    let t = P::new();
    let mut wrong = Vec::new();
    let mut linked = 0;
    for target in ["x86_64-w64-mingw32", "x86_64-pc-windows-msvc"] {
        let msvc = target.ends_with("msvc");
        let reference = reference_lld_path(if msvc { Flavor::LldLink } else { Flavor::LdLld });
        if !reference.is_file() {
            eprintln!("skipping: no reference LLD");
            return;
        }
        let start = cc_pe(
            &t,
            target,
            &format!("rm-{target}.c"),
            "int lib_entry(void);\nint mainCRTStartup(void) { return lib_entry(); }\n",
            &[],
        );
        let native = cc_pe(&t, target, &format!("r2-{target}.c"), "const char *plugin_name = \"native\";\n", &[]);
        let fallback = t.path(&format!("a0-{target}.a"));
        let _ = std::fs::remove_file(&fallback);
        run(Command::new("llvm-ar").arg("rcs").arg(&fallback).arg(&native));
        for mode in ["-flto", "-flto=thin"] {
            let label = format!("{target}{}", mode.replace('=', "-"));
            let ir = cc_pe(
                &t,
                target,
                &format!("r1{label}.c"),
                "const char *plugin_name = \"lto\";\n\
                 int lib_entry(void) { return *(const char *volatile *)&plugin_name != 0; }\n",
                &[mode],
            );
            let library = t.path(&format!("a1{label}.a"));
            let _ = std::fs::remove_file(&library);
            run(Command::new("llvm-ar").arg("rcs").arg(&library).arg(&ir));
            let mut status = Vec::new();
            for (who, linker) in
                [("lld", reference.clone()), ("bald", bald_as(&t, if msvc { "lld-link" } else { "ld.lld" }))]
            {
                let image = t.path(&format!("{label}-{who}.exe"));
                let mut command = Command::new(linker);
                command.env("BALD_CACHE", "0");
                if msvc {
                    command
                        .args([
                            "/entry:mainCRTStartup",
                            "/subsystem:console",
                            "/nodefaultlib",
                            "/includeoptional:plugin_name",
                        ])
                        .arg(format!("/out:{}", image.display()));
                } else {
                    command.args(["-m", "i386pep", "--entry=mainCRTStartup", "-u", "plugin_name", "-o"]).arg(&image);
                }
                let out = command.args([&start, &fallback, &library]).output().unwrap();
                status.push((out.status.success(), String::from_utf8_lossy(&out.stderr).trim().to_owned()));
            }
            if !status[0].0 {
                continue;
            }
            linked += 1;
            if !status[1].0 {
                wrong.push(format!("{label}: {}", status[1].1));
            }
        }
    }
    assert!(linked > 0, "LLD 23 linked none of the programs");
    assert!(wrong.is_empty(), "LLD 23 links these, bald refuses:\n{}", wrong.join("\n"));
}

fn bald_as(t: &P, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}
