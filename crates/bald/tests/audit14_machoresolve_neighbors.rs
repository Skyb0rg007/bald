#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::dylib_commands;
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::process::Command;

#[test]
fn original_strong_ir_reference_promotes_native_weak_import_after_optimization() {
    assert!(have_tools(), "clang and LLVM tools are required for this regression");
    let t = Md::new();
    let root = t.path("sdk");
    std::fs::create_dir_all(root.join("usr/lib")).unwrap();
    for (file, install, symbols) in
        [("libSystem.tbd", "libSystem.B.dylib", "dyld_stub_binder"), ("libnew.tbd", "libnew.dylib", "_newapi")]
    {
        std::fs::write(
            root.join("usr/lib").join(file),
            format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\n\
             install-name: '/usr/lib/{install}'\nexports:\n  - targets: [ arm64-macos, x86_64-macos ]\n    symbols: [ {symbols} ]\n...\n"
            ),
        )
        .unwrap();
    }
    for arch in ["arm64", "x86_64"] {
        for strong_history in [false, true] {
            let tag = format!("{arch}_{strong_history}");
            let target = format!("{arch}-apple-macos11");
            let main = t.compile(
                &["clang", "-target", &target],
                &format!("main_{tag}.c"),
                "extern int newapi(void) __attribute__((weak_import));\n\
                 int main(void) { return newapi ? newapi() : 0; }\n",
                &["-O1"],
            );
            let mut inputs = vec![main];
            if strong_history {
                inputs.push(t.compile(
                    &["clang", "-target", &target],
                    &format!("unused_{tag}.c"),
                    "__attribute__((visibility(\"hidden\"))) int unused(void) {\n\
                     extern int newapi(void); return newapi(); }\n",
                    &["-O1", "-flto"],
                ));
            }
            for (who, linker) in [("reference", reference_lld_path(Flavor::Ld64Lld)), ("bald", bald_executable())] {
                let image = t.path(&format!("{who}_{tag}"));
                let output = Command::new(linker)
                    .env("BALD_CACHE", "0")
                    .args(["-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-syslibroot"])
                    .arg(&root)
                    .arg("-o")
                    .arg(&image)
                    .args(&inputs)
                    .arg(root.join("usr/lib/libnew.tbd"))
                    .arg("-lSystem")
                    .output()
                    .unwrap();
                assert_success(&output, who);
                let data = std::fs::read(&image).unwrap();
                let commands = dylib_commands(&data);
                let loads: Vec<_> = commands.iter().filter(|command| command.name == "/usr/lib/libnew.dylib").collect();
                assert_eq!(loads.len(), 1, "{who} {tag}: exactly one libnew dependency");
                assert_eq!(loads[0].cmd, if strong_history { 0xc } else { 0x8000_0018 }, "{who} {tag}");
                let symbols = Command::new("llvm-nm").arg("-m").arg(&image).output().unwrap();
                assert_success(&symbols, "llvm-nm");
                let text = String::from_utf8(symbols.stdout).unwrap();
                assert!(text.lines().any(|line| line.contains("_newapi")), "{who} {tag}");
                let weak_symbol = text.lines().any(|line| line.contains("_newapi") && line.contains("weak"));
                assert_eq!(weak_symbol, !strong_history, "{who} {tag}");
            }
        }
    }
}
