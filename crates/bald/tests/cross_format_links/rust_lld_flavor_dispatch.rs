//! bald run as `rust-lld -flavor <f>` links each format as it does under
//! that flavor's own driver name, on the command line or from a response
//! file; a flavor selector after other arguments is an error, as in LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use std::path::Path;
use std::process::{Command, Output};

fn run(t: &AsmLinks, program: &Path, lead: &[&str], wasm: bool, args: &[&str]) -> Output {
    let mut command = Command::new(program);
    command.args(lead);
    if !wasm {
        command.arg("--no-fork");
    }
    command.args(args).current_dir(t.path("")).env("BALD_CACHE", "0").output().unwrap()
}

#[test]
fn rust_lld_flavors_link_like_their_driver_names() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let start = ".text\n.globl _start\n_start: ret\n";
    let cases: [(&str, &str, &str, &[&str]); 4] = [
        ("gnu", "ld.lld", "x86_64-linux-gnu", &["--thinlto-cache-dir=thin-cache"]),
        ("link", "lld-link", "x86_64-windows-msvc", &["/entry:_start", "/subsystem:console"]),
        (
            "darwin",
            "ld64.lld",
            "x86_64-apple-macos",
            &["-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0", "-e", "_start", "-static"],
        ),
        ("wasm", "wasm-ld", "wasm32", &["--no-entry"]),
    ];
    for (flavor, name, target, flags) in cases {
        let wasm = flavor == "wasm";
        let object = if wasm {
            t.compile("clang", "f.c", &["--target=wasm32"], "int value(void){return 42;}")
        } else {
            t.obj_for("f", target, &[], start)
        };
        let output: &[&str] = if flavor == "link" { &["/out:out"] } else { &["-o", "out"] };
        let args = [flags, &[&object], output].concat();
        for response in [false, true] {
            let images: Vec<Vec<u8>> = [(t.bald(name), &[][..]), (t.bald("rust-lld"), &["-flavor", flavor])]
                .iter()
                .map(|(program, lead)| {
                    let args = if response {
                        t.write("args.rsp", &args.join(" "));
                        vec!["@args.rsp"]
                    } else {
                        args.clone()
                    };
                    let result = run(&t, program, lead, wasm, &args);
                    assert!(result.status.success(), "{flavor} {lead:?}: {}", String::from_utf8_lossy(&result.stderr));
                    std::fs::read(t.path("out")).unwrap()
                })
                .collect();
            assert!(images[0] == images[1], "{flavor}, response={response}");
        }
    }
    let late = run(&t, &t.bald("rust-lld"), &[], false, &["entry.o", "-flavor", "gnu", "-o", "late"]);
    assert!(!late.status.success());
}
