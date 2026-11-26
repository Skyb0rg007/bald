//! GNU-mode PE links: a `.def` import library offers decorated stdcall and
//! fastcall names, and `-Ttext-segment` does not move the PE image base.

use crate::lld_link_discard_and_export_all::compile;
use crate::lld_link_discard_and_export_all::lld_link;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use bald_test_support_base::bald_executable;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::Command;

fn gnu(f: &Fixture, inputs: &[&PathBuf], flags: &[&str]) {
    let output = Command::new(bald_executable())
        .current_dir(f.t.dir.path())
        .env("BALD_CACHE", "0")
        .args(["--no-fork", "--threads=1"])
        .args(flags)
        .args(inputs)
        .arg("-o")
        .arg(f.path("out.exe"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{flags:?}: {}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn fixup_exports_offer_decorated_imports() {
    if !available(&["llvm-nm"]) {
        return;
    }
    let f = Fixture::new();
    let object = compile(
        &f,
        "stdcall",
        "int __stdcall SFun(int a,int b){return a-b;} int __fastcall FFun(int a,int b){return a*b;}",
        "i686-w64-windows-gnu",
        &[],
    );
    let definition = f.path("exports.def");
    std::fs::write(&definition, "LIBRARY sd.dll\nEXPORTS\n SFun\n FFun\n").unwrap();
    let library = f.path("libsd.a");
    let implib = format!("--out-implib={}", library.display());
    gnu(&f, &[&object, &definition], &["-m", "i386pe", "-shared", &implib, "--entry=0"]);
    let symbols = f.tool("llvm-nm", &[library.as_os_str()]);
    let symbols = String::from_utf8_lossy(&symbols.stdout);
    for symbol in ["_SFun@8", "__imp__SFun@8", "@FFun@8", "__imp_@FFun@8"] {
        assert!(symbols.lines().any(|line| line.ends_with(&format!(" {symbol}"))), "{symbol}:\n{symbols}");
    }
    let client = compile(
        &f,
        "client",
        "int __fastcall FFun(int,int); int __stdcall SFun(int,int); int start(void){return FFun(6,7)+SFun(3,2);}",
        "i686-w64-windows-gnu",
        &[],
    );
    let output =
        lld_link(&f, Linker::Bald, &[&client, &library], &["/nodefaultlib", "/entry:start", "/subsystem:console"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn text_segment_does_not_set_the_pe_image_base() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let source = f.path("pe.s");
    std::fs::write(&source, ".globl start\nstart: ret\n").unwrap();
    let object = f.path("pe.o");
    let args: [&OsStr; 5] =
        ["--target=x86_64-w64-windows-gnu".as_ref(), "-c".as_ref(), source.as_ref(), "-o".as_ref(), object.as_ref()];
    f.tool("clang", &args);
    for text in
        [&["-Ttext-segment=0x140200000"][..], &["-Ttext-segment", "0x140200000"], &["--Ttext-segment=0x140200000"]]
    {
        let base = ["--image-base=0x150000000"];
        for (options, expected) in [
            (text.to_vec(), 0x1_4000_0000),
            ([&base, text].concat(), 0x1_5000_0000),
            ([text, &base].concat(), 0x1_5000_0000),
        ] {
            gnu(&f, &[&object], &[&["-m", "i386pep", "--entry=start"][..], &options].concat());
            assert_eq!(Image::read(&f.path("out.exe")).base, expected, "{options:?}");
        }
    }
}
