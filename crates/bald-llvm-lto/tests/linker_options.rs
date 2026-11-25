//! Serialized COFF directives must agree with LLVM's eager metadata reader.
use bald_llvm_lto::{Session, native::NativeInput};
use bald_test_support_lto::audit::Toolchain;
use std::{fs, process::Command};

#[test]
fn cached_coff_directives_match_eager_reader_with_and_without_symbols() {
    let Some(toolchain) = Toolchain::discover() else { return };
    let session = Session::open(&toolchain.library).unwrap();
    let dir = tempfile::tempdir().unwrap();
    for mode in ["-flto=full", "-flto=thin"] {
        for directives in [false, true] {
            let source = dir.path().join("input.c");
            let bitcode = dir.path().join("input.bc");
            fs::write(&source, if directives {
                "#pragma comment(lib, \"space name.lib\")\n#pragma comment(linker, \"/alternatename:alias=target\")\nint answer(void) { return 42; }"
            } else { "int answer(void) { return 42; }" }).unwrap();
            assert!(
                Command::new(&toolchain.clang)
                    .args(["--target=x86_64-pc-windows-msvc", mode, "-c"])
                    .arg(&source)
                    .arg("-o")
                    .arg(&bitcode)
                    .status()
                    .unwrap()
                    .success()
            );
            let bytes = fs::read(bitcode).unwrap();
            let cached = bald_llvm_irsymtab::coff_linker_options(&bytes).expect("Clang's serialized COFF options");
            let stripped = bald_llvm_irsymtab::bitstream::without_symbol_tables(&bytes).unwrap().unwrap();
            assert!(bald_llvm_irsymtab::coff_linker_options(&stripped).is_none());
            let eager = NativeInput::new(&stripped);
            let expected = eager.linker_options(&session).unwrap();
            assert_eq!(cached, expected);
            assert_eq!(expected.is_empty(), !directives);
            if directives {
                let text = std::str::from_utf8(expected).unwrap();
                assert!(text.contains("space name.lib"), "{text}");
                assert!(text.contains("/alternatename:alias=target"), "{text}");
            }
            let native = NativeInput::new(&bytes);
            native.metadata(&session).unwrap();
            assert_eq!(native.linker_options(&session).unwrap(), expected);
            assert_eq!(native.linker_options(&session).unwrap(), expected);
        }
    }
}
