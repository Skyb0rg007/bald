//! What the linker checks itself (object contracts, shared-library
//! interfaces) versus what it leaves to the engine's program validation
//! (function bodies).

use bald_test_support_wasm_objects::{Linker, blob, cat, name, section, u, validates};
use std::path::{Path, PathBuf};
use std::process::Output;

const MAGIC: &[u8] = b"\0asm\x01\0\0\0";
const RESULT_TYPE: &[u8] = b"\x01\x60\0\x01\x7f";

fn custom(label: &str, payload: &[u8]) -> Vec<u8> {
    section(0, &cat(&[&name(label), payload]))
}

fn linking(symbols: &[u8]) -> Vec<u8> {
    custom("linking", &cat(&[b"\x02", &section(8, symbols)]))
}

/// An object defining `result` with `body`.
fn object_bytes(body: &[u8]) -> Vec<u8> {
    cat(&[
        MAGIC,
        &section(1, RESULT_TYPE),
        &section(3, b"\x01\0"),
        &section(10, &cat(&[b"\x01", &blob(body)])),
        &linking(&cat(&[b"\x01\0\0\0", &blob(b"result")])),
    ])
}

/// Objects whose symbol or relocation tables break the object contract.
fn broken_objects() -> Vec<(&'static str, Vec<u8>)> {
    let prefix = cat(&[
        MAGIC,
        &section(1, RESULT_TYPE),
        &section(3, b"\x01\0"),
        &section(5, &[1, 0, 1]),
        &section(10, &cat(&[b"\x01", &blob(b"\0\x41\x2a\x0b")])),
        &section(11, &cat(&[b"\x01\0\x41\0\x0b", &blob(&[0; 8])])),
    ]);
    let symbols = cat(&[b"\x02\0\0\0", &blob(b"result"), b"\x01\0", &blob(b"value"), b"\0\0\x08"]);
    let metadata = linking(&symbols);
    let relocated = |record: &[u8]| cat(&[&prefix, &metadata, &custom("reloc.DATA", &cat(&[&u(4), &u(1), record]))]);
    vec![
        ("invalid-defined-function", cat(&[&prefix, &linking(&cat(&[b"\x01\0\0", &u(u32::MAX), &blob(b"result")]))])),
        ("invalid-relocation-symbol", relocated(&cat(&[b"\x05", &u(6), &u(u32::MAX), &u(0)]))),
        ("invalid-relocation-offset", relocated(&cat(&[b"\x05", &u(u32::MAX), &u(1), &u(0)]))),
        ("invalid-relocation-type", relocated(&cat(&[b"\x06", &u(6), &u(u32::MAX)]))),
        ("unpadded-relocation", relocated(&cat(&[b"\x03", &u(6), &u(1), &u(0)]))),
    ]
}

struct Contract {
    dir: tempfile::TempDir,
}

impl Contract {
    fn new() -> Option<Self> {
        if !bald_test_support_base::elf_tools::available("node") {
            eprintln!("skipping: node not available");
            return None;
        }
        Some(Contract { dir: tempfile::tempdir().unwrap() })
    }

    fn path(&self, label: &str) -> PathBuf {
        self.dir.path().join(label)
    }

    fn source(&self) -> PathBuf {
        self.path("input.o")
    }

    fn output(&self) -> PathBuf {
        self.path("output.wasm")
    }

    fn link(&self, flags: &[&str]) -> Output {
        let mut command = Linker::Bald.command();
        command.args(["--no-entry", "--no-gc-sections"]).args(flags).arg(self.source()).arg("-o").arg(self.output());
        command.output().unwrap()
    }

    fn link_ok(&self, flags: &[&str]) {
        let result = self.link(flags);
        assert!(result.status.success(), "{flags:?}: {}", String::from_utf8_lossy(&result.stderr));
    }
}

#[test]
fn invalid_function_bodies_link_and_are_left_to_the_validator() {
    let Some(c) = Contract::new() else { return };
    let modes: [&[&str]; 7] = [
        &[],
        &["--strip-all"],
        &["--build-id=sha1"],
        &["-r"],
        &["--shared"],
        &["--pie"],
        &["--compress-relocations", "--strip-all"],
    ];
    let bodies: [&[u8]; 6] =
        [b"\0\x1a\x41\x2a\x0b", b"\0\x42\x2a\x0b", b"\0\x20\x63\x0b", b"\0\x0c\x63\x0b", b"\0\xff\x0b", b"\0\x41\x2a"];
    for mode in modes {
        for body in bodies {
            std::fs::write(c.source(), object_bytes(body)).unwrap();
            c.link_ok(mode);
            assert!(!validates(&c.output()), "{mode:?} {body:x?}");
        }
    }
}

#[test]
fn valid_function_bodies_give_valid_outputs() {
    let Some(c) = Contract::new() else { return };
    std::fs::write(c.source(), object_bytes(b"\0\x41\x2a\x0b")).unwrap();
    let modes: [&[&str]; 6] = [&[], &["-r"], &["--shared"], &["--pie"], &["--strip-all"], &["--build-id=sha1"]];
    for mode in modes {
        c.link_ok(mode);
        assert!(validates(&c.output()), "{mode:?}");
    }
}

/// These errors come from object parsing, independently of any verifier.
#[test]
fn object_contract_violations_are_always_diagnosed() {
    let Some(c) = Contract::new() else { return };
    for (label, bytes) in broken_objects() {
        std::fs::write(c.source(), bytes).unwrap();
        std::fs::write(c.output(), b"previous").unwrap();
        let result = c.link(&[]);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success(), "{label}");
        assert!(!stderr.contains("linked WebAssembly module failed validation"), "{label}: {stderr}");
        assert_eq!(std::fs::read(c.output()).unwrap(), b"previous", "{label}");
    }
}

/// A shared library whose export `export` names function `index`, which
/// has an invalid body.
fn shared_library(path: &Path, index: u32) {
    let bytes = cat(&[
        MAGIC,
        &custom("dylink.0", b"\x01\x04\0\0\0\0"),
        &section(1, RESULT_TYPE),
        &section(3, b"\x01\0"),
        &section(7, &cat(&[b"\x01", &blob(b"other"), b"\0", &u(index)])),
        &section(10, &cat(&[b"\x01", &blob(b"\0\x1a\x41\x2a\x0b")])),
    ]);
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn shared_library_interfaces_are_checked_but_bodies_are_opaque() {
    let Some(c) = Contract::new() else { return };
    let library = c.path("library.so");
    let library_flag = library.to_str().unwrap();
    std::fs::write(c.source(), object_bytes(b"\0\x41\x2a\x0b")).unwrap();
    shared_library(&library, 0);
    c.link_ok(&["--shared", library_flag]);
    assert!(!validates(&library));
    assert!(validates(&c.output()));
    std::fs::write(c.output(), b"previous").unwrap();
    shared_library(&library, 99);
    let result = c.link(&["--shared", library_flag]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("export index"));
    assert_eq!(std::fs::read(c.output()).unwrap(), b"previous");
}

#[test]
fn default_links_have_no_validation_phase() {
    let Some(c) = Contract::new() else { return };
    let body = cat(&[b"\0", &vec![1; 1024 * 1024], b"\x41\x2a\x0b"]);
    std::fs::write(c.source(), object_bytes(&body)).unwrap();
    let trace = c.path("trace.json");
    let trace_flag = format!("--time-trace={}", trace.display());
    for flags in [&[][..], &["--strip-all"]] {
        c.link_ok(&[flags, &["--threads=4", &trace_flag]].concat());
        let events: serde_json::Value = serde_json::from_slice(&std::fs::read(&trace).unwrap()).unwrap();
        let names: Vec<&str> =
            events["traceEvents"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap_or("")).collect();
        assert!(!names.iter().any(|name| name.contains("validation")), "{flags:?}: {names:?}");
    }
}
