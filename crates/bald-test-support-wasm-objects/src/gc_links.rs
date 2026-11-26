//! Links of GC objects by bald in 32- or 64-bit memory mode, run under
//! Node.

use crate::gc_objects::{GcObject, I32, func, gc_object};
use crate::{Linker, cat, execute, name, node_runs_wasm64, section, vec};
use bald_test_support_base::elf_tools::available;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Output;

/// Calls `e.result()` twice: the first result, if the second call traps.
pub const RESULT_THEN_TRAP: &str = "(()=>{const n=e.result();try{e.result();return 'missing trap'}\
     catch(x){return x instanceof WebAssembly.RuntimeError?n:'wrong error'}})()";

/// The memory widths under test: wasm32, then memory64.
pub const WIDTHS: [bool; 2] = [false, true];

/// An `ar` archive holding `member` as `member.o`.
pub fn archive_bytes(member: &[u8]) -> Vec<u8> {
    let header = format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "member.o/", 0, 0, 0, 100644, member.len());
    let padding: &[u8] = if member.len() % 2 == 1 { b"\n" } else { b"" };
    cat(&[b"!<arch>\n", header.as_bytes(), member, padding])
}

/// 70 function types, so that later objects' types move to two-byte
/// indices.
pub fn padding_types() -> Vec<Vec<u8>> {
    (0..70).map(|n| func(&vec![I32; n], &[])).collect()
}

/// Runs `test` in each memory width whose tools exist.
pub fn each_width(tools: &[&str], test: impl Fn(&GcLinks)) {
    for wide in WIDTHS {
        if let Some(links) = GcLinks::new(wide, tools) {
            test(&links);
        }
    }
}

pub struct GcLinks {
    dir: tempfile::TempDir,
    pub wide: bool,
}

impl GcLinks {
    /// A scratch directory when Node, `tools` and (for `wide`) a Node that
    /// runs memory64 exist.
    pub fn new(wide: bool, tools: &[&str]) -> Option<Self> {
        for tool in ["node"].iter().chain(tools) {
            if !available(tool) {
                eprintln!("skipping: {tool} not available");
                return None;
            }
        }
        if wide && !node_runs_wasm64() {
            return None;
        }
        Some(GcLinks { dir: tempfile::tempdir().unwrap(), wide })
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Writes `label.o` with this mode's memory width.
    pub fn object(&self, label: &str, spec: GcObject) -> PathBuf {
        gc_object(self.dir.path(), label, &GcObject { memory64: self.wide, ..spec })
    }

    /// A memory address constant (`i32.const 0` or `i64.const 0`).
    pub fn pointer(&self) -> [u8; 2] {
        [if self.wide { 0x42 } else { 0x41 }, 0]
    }

    pub fn try_link(&self, objects: &[PathBuf], flags: &[&str], output: &str) -> Output {
        let mut command = Linker::Bald.command();
        if self.wide {
            command.arg("-mwasm64");
        }
        command.arg("--no-entry").args(flags).args(objects).arg("-o").arg(self.path(output));
        command.output().unwrap()
    }

    pub fn link(&self, objects: &[PathBuf], flags: &[&str], output: &str) -> PathBuf {
        let result = self.try_link(objects, flags, output);
        assert!(result.status.success(), "{flags:?}: {}", String::from_utf8_lossy(&result.stderr));
        self.path(output)
    }

    /// The diagnostics of a link into `out.wasm` that must fail without a
    /// panic.
    pub fn link_error(&self, objects: &[PathBuf], flags: &[&str]) -> String {
        let result = self.try_link(objects, flags, "out.wasm");
        let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
        assert!(!result.status.success(), "{flags:?} succeeded");
        assert!(!stderr.contains("panicked"), "{stderr}");
        stderr
    }

    /// The diagnostics of a link into `output` that must fail and leave the
    /// previous `output` in place.
    pub fn preserved_error(&self, objects: &[PathBuf], flags: &[&str], output: &str) -> String {
        let path = self.path(output);
        std::fs::write(&path, b"previous output").unwrap();
        let result = self.try_link(objects, flags, output);
        let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
        assert!(!result.status.success(), "{flags:?} succeeded");
        assert!(!stderr.contains("panicked"), "{stderr}");
        assert_eq!(std::fs::read(&path).unwrap(), b"previous output", "{flags:?}");
        stderr
    }

    /// Links `objects` directly and after a partial link, each with and
    /// without compressed relocations, exporting `result`.
    pub fn roundtrips(&self, objects: &[PathBuf], flags: &[&str]) -> Vec<PathBuf> {
        let mut outputs = Vec::new();
        for partial in [false, true] {
            let inputs = if partial { vec![self.link(objects, &["-r"], "combined.o")] } else { objects.to_vec() };
            for compressed in [false, true] {
                let extra: &[&str] = if compressed { &["--compress-relocations", "--strip-all"] } else { &[] };
                let output = format!("out-{partial}-{compressed}.wasm");
                outputs.push(self.link(&inputs, &[&["--export=result"], flags, extra].concat(), &output));
            }
        }
        outputs
    }

    pub fn run(&self, path: &Path, expression: &str, imports: &str) -> Value {
        execute(path, expression, imports)
    }

    /// Asserts that `e.result()` returns 42.
    pub fn check(&self, path: &Path) {
        assert_eq!(self.run(path, "e.result()", "{}"), 42, "{}", path.display());
    }

    /// `env` imports for a shared or position-independent module: memory
    /// (instantiated from Wasm, to avoid the JS API's differing number and
    /// BigInt limits across memory64 engines), bases and a stack pointer.
    pub fn shared_env(&self) -> String {
        let memory = cat(&[
            b"\0asm\x01\0\0\0",
            &section(5, &[1, if self.wide { 4 } else { 0 }, 2]),
            &section(7, &vec(&[cat(&[&name("memory"), b"\x02\0"])])),
        ]);
        let bytes: Vec<String> = memory.iter().map(u8::to_string).collect();
        let (zero, value) = if self.wide { ("0n", "i64") } else { ("0", "i32") };
        format!(
            "memory:new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array([{}]))).exports.memory,\
             __memory_base:{zero},__table_base:{zero},__table_base32:0,\
             __stack_pointer:new WebAssembly.Global({{value:\"{value}\",mutable:true}},{zero})",
            bytes.join(",")
        )
    }
}

/// Instantiates the module at `provider` and names its export `export`,
/// for use as an import value.
pub fn instance_export(provider: &Path, export: &str) -> String {
    format!(
        "new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync({:?}))).exports.{export}",
        provider.display().to_string()
    )
}
