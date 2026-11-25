#![cfg(target_os = "linux")]
use std::ffi::OsStr;
use std::path::Path;

use crate::support::{wasm_compile_o1, wasm_link_output, wasm_setup};
use bald_test_support_wasm_reader::{leb, name};

/// The `module.field flags` rows of the `dylink.0` import-info subsection
/// (`WASM_DYLINK_IMPORT_INFO`, 4), which loaders such as Emscripten's read
/// to learn which imports may stay unresolved.
fn dylink_import_info(module: &Path) -> Vec<String> {
    let bytes = std::fs::read(module).unwrap();
    let mut at = 8;
    let mut rows = Vec::new();
    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        let size = leb(&bytes, &mut at) as usize;
        let end = at + size;
        if id == 0 && name(&bytes, &mut at) == "dylink.0" {
            while at < end {
                let kind = bytes[at];
                at += 1;
                let length = leb(&bytes, &mut at) as usize;
                let next = at + length;
                if kind == 4 {
                    for _ in 0..leb(&bytes, &mut at) {
                        let module = name(&bytes, &mut at);
                        let field = name(&bytes, &mut at);
                        let flags = leb(&bytes, &mut at);
                        rows.push(format!("{module}.{field} {flags:#x}"));
                    }
                }
                at = next;
            }
        }
        at = end;
    }
    rows
}

/// wasm-ld 23 lists an import in the `dylink.0` import-info subsection (weak
/// binding) only while the symbol is still undefined after resolution. A weak
/// reference (`__attribute__((weak)) extern int wd;`, `... int wf(void);`) that
/// a shared library on the link line defines resolves to that library's
/// definition, so the reference's PIE has no import info at all; without the
/// library it lists `env.wd` and `env.wf`. Emscripten's loader reads this
/// subsection into `weakImports` and then treats `GOT.mem.wd` and `env.wf` as
/// optional, so a side module that stops providing them is silently accepted
/// (address 0 / null) instead of failing with "undefined symbol".
#[test]
fn weak_reference_defined_by_a_shared_library_input_has_no_weak_import_info() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    let pic = ["-fPIC", "-fvisibility=default"];
    let lib = wasm_compile_o1(dir, "lib", "int wd = 5;\nint wf(void) { return 6; }\n", &pic);
    let main = wasm_compile_o1(
        dir,
        "main",
        "extern void puti(int);\n__attribute__((weak)) extern int wd;\n\
         __attribute__((weak)) extern int wf(void);\n\
         int main(void) { if (&wd) puti(wd); if (wf) puti(wf()); return 0; }\n",
        &pic,
    );
    let library = dir.join("libside.wasm");
    wasm_link_output(true, &[OsStr::new("-shared"), lib.as_os_str()], &library);
    let pie_args = |with_library: bool| {
        let mut args: Vec<&OsStr> = ["-pie", "--experimental-pic", "--import-memory", "--no-entry"]
            .into_iter()
            .chain(["--export=main", "--export-dynamic", "--unresolved-symbols=import-dynamic"])
            .map(OsStr::new)
            .collect();
        args.push(main.as_os_str());
        if with_library {
            args.push(library.as_os_str());
        }
        args
    };
    for with_library in [false, true] {
        let reference = dir.join(format!("ref-{with_library}.wasm"));
        let bald = dir.join(format!("bald-{with_library}.wasm"));
        wasm_link_output(true, &pie_args(with_library), &reference);
        wasm_link_output(false, &pie_args(with_library), &bald);
        assert_eq!(
            dylink_import_info(&bald),
            dylink_import_info(&reference),
            "dylink.0 weak import info, side module on the link line: {with_library}"
        );
    }
}
