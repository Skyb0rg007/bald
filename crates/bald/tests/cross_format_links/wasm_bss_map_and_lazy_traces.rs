#![cfg(target_os = "linux")]
//! WebAssembly outputs compared with wasm-ld: zero-initialized data left
//! out of a PIE's DATA section, `--Map` nesting and `--trace-symbol` reports
//! of archive members.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;

/// `wasm.o`, a PIC object with initialized data and 4 KiB of zeros.
fn setup() -> Option<AsmLinks> {
    let t = AsmLinks::ready(&["clang", "llvm-readobj", "llvm-ar"], false)?;
    t.compile(
        "clang",
        "wasm.c",
        &["--target=wasm32", "-fPIC", "-O1"],
        "int initialized=7; int zeros[1024]; int get(void) { return initialized + zeros[0]; }",
    );
    std::fs::rename(t.path("wasm.c.o"), t.path("wasm.o")).unwrap();
    Some(t)
}

#[test]
fn a_pie_leaves_zero_initialized_data_out_of_its_data_section() {
    let Some(t) = setup() else { return };
    for linker in t.lld_pair(Flavor::WasmLd) {
        t.run_ok(&linker, &["-pie", "--no-entry", "--export=get", "-o", "out", "wasm.o"]);
        let sections = t.tool("llvm-readobj", &["--sections", "out"]);
        let data = sections.split("Type: DATA").nth(1).unwrap().split('}').next().unwrap();
        let size: u64 = data.split("Size: ").nth(1).unwrap().split_whitespace().next().unwrap().parse().unwrap();
        assert!(size < 64, "{}: {size}", linker.display());
    }
}

#[test]
fn map_files_nest_functions_and_data_under_their_sections() {
    let Some(t) = setup() else { return };
    let symbol_row = |line: &str| {
        let Some(rest) = line.strip_suffix("get") else { return false };
        let head = rest.trim_end_matches(' ');
        let fields: Vec<&str> = head.split_whitespace().collect();
        rest.len() - head.len() == 17
            && matches!(fields[..], ["-", a, b] if [a, b].iter().all(|f| f.chars().all(|c| c.is_ascii_hexdigit())))
    };
    for linker in t.lld_pair(Flavor::WasmLd) {
        t.run_ok(&linker, &["--no-entry", "--export=get", "--Map=out.map", "-o", "out", "wasm.o"]);
        let text = std::fs::read_to_string(t.path("out.map")).unwrap();
        let at =
            |needle: &str| text.find(needle).unwrap_or_else(|| panic!("{}: no {needle}\n{text}", linker.display()));
        assert!(at(" CODE") < at("wasm.o:(get)") && at("wasm.o:(get)") < at(" DATA"), "{}\n{text}", linker.display());
        assert!(text.lines().any(symbol_row), "{}\n{text}", linker.display());
        assert!(text.contains("wasm.o:(.data.initialized)"), "{}", linker.display());
    }
}

#[test]
fn traces_report_a_lazy_definition_only_before_a_reference() {
    let Some(t) = setup() else { return };
    t.compile("clang", "caller.c", &["--target=wasm32"], "extern int get(void); int caller(void) { return get(); }");
    t.tool("llvm-ar", &["rcs", "values.a", "wasm.o"]);
    for inputs in [["caller.c.o", "values.a"], ["values.a", "caller.c.o"]] {
        let traces: Vec<Vec<String>> = t
            .lld_pair(Flavor::WasmLd)
            .iter()
            .map(|linker| {
                let output = t.run_ok(
                    linker,
                    &[&["--no-entry", "--export=caller", "--trace-symbol=get", "-o", "out"][..], &inputs].concat(),
                );
                let text = [output.stdout, output.stderr].concat();
                let mut lines: Vec<String> = String::from_utf8_lossy(&text)
                    .lines()
                    .filter(|line| line.contains(" get"))
                    .map(str::to_owned)
                    .collect();
                lines.sort();
                lines
            })
            .collect();
        assert_eq!(traces[0], traces[1], "{inputs:?}");
        let lazy = traces[1].iter().filter(|line| line.contains("lazy definition")).count();
        assert_eq!(lazy, usize::from(inputs[0] == "values.a"), "{inputs:?}: {:?}", traces[1]);
    }
}
