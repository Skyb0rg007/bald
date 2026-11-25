#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang, clang++ and the reference wasm-ld exist.
fn setup() -> Option<tempfile::TempDir> {
    for tool in ["clang", "clang++"] {
        if !tool_available(tool) {
            eprintln!("skipping: {tool} not available");
            return None;
        }
    }
    if !reference_lld_path(Flavor::WasmLd).exists() {
        eprintln!("skipping: reference wasm-ld not available");
        return None;
    }
    Some(tempfile::tempdir().unwrap())
}

/// Compiles `source` (C, or C++ when `extension` is `cpp`) for wasm32 with
/// `flags` into `dir/name.o`.
fn compile(dir: &Path, name: &str, extension: &str, source: &str, flags: &[&str]) -> PathBuf {
    let file = dir.join(format!("{name}.{extension}"));
    std::fs::write(&file, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let compiler = if extension == "cpp" { "clang++" } else { "clang" };
    let output = Command::new(compiler)
        .args(["--target=wasm32-unknown-unknown", "-c"])
        .args(flags)
        .arg(&file)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

fn link(reference: bool, args: &[&str], inputs: &[PathBuf], out: &Path) -> Output {
    let mut command = if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm");
        command
    };
    command.args(args).args(inputs).arg("-o").arg(out).output().unwrap()
}

fn link_both(dir: &Path, args: &[&str], inputs: &[PathBuf]) -> (Vec<u8>, Vec<u8>) {
    let mut modules = Vec::new();
    for (reference, out) in [(true, "reference.wasm"), (false, "bald.wasm")] {
        let out = dir.join(out);
        let output = link(reference, args, inputs, &out);
        assert!(
            output.status.success(),
            "{} link failed: {}",
            if reference { "reference" } else { "bald" },
            String::from_utf8_lossy(&output.stderr)
        );
        modules.push(std::fs::read(&out).unwrap());
    }
    let bald = modules.pop().unwrap();
    (modules.pop().unwrap(), bald)
}

fn leb(bytes: &[u8], at: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = bytes[*at];
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

fn name(bytes: &[u8], at: &mut usize) -> String {
    let length = leb(bytes, at) as usize;
    let text = String::from_utf8_lossy(&bytes[*at..*at + length]).into_owned();
    *at += length;
    text
}

/// The payload of the first section with this `id` (and, for custom
/// sections, this name).
fn section(module: &[u8], id: u8, custom: &str) -> Vec<u8> {
    let mut at = 8;
    while at < module.len() {
        let section_id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        let end = at + size;
        let mut body = at;
        if section_id == id && (id != 0 || name(module, &mut body) == custom) {
            return module[body..end].to_vec();
        }
        at = end;
    }
    Vec::new()
}

/// Skips a table type or memory type's limits.
fn limits(bytes: &[u8], at: &mut usize) {
    let flags = bytes[*at];
    *at += 1;
    leb(bytes, at);
    if flags & 1 != 0 {
        leb(bytes, at);
    }
}

/// The import section as `module.field:kind` strings, in order.
fn imports(module: &[u8]) -> Vec<String> {
    let payload = section(module, 2, "");
    if payload.is_empty() {
        return Vec::new();
    }
    let mut at = 0;
    let count = leb(&payload, &mut at);
    let mut imports = Vec::new();
    for _ in 0..count {
        let module_name = name(&payload, &mut at);
        let field = name(&payload, &mut at);
        let kind = payload[at];
        at += 1;
        let kind = match kind {
            0 => {
                leb(&payload, &mut at);
                "func"
            }
            1 => {
                at += 1;
                limits(&payload, &mut at);
                "table"
            }
            2 => {
                limits(&payload, &mut at);
                "memory"
            }
            3 => {
                at += 2;
                "global"
            }
            4 => {
                at += 1;
                leb(&payload, &mut at);
                "tag"
            }
            _ => panic!("unknown import kind {kind}"),
        };
        imports.push(format!("{module_name}.{field}:{kind}"));
    }
    imports
}

/// The names in name subsection `kind` (1 = functions), in index order.
fn names(module: &[u8], kind: u8) -> Vec<String> {
    let payload = section(module, 0, "name");
    let mut at = 0;
    while at < payload.len() {
        let id = payload[at];
        at += 1;
        let size = leb(&payload, &mut at) as usize;
        let end = at + size;
        if id == kind {
            let count = leb(&payload, &mut at);
            return (0..count)
                .map(|_| {
                    leb(&payload, &mut at);
                    name(&payload, &mut at)
                })
                .collect();
        }
        at = end;
    }
    Vec::new()
}

/// wasm-ld 23 writes a PIC module's imports (after the memory and table) in
/// symbol-table order whatever their kind: `ImportSection` keeps one list of
/// imported symbols, so an undefined exception tag such as `__cpp_exception`
/// (Clang emits it undefined in `-fPIC -fwasm-exceptions` objects) sits between
/// the functions the code names before and after it.
#[test]
fn pic_tag_imports_follow_symbol_order() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let object = compile(
        dir,
        "eh",
        "cpp",
        "struct E { int v; };\n\
         extern \"C\" void ext(int);\n\
         int thrower(int x) { if (x) throw E{x}; return 0; }\n\
         struct G { ~G() { ext(7); } };\n\
         extern \"C\" int run(int x) {\n\
           try { G g; return thrower(x); } catch (E &e) { return e.v; } catch (...) { return -1; }\n\
         }\n",
        &["-O1", "-fPIC", "-fwasm-exceptions", "-fvisibility=default"],
    );
    let (reference, bald) =
        link_both(dir, &["-pie", "--experimental-pic", "--no-entry", "--export=run", "--allow-undefined"], &[object]);
    let expected = imports(&reference);
    let tag = expected.iter().position(|i| i == "env.__cpp_exception:tag").unwrap();
    let personality = expected.iter().position(|i| i == "env._Unwind_CallPersonality:func").unwrap();
    assert!(tag < personality, "{expected:?}");
    assert_eq!(imports(&bald), expected);
}

#[test]
fn pic_tags_keep_earlier_declaration_ranks_of_preemptible_functions() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let flags = &["-O1", "-fPIC", "-fwasm-exceptions", "-fvisibility=default", "-fno-inline"];
    let first = compile(dir, "first", "cpp", "int foo(int); int keeper(int x) { return foo(x); }\n", flags);
    let second = compile(
        dir,
        "second",
        "cpp",
        "int run(int x) { try { if (x) throw x; return 0; }\n\
         catch (...) { extern int foo(int); return foo(x); } }\n\
         __attribute__((weak,visibility(\"default\"))) int foo(int x) { return x + 1; }\n",
        flags,
    );
    let (reference, bald) = link_both(dir, &["-shared", "--experimental-pic", "--allow-undefined"], &[first, second]);
    let expected = imports(&reference);
    let function = expected.iter().position(|name| name == "env._Z3fooi:func").unwrap();
    let tag = expected.iter().position(|name| name == "env.__cpp_exception:tag").unwrap();
    assert!(function < tag, "the early declaration owns the function's insertion: {expected:?}");
    assert_eq!(imports(&bald), expected);
}

/// wasm-ld 23 numbers its synthetic functions in creation order:
/// `__wasm_call_ctors`, then `__wasm_apply_data_relocs` (a PIC module with data
/// addresses), then `__wasm_init_memory` (passive segments with shared memory).
#[test]
fn shared_memory_pic_data_relocs_function_precedes_init_memory() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let object = compile(
        dir,
        "side",
        "c",
        "static int data[3] = {9, 8, 7};\n\
         int *pd = &data[1];\n\
         __attribute__((visibility(\"default\"))) int getd(void) { return *pd; }\n",
        &["-O1", "-fPIC", "-matomics", "-mbulk-memory"],
    );
    let (reference, bald) =
        link_both(dir, &["-shared", "--experimental-pic", "--shared-memory", "--max-memory=1048576"], &[object]);
    let expected = names(&reference, 1);
    assert_eq!(expected[..3], ["__wasm_call_ctors", "__wasm_apply_data_relocs", "__wasm_init_memory"], "{expected:?}");
    assert_eq!(names(&bald, 1), expected);
}

/// wasm-ld 23 registers a relocatable (`-r`) output's types as it does a final
/// link's (`Writer::calculateTypes`): first the signatures named by each
/// input's `R_WASM_TYPE_INDEX_LEB` relocations, in relocation order, then
/// imports and the defined functions' signatures.
#[test]
fn relocatable_type_section_follows_first_type_relocation() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let object = compile(
        dir,
        "calls",
        "c",
        "typedef void (*f1)(int); typedef void (*f0)(void); typedef int (*f2)(int, int);\n\
         f1 a; f0 b; f2 c;\n\
         void g(void) { a(1); }\n\
         int _start(void) { g(); b(); return c(1, 2); }\n",
        &["-O1", "-fno-inline"],
    );
    let (reference, bald) = link_both(dir, &["-r"], &[object]);
    let expected = section(&reference, 1, "");
    // (i32) -> (), then () -> (): the order of the first indirect calls.
    assert_eq!(expected.get(..7), Some(&[4, 0x60, 1, 0x7f, 0, 0x60, 0][..]), "{expected:02x?}");
    assert_eq!(section(&bald, 1, ""), expected, "type section");
}

/// With `--save-temps`, wasm-ld 23 saves the native object LTO compiled next to
/// the output (`out.wasm.lto.o` for full LTO; ThinLTO saves one object per
/// module), as ld.lld does (`out.lto.o`), alongside the intermediate bitcode
/// stages.
#[test]
fn save_temps_keeps_lto_object() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let first = compile(dir, "first", "c", "int f(int x) { return x * 3; }\n", &["-O2", "-flto"]);
    let second = compile(dir, "second", "c", "int f(int);\nint run(int x) { return f(x) + 1; }\n", &["-O2", "-flto"]);
    for (reference, sub) in [(true, "reference"), (false, "bald")] {
        let out_dir = dir.join(sub);
        std::fs::create_dir(&out_dir).unwrap();
        let out = out_dir.join("out.wasm");
        let output =
            link(reference, &["--no-entry", "--export=run", "--save-temps"], &[first.clone(), second.clone()], &out);
        assert!(output.status.success(), "{sub}: {}", String::from_utf8_lossy(&output.stderr));
        assert!(out_dir.join("out.wasm.0.0.preopt.bc").exists(), "{sub}: no bitcode stage");
        let object = out_dir.join("out.wasm.lto.o");
        assert!(object.exists(), "{sub}: no out.wasm.lto.o");
        assert_eq!(std::fs::read(&object).unwrap().get(..4), Some(&b"\0asm"[..]), "{sub}");
    }
}

/// The rows of a wasm-ld link map that follow the `GLOBAL` section line, up
/// to the next section line.
fn map_global_rows(map: &str) -> Vec<String> {
    let mut rows = Vec::new();
    let mut inside = false;
    for line in map.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() == 4 && fields[0] == "-" {
            inside = fields[3] == "GLOBAL";
            continue;
        }
        if inside {
            rows.push(fields.join(" "));
        }
    }
    rows
}

/// wasm-ld 23's `--Map` lists, under the `GLOBAL` section, the globals that
/// section defines (in an executable, the linker's own `__stack_pointer`); a
/// PIE or side module's GOT entries get no row, and imported globals are not in
/// the section at all.
#[test]
fn pie_map_lists_no_imported_globals() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let object = compile(
        dir,
        "main",
        "c",
        "extern void use(int *);\n\
         __attribute__((visibility(\"default\"))) int counter = 4;\n\
         __attribute__((visibility(\"default\"))) int *get(void) { return &counter; }\n\
         __attribute__((visibility(\"default\"))) int run(int x) {\n\
           int buf[4] = {x, 1, 2, 3}; use(buf); return buf[x & 3] + *get();\n\
         }\n",
        &["-O1", "-fPIC"],
    );
    let mut maps = Vec::new();
    for (reference, sub) in [(true, "reference"), (false, "bald")] {
        let map = dir.join(format!("{sub}.map"));
        let output = link(
            reference,
            &[
                "-pie",
                "--experimental-pic",
                "--no-entry",
                "--export=run",
                "--unresolved-symbols=import-dynamic",
                &format!("-Map={}", map.display()),
            ],
            std::slice::from_ref(&object),
            &dir.join(format!("{sub}.wasm")),
        );
        assert!(output.status.success(), "{sub}: {}", String::from_utf8_lossy(&output.stderr));
        let text = std::fs::read_to_string(&map).unwrap();
        assert!(text.lines().any(|line| line.ends_with(" GLOBAL")), "{sub}: no GLOBAL section\n{text}");
        maps.push(map_global_rows(&text));
    }
    assert_eq!(maps[0], Vec::<String>::new(), "reference GLOBAL rows");
    assert_eq!(maps[1], maps[0], "bald GLOBAL rows");
}

#[test]
fn save_temps_full_and_thin_keep_native_tasks_beside_their_lld_paths() {
    let Some(temp) = setup() else { return };
    for thin in [false, true] {
        for reference in [true, false] {
            let dir = temp.path().join(format!("{thin}-{reference}"));
            let inputs = dir.join("inputs");
            let outputs = dir.join("outputs");
            std::fs::create_dir_all(&inputs).unwrap();
            std::fs::create_dir(&outputs).unwrap();
            let flag = if thin { "-flto=thin" } else { "-flto" };
            let first = compile(&inputs, "first", "c", "int f(int x) { return x * 3; }", &["-O2", flag]);
            let second =
                compile(&inputs, "second.part", "c", "int f(int); int run(int x) { return f(x) + 1; }", &["-O2", flag]);
            let out = outputs.join("out.wasm");
            let expected = if thin {
                vec![inputs.join("out.wasm.lto.first.o"), inputs.join("out.wasm.lto.second.part.o")]
            } else {
                vec![outputs.join("out.wasm.lto.o")]
            };
            for path in &expected {
                std::fs::write(path, b"old native object").unwrap();
            }
            let output = link(reference, &["--no-entry", "--export=run", "--save-temps"], &[first, second], &out);
            assert!(
                output.status.success(),
                "thin={thin}, reference={reference}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            for path in expected {
                assert_eq!(std::fs::read(&path).unwrap().get(..4), Some(&b"\0asm"[..]), "{}", path.display());
            }
            assert!(outputs.join("out.wasm.0.0.preopt.bc").is_file());
            if thin {
                assert!(inputs.join("first.o.0.preopt.bc").is_file());
                assert!(inputs.join("second.part.o.0.preopt.bc").is_file());
            }
        }
    }
}

#[test]
fn failed_saved_lto_links_preserve_existing_image_native_and_bitcode() {
    let Some(temp) = setup() else { return };
    for thin in [false, true] {
        let dir = temp.path().join(thin.to_string());
        std::fs::create_dir(&dir).unwrap();
        let flag = if thin { "-flto=thin" } else { "-flto" };
        let object =
            compile(&dir, "main", "c", "int missing(int); int run(int x) { return missing(x); }", &["-O2", flag]);
        let out = dir.join("out.wasm");
        let native = dir.join(if thin { "out.wasm.lto.main.o" } else { "out.wasm.lto.o" });
        let bitcode = dir.join("out.wasm.0.0.preopt.bc");
        let module_stage = dir.join("main.o.0.preopt.bc");
        for path in [&out, &native, &bitcode, &module_stage] {
            std::fs::write(path, b"previous successful output").unwrap();
        }
        let output = link(false, &["--no-entry", "--export=run", "--save-temps"], &[object], &out);
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("missing"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        for path in [&out, &native, &bitcode, &module_stage] {
            assert_eq!(std::fs::read(path).unwrap(), b"previous successful output", "{}", path.display());
        }
    }
}

#[test]
fn saved_lto_publication_failure_preserves_other_existing_outputs() {
    let Some(temp) = setup() else { return };
    for thin in [false, true] {
        let dir = temp.path().join(thin.to_string());
        std::fs::create_dir(&dir).unwrap();
        let flag = if thin { "-flto=thin" } else { "-flto" };
        let object = compile(&dir, "main", "c", "int run(int x) { return x + 1; }", &["-O2", flag]);
        let out = dir.join("out.wasm");
        let native = dir.join(if thin { "out.wasm.lto.main.o" } else { "out.wasm.lto.o" });
        std::fs::create_dir(&native).unwrap();
        let bitcode = dir.join("out.wasm.0.0.preopt.bc");
        for path in [&out, &bitcode] {
            std::fs::write(path, b"previous successful output").unwrap();
        }
        let output = link(false, &["--no-entry", "--export=run", "--save-temps"], &[object], &out);
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("directory"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        for path in [&out, &bitcode] {
            assert_eq!(std::fs::read(path).unwrap(), b"previous successful output", "{}", path.display());
        }
        assert!(native.is_dir());
    }
}
