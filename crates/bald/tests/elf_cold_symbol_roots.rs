#![cfg(not(windows))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_libc::glibc_static_available;
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::Path;
use std::process::Command;

fn cold_link(t: &TestDir, output: &Path, options: &[&str]) {
    output_ok(
        Command::new(bald_executable())
            .env("BALD_CACHE", "off")
            .arg("--no-fork")
            .arg("-o")
            .arg(output)
            .args(options)
            .args(&t.objects),
        "cold link",
    );
}

#[test]
fn common_dynamic_list_exports_survive_gc() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "common.s",
        ".text\n.globl _start\n_start: mov $60,%eax\n xor %edi,%edi\n syscall\n\
         .comm exported,4,4\n",
        &[],
    );
    // A different input's COMMON block must still be collected.
    t.compile("unused.s", ".comm unused,8,8\n", &[]);
    let list = t.path("exports.list");
    std::fs::write(&list, "{ exported; };\n").unwrap();
    for option in [
        "--export-dynamic-symbol=exported".to_owned(),
        "--export-dynamic-symbol=exp*".to_owned(),
        format!("--dynamic-list={}", list.display()),
    ] {
        for threads in ["--threads=1", "--threads=8"] {
            let exe = t.path("common");
            cold_link(&t, &exe, &["-pie", "--gc-sections", threads, &option]);
            let symbols = readelf_stdout(&["--dyn-syms", "-W"], &exe);
            let exported = symbols
                .lines()
                .find(|line| line.split_whitespace().last() == Some("exported"))
                .unwrap_or_else(|| panic!("{option}: missing export:\n{symbols}"));
            assert!(
                !exported.contains(" ABS ") && !exported.contains(" UND "),
                "{option}: exported COMMON lost its storage: {exported}"
            );
            let all_symbols = readelf_stdout(&["-sW"], &exe);
            assert!(
                !all_symbols.lines().any(|line| {
                    line.split_whitespace().last() == Some("unused")
                        && !line.contains(" ABS ")
                        && !line.contains(" UND ")
                }),
                "unreferenced COMMON retained its storage:\n{all_symbols}"
            );
        }
    }
}

fn gc_dynamic_hook(hook: &str, name: &str) {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: x86-64 ELF compiler and glibc required");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "hook.c",
        &format!(
            "extern int observed;\n\
             static __attribute__((noinline)) void helper(void) {{ observed = 42; }}\n\
             __attribute__((visibility(\"hidden\"))) void {name}(void) {{ helper(); }}\n"
        ),
        &["-fPIC", "-ffunction-sections"],
    );
    std::fs::write(
        t.path("main.c"),
        "#include <dlfcn.h>\nint observed = 1;\n\
         int main(int argc, char **argv) {\n\
           void *h = dlopen(argv[1], RTLD_NOW);\n\
           if (!h) return 2;\n\
           if (dlclose(h)) return 3;\n\
           return observed;\n}\n",
    )
    .unwrap();
    let exe = t.path("main");
    output_ok(
        Command::new("cc")
            .arg(t.path("main.c"))
            .args(["-Wl,--export-dynamic", "-ldl", "-o"])
            .arg(&exe),
        "compile dynamic loader",
    );
    for threads in ["--threads=1", "--threads=8"] {
        let library = t.path("hook.so");
        let mut flags = vec!["-shared", "--gc-sections", threads];
        if name == "custom_hook" {
            flags.extend([hook, name]);
        }
        cold_link(&t, &library, &flags);
        let result = Command::new(&exe).arg(&library).output().unwrap();
        assert_eq!(
            result.status.code(),
            Some(42),
            "{hook} lost its function during GC: {result:?}"
        );
    }
}

#[test]
fn hidden_dt_init_function_survives_gc() {
    for name in ["custom_hook", "_init"] {
        gc_dynamic_hook("-init", name);
    }
}

#[test]
fn hidden_dt_fini_function_survives_gc() {
    for name in ["custom_hook", "_fini"] {
        gc_dynamic_hook("-fini", name);
    }
}

#[test]
fn default_hook_tags_use_symbol_addresses_inside_sections() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "hooks.s",
        ".section .init,\"ax\"\n ud2\n.globl _init\n.hidden _init\n_init: ret\n\
         .section .fini,\"ax\"\n ud2\n.globl _fini\n.hidden _fini\n_fini: ret\n",
        &[],
    );
    let library = t.path("hooks.so");
    cold_link(&t, &library, &["-shared", "--gc-sections"]);
    let symbols = readelf_stdout(&["-sW"], &library);
    let dynamic = readelf_stdout(&["-dW"], &library);
    for (name, tag) in [("_init", "(INIT)"), ("_fini", "(FINI)")] {
        let symbol = symbols
            .lines()
            .find(|line| line.split_whitespace().last() == Some(name))
            .unwrap();
        let address = u64::from_str_radix(symbol.split_whitespace().nth(1).unwrap(), 16).unwrap();
        let tag_line = dynamic.lines().find(|line| line.contains(tag)).unwrap();
        let value = tag_line.split_whitespace().last().unwrap();
        assert_eq!(
            u64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap(),
            address,
            "{tag} points before {name}: {tag_line}"
        );
    }
}

#[test]
fn conventional_sections_without_hook_symbols_do_not_emit_tags() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "sections.s",
        ".section .init,\"ax\"\n ret\n.section .fini,\"ax\"\n ret\n",
        &[],
    );
    let library = t.path("sections.so");
    cold_link(&t, &library, &["-shared", "--gc-sections"]);
    let dynamic = readelf_stdout(&["-dW"], &library);
    assert!(
        !dynamic.contains("(INIT)") && !dynamic.contains("(FINI)"),
        "undefined default hooks acquired dynamic tags:\n{dynamic}"
    );
}

#[test]
fn script_defined_hooks_receive_their_layout_addresses() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "script-hooks.s",
        ".section .init,\"ax\"\n ud2\n\
         .global init_body\n.hidden init_body\n.type init_body,@function\ninit_body: endbr64\n ret\n\
         .global unused_body\n.hidden unused_body\n.type unused_body,@function\nunused_body: endbr64\n ret\n\
         .section .fini,\"ax\"\n ud2\n\
         .global fini_body\n.hidden fini_body\n.type fini_body,@function\nfini_body: endbr64\n ret\n",
        &[],
    );
    let script = t.path("hooks.ld");
    std::fs::write(
        &script,
        "SECTIONS { . = 0x1000; .init : { *(.init) } .fini : { *(.fini) }\n\
         _init = ADDR(.init) + 2; _fini = ADDR(.fini) + 2; }\n",
    )
    .unwrap();
    for flags in [
        &[][..],
        &["-init", "_init", "-fini", "_fini"],
        &["-z", "rewrite-endbr"],
    ] {
        let library = t.path("script-hooks.so");
        let mut options = vec!["-shared", "--gc-sections", "-T", script.to_str().unwrap()];
        options.extend_from_slice(flags);
        cold_link(&t, &library, &options);
        let symbols = readelf_stdout(&["-sW"], &library);
        let dynamic = readelf_stdout(&["-dW"], &library);
        let sections = readelf_stdout(&["-SW"], &library);
        let image = std::fs::read(&library).unwrap();
        let section_offset = |name: &str| {
            sections
                .lines()
                .find_map(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    let index = fields.iter().position(|&field| field == name)?;
                    usize::from_str_radix(fields.get(index + 3)?, 16).ok()
                })
                .unwrap()
        };
        for (name, tag) in [("_init", "(INIT)"), ("_fini", "(FINI)")] {
            let symbol = symbols
                .lines()
                .find(|line| line.split_whitespace().last() == Some(name))
                .unwrap();
            let address =
                u64::from_str_radix(symbol.split_whitespace().nth(1).unwrap(), 16).unwrap();
            let tag_line = dynamic
                .lines()
                .find(|line| line.contains(tag))
                .unwrap_or_else(|| panic!("script-defined {name} lost {tag}:\n{dynamic}"));
            let value = tag_line.split_whitespace().last().unwrap();
            assert_eq!(
                u64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap(),
                address,
                "{tag_line} differs from {symbol}"
            );
            let offset = section_offset(if name == "_init" { ".init" } else { ".fini" }) + 2;
            assert_eq!(&image[offset..offset + 4], &[0xf3, 0x0f, 0x1e, 0xfa]);
        }
        if flags.contains(&"rewrite-endbr") {
            let offset = section_offset(".init") + 7;
            assert_eq!(&image[offset..offset + 4], &[0x0f, 0x1f, 0x40, 0x00]);
        }
    }
}

#[test]
fn symbolic_functions_and_dynamic_data_keep_tls_interposable() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: x86-64 ELF compiler and glibc required");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "tls.c",
        "__thread int value = 1; int read_value(void) { return value; }\n",
        &["-fPIC"],
    );
    std::fs::write(
        t.path("main.c"),
        "__thread int padding = 17; __thread int value = 42; int read_value(void);\n\
         int main(void) { return read_value(); }\n",
    )
    .unwrap();
    let list = t.path("none.list");
    std::fs::write(&list, "{ absent; };\n").unwrap();
    let list_option = format!("--dynamic-list={}", list.display());
    for options in [
        &["-Bsymbolic-functions"][..],
        &["-Bsymbolic-non-weak-functions"],
        &["-Bsymbolic-functions", "--export-dynamic-symbol=absent"],
        &[
            "-Bsymbolic-non-weak-functions",
            "--export-dynamic-symbol=absent",
        ],
        &["-Bsymbolic-functions", list_option.as_str()],
        &["-Bsymbolic", "--dynamic-list-data"],
        // Full symbolic binding still deliberately keeps TLS local.
        &["-Bsymbolic"],
    ] {
        let library = t.path("tls.so");
        let mut flags = vec!["-shared"];
        flags.extend_from_slice(options);
        cold_link(&t, &library, &flags);
        let exe = t.path("tls-main");
        output_ok(
            Command::new("cc")
                .arg(t.path("main.c"))
                .arg(&library)
                .arg("-o")
                .arg(&exe),
            "compile TLS consumer",
        );
        assert_eq!(
            run(&exe).status.code(),
            Some(if options == ["-Bsymbolic"] { 1 } else { 42 }),
            "{options:?}: TLS bound to the wrong module"
        );
    }
}
