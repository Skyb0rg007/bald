//! Constructor, weak-binding and automatic-export regressions from Z10.
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{
    P, bald, bald_as_lld_link, header_field, pe_section, read_at_rva, readobj, run, run_err, tools,
};

fn word(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0, |value, &byte| (value << 8) | u64::from(byte))
}

#[test]
fn mingw_runtime_lists_override_libgcc_bss_fallbacks() {
    if !tools() {
        return;
    }
    let t = P::new();
    for (triple, prefix, width, pointer) in [
        ("x86_64-windows-gnu", "", 8, ".quad"),
        ("i686-windows-gnu", "_", 4, ".long"),
    ] {
        let ctor = format!("{prefix}__CTOR_LIST__");
        let dtor = format!("{prefix}__DTOR_LIST__");
        let entry = t.assemble("entry", triple, &format!(
            ".text\n.globl {prefix}entry\n{prefix}entry: ret\n.data\n{pointer} {ctor}, {dtor}\n.section .ctors,\"dw\"\n{pointer} {prefix}entry\n.section .dtors,\"dw\"\n{pointer} {prefix}entry\n"));
        let fallback = t.assemble(
            "_ctors",
            triple,
            &format!(".bss\n.globl {ctor}, {dtor}\n{ctor}: .zero {width}\n{dtor}: .zero {width}\n"),
        );
        for reference in [true, false] {
            let exe = t.path("lists.exe");
            let mut command = if reference {
                reference_lld(Flavor::LldLink)
            } else {
                bald_as_lld_link(t.dir.path())
            };
            run(command
                .args([
                    "-lldmingw",
                    "-entry:entry",
                    "-subsystem:console",
                    "-safeseh:no",
                ])
                .arg(format!("-out:{}", exe.display()))
                .args([&entry, &fallback]));
            let base =
                u64::from_str_radix(header_field(&exe, "ImageBase").trim_start_matches("0x"), 16)
                    .unwrap();
            let pointers = pe_section(&exe, b".data").1;
            for offset in [0, width] {
                let rva = word(&pointers[offset..offset + width]) - base;
                let list = read_at_rva(&exe, rva, width * 3);
                assert!(list[..width].iter().all(|&byte| byte == 255));
                assert_ne!(word(&list[width..2 * width]), 0);
                assert_eq!(word(&list[2 * width..]), 0);
            }
        }
    }
}

#[test]
fn gnu_ignores_msvc_default_libraries_and_live_mismatch_directives() {
    if !tools() {
        return;
    }
    let t = P::new();
    let root = t.assemble("root", "x86_64-windows-msvc", ".text\n.globl entry\nentry: jmp pulled\n.section .drectve,\"yn\"\n.ascii \" /DEFAULTLIB:missing /FAILIFMISMATCH:mode=one\"\n");
    let member = t.assemble("member", "x86_64-windows-msvc", ".text\n.globl pulled\npulled: ret\n.section .drectve,\"yn\"\n.ascii \" /FAILIFMISMATCH:mode=two\"\n");
    let archive = t.llvm_ar("member.a", &[&member]);
    run(bald("entry", &t.path("gnu.exe")).args([&root, &archive]));
    let error = run_err(
        bald_as_lld_link(t.dir.path())
            .args(["/entry:entry", "/subsystem:console"])
            .arg(format!("/out:{}", t.path("lld.exe").display()))
            .args([&root, &archive]),
    );
    assert!(error.contains("missing"), "{error}");
    let error = run_err(
        bald_as_lld_link(t.dir.path())
            .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", t.path("mismatch.exe").display()))
            .args([&root, &archive]),
    );
    assert!(error.contains("mismatch detected"), "{error}");
}

#[test]
fn gnu_weak_aliases_keep_the_first_zero_or_defined_fallback() {
    if !tools() {
        return;
    }
    let t = P::new();
    let zero = t.cc_target(
        "x86_64-windows-gnu", "weak_reference.c",
        "__attribute__((weak)) int chosen(void);\nint entry(void) { return chosen ? chosen() : 0; }\nint (*pointer)(void) = chosen;\n",
    );
    let definition = t.cc_target(
        "x86_64-windows-gnu",
        "defined.c",
        "__attribute__((weak)) int chosen(void) { return 42; }\n",
    );
    for reverse in [false, true] {
        for gc in [false, true] {
            let exe = t.path("weak.exe");
            let mut command = bald("entry", &exe);
            if gc {
                command.arg("--gc-sections");
            }
            run(command.args(if reverse {
                [&definition, &zero]
            } else {
                [&zero, &definition]
            }));
            assert_eq!(
                word(&pe_section(&exe, b".data").1[..8]) != 0,
                reverse,
                "reverse={reverse}, gc={gc}"
            );
        }
    }
}

#[test]
fn i386_cdecl_startup_and_extra_underscore_rtti_names_are_auto_exported() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("exports", "i686-windows-gnu", ".text\n.globl _DllMain, _DllEntryPoint, _DllMainCRTStartup, _DllMain@12, ___rtti_visible, __rtti_hidden\n_DllMain: ret\n_DllEntryPoint: ret\n_DllMainCRTStartup: ret\n_DllMain@12: ret\n___rtti_visible: ret\n__rtti_hidden: ret\n");
    for reference in [true, false] {
        let dll = t.path("exports.dll");
        let mut command = if reference {
            reference_lld(Flavor::LldLink)
        } else {
            bald_as_lld_link(t.dir.path())
        };
        run(command
            .args(["-lldmingw", "-dll", "-noentry", "-safeseh:no"])
            .arg(format!("-out:{}", dll.display()))
            .arg(&object));
        let dump = readobj(&["--coff-exports"], &dll);
        let names: Vec<_> = dump
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Name: "))
            .collect();
        assert_eq!(
            names,
            [
                "DllEntryPoint",
                "DllMain",
                "DllMainCRTStartup",
                "__rtti_visible"
            ],
            "{dump}"
        );
    }
    let dll = t.path("gnu.dll");
    run(bald("_DllMainCRTStartup", &dll)
        .args(["--shared", "--export-all-symbols"])
        .arg(&object));
    let dump = readobj(&["--coff-exports"], &dll);
    for name in ["DllMain", "DllEntryPoint", "DllMainCRTStartup"] {
        assert!(dump.contains(&format!("Name: {name}\n")), "{dump}");
    }
}

#[test]
fn gnu_definition_quotes_and_code_data_declarations_preserve_image_attributes() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble(
        "definition",
        "x86_64-windows-gnu",
        ".text\n.globl entry, f\nentry: ret\nf: ret\n.data\n.long 42\n",
    );
    let definition = t.path("quoted.def");
    std::fs::write(
        &definition,
        "LIBRARY 'foo.dll'\nCODE READ SHARED\nDATA EXECUTE SHARED\nEXPORTS 'f'\n",
    )
    .unwrap();
    let dll = t.path("definition.dll");
    run(bald("entry", &dll)
        .arg("--shared")
        .args([&object, &definition]));
    let image = std::fs::read(&dll).unwrap();
    assert!(image.windows(8).any(|bytes| bytes == b"foo.dll\0"));
    assert!(!image.windows(9).any(|bytes| bytes == b"'foo.dll'"));
    let exports = readobj(&["--coff-exports"], &dll);
    assert!(exports.contains("Name: f\n"), "{exports}");
    let sections = readobj(&["--sections"], &dll);
    assert!(!sections.contains("IMAGE_SCN_MEM_SHARED"), "{sections}");
    for (name, permission) in [
        (".text", "IMAGE_SCN_MEM_EXECUTE"),
        (".data", "IMAGE_SCN_MEM_WRITE"),
    ] {
        let block = sections
            .split("Section {")
            .find(|block| block.contains(&format!("Name: {name} ")))
            .unwrap();
        assert!(
            block.contains(permission) && block.contains("IMAGE_SCN_MEM_READ"),
            "{block}"
        );
    }
}
