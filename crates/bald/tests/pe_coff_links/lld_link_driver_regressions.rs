use bald_test_support_base::bald_as;
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, header_field, pe_section, readobj, run, run_err, tools};
use std::process::Command;

#[test]
fn mingw_dll_only_writes_an_explicit_import_library() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("f", "x86_64-windows-gnu", ".text\n.globl f\nf: ret\n");
    for reference in [true, false] {
        for explicit in [false, true] {
            let name = format!("dll-{reference}-{explicit}");
            let dll = t.path(&format!("{name}.dll"));
            let lib = t.path(&format!("{name}.lib"));
            std::fs::write(&lib, b"unrelated file").unwrap();
            let mut command = if reference { reference_lld(Flavor::LldLink) } else { bald_as_lld_link(t.dir.path()) };
            command
                .args(["-lldmingw", "-dll", "-noentry", "-export:f"])
                .arg(format!("-out:{}", dll.display()))
                .arg(&object);
            if explicit {
                command.arg(format!("-implib:{}", lib.display()));
            }
            run(&mut command);
            let bytes = std::fs::read(&lib).unwrap();
            if explicit {
                assert!(bytes.starts_with(b"!<arch>\n"));
            } else {
                assert_eq!(bytes, b"unrelated file");
            }
        }
    }
}

#[test]
fn i386_cdecl_gui_mains_infer_the_subsystem_in_objects_and_archives() {
    if !tools() {
        return;
    }
    let t = P::new();
    for wide in [false, true] {
        let main = if wide { "wWinMain" } else { "WinMain" };
        let startup = format!("_{main}CRTStartup");
        let object = t.assemble(
            main,
            "i686-windows-msvc",
            &format!(".text\n.globl _{main}, {startup}\n_{main}: ret\n{startup}: jmp _{main}\n"),
        );
        let archive = t.path(&format!("{main}.lib"));
        run(Command::new("llvm-ar").arg("rcs").arg(&archive).arg(&object));
        for lazy in [false, true] {
            for reference in [true, false] {
                let exe = t.path(&format!("{main}-{lazy}-{reference}.exe"));
                let mut command =
                    if reference { reference_lld(Flavor::LldLink) } else { bald_as_lld_link(t.dir.path()) };
                run(command
                    .args(["/machine:x86", "/nodefaultlib", "/safeseh:no"])
                    .arg(format!("/out:{}", exe.display()))
                    .arg(if lazy { &archive } else { &object }));
                assert!(header_field(&exe, "Subsystem").contains("IMAGE_SUBSYSTEM_WINDOWS_GUI"));
            }
        }
    }
}

#[test]
fn lld_mingw_appcontainer_sets_the_image_characteristic() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("entry", "x86_64-windows-gnu", ".text\n.globl entry\nentry: ret\n");
    for reference in [true, false] {
        let exe = t.path(&format!("app-{reference}.exe"));
        let mut command = if reference {
            reference_lld(Flavor::LdLld)
        } else {
            let link = bald_as(t.dir.path(), &format!("ld.lld{}", std::env::consts::EXE_SUFFIX));
            let mut command = Command::new(link);
            command.arg("--no-fork");
            command
        };
        run(command.args(["-m", "i386pep", "--appcontainer", "-e", "entry", "-o"]).arg(&exe).arg(&object));
        assert!(readobj(&["--file-headers"], &exe).contains("IMAGE_DLL_CHARACTERISTICS_APPCONTAINER"));
    }
}

#[test]
fn lld_mingw_frontend_keeps_lld_directive_and_weak_semantics() {
    if !tools() {
        return;
    }
    let t = P::new();
    let alias = bald_as(t.dir.path(), &format!("ld.lld{}", std::env::consts::EXE_SUFFIX));
    let command = |reference: bool, image: &std::path::Path| {
        let mut command = if reference {
            reference_lld(Flavor::LdLld)
        } else {
            let mut command = Command::new(&alias);
            command.arg("--no-fork");
            command
        };
        command.args(["-m", "i386pep", "-e", "entry", "-o"]).arg(image);
        command
    };
    let library =
        t.cc("directive.c", "#pragma comment(lib, \"z10-missing-library\")\nint entry(void) { return 42; }\n");
    let mismatch = t.cc("mismatch.c", "#pragma detect_mismatch(\"mode\", \"one\")\nint entry(void) { return 42; }\n");
    let conflict = t.cc("conflict.c", "#pragma detect_mismatch(\"mode\", \"two\")\nint other(void) { return 1; }\n");
    let weak = t.cc_target("x86_64-windows-gnu", "weak.c", "__attribute__((weak)) int chosen(void);\nint entry(void) { return chosen ? chosen() : 0; }\nint (*pointer)(void) = chosen;\n");
    let definition =
        t.cc_target("x86_64-windows-gnu", "definition.c", "__attribute__((weak)) int chosen(void) { return 42; }\n");
    for reference in [true, false] {
        let image = t.path(&format!("gnu-lld-{reference}.exe"));
        let error = run_err(command(reference, &image).arg(&library));
        assert!(error.contains("missing-library"), "{error}");
        let error = run_err(command(reference, &image).args([&mismatch, &conflict]));
        assert!(error.contains("mismatch"), "{error}");
        run(command(reference, &image).args([&weak, &definition]));
        assert!(pe_section(&image, b".data").1[..8].iter().any(|&byte| byte != 0));
    }
}

#[test]
fn pe_environment_channels_do_not_change_gnu_links() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("elf", "x86_64-linux-gnu", ".text\n.globl _start\n_start:ret\n");
    let image = t.path("elf");
    let link = |environment: &[(&str, &str)]| {
        let mut command = Command::new(bald_as(t.dir.path(), "ld"));
        command.env("BALD_CACHE", "0").env_remove("LINK").env_remove("_LINK_").envs(environment.iter().copied());
        run(command.arg("--no-fork").arg(&object).arg("-o").arg(&image));
        std::fs::read(&image).unwrap()
    };
    let before = link(&[]);
    assert_eq!(link(&[("LINK", "@missing-should-not-be-opened"), ("_LINK_", "/unsupported-pe-option")]), before);
}
