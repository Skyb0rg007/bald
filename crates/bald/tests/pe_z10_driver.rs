//! PE driver regressions from the Z10 audit, compared with the pinned LLD.
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, header_field, readobj, run, tools};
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
            let mut command = if reference {
                reference_lld(Flavor::LldLink)
            } else {
                bald_as_lld_link(t.dir.path())
            };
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
        run(Command::new("llvm-ar")
            .arg("rcs")
            .arg(&archive)
            .arg(&object));
        for lazy in [false, true] {
            for reference in [true, false] {
                let exe = t.path(&format!("{main}-{lazy}-{reference}.exe"));
                let mut command = if reference {
                    reference_lld(Flavor::LldLink)
                } else {
                    bald_as_lld_link(t.dir.path())
                };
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
    let object = t.assemble(
        "entry",
        "x86_64-windows-gnu",
        ".text\n.globl entry\nentry: ret\n",
    );
    for reference in [true, false] {
        let exe = t.path(&format!("app-{reference}.exe"));
        let mut command = if reference {
            reference_lld(Flavor::LdLld)
        } else {
            let link = t.path(&format!("ld.lld{}", std::env::consts::EXE_SUFFIX));
            bald_test_support_base::fs::make_file_link(
                &bald_test_support_base::bald_executable(),
                &link,
            )
            .unwrap();
            let mut command = Command::new(link);
            command.arg("--no-fork");
            command
        };
        run(command
            .args(["-m", "i386pep", "--appcontainer", "-e", "entry", "-o"])
            .arg(&exe)
            .arg(&object));
        assert!(
            readobj(&["--file-headers"], &exe).contains("IMAGE_DLL_CHARACTERISTICS_APPCONTAINER")
        );
    }
}
