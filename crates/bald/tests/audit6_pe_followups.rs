//! Neighboring DLL-order cases for the round-6 PE repairs.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, has, readobj, run};
use std::path::{Path, PathBuf};
use std::process::Command;

fn tools() -> bool {
    let available = ["llvm-mc", "llvm-readobj", "llvm-dlltool", "llvm-lib"].into_iter().all(has);
    if !available {
        eprintln!("skipping: LLVM COFF tools unavailable");
    }
    available
}

fn umbrella(t: &P, dlls: [&str; 2], reverse: bool) -> PathBuf {
    for (stem, dll) in ["first", "second"].into_iter().zip(dlls) {
        let definition = t.path(&format!("{stem}.def"));
        std::fs::write(&definition, format!("LIBRARY {dll}\nEXPORTS\n{stem}_v\n")).unwrap();
        run(Command::new("llvm-dlltool")
            .args(["-m", "i386:x86-64", "-d"])
            .arg(&definition)
            .arg("-l")
            .arg(t.path(&format!("{stem}.lib"))));
    }
    let library = if reverse { "reverse.lib" } else { "forward.lib" };
    run(Command::new("llvm-lib").current_dir(t.path("")).arg(format!("/out:{library}")).args(if reverse {
        ["second.lib", "first.lib"]
    } else {
        ["first.lib", "second.lib"]
    }));
    t.path(library)
}

fn command(t: &P, flavor: Flavor, reference: bool, image: &Path) -> Command {
    let program = if reference {
        reference_lld_path(flavor)
    } else {
        let path = t.path(flavor.name());
        if !path.exists() {
            std::os::unix::fs::symlink(bald_executable(), &path).unwrap();
        }
        path
    };
    let mut command = Command::new(program);
    command.env("BALD_CACHE", "0");
    if flavor == Flavor::LldLink {
        command.args(["/entry:start", "/subsystem:console", "/nodefaultlib", "/timestamp:0"]);
        command.arg(format!("/out:{}", image.display()));
    } else {
        command.args(["-m", "i386pep", "-e", "start", "--no-insert-timestamp", "-o"]).arg(image);
    }
    command
}

fn dll_names(image: &Path) -> Vec<String> {
    readobj(&["--coff-imports"], image)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: ").map(str::to_owned))
        .collect()
}

fn check_order(dlls: [&str; 2], delayed: bool) {
    if !tools() {
        return;
    }
    let t = P::new();
    for reverse in [false, true] {
        let library = umbrella(&t, dlls, reverse);
        for reverse_calls in [false, true] {
            let calls = if reverse_calls { "callq second_v\ncallq first_v" } else { "callq first_v\ncallq second_v" };
            let object = t.assemble(
                "main",
                "x86_64-w64-mingw32",
                &format!(
                    ".text\n.globl start\nstart:\n{calls}\nretq\n.globl __delayLoadHelper2\n__delayLoadHelper2:\nxorl %eax,%eax\nretq\n"
                ),
            );
            for library_first in [false, true] {
                for flavor in [Flavor::LdLld, Flavor::LldLink] {
                    if delayed && flavor != Flavor::LldLink {
                        continue;
                    }
                    let mut names = Vec::new();
                    for reference in [true, false] {
                        let image = t.path(&format!(
                            "{reverse}-{reverse_calls}-{library_first}-{flavor:?}-{reference}-{delayed}.exe"
                        ));
                        let mut link = command(&t, flavor, reference, &image);
                        if delayed {
                            for dll in dlls {
                                link.arg(format!("/delayload:{dll}"));
                            }
                        }
                        run(if library_first {
                            link.arg(&library).arg(&object)
                        } else {
                            link.arg(&object).arg(&library)
                        });
                        names.push(dll_names(&image));
                    }
                    // A later library queues undefined names in its sorted
                    // index order (first_v, second_v). An earlier library is
                    // selected as the object's references arrive instead.
                    let expected = if library_first && reverse_calls { [dlls[1], dlls[0]] } else { dlls };
                    assert_eq!(names[0], expected, "reference discovery order");
                    assert_eq!(
                        names[1], names[0],
                        "{flavor:?}, archive reversed={reverse}, calls reversed={reverse_calls}, library first={library_first}, delayed={delayed}"
                    );
                }
            }
        }
    }
}

#[test]
fn lld_short_import_groups_follow_discovery_instead_of_member_offsets() {
    check_order(["zeta.dll", "alpha.dll"], false);
}

#[test]
fn lld_mixed_case_dll_names_do_not_override_import_discovery() {
    check_order(["Zeta.dll", "alpha.dll"], false);
}

#[test]
fn lld_delayed_import_groups_follow_the_same_discovery_order() {
    check_order(["Zeta.dll", "alpha.dll"], true);
}

#[test]
fn lld_incremental_relinks_insert_an_earlier_discovered_dll() {
    if !tools() {
        return;
    }
    for flavor in [Flavor::LdLld, Flavor::LldLink] {
        let t = P::new();
        let library = umbrella(&t, ["alpha.dll", "zeta.dll"], false);
        let image = t.path("cached.exe");
        let cache = t.path("cache");
        let link = |object: &Path, cache: &Path| {
            let mut link = command(&t, flavor, false, &image);
            link.env("BALD_CACHE", cache).arg("--no-fork");
            link.arg(if flavor == Flavor::LldLink { "/incremental" } else { "--incremental" });
            run(link.arg(object).arg(&library));
        };
        let object = t.assemble("main", "x86_64-w64-mingw32", ".text\n.globl start\nstart:\ncallq second_v\nretq\n");
        link(&object, &cache);
        assert_eq!(dll_names(&image), ["zeta.dll"]);
        let object = t.assemble(
            "main",
            "x86_64-w64-mingw32",
            ".text\n.globl start\nstart:\ncallq second_v\ncallq first_v\nretq\n",
        );
        for _ in 0..2 {
            link(&object, &cache);
            assert_eq!(dll_names(&image), ["alpha.dll", "zeta.dll"]);
        }
        let reference = t.path("reference.exe");
        run(command(&t, flavor, true, &reference).arg(&object).arg(&library));
        assert_eq!(dll_names(&image), dll_names(&reference));
    }
}
