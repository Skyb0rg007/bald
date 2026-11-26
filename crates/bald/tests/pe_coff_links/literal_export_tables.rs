//! An input `.edata` owns the export directory in both frontends, fresh and
//! warm, while explicit exports still drive the import library.

use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::u32_at;
use crate::support::gnu_ld;
use std::process::Command;

/// An ordinary .exp-style input, containing a complete export table.
fn table(f: &Fixture, name: &str) -> std::path::PathBuf {
    f.cc(
        "literal-exports",
        &format!(
            ".section .edata,\"dr\"\n.long 0,0\n.short 0,0\n.rva dllname\n.long 1,1,1\n.rva funcs,names,ordinals\n\
             funcs:.rva entry\nnames:.rva exportname\nordinals:.short 0\n\
             dllname:.asciz \"literal.dll\"\nexportname:.asciz \"{name}\"\n"
        ),
        Arch::X64,
    )
}

fn nm_lists_entry(f: &Fixture, library: &str) -> bool {
    String::from_utf8_lossy(&f.tool("llvm-nm", &[library]).stdout).contains("entry")
}

/// The export directory's names.
fn names(image: &Image) -> Vec<String> {
    let directory = image.bytes(image.directory(0).0, 40);
    let pointers = u32_at(directory, 32);
    (0..u32_at(directory, 24))
        .map(|i| {
            let mut address = image.u32(pointers + 4 * i);
            let mut text = Vec::new();
            while image.bytes(address, 1)[0] != 0 {
                text.push(image.bytes(address, 1)[0]);
                address += 1;
            }
            String::from_utf8(text).unwrap()
        })
        .collect()
}

#[test]
fn literal_export_directory_overrides_requests_but_not_the_import_library() {
    if !available(&["llvm-nm"]) {
        return;
    }
    let f = Fixture::new();
    let table = table(&f, "literal");
    for merge in [&[][..], &["/merge:.edata=.rdata"], &["/merge:.edata=.text"]] {
        for linker in LINKERS {
            let entry = f.entry(Arch::X64, "");
            let flags = [&["/export:entry", "/implib:literal.lib"][..], merge].concat();
            let (image, _) = f.link(linker, "literal", &[&entry, &table], &flags);
            let (rva, size) = image.directory(0);
            assert!(size > 0);
            let name = image.u32(u32_at(image.bytes(rva, 40), 32));
            assert_eq!(image.bytes(name, 8), b"literal\0", "{merge:?} {linker:?}");
            assert!(nm_lists_entry(&f, "literal.lib"), "{merge:?} {linker:?}");
        }
    }
}

#[test]
fn literal_export_tables_own_the_directory_in_both_frontends_across_edits() {
    if !available(&["llvm-nm"]) {
        return;
    }
    let gnu = gnu_ld();
    if !gnu.is_file() {
        eprintln!("skipping: {} missing", gnu.display());
        return;
    }
    let mut f = Fixture::new();
    let entry = f.entry(Arch::X64, ".globl extra\nextra:ret\n");
    std::fs::write(f.path("exports.def"), "EXPORTS\nentry\n").unwrap();
    let bald_gnu = bald_test_support_base::bald_as(f.t.dir.path(), "ld");
    for auto in [false, true] {
        for merge in [false, true] {
            for (edit, literal) in [true, true, false, true].into_iter().enumerate() {
                let table = table(&f, &format!("literal{edit}"));
                let mut inputs = vec![&entry];
                if literal {
                    inputs.push(&table);
                }
                for frontend in ["msvc", "gnu"] {
                    let mut observed = Vec::new();
                    for (reference, cached) in [(true, false), (false, false), (false, true)] {
                        let out = f.path(if cached { "cached-exports.dll" } else { "fresh-exports.dll" });
                        f.cache = cached.then(|| f.path(&format!("export-cache-{frontend}")));
                        let mut command = if frontend == "gnu" {
                            let mut command = Command::new(if reference { &gnu } else { &bald_gnu });
                            command
                                .current_dir(f.t.dir.path())
                                .env("BALD_CACHE", f.cache.as_deref().unwrap_or(std::path::Path::new("0")));
                            command.args(["-m", "i386pep", "--dll", "-e", "entry", "-o"]).arg(&out);
                            command.arg("--out-implib").arg("edited-exports.lib").arg("exports.def");
                            if auto {
                                command.arg("--export-all-symbols");
                            }
                            command
                        } else {
                            let mut command = f.command(if reference { Linker::Lld } else { Linker::Bald });
                            command.args(["/dll", "/entry:entry"]).arg(format!("/out:{}", out.display()));
                            command.args(["/implib:edited-exports.lib", "/export:entry"]);
                            if auto {
                                command.arg("-lldmingw");
                            }
                            if merge {
                                command.arg("/merge:.edata=.rdata");
                            }
                            command
                        };
                        if !reference {
                            command.args(["--no-fork", "--threads=1", "--stats"]);
                        }
                        let output = command.args(&inputs).output().unwrap();
                        assert!(output.status.success(), "{frontend}: {}", String::from_utf8_lossy(&output.stderr));
                        observed.push((names(&Image::read(&out)), nm_lists_entry(&f, "edited-exports.lib")));
                    }
                    assert!(
                        observed[1..].iter().all(|o| *o == observed[0]),
                        "{frontend} auto={auto} merge={merge} literal={literal}: {observed:?}"
                    );
                    if literal {
                        assert_eq!(observed[0].0, [format!("literal{edit}")]);
                    }
                }
            }
        }
    }
}
