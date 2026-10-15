//! Module-definition `EXPORTS name EXPORTAS other`: what DLL export
//! tables list and what import libraries import, against lld-link 23, and
//! which DLL export a consumer then binds.

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{
    P, assert_ok, bald_as_lld_link, has, read_at_rva, readobj, run, stderr, tools,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The functions every test object defines, each returning its number.
const FUNCTIONS: [&str; 6] = ["foo", "bar", "baz", "qux", "quux", "corge"];

#[derive(Clone, Copy)]
struct Arch {
    tag: &'static str,
    triple: &'static str,
    machine: &'static str,
    /// The C symbol prefix: i386's underscore.
    prefix: &'static str,
}

const X64: Arch = Arch {
    tag: "x64",
    triple: "x86_64-pc-windows-msvc",
    machine: "/machine:x64",
    prefix: "",
};
const X86: Arch = Arch {
    tag: "x86",
    triple: "i686-pc-windows-msvc",
    machine: "/machine:x86",
    prefix: "_",
};
const ARM64: Arch = Arch {
    tag: "arm64",
    triple: "aarch64-pc-windows-msvc",
    machine: "/machine:arm64",
    prefix: "",
};

fn assemble(t: &P, arch: Arch, name: &str, source: &str) -> PathBuf {
    let path = t.path(&format!("{name}_{}.s", arch.tag));
    fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    run(Command::new("llvm-mc")
        .args(["-triple", arch.triple, "-filetype=obj", "-o"])
        .arg(&object)
        .arg(&path));
    object
}

/// The DLL's object: [`FUNCTIONS`] returning 1 through 6, `var` holding
/// 42, and on i386 also `std@4` and `@fast@8` returning 7 and 8.
fn library_object(t: &P, arch: Arch, directives: &str) -> PathBuf {
    let p = arch.prefix;
    let mut source = String::from("  .text\n");
    for (index, name) in FUNCTIONS.iter().enumerate() {
        let body = if arch.tag == "arm64" {
            format!("mov w0, #{}\n  ret", index + 1)
        } else {
            format!("mov ${}, %eax\n  ret", index + 1)
        };
        source.push_str(&format!("  .globl {p}{name}\n{p}{name}:\n  {body}\n"));
    }
    if arch.tag == "x86" {
        source.push_str(
            "  .globl _std@4, @fast@8\n_std@4:\n  mov $7, %eax\n  ret $4\n\
             @fast@8:\n  mov $8, %eax\n  ret\n",
        );
    }
    source.push_str(&format!("  .data\n  .globl {p}var\n{p}var:\n  .long 42\n"));
    if !directives.is_empty() {
        source.push_str(&format!(
            "  .section .drectve,\"yni\"\n  .ascii \" {directives}\"\n"
        ));
    }
    assemble(t, arch, "library", &source)
}

/// What the code or data at `rva` is: the function returning its number,
/// or `var`.
fn label(image: &Path, rva: u64, arch: Arch) -> String {
    let bytes = read_at_rva(image, rva, 4);
    let word = u32::from_le_bytes(bytes[..4].try_into().unwrap());
    let number = if word == 42 {
        return "var".to_owned();
    } else if arch.tag == "arm64" && word & 0xffe0_001f == 0x5280_0000 {
        (word >> 5) & 0xffff
    } else if arch.tag != "arm64" && bytes[0] == 0xb8 {
        u32::from(bytes[1])
    } else {
        return format!("{rva:#x}");
    };
    match number {
        7 => "std".to_owned(),
        8 => "fast".to_owned(),
        n => FUNCTIONS[n as usize - 1].to_owned(),
    }
}

/// Each export as `name@ordinal -> label`, `@ordinal` alone without a name,
/// `-> module.symbol` for a forwarder.
fn exports(image: &Path, arch: Arch) -> Vec<String> {
    let mut rows = Vec::new();
    let mut row = String::new();
    for line in readobj(&["--coff-exports"], image).lines().map(str::trim) {
        if let Some(ordinal) = line.strip_prefix("Ordinal: ") {
            row = format!("@{ordinal}");
        } else if let Some(name) = line.strip_prefix("Name: ") {
            row = format!("{name}{row}");
        } else if let Some(target) = line.strip_prefix("ForwardedTo: ") {
            rows.push(format!("{row} -> {target}"));
        } else if let Some(rva) = line.strip_prefix("RVA: ") {
            let rva = u64::from_str_radix(rva.trim_start_matches("0x"), 16).unwrap();
            // A hole between explicit ordinals.
            if rva == 0 {
                continue;
            }
            rows.push(format!("{row} -> {}", label(image, rva, arch)));
        }
    }
    rows
}

/// The import library's members after its descriptors, in order: each
/// short import's type, name type, IMPORT_NAME_EXPORTAS string and
/// symbols, and each weak alias as `alias -> target`.
fn implib(library: &Path) -> Vec<String> {
    let mut rows = Vec::new();
    for member in readobj(&[], library).split("File: ").skip(1) {
        let field = |key: &str| {
            member
                .lines()
                .find_map(|line| line.trim().strip_prefix(key))
                .unwrap_or_default()
                .trim()
                .to_owned()
        };
        if field("Format:").starts_with("COFF-import-file") {
            let symbols: Vec<&str> = member
                .lines()
                .filter_map(|line| line.trim().strip_prefix("Symbol: "))
                .collect();
            rows.push(format!(
                "{} {} `{}` {}",
                field("Type:"),
                field("Name type:"),
                field("Export name:"),
                symbols.join(" ")
            ));
        }
    }
    // Weak aliases, in member order: llvm-nm lists each member's symbols.
    let nm = run(Command::new("llvm-nm").arg(library));
    for member in nm.split("\n\n") {
        let weak = member
            .lines()
            .find_map(|line| line.strip_prefix("00000000 W "));
        let target = member
            .lines()
            .find_map(|line| line.trim().strip_prefix("U "));
        if let (Some(weak), Some(target)) = (weak, target) {
            rows.push(format!("alias {weak} -> {target}"));
        }
    }
    rows
}

/// `name` as a C symbol of `arch`.
fn c(arch: Arch, name: &str) -> String {
    format!("{}{name}", arch.prefix)
}

/// A consumer that calls each of `calls` through its thunk and each of
/// `slots` through its `__imp_` pointer.
fn consumer(t: &P, arch: Arch, name: &str, calls: &[&str], slots: &[&str]) -> PathBuf {
    let start = c(arch, "start");
    let mut source = format!("  .text\n  .globl {start}\n{start}:\n");
    for call in calls {
        let symbol = c(arch, call);
        source.push_str(&match arch.tag {
            "arm64" => format!("  bl {symbol}\n"),
            _ => format!("  call {symbol}\n"),
        });
    }
    for slot in slots {
        let symbol = format!("__imp_{}", c(arch, slot));
        source.push_str(&match arch.tag {
            "arm64" => {
                format!("  adrp x16, {symbol}\n  ldr x16, [x16, :lo12:{symbol}]\n  blr x16\n")
            }
            "x86" => format!("  call *{symbol}\n"),
            _ => format!("  call *{symbol}(%rip)\n"),
        });
    }
    source.push_str("  ret\n");
    assemble(t, arch, name, &source)
}

/// Link `consumer` with Bald (as lld-link) against `library` and return
/// what it imports from `t.dll`, each as the export of `dll` it binds:
/// `name -> label`, or `@ordinal -> label`.
fn bindings(t: &P, arch: Arch, consumer: &Path, library: &Path, dll: &Path) -> Vec<String> {
    let exe = consumer.with_extension("exe");
    let mut link = bald_as_lld_link(t.dir.path());
    link.args([
        "/entry:start",
        "/subsystem:console",
        "/nodefaultlib",
        arch.machine,
    ])
    .arg(format!("/out:{}", exe.display()))
    .arg(consumer)
    .arg(library);
    if arch.tag == "x86" {
        link.arg("/safeseh:no");
    }
    run(&mut link);
    let table = exports(dll, arch);
    // The label of the export named `name`, or of ordinal `number`.
    let bound = |name: &str, number: &str| {
        table
            .iter()
            .filter_map(|row| row.split_once(" -> "))
            .find(|(export, _)| {
                let (export_name, ordinal) = export.rsplit_once('@').unwrap();
                if name.is_empty() {
                    ordinal == number
                } else {
                    export_name == name
                }
            })
            .map_or("unbound", |(_, label)| label)
            .to_owned()
    };
    let mut rows = Vec::new();
    for line in readobj(&["--coff-imports"], &exe).lines().map(str::trim) {
        let Some(symbol) = line.strip_prefix("Symbol: ") else {
            continue;
        };
        // `name (hint)`, or ` (ordinal)` alone.
        let (name, number) = symbol.rsplit_once(" (").unwrap();
        let number = number.trim_end_matches(')');
        let key = if name.is_empty() {
            format!("@{number}")
        } else {
            name.to_owned()
        };
        rows.push(format!("{key} -> {}", bound(name, number)));
    }
    rows.sort();
    rows
}

/// Whether `table` exports `name` (under any ordinal) as `label`.
fn has_export(table: &[String], name: &str, label: &str) -> bool {
    table.iter().any(|row| {
        row.split_once(" -> ").is_some_and(|(export, target)| {
            export
                .rsplit_once('@')
                .is_some_and(|(export, _)| export == name)
                && target == label
        })
    })
}

/// Link `t.dll` and `t.lib` from `object` and `definition` with Bald run as
/// lld-link (`bald`) or lld-link 23; the exports and the import library.
fn lld_link_dll(
    t: &P,
    arch: Arch,
    tag: &str,
    object: &Path,
    definition: &str,
    extra: &[&str],
    bald: bool,
) -> (PathBuf, PathBuf) {
    let dir = t.path(&format!(
        "{tag}_{}_{}",
        arch.tag,
        if bald { "bald" } else { "lld" }
    ));
    fs::create_dir_all(&dir).unwrap();
    let def = dir.join("t.def");
    fs::write(&def, definition).unwrap();
    let (dll, lib) = (dir.join("t.dll"), dir.join("t.lib"));
    let mut link = if bald {
        bald_as_lld_link(t.dir.path())
    } else {
        reference_lld(Flavor::LldLink)
    };
    link.args(["/dll", "/noentry", "/nodefaultlib", arch.machine])
        .arg(format!("/out:{}", dll.display()))
        .arg(format!("/implib:{}", lib.display()))
        .arg(format!("/def:{}", def.display()))
        .arg(object)
        .args(extra);
    if arch.tag == "x86" {
        link.arg("/safeseh:no");
    }
    run(&mut link);
    (dll, lib)
}

fn lld_tools() -> bool {
    if !tools() || !has("llvm-mc") || !has("llvm-nm") {
        eprintln!("skipping: tools unavailable");
        return false;
    }
    true
}

/// EXPORTAS (lld-link 23) names the export in the table, which merges
/// exports by that name and numbers them in its order; the import library
/// keeps the export's own symbols and imports the EXPORTAS name by its
/// IMPORT_NAME_EXPORTAS string. The command line's and directives'
/// `/EXPORT:name,EXPORTAS,other` agree with the `.def` file's.
#[test]
fn lld_link_exportas_matches_lld_link() {
    if !lld_tools() {
        return;
    }
    let t = P::new();
    let definition = "LIBRARY t\nEXPORTS\n  foo EXPORTAS bar\n  bar\n  baz=qux @5 EXPORTAS b5\n  \
                      qux PRIVATE EXPORTAS q2\n  var DATA EXPORTAS v2\n  nn=baz @9 NONAME EXPORTAS zz\n  \
                      fw=kernel32.Sleep EXPORTAS Snooze\n  corge EXPORTAS \"c g\"\n  \
                      cc=corge EXPORTAS DATA\n";
    for arch in [X64, X86, ARM64] {
        let object = library_object(
            &t,
            arch,
            &format!("/EXPORT:{},EXPORTAS,qx", c(arch, "quux")),
        );
        let extra = ["/export:dd=bar,@3,EXPORTAS,d3"];
        let [(bald_dll, bald_lib), (lld_dll, lld_lib)] = [true, false]
            .map(|bald| lld_link_dll(&t, arch, "exportas", &object, definition, &extra, bald));
        let table = exports(&bald_dll, arch);
        assert_eq!(table, exports(&lld_dll, arch), "{}", arch.tag);
        for (name, label) in [
            ("bar", "foo"),
            ("b5", "qux"),
            ("q2", "qux"),
            ("", "baz"),
            ("Snooze", "kernel32.Sleep"),
            ("DATA", "corge"),
        ] {
            assert!(has_export(&table, name, label), "{name}: {table:?}");
        }
        assert!(!has_export(&table, "bar", "bar"), "{table:?}");
        let members = implib(&bald_lib);
        assert_eq!(members, implib(&lld_lib), "{}", arch.tag);
        let user = consumer(
            &t,
            arch,
            "exportas_user",
            &["foo", "baz", "nn", "quux", "dd", "corge"],
            &["var"],
        );
        assert_eq!(
            bindings(&t, arch, &user, &bald_lib, &bald_dll),
            [
                "@9 -> baz",
                "b5 -> qux",
                "bar -> foo",
                "c g -> corge",
                "d3 -> bar",
                "qx -> quux",
                "v2 -> var"
            ],
            "{}",
            arch.tag
        );
    }
}

/// A `.def` change forces a full incremental relink: the new EXPORTAS
/// name reaches the export table and the import library.
#[test]
fn definition_changes_relink_in_full() {
    if !lld_tools() {
        return;
    }
    let t = P::new();
    let object = library_object(&t, X64, "");
    let def = t.path("relink.def");
    let link = |definition: &str| {
        fs::write(&def, definition).unwrap();
        let out = bald_as_lld_link(t.dir.path())
            .args([
                "/incremental",
                "/dll",
                "/noentry",
                "/nodefaultlib",
                "/machine:x64",
                "--stats",
            ])
            .arg(format!("/out:{}", t.path("relink.dll").display()))
            .arg(format!("/implib:{}", t.path("relink.lib").display()))
            .arg(format!("/def:{}", def.display()))
            .arg(&object)
            .env_remove("BALD_CACHE")
            .output()
            .unwrap();
        assert_ok(&out);
        stderr(&out)
    };
    let first = "LIBRARY relink\nEXPORTS\n  foo EXPORTAS bar\n  baz EXPORTAS quxx\n";
    link(first);
    assert!(
        link(first).contains("null-link"),
        "an unchanged relink is null"
    );
    let changed = link("LIBRARY relink\nEXPORTS\n  foo EXPORTAS zed\n  baz EXPORTAS qux\n");
    assert!(
        !changed.contains("null-link") && !changed.contains("patch-link"),
        "{changed}"
    );
    assert_eq!(
        exports(&t.path("relink.dll"), X64),
        ["qux@1 -> baz", "zed@2 -> foo"]
    );
    let members = implib(&t.path("relink.lib"));
    assert!(members.iter().any(|m| m.contains("`zed`")), "{members:?}");
    assert!(
        members.iter().any(|m| m.contains("export as `qux`")),
        "{members:?}"
    );
}
