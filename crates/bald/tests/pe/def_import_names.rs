//! Module-definition `name == other` and `EXPORTS name EXPORTAS other`:
//! what DLL export tables list and what import libraries import, against
//! lld-link 23 and GNU ld, and which DLL export a consumer then binds.

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{
    P, assembler, assert_ok, bald_as_lld_link, has, read_at_rva, readobj, run, stderr, tools,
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
    emulation: &'static str,
    /// The C symbol prefix: i386's underscore.
    prefix: &'static str,
}

const X64: Arch =
    Arch { tag: "x64", triple: "x86_64-pc-windows-msvc", machine: "/machine:x64", emulation: "i386pep", prefix: "" };
const X86: Arch =
    Arch { tag: "x86", triple: "i686-pc-windows-msvc", machine: "/machine:x86", emulation: "i386pe", prefix: "_" };
const ARM64: Arch = Arch {
    tag: "arm64",
    triple: "aarch64-pc-windows-msvc",
    machine: "/machine:arm64",
    emulation: "arm64pe",
    prefix: "",
};

fn assemble(t: &P, arch: Arch, name: &str, source: &str) -> PathBuf {
    let path = t.path(&format!("{name}_{}.s", arch.tag));
    fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    run(assembler(arch.triple).arg("-o").arg(&object).arg(&path));
    object
}

/// The DLL's object: [`FUNCTIONS`] returning 1 through 6, `var` holding
/// 42, C++ `?cpp@@YAXXZ` returning 9, and on i386 also `std@4`, `@fast@8`
/// and `vec@@8` returning 7, 8 and 10.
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
    source.push_str(&if arch.tag == "arm64" {
        "  .globl \"?cpp@@YAXXZ\"\n\"?cpp@@YAXXZ\":\n  mov w0, #9\n  ret\n".to_owned()
    } else {
        "  .globl \"?cpp@@YAXXZ\"\n\"?cpp@@YAXXZ\":\n  mov $9, %eax\n  ret\n".to_owned()
    });
    if arch.tag == "x86" {
        source.push_str(
            "  .globl _std@4, @fast@8, \"vec@@8\"\n_std@4:\n  mov $7, %eax\n  ret $4\n\
             @fast@8:\n  mov $8, %eax\n  ret\n\"vec@@8\":\n  mov $10, %eax\n  ret\n",
        );
    }
    source.push_str(&format!("  .data\n  .globl {p}var\n{p}var:\n  .long 42\n"));
    if !directives.is_empty() {
        source.push_str(&format!("  .section .drectve,\"yni\"\n  .ascii \" {directives}\"\n"));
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
        9 => "cpp".to_owned(),
        10 => "vec".to_owned(),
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
            member.lines().find_map(|line| line.trim().strip_prefix(key)).unwrap_or_default().trim().to_owned()
        };
        if field("Format:").starts_with("COFF-import-file") {
            let symbols: Vec<&str> = member.lines().filter_map(|line| line.trim().strip_prefix("Symbol: ")).collect();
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
        let weak = member.lines().find_map(|line| line.strip_prefix("00000000 W "));
        let target = member.lines().find_map(|line| line.trim().strip_prefix("U "));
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
    link.args(["/entry:start", "/subsystem:console", "/nodefaultlib", arch.machine])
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
                if name.is_empty() { ordinal == number } else { export_name == name }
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
        let key = if name.is_empty() { format!("@{number}") } else { name.to_owned() };
        rows.push(format!("{key} -> {}", bound(name, number)));
    }
    rows.sort();
    rows
}

/// Whether `table` exports `name` (under any ordinal) as `label`.
fn has_export(table: &[String], name: &str, label: &str) -> bool {
    table.iter().any(|row| {
        row.split_once(" -> ").is_some_and(|(export, target)| {
            export.rsplit_once('@').is_some_and(|(export, _)| export == name) && target == label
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
    let dir = t.path(&format!("{tag}_{}_{}", arch.tag, if bald { "bald" } else { "lld" }));
    fs::create_dir_all(&dir).unwrap();
    let def = dir.join("t.def");
    fs::write(&def, definition).unwrap();
    let (dll, lib) = (dir.join("t.dll"), dir.join("t.lib"));
    let mut link = if bald { bald_as_lld_link(t.dir.path()) } else { reference_lld(Flavor::LldLink) };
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
    if !tools() || !has("llvm-nm") {
        eprintln!("skipping: tools unavailable");
        return false;
    }
    true
}

/// lld-link 23's `name == other` sets only the import library's import:
/// the export table lists `name`, and the member imports `other`, by a
/// name type when one gives it, as a weak alias of another member that
/// imports `other`, or else by its IMPORT_NAME_EXPORTAS string. NONAME
/// imports by ordinal and PRIVATE has no member.
#[test]
fn lld_link_import_names_match_lld_link() {
    if !lld_tools() {
        return;
    }
    let t = P::new();
    let definition = "LIBRARY t\nEXPORTS\n  foo == bar\n  bar\n  baz=qux == quxx\n  \
                      qux @7 == qux\n  var DATA\n  vd=var DATA == var\n  \
                      np=bar PRIVATE == bar\n  nn=baz @9 NONAME == zz\n  quux @ 3 == bar\n  \
                      corge == \"_corge\"\n";
    for arch in [X64, X86, ARM64] {
        let object = library_object(&t, arch, "");
        let [(bald_dll, bald_lib), (lld_dll, lld_lib)] =
            [true, false].map(|bald| lld_link_dll(&t, arch, "names", &object, definition, &[], bald));
        let table = exports(&bald_dll, arch);
        assert_eq!(table, exports(&lld_dll, arch), "{}", arch.tag);
        // The table keeps each export's own name.
        assert!(has_export(&table, "foo", "foo"), "{table:?}");
        let members = implib(&bald_lib);
        assert_eq!(members, implib(&lld_lib), "{}", arch.tag);
        let imp = |name: &str| format!("__imp_{}", c(arch, name));
        assert!(members.contains(&format!("alias {} -> {}", c(arch, "foo"), c(arch, "bar"))), "{members:?}");
        assert!(members.contains(&format!("alias {} -> {}", imp("vd"), imp("var"))), "{members:?}");
        assert!(members.iter().any(|m| m.contains("`quxx`")), "{members:?}");
        assert!(!members.iter().any(|m| m.contains(&c(arch, "np"))), "{members:?}");
        // A consumer of `foo` binds `bar`, as lld-link's import library says.
        let user = consumer(&t, arch, "names_user", &["foo", "bar", "qux", "nn", "quux"], &["vd", "foo"]);
        for library in [&bald_lib, &lld_lib] {
            let bound = bindings(&t, arch, &user, library, &bald_dll);
            assert_eq!(
                bound,
                ["@9 -> baz", "bar -> bar", "qux -> qux", "var -> var"],
                "{} {}",
                arch.tag,
                library.display()
            );
        }
    }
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
                      fw=kernel32.Sleep EXPORTAS Snooze\n  corge == ignored EXPORTAS \"c g\"\n  \
                      cc=corge EXPORTAS DATA\n";
    for arch in [X64, X86, ARM64] {
        let object = library_object(&t, arch, &format!("/EXPORT:{},EXPORTAS,qx", c(arch, "quux")));
        let extra = ["/export:dd=bar,@3,EXPORTAS,d3"];
        let [(bald_dll, bald_lib), (lld_dll, lld_lib)] =
            [true, false].map(|bald| lld_link_dll(&t, arch, "exportas", &object, definition, &extra, bald));
        let table = exports(&bald_dll, arch);
        assert_eq!(table, exports(&lld_dll, arch), "{}", arch.tag);
        for (name, label) in
            [("bar", "foo"), ("b5", "qux"), ("q2", "qux"), ("", "baz"), ("Snooze", "kernel32.Sleep"), ("DATA", "corge")]
        {
            assert!(has_export(&table, name, label), "{name}: {table:?}");
        }
        assert!(!has_export(&table, "bar", "bar"), "{table:?}");
        let members = implib(&bald_lib);
        assert_eq!(members, implib(&lld_lib), "{}", arch.tag);
        let user = consumer(&t, arch, "exportas_user", &["foo", "baz", "nn", "quux", "dd", "corge"], &["var"]);
        assert_eq!(
            bindings(&t, arch, &user, &bald_lib, &bald_dll),
            ["@9 -> baz", "b5 -> qux", "bar -> foo", "c g -> corge", "d3 -> bar", "qx -> quux", "v2 -> var"],
            "{}",
            arch.tag
        );
    }
}

/// A consumer that takes each `__imp_` slot `library` offers.
fn slot_consumer(t: &P, arch: Arch, name: &str, library: &Path) -> PathBuf {
    let nm = run(Command::new("llvm-nm").args(["--defined-only", "--format=just-symbols"]).arg(library));
    let mut slots: Vec<&str> = nm.lines().filter(|s| s.starts_with("__imp_")).collect();
    slots.sort_unstable();
    slots.dedup();
    let start = c(arch, "start");
    let mut source = format!("  .text\n  .globl {start}\n{start}:\n");
    for slot in slots {
        source.push_str(&match arch.tag {
            "x86" => format!("  call *\"{slot}\"\n"),
            _ => format!("  call *\"{slot}\"(%rip)\n"),
        });
    }
    source.push_str("  ret\n");
    assemble(t, arch, name, &source)
}

/// lld-link 23 names an import member for the export's name as a symbol
/// (`ExtName`): a `.def` or `/EXPORT` rename gets the i386 `_`, a
/// `.drectve` one keeps the name as written. Only a symbol findMangle()
/// found from an undecorated target (`b2=std` of `_std@4`) has the name
/// put in its place instead (`_b2@4`, UNDECORATE). The name type follows
/// the target symbol: a `_x@N` imports the member's symbol as it is, any
/// other `_x` (on i386) without its `_`. Bald's import library matches
/// lld-link's wherever that imports the name the export table lists. Where
/// it does not, lld-link's binds no export and a program linked against it
/// fails to load: an i386 rename of a decorated symbol, `baz=_std@4`,
/// imports `_baz` where the table lists `baz`; a decorated name for a
/// symbol findMangle() found, `@b21@8=std`, imports `b21`; a decorated
/// name for a C symbol, `_b20@4=foo`, imports `b20@4`. Bald's members
/// import the listed name, by the symbol callers use: the target's
/// decoration around the name (`_baz@4`, `@b3@8`, `b5@@8`, `?b8@@YAXXZ`,
/// UNDECORATE), else a decorated name as it is (`_b20@4`), else `_` and
/// NOPREFIX (`__b22` for `_b22=vec@@8`).
#[test]
fn lld_link_renames_of_decorated_symbols_bind_their_exports() {
    if !lld_tools() {
        return;
    }
    let t = P::new();
    type Case<'a> = (Arch, &'a str, &'a str, &'a [&'a str], &'a [(&'a str, &'a str)]);
    let cases: [Case; 2] = [
        (
            X86,
            "LIBRARY t\nEXPORTS\n  baz=_std@4\n  b2=std\n  b3=@fast@8\n  b4=fast\n  b5=vec@@8\n  \
             b6=vec\n  b7=foo\n  b8=?cpp@@YAXXZ\n  b9=cpp\n  _b10@4=_std@4\n  @b11@8=@fast@8\n  \
             _std@4\n  vec@@8\n  bar\n  b12=_std@4 DATA\n  b13=_std@4 @20\n  \
             b14=_std@4 @21 NONAME\n  b15=_std@4 PRIVATE\n  b16=_std@4 == zz\n  \
             b17=_std@4 == bar\n  b18=_std@4 EXPORTAS e18\n  b19=std == b19\n  _b20@4=foo\n  \
             @b21@8=std\n  _b22=vec@@8\n  _b23=@fast@8\n  b24=_std@4 == b24\n",
            "/EXPORT:d1=_std@4 /EXPORT:_d2=_std@4 /EXPORT:d3=_foo /EXPORT:_d4=_foo \
             /EXPORT:d5=@fast@8 /EXPORT:d6=?cpp@@YAXXZ /EXPORT:d7=vec@@8 /EXPORT:d8=_var,DATA \
             /EXPORT:d9=_std@4,@40,NONAME /EXPORT:d10=_std@4,EXPORTAS,e10 /EXPORT:_qux \
             /EXPORT:@d11@8=_foo",
            &[
                "/export:c1=_std@4",
                "/export:c2=std",
                "/export:_c3@4=_std@4",
                "/export:c4=_std@4,DATA",
                "/export:c5=@fast@8,EXPORTAS,e5",
                "/export:?c6@@YAXXZ=foo",
            ],
            // lld-link 23's member, then Bald's.
            &[
                ("code name `_baz` __imp__baz _baz", "code undecorate `baz` __imp__baz@4 _baz@4"),
                ("code name `_b3` __imp__b3 _b3", "code undecorate `b3` __imp_@b3@8 @b3@8"),
                ("code name `_b5` __imp__b5 _b5", "code undecorate `b5` __imp_b5@@8 b5@@8"),
                ("code name `_b8` __imp__b8 _b8", "code undecorate `b8` __imp_?b8@@YAXXZ ?b8@@YAXXZ"),
                ("data name `_b12` __imp__b12", "data undecorate `b12` __imp__b12@4"),
                ("code name `_b13` __imp__b13 _b13", "code undecorate `b13` __imp__b13@4 _b13@4"),
                ("code noprefix `b20@4` __imp__b20@4 _b20@4", "code name `_b20@4` __imp__b20@4 _b20@4"),
                ("code undecorate `b21` __imp_@b21@8@4 @b21@8@4", "code name `@b21@8` __imp_@b21@8 @b21@8"),
                ("code name `__b22` __imp___b22 __b22", "code noprefix `_b22` __imp___b22 __b22"),
                ("code name `__b23` __imp___b23 __b23", "code undecorate `_b23` __imp_@_b23@8 @_b23@8"),
                ("code name `_d2` __imp__d2 _d2", "code undecorate `d2` __imp__d2@4 _d2@4"),
                ("code noprefix `d11@8` __imp_@d11@8 @d11@8", "code name `@d11@8` __imp_@d11@8 @d11@8"),
                ("code name `_c1` __imp__c1 _c1", "code undecorate `c1` __imp__c1@4 _c1@4"),
                ("data name `_c4` __imp__c4", "data undecorate `c4` __imp__c4@4"),
                (
                    "code noprefix `c6@@YAXXZ` __imp_?c6@@YAXXZ ?c6@@YAXXZ",
                    "code name `?c6@@YAXXZ` __imp_?c6@@YAXXZ ?c6@@YAXXZ",
                ),
            ],
        ),
        (
            X64,
            "LIBRARY t\nEXPORTS\n  baz=?cpp@@YAXXZ\n  b2=cpp\n  b3=foo\n  b4=?cpp@@YAXXZ == bar\n  \
             bar\n  ?b5@@YAXXZ=cpp\n  b6@@8=cpp\n",
            "/EXPORT:d1=?cpp@@YAXXZ /EXPORT:d2=qux",
            &["/export:c1=?cpp@@YAXXZ", "/export:c2=cpp"],
            &[
                (
                    "code undecorate `?b5` __imp_??b5@@YAXXZ@@YAXXZ ??b5@@YAXXZ@@YAXXZ",
                    "code name `?b5@@YAXXZ` __imp_?b5@@YAXXZ ?b5@@YAXXZ",
                ),
                ("code undecorate `b6` __imp_?b6@@8@@YAXXZ ?b6@@8@@YAXXZ", "code name `b6@@8` __imp_b6@@8 b6@@8"),
            ],
        ),
    ];
    for (arch, definition, directives, extra, differences) in cases {
        let object = library_object(&t, arch, directives);
        let [(bald_dll, bald_lib), (lld_dll, lld_lib)] =
            [true, false].map(|bald| lld_link_dll(&t, arch, "decorated", &object, definition, extra, bald));
        let table = exports(&bald_dll, arch);
        assert_eq!(table, exports(&lld_dll, arch), "{}", arch.tag);
        // Bald's members are lld-link's but for the ones that bind nothing.
        let mut members = implib(&lld_lib);
        for (lld, bald) in differences {
            let at = members.iter().position(|m| m == lld);
            let at = at.unwrap_or_else(|| panic!("lld-link: {lld}: {members:?}"));
            members[at] = (*bald).to_owned();
        }
        assert_eq!(implib(&bald_lib), members, "{}", arch.tag);
        // A consumer of every import slot binds each export it was made
        // for through Bald's import library; lld-link's binds nothing for
        // those it names otherwise.
        let bound = |library: &Path| {
            let user = slot_consumer(&t, arch, "decorated_user", library);
            bindings(&t, arch, &user, library, &bald_dll)
        };
        // (`zz`, which `b16 == zz` asks for, is not the DLL's either way.)
        let (bald, lld): (&[&str], &[&str]) = if arch.tag == "x86" {
            (
                &[
                    "?c6@@YAXXZ -> foo",
                    "@21 -> std",
                    "@40 -> std",
                    "@b11@8 -> fast",
                    "@b21@8 -> std",
                    "@d11@8 -> foo",
                    "_b10@4 -> std",
                    "_b20@4 -> foo",
                    "_b22 -> vec",
                    "_b23 -> fast",
                    "_c3@4 -> std",
                    "_std@4 -> std",
                    "b12 -> std",
                    "b13 -> std",
                    "b19 -> std",
                    "b2 -> std",
                    "b24 -> std",
                    "b3 -> fast",
                    "b4 -> fast",
                    "b5 -> vec",
                    "b6 -> vec",
                    "b7 -> foo",
                    "b8 -> cpp",
                    "b9 -> cpp",
                    "bar -> bar",
                    "baz -> std",
                    "c1 -> std",
                    "c2 -> std",
                    "c4 -> std",
                    "d1 -> std",
                    "d2 -> std",
                    "d3 -> foo",
                    "d4 -> foo",
                    "d5 -> fast",
                    "d6 -> cpp",
                    "d7 -> vec",
                    "d8 -> var",
                    "e10 -> std",
                    "e18 -> std",
                    "e5 -> fast",
                    "qux -> qux",
                    "vec@@8 -> vec",
                    "zz -> unbound",
                ],
                &[
                    "__b22",
                    "__b23",
                    "_b12",
                    "_b13",
                    "_b3",
                    "_b5",
                    "_b8",
                    "_baz",
                    "_c1",
                    "_c4",
                    "_d2",
                    "b20@4",
                    "b21",
                    "c6@@YAXXZ",
                    "d11@8",
                    "zz",
                ],
            )
        } else {
            (
                &[
                    "?b5@@YAXXZ -> cpp",
                    "b2 -> cpp",
                    "b3 -> foo",
                    "b6@@8 -> cpp",
                    "bar -> bar",
                    "baz -> cpp",
                    "c1 -> cpp",
                    "c2 -> cpp",
                    "d1 -> cpp",
                    "d2 -> qux",
                ],
                &["?b5", "b6"],
            )
        };
        assert_eq!(bound(&bald_lib), bald, "{}", arch.tag);
        let unbound: Vec<String> =
            bound(&lld_lib).into_iter().filter_map(|row| Some(row.strip_suffix(" -> unbound")?.to_owned())).collect();
        assert_eq!(unbound, lld, "{} lld-link", arch.tag);
    }
}

/// GNU ld for `emulation`: the MinGW cross linker, or a native ld.bfd (or
/// MSYS2's plain ld) that has the PE emulation.
fn gnu_ld(arch: Arch) -> Option<Command> {
    let cross = match arch.tag {
        "x64" => "x86_64-w64-mingw32-ld",
        _ => "i686-w64-mingw32-ld",
    };
    if has(cross) {
        return Some(Command::new(cross));
    }
    // A native ld.bfd, or MSYS2's unprefixed ld, with the PE emulation.
    ["ld.bfd", "ld"].into_iter().find_map(|name| {
        let emulations = Command::new(name).arg("-V").output().ok()?;
        String::from_utf8_lossy(&emulations.stdout).lines().any(|line| line.trim() == arch.emulation).then(|| {
            let mut ld = Command::new(name);
            ld.args(["-m", arch.emulation]);
            ld
        })
    })
}

/// Whether this GNU ld numbers implicit ordinals by the listed name of a
/// `name == other` export. binutils 2.43 started to (d544a1dc, 2024-01-19,
/// "fix 32-bit mingw DLL symbol export bug"); 2.42 and older number by the
/// source name. Bald follows current binutils.
fn gnu_ld_orders_by_listed_name(arch: Arch) -> bool {
    let Some(output) = gnu_ld(arch).and_then(|mut ld| ld.arg("--version").output().ok()) else {
        return false;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let version = text.lines().next().and_then(|line| line.split_whitespace().last()).unwrap_or("");
    let mut parts = version.split('.').map(|part| part.parse::<u32>().unwrap_or(0));
    let current = (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= (2, 43);
    if !current {
        eprintln!("GNU ld {version} predates listed-name ordinals; checking Bald alone");
    }
    current
}

/// GNU ld re-sorts exports by table name with `qsort` once --kill-at
/// strips a name's `@` (pe-dll.c `pe_export_sort` compares the table name
/// alone), so the order of exports that share a table name follows the
/// host C library: glibc keeps their listed order, which Bald follows, and
/// MSYS2's MSVCRT build does not. On Windows, those ties' ordinals are not
/// compared.
fn tied(table: &[String]) -> Vec<String> {
    if !cfg!(windows) {
        return table.to_vec();
    }
    let name = |row: &str| row.split('@').next().unwrap_or("").to_owned();
    let mut counts = std::collections::HashMap::<String, usize>::new();
    for row in table {
        *counts.entry(name(row)).or_default() += 1;
    }
    let mut rows: Vec<String> = (table.iter())
        .map(|row| {
            let shared = counts[&name(row)] > 1;
            let target = row.split_once(" -> ").map_or("", |(_, target)| target);
            if shared && !name(row).is_empty() { format!("{}@? -> {target}", name(row)) } else { row.clone() }
        })
        .collect();
    rows.sort();
    rows
}

/// GNU ld's `name == other` names the export `other` in the table, beside
/// any export of `other` itself, and imports `other` under `name`'s
/// symbols. It numbers the exports in table-name order, using the source
/// name to order repeated table names, and kills the `@` of the
/// export's name only. Bald's GNU-style links do the same; its import
/// members say `other` by a name type where one gives it, else by
/// IMPORT_NAME_EXPORTAS.
#[test]
fn gnu_style_double_equals_renames_the_export_as_gnu_ld_does() {
    if !lld_tools() {
        return;
    }
    let t = P::new();
    for arch in [X64, X86] {
        let Some(_) = gnu_ld(arch) else {
            eprintln!("skipping {}: no GNU ld for {}", arch.tag, arch.emulation);
            continue;
        };
        let object = library_object(&t, arch, "");
        let mut definition = String::from(
            "LIBRARY t\nEXPORTS\n  foo == bar\n  bar\n  baz @7 == b7\n  qux, PRIVATE, == q2\n  \
             var DATA == vd\n  quux @9 NONAME == nn\n  corge == \"corge\"\n",
        );
        if arch.tag == "x86" {
            definition.push_str("  std@4 == ss\n  @fast@8 == ff\n  sa=std@4 == sb\n");
        }
        let flags: &[&[&str]] =
            if arch.tag == "x86" { &[&[], &["--kill-at"], &["--add-stdcall-alias"]] } else { &[&[]] };
        for (index, extra) in flags.iter().enumerate() {
            let link = |bald: bool| {
                let dir = t.path(&format!("gnu{index}_{}_{}", arch.tag, if bald { "bald" } else { "ld" }));
                fs::create_dir_all(&dir).unwrap();
                let def = dir.join("t.def");
                fs::write(&def, &definition).unwrap();
                let (dll, lib) = (dir.join("t.dll"), dir.join("t.lib"));
                let mut command = if bald {
                    let mut bald = Command::new(bald_test_support_base::bald_executable());
                    bald.args(["--no-fork", "-m", arch.emulation]);
                    bald
                } else {
                    gnu_ld(arch).unwrap()
                };
                command
                    .args(["--shared", "-e", &c(arch, "qux"), "-o"])
                    .arg(&dll)
                    .arg(format!("--out-implib={}", lib.display()))
                    .arg(&object)
                    .arg(&def)
                    .args(*extra);
                run(&mut command);
                (dll, lib)
            };
            let [(bald_dll, bald_lib), (ld_dll, ld_lib)] = [link(true), link(false)];
            let table = exports(&bald_dll, arch);
            let compare = gnu_ld_orders_by_listed_name(arch);
            if compare {
                assert_eq!(tied(&table), tied(&exports(&ld_dll, arch)), "{} {extra:?}", arch.tag);
            }
            for (name, label) in [
                ("bar", "bar"),
                ("bar", "foo"),
                ("b7", "baz"),
                ("", "quux"),
                ("corge", "corge"),
                ("q2", "qux"),
                ("vd", "var"),
            ] {
                assert!(has_export(&table, name, label), "{name}: {table:?}");
            }
            // A consumer binds the same exports through either import
            // library. (Not `bar`, which GNU ld lists twice.)
            let user = consumer(&t, arch, &format!("gnu{index}_user"), &["baz", "quux", "corge"], &["var"]);
            let bound = bindings(&t, arch, &user, &bald_lib, &bald_dll);
            if compare {
                assert_eq!(bound, bindings(&t, arch, &user, &ld_lib, &ld_dll), "{} {extra:?}", arch.tag);
            }
            assert_eq!(bound, ["@9 -> quux", "b7 -> baz", "corge -> corge", "vd -> var"], "{} {extra:?}", arch.tag);
        }
    }
}

/// Implicit ordinals follow the listed names when source-name order differs,
/// including when --kill-at changes no name.
#[test]
fn gnu_style_implicit_ordinals_follow_listed_names() {
    if !lld_tools() {
        return;
    }
    let t = P::new();
    for arch in [X64, X86] {
        if gnu_ld(arch).is_none() {
            eprintln!("skipping: no GNU ld for {}", arch.tag);
            continue;
        }
        let object = library_object(&t, arch, "");
        let def = t.path(&format!("implicit_{}.def", arch.tag));
        fs::write(&def, "LIBRARY t\nEXPORTS\n  foo == zzz\n  bar\n  baz == aaa\n  corge\n").unwrap();
        for (index, flags) in [&[][..], &["--kill-at"][..]].into_iter().enumerate() {
            let link = |bald: bool| {
                let dll = t.path(&format!("implicit_{}_{index}_{bald}.dll", arch.tag));
                let mut command = if bald {
                    let mut command = Command::new(bald_test_support_base::bald_executable());
                    command.args(["--no-fork", "-m", arch.emulation]);
                    command
                } else {
                    gnu_ld(arch).unwrap()
                };
                command.args(["--shared", "-e", &c(arch, "bar"), "-o"]).arg(&dll).arg(&object).arg(&def).args(flags);
                run(&mut command);
                exports(&dll, arch)
            };
            let expected = ["aaa@1 -> baz", "bar@2 -> bar", "corge@3 -> corge", "zzz@4 -> foo"];
            if gnu_ld_orders_by_listed_name(arch) {
                assert_eq!(link(false), expected, "{} {flags:?}: GNU ld", arch.tag);
            }
            assert_eq!(link(true), expected, "{} {flags:?}: Bald", arch.tag);
        }
    }
}

/// In a GNU-style `.def` file a fastcall export after another export is the
/// next export: GNU ld's and ld.lld's lexers read an `@` word as an
/// ordinal only when it is `@` alone or `@` before a digit.
#[test]
fn gnu_style_fastcall_exports_follow_other_exports() {
    if !lld_tools() {
        return;
    }
    let t = P::new();
    let object = library_object(&t, X86, "");
    let definition = "LIBRARY t\nEXPORTS\n  std@4\n  @fast@8\n  foo\n  @7\n  bar DATA\n  \
                      qux @fast@8=@fast@8\n";
    let link = |linker: &str| {
        let dll = t.path(&format!("fastcall_{linker}.dll"));
        let def = t.path("fastcall.def");
        fs::write(&def, definition).unwrap();
        let mut command = match linker {
            "bald" => {
                let mut bald = Command::new(bald_test_support_base::bald_executable());
                bald.arg("--no-fork");
                bald
            }
            "ld.lld" => reference_lld(Flavor::LdLld),
            _ => gnu_ld(X86)?,
        };
        if linker != "ld" {
            command.args(["-m", X86.emulation]);
        }
        command.args(["--shared", "-e", "_foo", "-o"]).arg(&dll).arg(&object).arg(&def);
        run(&mut command);
        Some(exports(&dll, X86))
    };
    let table = link("bald").unwrap();
    assert_eq!(table, ["@fast@8@3 -> fast", "bar@4 -> bar", "qux@5 -> qux", "std@4@6 -> std", "foo@7 -> foo"]);
    if let Some(ld) = link("ld") {
        assert_eq!(table, ld, "GNU ld");
    }
    // ld.lld numbers the exports without an ordinal after the highest.
    let unnumbered = |table: Vec<String>| {
        let mut rows: Vec<String> = table
            .iter()
            .map(|row| {
                let (export, label) = row.split_once(" -> ").unwrap();
                format!("{} -> {label}", export.rsplit_once('@').unwrap().0)
            })
            .collect();
        rows.sort();
        rows
    };
    assert_eq!(unnumbered(link("ld.lld").unwrap()), unnumbered(table), "ld.lld");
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
            .args(["/incremental", "/dll", "/noentry", "/nodefaultlib", "/machine:x64", "--stats"])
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
    let first = "LIBRARY relink\nEXPORTS\n  foo EXPORTAS bar\n  baz == quxx\n";
    link(first);
    assert!(link(first).contains("null-link"), "an unchanged relink is null");
    let changed = link("LIBRARY relink\nEXPORTS\n  foo EXPORTAS zed\n  baz == qux\n");
    assert!(!changed.contains("null-link") && !changed.contains("patch-link"), "{changed}");
    assert_eq!(exports(&t.path("relink.dll"), X64), ["baz@1 -> baz", "zed@2 -> foo"]);
    let members = implib(&t.path("relink.lib"));
    assert!(members.iter().any(|m| m.contains("`zed`")), "{members:?}");
    assert!(members.iter().any(|m| m.contains("export as `qux`")), "{members:?}");
}
