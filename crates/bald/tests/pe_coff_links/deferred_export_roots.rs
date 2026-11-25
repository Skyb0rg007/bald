//! Round-22 audit of the COFF/PE repairs (deferred export roots, GNU PE
//! archive scan order and input-definition batches): MinGW GCC objects and
//! archives linked by GNU ld 2.44 and by bald's GNU PE personality.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, has, pe_command, run, tools};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// GNU ld 2.44 for MinGW x86-64; its PE-specific override stays separate from the ELF reference.
fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_PE_LD")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"))
}

fn have_mingw() -> bool {
    for tool in ["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-ar"] {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    if !gnu_ld().exists() {
        eprintln!("skipping: {} missing", gnu_ld().display());
        return false;
    }
    true
}

/// Compile MinGW C `source` as `name` into `name.o`.
fn mingw_cc(t: &P, name: &str, source: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new("x86_64-w64-mingw32-gcc").args(["-O1", "-c"]).arg(&path).arg("-o").arg(&object));
    object
}

/// Archive `members` into `name` with the MinGW `ar`.
fn mingw_ar(t: &P, name: &str, members: &[&PathBuf]) {
    run(Command::new("x86_64-w64-mingw32-ar").current_dir(t.dir.path()).arg("rcs").arg(name).args(members));
}

/// Link `args` with GNU ld 2.44 and with bald's GNU PE personality.
fn gnu_link_both(t: &P, stem: &str, args: &[&OsStr]) -> [(PathBuf, Output); 2] {
    let link = t.path("x86_64-w64-mingw32-ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    [(Command::new(gnu_ld()), "ref"), (Command::new(&link), "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("{stem}.{who}.exe"));
        let output =
            command.env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).arg("-o").arg(&out).output().unwrap();
        (out, output)
    })
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Severity: rejection. Input: compiler-generated (`x86_64-w64-mingw32-gcc
/// -O1` objects in `ar` archives; found by differential fuzzing of GNU PE
/// archive groups. The command-line shape is what build systems emit when
/// they wrap all libraries in one group and link one of them whole, e.g.
/// Meson's `-Wl,--start-group ... -Wl,--whole-archive libw.a
/// -Wl,--no-whole-archive ... -Wl,--end-group` for `link_whole`).
/// GNU ld links every member of a `--whole-archive` library exactly once,
/// also inside `--start-group`/`--end-group`: a group rescan never loads a
/// member that is already part of the link. bald's GNU PE personality loads
/// `libw.a(w.o)` a second time when the whole archive follows another
/// archive in the group and an earlier object references a symbol the
/// member defines, then refuses the link with "duplicate symbol `w` defined
/// in ./libw.a(w.o) and ./libw.a(w.o)". With `--allow-multiple-definition`
/// the link succeeds but the member's `.CRT$XCU` constructor runs twice.
/// Without the group, or with the whole archive first in it, bald matches;
/// the ELF GNU and `ld.lld -m i386pep` personalities are unaffected, and
/// i686 MinGW fails the same way. Likely in the GNU PE archive scan rewrite
/// (`crates/bald-pe-extract-scan/src/walk.rs`, cefba4352/6e62b8038): the
/// group's archive-map rescan treats the eagerly expanded whole-archive
/// member as a fresh, unpulled member.
#[test]
fn gnu_whole_archive_member_in_a_group_is_linked_once() {
    if !have_mingw() {
        return;
    }
    let t = P::new();
    let main = mingw_cc(&t, "m.c", "int w(void);\nint start(void) { return w(); }\n");
    let w = mingw_cc(&t, "w.c", "int w(void) { return 1; }\n");
    let f = mingw_cc(&t, "f.c", "int fill(void) { return 2; }\n");
    mingw_ar(&t, "libw.a", &[&w]);
    mingw_ar(&t, "libf.a", &[&f]);
    let args: Vec<&OsStr> = vec![
        "-e".as_ref(),
        "start".as_ref(),
        "-L.".as_ref(),
        main.as_os_str(),
        "--start-group".as_ref(),
        "-lf".as_ref(),
        "--whole-archive".as_ref(),
        "-lw".as_ref(),
        "--no-whole-archive".as_ref(),
        "--end-group".as_ref(),
    ];
    let [(_, ref_out), (_, bald_out)] = gnu_link_both(&t, "group", &args);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald rejects what GNU ld links: {}", stderr(&bald_out));
}

/// Severity: wrong-output. Input: compiler-generated (`clang
/// --target=x86_64-pc-windows-msvc -O1 -flto=thin`: an external function
/// `int ref_o1_f1(void) { return f1(); }` that nothing calls, with `f1`
/// imported from `dl.dll`; the shape of any `clang-cl -flto=thin` Debug build
/// linked with `/DEBUG`, which makes `/OPT:NOREF` the default, and of a MinGW
/// `clang -flto` build linked by `ld.lld -m i386pep` without `--gc-sections`).
/// Under `/OPT:NOREF` LLD keeps an import for every undefined symbol that
/// resolved to one, including the undefined symbols of bitcode inputs, even
/// when LTO later drops the only caller: the image still imports `f1` from
/// `dl.dll`. bald drops the import and the whole `dl.dll` dependency, so the
/// DLL is no longer loaded (its DllMain and TLS callbacks never run, and a
/// missing `dl.dll` no longer stops the program from starting). With the same
/// source compiled natively bald keeps the import (the F984 repair: "under
/// NOREF select an import for every undefined symbol table entry that
/// resolves to one"); that repair misses LTO inputs, whose undefined symbols
/// never reach `select_relocation_imports` in
/// `crates/bald-pe-write-symbols/src/imports.rs`. `ld.lld -m i386pep` mode
/// fails the same way.
#[test]
fn noref_keeps_imports_resolved_by_bitcode_references() {
    if !tools() || !has("llvm-dlltool") {
        eprintln!("skipping: clang, llvm-readobj or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let compile = |name: &str, source: &str, flags: &[&str]| {
        let path = t.path(name);
        std::fs::write(&path, source).unwrap();
        let object = path.with_extension("obj");
        run(Command::new("clang")
            .args(["--target=x86_64-pc-windows-msvc", "-O1", "-c"])
            .args(flags)
            .arg(&path)
            .arg("-o")
            .arg(&object));
        object
    };
    let main = compile("m.c", "int start(void) { return 0; }\n", &[]);
    let user = compile("u.c", "int f1(void);\nint ref_o1_f1(void) { return f1(); }\n", &["-flto=thin"]);
    let dl = t.import_lib("dl", &["f1"]).unwrap();
    let mut bald = bald_as_lld_link(t.dir.path());
    bald.env("BALD_CACHE", "0");
    let images = [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("noref.{who}.exe"));
        let output = command
            .current_dir(t.dir.path())
            .args(["/entry:start", "/subsystem:console", "/nodefaultlib", "/opt:noref"])
            .arg(format!("/out:{}", out.display()))
            .arg(&main)
            .arg(&user)
            .arg(&dl)
            .output()
            .unwrap();
        assert!(output.status.success(), "{who}: {}", stderr(&output));
        run(Command::new("llvm-readobj").arg("--coff-imports").arg(&out))
    });
    assert!(images[0].contains("Name: dl.dll") && images[0].contains("Symbol: f1"), "reference: {}", images[0]);
    assert!(
        images[1].contains("Name: dl.dll") && images[1].contains("Symbol: f1"),
        "bald drops the NOREF import of a bitcode reference: {}",
        images[1]
    );
}

/// A tiny CRT: runs the `.CRT$XCU` constructors, then exits with `pmain()`.
const RUNTIME: &str = r#"
#pragma section(".CRT$XCA",read)
#pragma section(".CRT$XCZ",read)
typedef void (*fp)(void);
__declspec(allocate(".CRT$XCA")) fp xc_a[1] = {0};
__declspec(allocate(".CRT$XCZ")) fp xc_z[1] = {0};
__declspec(dllimport) void* __stdcall GetStdHandle(unsigned long);
__declspec(dllimport) int __stdcall WriteFile(void*,const void*,unsigned long,unsigned long*,void*);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
void say(const char*s){unsigned long n=0,w;while(s[n])n++;WriteFile(GetStdHandle((unsigned long)-11),s,n,&w,0);WriteFile(GetStdHandle((unsigned long)-11),"\n",1,&w,0);}
int pmain(void);
void mainCRTStartup(void){char*volatile a=(char*)(xc_a+1);char*volatile z=(char*)xc_z;for(;a<z;a+=sizeof(fp)){fp f=*(fp*)a;if(f)f();}ExitProcess(pmain());}
"#;

/// Compile MSVC-target C `source` as `name` into `name.obj`.
fn msvc_cc(t: &P, name: &str, source: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    run(Command::new("clang").args(["--target=x86_64-pc-windows-msvc", "-O1", "-c"]).arg(&path).arg("-o").arg(&object));
    object
}

/// `rt.obj`, `kernel32.lib` and `impl.lib`: one member per letter (archived
/// `f d b e a c`), each defining `impl_<letter>` and a `.CRT$XCU`
/// constructor printing `ctor <letter>`.
fn constructor_inputs(t: &P) -> Vec<PathBuf> {
    let runtime = msvc_cc(t, "rt.c", RUNTIME);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess", "GetStdHandle", "WriteFile"]).unwrap();
    let members: Vec<PathBuf> = ["f", "d", "b", "e", "a", "c"]
        .iter()
        .map(|letter| {
            let source = format!(
                "#pragma section(\".CRT$XCU\",read)\nvoid say(const char*);\n\
                 int impl_{letter}(void) {{ return 1; }}\n\
                 static void ctor(void) {{ say(\"ctor {letter}\"); }}\n\
                 __declspec(allocate(\".CRT$XCU\")) __attribute__((used)) static void (*ctor_ptr)(void) = ctor;\n"
            );
            msvc_cc(t, &format!("{letter}.c"), &source)
        })
        .collect();
    let members: Vec<&Path> = members.iter().map(PathBuf::as_path).collect();
    vec![runtime, kernel32, t.llvm_lib("impl.lib", &members)]
}

/// Link with LLD 23 and bald, and verify the actual constructor pointers.
/// Also run both images when a PE runner is available;
/// returns `None` when there is no PE runner.
fn lld_link_run(t: &P, stem: &str, args: &[&OsStr], order: &str) -> Option<[(i32, String); 2]> {
    let mut bald = bald_as_lld_link(t.dir.path());
    bald.env("BALD_CACHE", "0");
    let images = [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("{stem}.{who}.exe"));
        let output = command
            .current_dir(t.dir.path())
            .args(["/entry:mainCRTStartup", "/subsystem:console", "/map"])
            .arg(format!("/out:{}", out.display()))
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{who}: {}", stderr(&output));
        out
    });
    for image in &images {
        assert_eq!(constructor_order(image), order, "constructor pointers");
    }
    let run_image = |image: &Path| {
        pe_command(image).map(|mut command| {
            let output = command.env("WINEDEBUG", "-all").output().unwrap();
            (output.status.code().unwrap_or(-1), String::from_utf8_lossy(&output.stdout).replace('\r', ""))
        })
    };
    Some([run_image(&images[0])?, run_image(&images[1])?])
}

/// Severity: runtime. Input: compiler-generated (clang C: `main.obj` with
/// `#pragma comment(linker, "/export:impl_c")` and `"/export:impl_a"`, plus a
/// command-line `/EXPORT:impl_d` (the same with `/DEF` naming `impl_d`),
/// all three functions in one static library whose members have `.CRT$XCU`
/// constructors).
/// lld-link appends `.drectve` exports to its export list when the object is
/// read, which happens before the command-line `/EXPORT` options are parsed,
/// so the lazy members load in the order c, a, d: the constructors print
/// `ctor c`, `ctor a`, `ctor d`. bald, after the deferred-export repair
/// (0e8fcf61e), activates the command-line exports first (`export_roots`
/// starts with `exports.requests`, directive exports are appended later in
/// `crates/bald-pe-extract-traverse/src/lib.rs`), so the constructors run d,
/// c, a. Same on arm64 (checked through the `/map` `.CRT$XCU` order); the
/// i386 link (decorated `/export:_impl_c` directives) matches.
#[test]
fn directive_exports_load_before_command_line_exports() {
    if !tools() || !has("llvm-lib") || !has("llvm-dlltool") {
        eprintln!("skipping: clang, llvm-lib or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let mut inputs = constructor_inputs(&t);
    inputs.push(msvc_cc(
        &t,
        "m.c",
        "#pragma comment(linker, \"/export:impl_c\")\n#pragma comment(linker, \"/export:impl_a\")\n\
         int pmain(void) { return 0; }\n",
    ));
    let mut args: Vec<&OsStr> = inputs.iter().map(|path| path.as_os_str()).collect();
    args.push("/export:impl_d".as_ref());
    let Some([expected, actual]) = lld_link_run(&t, "order", &args, "cad") else {
        return;
    };
    assert_eq!(expected, (0, "ctor c\nctor a\nctor d\n".to_owned()), "reference");
    assert_eq!(actual, expected, "constructor order of the exported members");
}

/// Severity: runtime. Input: compiler-generated (clang C: `main.obj` calls
/// `impl_x`, has `#pragma comment(linker, "/alternatename:impl_x=impl_f")`
/// (the MSVC CRT's way of giving a function a library default) and
/// `#pragma comment(linker, "/export:impl_c")`; both targets live in a
/// static library whose members have `.CRT$XCU` constructors).
/// lld-link's resolution loop adds every export's undefined symbol before it
/// applies the `/ALTERNATENAME` fallbacks of still-undefined symbols, so the
/// export's member loads first: `ctor c`, `ctor f`, exit 1. bald's repaired
/// loop (0e8fcf61e, `crates/bald-pe-extract-traverse/src/lib.rs`) activates
/// alternate-name targets first and resolves exports only once no alternate
/// name added anything, so the constructors run f, c. The same happens with
/// a command-line `/EXPORT` instead of the directive (lld-link: c, d, f for
/// directive `impl_c` plus `/export:impl_d`; bald f, d, c), on arm64 and on
/// i386.
#[test]
fn exports_load_before_alternate_name_targets() {
    if !tools() || !has("llvm-lib") || !has("llvm-dlltool") {
        eprintln!("skipping: clang, llvm-lib or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let mut inputs = constructor_inputs(&t);
    inputs.push(msvc_cc(
        &t,
        "m.c",
        "int impl_x(void);\n#pragma comment(linker, \"/alternatename:impl_x=impl_f\")\n\
         #pragma comment(linker, \"/export:impl_c\")\nint pmain(void) { return impl_x(); }\n",
    ));
    let args: Vec<&OsStr> = inputs.iter().map(|path| path.as_os_str()).collect();
    let Some([expected, actual]) = lld_link_run(&t, "alternate", &args, "cf") else {
        return;
    };
    assert_eq!(expected, (1, "ctor c\nctor f\n".to_owned()), "reference");
    assert_eq!(actual, expected, "constructor order of the export and alternate-name members");
}

/// Severity: rejection. Input: compiler-generated (MinGW gcc C) plus a
/// realistic `.def` file (`EXPORTS helper`) given as a link input after the
/// objects, as hand-written MinGW makefiles do (`gcc -shared -o x.dll
/// $(OBJS) $(LIBS) x.def`); found by differential fuzzing of GNU PE links with
/// `.def` exports. `main.o -ld h.o x.def`: `libd.dll.a` is GNU ld's
/// `--out-implib` library of a DLL that also exports `helper`, `h.o` defines
/// `helper`.
/// GNU ld reads a `.def` file at its command-line position: its exports
/// reference their symbols only from there on, so an archive scanned before
/// it never loads a member for them. Here `helper` is unreferenced when
/// `libd.dll.a` is scanned, `h.o` defines it, and the export binds to that
/// definition. (With `x.def` before `-ld` GNU ld itself loads the import
/// member and reports the multiple definition, as bald does.) bald dates the
/// `.def` exports before the inputs: it loads `libd.dll.a`'s `helper` member
/// and refuses the link with "duplicate symbol `helper` defined in
/// ./libd.dll.a(d_dll_d000001.o) and h.o"; under
/// `--allow-multiple-definition` the export becomes the DLL's `helper`
/// instead of the local one (wrong function at run time). Same with
/// `-shared` output. Likely the GNU PE scan-order model
/// (`crates/bald-pe-extract-scan`, `command_line::roots` in
/// `crates/bald-pe-extract-traverse`), which gives `.def` exports no input
/// position.
#[test]
fn gnu_def_file_exports_reference_from_the_def_file_position() {
    if !have_mingw() {
        return;
    }
    let t = P::new();
    let dll = mingw_cc(&t, "d.c", "__declspec(dllexport) int helper(void) { return 9; }\n");
    run(Command::new(gnu_ld())
        .current_dir(t.dir.path())
        .args(["-shared", "-e", "0", "-o", "d.dll"])
        .arg(&dll)
        .args(["--out-implib", "libd.dll.a"]));
    let main = mingw_cc(&t, "m.c", "int start(void) { return 0; }\n");
    let helper = mingw_cc(&t, "h.c", "int helper(void) { return 3; }\n");
    std::fs::write(t.path("x.def"), "EXPORTS\n  helper\n").unwrap();
    let args: Vec<&OsStr> = vec![
        "-e".as_ref(),
        "start".as_ref(),
        "-L.".as_ref(),
        main.as_os_str(),
        "-ld".as_ref(),
        helper.as_os_str(),
        "x.def".as_ref(),
    ];
    let [(_, ref_out), (_, bald_out)] = gnu_link_both(&t, "def", &args);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald rejects what GNU ld links: {}", stderr(&bald_out));
}

/// Read the actual `.CRT$XCU` pointer words; the map identifies their
/// functions and archive members without requiring a Windows runner.
fn constructor_order(image: &Path) -> String {
    let bytes = std::fs::read(image).unwrap();
    let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
    let u32_at = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let u64_at = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let coff = u32_at(0x3c) as usize + 4;
    let optional = coff + 20;
    assert_eq!(u16_at(optional), 0x20b, "the fixture is PE32+");
    let image_base = u64_at(optional + 24);
    let sections = optional + u16_at(coff + 16) as usize;
    let file_offset = |address: u64| {
        let rva = address.checked_sub(image_base).unwrap();
        for index in 0..u16_at(coff + 2) as usize {
            let section = sections + index * 40;
            let base = u32_at(section + 12) as u64;
            let length = u32_at(section + 16) as u64;
            if rva >= base && rva - base < length {
                return (u32_at(section + 20) as u64 + rva - base) as usize;
            }
        }
        panic!("constructor pointer address outside initialized PE sections");
    };
    let map = std::fs::read_to_string(image.with_extension("map")).unwrap();
    let rows: Vec<_> = map
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let symbol = *fields.get(1)?;
            if symbol != "ctor" && symbol != "ctor_ptr" {
                return None;
            }
            let address = u64::from_str_radix(fields.get(2)?, 16).ok()?;
            let member = fields.get(3)?.rsplit([':', '/', '\\']).next()?;
            Some((symbol, address, member.chars().next()?))
        })
        .collect();
    let mut slots: Vec<_> = rows.iter().filter(|row| row.0 == "ctor_ptr").map(|row| row.1).collect();
    slots.sort_unstable();
    slots
        .into_iter()
        .map(|slot| {
            let target = u64_at(file_offset(slot));
            rows.iter().find(|row| row.0 == "ctor" && row.1 == target).expect("pointer names a constructor").2
        })
        .collect()
}
