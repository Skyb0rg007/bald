//! Round-23 audit of the COFF/PE repairs (export timing, DEF positions,
//! NOREF bitcode imports): clang MSVC-target objects and LTO bitcode linked
//! by LLD 23 and by bald's lld-link personality.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, has, pe_command, run, tools};
use std::path::{Path, PathBuf};
use std::process::Command;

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

/// Compile MSVC-target C `source` as `name` into `<stem>.obj` with `flags`.
fn msvc_cc(t: &P, name: &str, source: &str, flags: &[&str]) -> PathBuf {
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
}

/// A member defining `impl_<letter>` with a `.CRT$XCU` constructor that
/// prints `ctor <letter>`.
fn constructor_member(t: &P, letter: &str, flags: &[&str]) -> PathBuf {
    let source = format!(
        "#pragma section(\".CRT$XCU\",read)\nvoid say(const char*);\n\
         int impl_{letter}(void) {{ return 1; }}\n\
         static void ctor(void) {{ say(\"ctor {letter}\"); }}\n\
         __declspec(allocate(\".CRT$XCU\")) __attribute__((used)) static void (*ctor_ptr)(void) = ctor;\n"
    );
    msvc_cc(t, &format!("{letter}.c"), &source, flags)
}

/// Severity: runtime. Input: compiler-generated (clang C for
/// `x86_64-pc-windows-msvc`: a static library built with `llvm-lib` whose
/// member `d.obj` is native and `e.obj` is `-flto` bitcode, both with
/// `.CRT$XCU` constructors, as a C++ library partly built with LTO has for
/// its static initializers; found by differential fuzzing of lld-link
/// member load order with exports, `/DEF` and `/INCLUDE`).
/// lld-link compiles all bitcode after symbol resolution and appends the LTO
/// output object after every native input, archive members included, so the
/// native `d.obj` constructor runs first: `ctor d`, `ctor e`. bald places
/// the LTO output ahead of every native archive member (after the loose
/// objects), so the constructors run `ctor e`, `ctor d` (with members
/// `a`, `e` (bitcode), `d` loaded in that order: LLD a, d, e; bald e, a, d).
/// Loose objects (`main.obj e.obj d.obj`) match; the same happens with
/// `e.obj` in a separate library before or after `d.obj`'s, with a bitcode
/// `main.obj`, on i386, and through the MinGW `ld.lld -m i386pep` driver.
/// Likely the PE LTO object placement in `crates/bald-pe-driver-load`
/// (`crates/bald-pe-driver-lto`), which puts it before the archive members.
#[test]
fn lto_output_follows_native_archive_members() {
    if !tools() || !has("llvm-lib") || !has("llvm-dlltool") {
        eprintln!("skipping: clang, llvm-lib or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let runtime = msvc_cc(&t, "rt.c", RUNTIME, &[]);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess", "GetStdHandle", "WriteFile"]).unwrap();
    let native = constructor_member(&t, "d", &[]);
    let bitcode = constructor_member(&t, "e", &["-flto"]);
    let library = t.llvm_lib("lib.lib", &[&native, &bitcode]);
    let main = msvc_cc(
        &t,
        "m.c",
        "int impl_d(void);\nint impl_e(void);\nint pmain(void) { return impl_d() + impl_e(); }\n",
        &[],
    );
    let mut bald = bald_as_lld_link(t.dir.path());
    bald.env("BALD_CACHE", "0");
    let images = [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("lto.{who}.exe"));
        let output = command
            .current_dir(t.dir.path())
            .args(["/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", out.display()))
            .arg(format!("/map:{}", out.with_extension("map").display()))
            .arg(&runtime)
            .arg(&main)
            .arg(&library)
            .arg(&kernel32)
            .output()
            .unwrap();
        assert!(output.status.success(), "{who}: {}", String::from_utf8_lossy(&output.stderr));
        out
    });
    for image in &images {
        assert_eq!(constructor_order(image, Some('e')), "de", "native before generated constructor pointers");
    }
    let Some(mut reference) = pe_command(&images[0]) else {
        return;
    };
    let mut actual = pe_command(&images[1]).unwrap();
    let [expected, actual] = [&mut reference, &mut actual].map(|command| {
        let output = command.env("WINEDEBUG", "-all").output().unwrap();
        (output.status.code().unwrap_or(-1), String::from_utf8_lossy(&output.stdout).replace('\r', ""))
    });
    assert_eq!(expected, (2, "ctor d\nctor e\n".to_owned()), "reference");
    assert_eq!(actual, expected, "constructor order of the native member and the LTO output");
}

/// GNU ld 2.44 for MinGW x86-64 (`BALD_REFERENCE_GNU_LD` names the ELF ld).
fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_PE_LD")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"))
}

/// Compile MinGW C `source` as `name` into `name.o`.
fn mingw_cc(t: &P, name: &str, source: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new("x86_64-w64-mingw32-gcc").args(["-O1", "-c"]).arg(&path).arg("-o").arg(&object));
    object
}

/// Severity: rejection. Input: compiler-generated (`x86_64-w64-mingw32-gcc
/// -O1` objects, one `ar` archive). The command-line shape is what build
/// systems produce when a library is both an ordinary dependency and part
/// of a later `--start-group` (CMake's `$<LINK_GROUP:RESCAN,...>`, or a
/// hand-written group appended to a dependency list that already named the
/// library); found by probing the round-22 whole-archive group repair.
/// `s.o -lp y.o --start-group -lp --end-group`: `libp.a(bp.o)` defines
/// `f_b`, which only `y.o` references.
/// GNU ld scans each command-line occurrence of an archive on its own: the
/// first `-lp` comes before any reference and loads nothing, the second one
/// (in the group, after `y.o`) loads `bp.o`, and the link succeeds. Without
/// the group (`-lp y.o -lp`) bald agrees. With the group bald refuses the
/// link: "undefined symbol `f_b`". Every archive of the group is affected:
/// `s.o -lp yq.o --start-group -lq -lp --end-group` with `yq.o` needing
/// `libq.a` fails too (a MinGW `g++ -shared x.def -lu lib.o
/// -Wl,--start-group -lm -lu -Wl,--end-group` C++ DLL build failed this
/// way, on a `libm.a` symbol). The same happens with `--shared`, on
/// i686, and when the reference is a `.def` export (`-lp x.def
/// --start-group -lp --end-group`: "exported symbol `f_b` is undefined").
/// Likely the GNU PE scan-group map (`scan_groups` in
/// `crates/bald-pe-driver-load/src/lib.rs`, consumed by
/// `bald_pe_extract_scan::providers::Providers::new`), which is keyed by the
/// archive path, so the earlier, ungrouped occurrence takes the group's
/// number and the group's scan rank becomes that earlier position.
#[test]
fn gnu_archive_repeated_in_a_later_group_is_scanned_there() {
    for tool in ["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-ar"] {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return;
        }
    }
    if !gnu_ld().exists() {
        eprintln!("skipping: {} missing", gnu_ld().display());
        return;
    }
    let t = P::new();
    let start = mingw_cc(&t, "s.c", "int start(void) { return 0; }\n");
    let user = mingw_cc(&t, "y.c", "int f_b(void);\nint yb(void) { return f_b(); }\n");
    let provider = mingw_cc(&t, "bp.c", "int f_b(void) { return 3; }\n");
    run(Command::new("x86_64-w64-mingw32-ar").current_dir(t.dir.path()).arg("rcs").arg("libp.a").arg(&provider));
    let link = t.path("x86_64-w64-mingw32-ld");
    std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    let [reference, actual] = [gnu_ld().as_path(), link.as_path()].map(|linker: &Path| {
        Command::new(linker)
            .env("BALD_CACHE", "0")
            .current_dir(t.dir.path())
            .args(["-e", "start", "-o", "out.exe"])
            .arg(&start)
            .args(["-L.", "-lp"])
            .arg(&user)
            .args(["--start-group", "-lp", "--end-group"])
            .output()
            .unwrap()
    });
    assert!(reference.status.success(), "reference: {}", String::from_utf8_lossy(&reference.stderr));
    assert!(actual.status.success(), "bald rejects what GNU ld links: {}", String::from_utf8_lossy(&actual.stderr));
}

/// Severity: runtime. Input: compiler-generated (clang C for
/// `x86_64-pc-windows-msvc`: a native static library of four members with
/// `.CRT$XCU` constructors, and an `-flto` (or `-flto=thin`) object after
/// it that calls `impl_g`, `impl_c`, `impl_b`, `impl_a` in that order;
/// found by differential fuzzing of lld-link member load order).
/// lld-link loads a lazy archive member as soon as an undefined symbol
/// meets it, in the order a file's symbol table lists the undefined
/// symbols; for bitcode that is the IR symbol table order (`llvm-nm -p`:
/// `impl_g impl_c impl_b impl_a`), so the constructors run g, c, b, a. bald
/// loads the members in an order unrelated to the bitcode's symbol order:
/// `ctor b`, `ctor g`, `ctor c`, `ctor a` for this and for every other call
/// order (it looks like hash-map iteration order). The same happens when the
/// bitcode is itself an archive member loaded after the library was read
/// (`rt.obj abc.lib q.lib` and `q.lib abc.lib` with bitcode `q.lib(q.obj)`),
/// with ThinLTO, on i386 and through `ld.lld -m i386pep`; a native object in
/// the same place, or the bitcode object before the library, matches.
/// Likely the bitcode symbol summaries' undefined list in
/// `crates/bald-pe-driver-lto` or its consumer in
/// `crates/bald-pe-extract-traverse`.
#[test]
fn bitcode_references_load_lazy_members_in_symbol_table_order() {
    if !tools() || !has("llvm-lib") || !has("llvm-dlltool") {
        eprintln!("skipping: clang, llvm-lib or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let runtime = msvc_cc(&t, "rt.c", RUNTIME, &[]);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess", "GetStdHandle", "WriteFile"]).unwrap();
    let members: Vec<PathBuf> = ["g", "c", "b", "a"].iter().map(|letter| constructor_member(&t, letter, &[])).collect();
    let members: Vec<&Path> = members.iter().map(PathBuf::as_path).collect();
    let library = t.llvm_lib("abc.lib", &members);
    let main = msvc_cc(
        &t,
        "q.c",
        "int impl_g(void);\nint impl_c(void);\nint impl_b(void);\nint impl_a(void);\n\
         int pmain(void) { return impl_g() + impl_c() + impl_b() + impl_a(); }\n",
        &["-flto"],
    );
    let mut bald = bald_as_lld_link(t.dir.path());
    bald.env("BALD_CACHE", "0");
    let images = [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("order.{who}.exe"));
        let output = command
            .current_dir(t.dir.path())
            .args(["/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", out.display()))
            .arg(format!("/map:{}", out.with_extension("map").display()))
            .arg(&runtime)
            .arg(&library)
            .arg(&main)
            .arg(&kernel32)
            .output()
            .unwrap();
        assert!(output.status.success(), "{who}: {}", String::from_utf8_lossy(&output.stderr));
        out
    });
    for image in &images {
        assert_eq!(constructor_order(image, None), "gcba", "bitcode reference order in actual constructor pointers");
    }
    let Some(mut reference) = pe_command(&images[0]) else {
        return;
    };
    let mut actual = pe_command(&images[1]).unwrap();
    let [expected, actual] = [&mut reference, &mut actual].map(|command| {
        let output = command.env("WINEDEBUG", "-all").output().unwrap();
        (output.status.code().unwrap_or(-1), String::from_utf8_lossy(&output.stdout).replace('\r', ""))
    });
    assert_eq!(expected, (4, "ctor g\nctor c\nctor b\nctor a\n".to_owned()), "reference");
    assert_eq!(actual, expected, "constructor order of the members the bitcode loads");
}

fn constructor_order(image: &Path, generated: Option<char>) -> String {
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
            let symbol = if symbol.starts_with("ctor_ptr") {
                "ctor_ptr"
            } else if symbol == "ctor" || symbol.starts_with("ctor.") {
                "ctor"
            } else {
                return None;
            };
            if symbol != "ctor" && symbol != "ctor_ptr" {
                return None;
            }
            let address = u64::from_str_radix(fields.get(2)?, 16).ok()?;
            let member = fields.get(3)?.rsplit([':', '/', '\\']).next()?;
            let label =
                if member.contains("lto") || member.contains("LTO") { generated? } else { member.chars().next()? };
            Some((symbol, address, label))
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
