//! Round-24 audit of the COFF/PE repairs (LTO output placement after native
//! members, GNU archive occurrences keyed by input slot): clang MSVC-target
//! objects and LTO bitcode linked by LLD 23, and MinGW gcc objects linked by
//! GNU ld 2.44, against bald's lld-link, ld.lld and GNU personalities.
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
        .args(["--target=x86_64-pc-windows-msvc", "-O1", "-c", "-fno-stack-protector"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// `.CRT$XCU` constructor source printing `ctor <label>`.
fn constructor(label: &str) -> String {
    format!(
        "#pragma section(\".CRT$XCU\",read)\nvoid say(const char*);\n\
         static void ctor_{label}(void) {{ say(\"ctor {label}\"); }}\n\
         __declspec(allocate(\".CRT$XCU\")) __attribute__((used)) static void (*ctor_ptr_{label})(void) = ctor_{label};\n"
    )
}

/// Run both images and return (reference, bald) exit codes and output.
fn run_both(images: &[PathBuf; 2]) -> Option<[(i32, String); 2]> {
    let mut reference = pe_command(&images[0])?;
    let mut actual = pe_command(&images[1]).unwrap();
    Some([&mut reference, &mut actual].map(|command| {
        let output = command.output().unwrap();
        (output.status.code().unwrap_or(-1), String::from_utf8_lossy(&output.stdout).replace('\r', ""))
    }))
}

/// Severity: runtime. Input: compiler-generated (clang C for
/// `x86_64-pc-windows-msvc`: an `-flto` `q.obj` that copies a large struct,
/// and a native `llvm-lib` library holding `n.obj` (called by `q.obj`) and
/// `mc.obj`, a freestanding `memcpy`/`memset`, both with `.CRT$XCU`
/// constructors, as a `/nodefaultlib` project shipping its own C runtime
/// library has; found by probing the round-23 LTO-placement repair).
/// lld-link appends the LTO output object to the object list when LTO
/// finishes; archive members that only the generated code needs (the
/// `memset`/`memcpy` libcalls LLVM introduces, which are not in the IR
/// symbol table) are loaded afterwards and so follow it: constructors run
/// `ctor n`, `ctor lto`, `ctor memcpy`. bald moves the LTO object behind
/// every native object, including the members loaded after LTO, and runs
/// `ctor n`, `ctor memcpy`, `ctor lto`. The same happens on i386.
/// Likely the generated-object move after extraction in
/// `crates/bald-pe-driver-load/src/lib.rs` (`objects.retain(... is_generated
/// ...)` followed by `objects.extend(generated)`), which should keep members
/// loaded by the LTO output after it.
#[test]
fn lto_output_precedes_libcall_members_it_loads() {
    if !tools() || !has("llvm-lib") || !has("llvm-dlltool") {
        eprintln!("skipping: clang, llvm-lib or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let runtime = msvc_cc(&t, "rt.c", RUNTIME, &[]);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess", "GetStdHandle", "WriteFile"]).unwrap();
    let native = msvc_cc(&t, "n.c", &(constructor("n") + "int impl_n(void) { return 1; }\n"), &[]);
    let libcalls = msvc_cc(
        &t,
        "mc.c",
        &(constructor("memcpy")
            + "void *memcpy(void *d, const void *s, unsigned long long n) \
               { char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }\n\
               void *memset(void *d, int c, unsigned long long n) \
               { char *a = d; while (n--) *a++ = (char)c; return d; }\n"),
        &["-fno-builtin"],
    );
    let library = t.llvm_lib("lib.lib", &[&native, &libcalls]);
    let main = msvc_cc(
        &t,
        "q.c",
        &(constructor("lto")
            + "struct big { char b[4096]; };\nstruct big g1, g2;\nint impl_n(void);\n\
               __attribute__((noinline)) void cp(struct big *a, struct big *b) { *a = *b; }\n\
               int pmain(void) { cp(&g1, &g2); return impl_n() + g1.b[3]; }\n"),
        &["-flto"],
    );
    let mut bald = bald_as_lld_link(t.dir.path());
    bald.env("BALD_CACHE", "0");
    let images = [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("libcall.{who}.exe"));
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
        assert_eq!(constructor_order(image), ["n", "lto", "memcpy"]);
    }
    let Some([expected, actual]) = run_both(&images) else {
        return;
    };
    assert_eq!(expected, (1, "ctor n\nctor lto\nctor memcpy\n".to_owned()), "reference");
    assert_eq!(actual, expected, "a libcall member loaded by the LTO output follows it");
}

/// Severity: runtime. Input: compiler-generated (clang C for
/// `x86_64-w64-mingw32`-style COFF: two `.CRT$XCU`-constructor members in
/// one library and an object after it that calls one of them, linked with
/// `ld.lld -m i386pep -u impl_g`, as `clang --target=x86_64-w64-mingw32
/// -fuse-ld=lld -Wl,-u,<registration symbol>` does; found by differential
/// fuzzing of member load order through the MinGW driver).
/// The MinGW driver passes `-u` to the COFF driver as `-includeoptional:`,
/// which LLD applies only after every input has been read (it only
/// includes the symbol if it is lazy at that point). With `-u impl_g
/// rt.obj lib.lib p.obj`, `p.obj`'s reference to `impl_c` loads
/// `lib.lib(c.obj)` first: constructors `ctor c`, `ctor g`. bald loads the
/// `-u` member up front: `ctor g`, `ctor c`. lld-link's own
/// `/includeoptional:impl_g` behaves the same way (LLD c, g; bald g, c),
/// while `/include:impl_g`, which LLD applies before the inputs, agrees.
/// Likely `crates/bald-pe-driver-load/src/lib.rs`, which turns optional
/// includes (`inputs::optional_includes`) into `/include` directives of the
/// leading `<command line>` object.
#[test]
fn mingw_lld_optional_include_follows_input_references() {
    if !tools() || !has("llvm-lib") || !has("llvm-dlltool") {
        eprintln!("skipping: clang, llvm-lib or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let runtime = msvc_cc(&t, "rt.c", RUNTIME, &[]);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess", "GetStdHandle", "WriteFile"]).unwrap();
    let members: Vec<PathBuf> = ["c", "g"]
        .iter()
        .map(|letter| {
            msvc_cc(
                &t,
                &format!("{letter}.c"),
                &(constructor(letter) + &format!("int impl_{letter}(void) {{ return 1; }}\n")),
                &[],
            )
        })
        .collect();
    let members: Vec<&Path> = members.iter().map(PathBuf::as_path).collect();
    let library = t.llvm_lib("lib.lib", &members);
    let user = msvc_cc(&t, "p.c", "int impl_c(void);\nint pmain(void) { return impl_c(); }\n", &[]);
    let link = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    let mut bald = Command::new(&link);
    bald.env("BALD_CACHE", "0");
    let images = [(reference_lld(Flavor::LdLld), "ref"), (bald, "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("optional.{who}.exe"));
        let output = command
            .current_dir(t.dir.path())
            .args(["-m", "i386pep", "-e", "mainCRTStartup", "--subsystem", "console", "-u", "impl_g", "-o"])
            .arg(&out)
            .arg(format!("-Map={}", out.with_extension("map").display()))
            .arg(&runtime)
            .arg(&library)
            .arg(&user)
            .arg(&kernel32)
            .output()
            .unwrap();
        assert!(output.status.success(), "{who}: {}", String::from_utf8_lossy(&output.stderr));
        out
    });
    for image in &images {
        assert_eq!(constructor_order(image), ["c", "g"]);
    }
    let Some([expected, actual]) = run_both(&images) else {
        return;
    };
    assert_eq!(expected, (1, "ctor c\nctor g\n".to_owned()), "reference");
    assert_eq!(actual, expected, "the -u member loads after the inputs' references");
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
/// -O1` objects in two `ar` archives with a backward reference, linked as
/// `-u a1 s.o --start-group -la -lb --end-group`; a real `x86_64-w64-mingw32-gcc
/// main.o -Wl,-u,a1 -Wl,--start-group -la -lb -Wl,--end-group` program build
/// (and the same with `-Wl,--defsym,FOO=0` instead of `-u`) fails this way;
/// found by probing the round-23 scan-group repair).
/// `liba.a(a.o)` defines `a1` and needs `b1` from `libb.a(b.o)`, which needs
/// `a2` from `liba.a(a2.o)`: GNU ld rescans the group and links. Without
/// `-u`/`--defsym`/`--require-defined` bald links too; with any of them bald
/// refuses: "undefined symbol `a2`".
/// Likely `crates/bald-pe-driver-load/src/lib.rs`: the scan-group map is now
/// keyed by input slot (`expand_whole_archives` fills `scan_groups`), but the
/// `<command line>` (`-u`, `--require-defined`) and `<defsym>` objects are
/// inserted at slot 0 afterwards, so every recorded slot points one or two
/// inputs too early and the last archive of the group falls out of it.
#[test]
fn gnu_group_survives_command_line_symbol_objects() {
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
    let start = mingw_cc(&t, "s.c", "int a1(void);\nint start(void) { return a1(); }\n");
    let a = mingw_cc(&t, "a.c", "int b1(void);\nint a1(void) { return b1(); }\n");
    let a2 = mingw_cc(&t, "a2.c", "int a2(void) { return 5; }\n");
    let b = mingw_cc(&t, "b.c", "int a2(void);\nint b1(void) { return a2(); }\n");
    run(Command::new("x86_64-w64-mingw32-ar").current_dir(t.dir.path()).arg("rcs").arg("liba.a").arg(&a).arg(&a2));
    run(Command::new("x86_64-w64-mingw32-ar").current_dir(t.dir.path()).arg("rcs").arg("libb.a").arg(&b));
    let link = t.path("x86_64-w64-mingw32-ld");
    std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    for extra in [["-u", "a1"], ["--defsym", "FOO=0"]] {
        let [reference, actual] = [gnu_ld().as_path(), link.as_path()].map(|linker: &Path| {
            Command::new(linker)
                .env("BALD_CACHE", "0")
                .current_dir(t.dir.path())
                .args(["-e", "start", "-o", "out.exe"])
                .args(extra)
                .arg(&start)
                .args(["-L.", "--start-group", "-la", "-lb", "--end-group"])
                .output()
                .unwrap()
        });
        assert!(reference.status.success(), "reference {extra:?}: {}", String::from_utf8_lossy(&reference.stderr));
        assert!(
            actual.status.success(),
            "bald rejects what GNU ld links with {extra:?}: {}",
            String::from_utf8_lossy(&actual.stderr)
        );
    }
}

/// Read actual constructor pointer contents; both GNU-RVA and MSVC-VA maps name their targets.
fn constructor_order(image: &Path) -> Vec<String> {
    let data = std::fs::read(image).unwrap();
    let u = |at: usize, width| {
        u64::from_le_bytes({
            let mut v = [0; 8];
            v[..width].copy_from_slice(&data[at..at + width]);
            v
        })
    };
    let coff = u(60, 4) as usize + 4;
    let opt = coff + 20;
    let width = if u(opt, 2) == 0x20b { 8 } else { 4 };
    let base = u(opt + if width == 8 { 24 } else { 28 }, width);
    let sections = opt + u(coff + 16, 2) as usize;
    let mut rows = Vec::new();
    for line in std::fs::read_to_string(image.with_extension("map")).unwrap().lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        for symbol in &fields {
            let name = symbol.trim_start_matches('_');
            let parsed = name
                .strip_prefix("ctor_ptr_")
                .map(|label| (true, label))
                .or_else(|| name.strip_prefix("ctor_").map(|label| (false, label)));
            let Some((pointer, label)) = parsed else { continue };
            let address = fields
                .iter()
                .filter_map(|field| {
                    let hex = field.strip_prefix("0x").unwrap_or(field);
                    (hex.len() >= 8 && hex.len() <= 16).then(|| u64::from_str_radix(hex, 16).ok()).flatten()
                })
                .max()
                .unwrap();
            rows.push((
                pointer,
                label.split('.').next().unwrap().to_owned(),
                if address < base { base + address } else { address },
            ));
        }
    }
    let mut pointers: Vec<_> = rows.iter().filter(|r| r.0).map(|r| r.2).collect();
    pointers.sort_unstable();
    pointers
        .into_iter()
        .map(|pointer| {
            let rva = pointer - base;
            let offset = (0..u(coff + 2, 2) as usize)
                .find_map(|i| {
                    let s = sections + i * 40;
                    let start = u(s + 12, 4);
                    (start <= rva && rva < start + u(s + 16, 4)).then(|| u(s + 20, 4) + rva - start)
                })
                .unwrap();
            let target = u(offset as usize, width);
            rows.iter().find(|r| !r.0 && r.2 == target).expect("pointer targets constructor").1.clone()
        })
        .collect()
}
