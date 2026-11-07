//! Round-19 sweep of the COFF/PE repairs (GNU member order by arrival and
//! group rescans, COFF weak defaults around LTO): the round-14/15/17 COFF
//! and MinGW fuzzers re-run against the repaired binary, compared with LLD
//! 23 lld-link and GNU ld 2.44 (x86_64-w64-mingw32), run under Wine.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, has, pe_command, run, stderr, tools};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_PE_LD").map_or_else(
        || PathBuf::from("/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"),
        PathBuf::from,
    )
}

fn have_mingw() -> bool {
    for tool in ["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-ar", "x86_64-w64-mingw32-dlltool", "llvm-nm"] {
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

fn mingw_cc(t: &P, name: &str, source: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new("x86_64-w64-mingw32-gcc").args(["-O1", "-c"]).arg(&path).arg("-o").arg(&object));
    object
}

fn ar(t: &P, archive: &str, members: &[&str]) {
    let path = t.path(archive);
    let _ = std::fs::remove_file(&path);
    run(Command::new("x86_64-w64-mingw32-ar").current_dir(t.dir.path()).arg("rcs").arg(&path).args(members));
}

fn mingw_kernel32(t: &P) {
    std::fs::write(t.path("k32.def"), "LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n").unwrap();
    run(Command::new("x86_64-w64-mingw32-dlltool").arg("-d").arg(t.path("k32.def")).arg("-l").arg(t.path("libk32.a")));
}

/// Link with GNU ld 2.44 and with bald as `x86_64-w64-mingw32-ld`,
/// returning each linker's output and image.
fn gnu_link_both(t: &P, stem: &str, args: &[&str]) -> [(Output, PathBuf); 2] {
    let link = t.path("x86_64-w64-mingw32-ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    [(Command::new(gnu_ld()), "ref"), (Command::new(&link), "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("{stem}.{who}.exe"));
        let output =
            command.env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).arg("-o").arg(&out).output().unwrap();
        (output, out)
    })
}

/// Exit status of `image` under Wine, if Wine runs.
fn exit_code(image: &Path) -> Option<i32> {
    pe_command(image).map(|mut command| command.output().unwrap().status.code().unwrap_or(-1))
}

/// The `data_*` symbols of `image` in address order: the input order of
/// the objects that define them.
fn data_order(image: &Path) -> Vec<String> {
    run(Command::new("llvm-nm").arg("-n").arg(image))
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .filter(|name| name.starts_with("data_"))
        .map(str::to_owned)
        .collect()
}

/// Severity: runtime. Input: compiler-generated (MinGW gcc C with
/// `.CRT$XCU` initializers, as mingw-w64's CRT runs them; a static library
/// member defining two functions, named on the command line before a later
/// object that calls one of them).
/// GNU ld loads an archive member when the archive's scan finds any of its
/// symbols undefined, and its default PE script places input sections in
/// that load order: `m.o -ll o.o`, where `m.o` calls `lib_main` and `o.o`
/// calls `lib_helper`, both defined by `libl.a(l.o)` (armap order
/// `lib_helper`, `lib_main`), loads `l.o` at `-ll` for `m.o`'s reference,
/// so `data_l` precedes `data_o`, `l`'s initializer runs first and `l.o`'s
/// `__attribute__((selectany)) int pick` (1) is the copy kept (exit 62:
/// `pick * 50 + trace`).
/// bald's arrival-order repair (f2faf36e6) dates the member by the first
/// armap symbol it defines that anything references, here `lib_helper`,
/// first referenced by the later `o.o`, so it places `l.o` after `o.o`:
/// `data_o` before `data_l`, the initializers (and C++ constructors ordered
/// through `.CRT$XCU`) in the other order and `o.o`'s `pick` (2) kept:
/// exit 121. With only `m.o`
/// referencing the member, or `lib_main` first in the armap, bald matches.
/// (Round-19 MinGW fuzzer seed 19054, with an `inline` COMDAT pair.)
#[test]
fn gnu_member_arrival_uses_the_reference_that_loaded_it() {
    if !have_mingw() {
        return;
    }
    let t = P::new();
    mingw_kernel32(&t);
    mingw_cc(
        &t,
        "m.c",
        "typedef void (*fp)(void);\n\
         __attribute__((section(\".CRT$XCA\"), used)) fp xc_a[1] = {0};\n\
         __attribute__((section(\".CRT$XCZ\"), used)) fp xc_z[1] = {0};\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         int lib_main(void); int trace; extern int pick;\n\
         void start(void) {\n\
           char *volatile a = (char *)(xc_a + 1); char *volatile z = (char *)xc_z;\n\
           for (; a < z; a += sizeof(fp)) { fp f = *(fp *)a; if (f) f(); }\n\
           ExitProcess(pick * 50 + trace + lib_main());\n\
         }\n",
    );
    mingw_cc(
        &t,
        "l.c",
        "extern int trace; int data_l = 1; __attribute__((selectany)) int pick = 1;\nint lib_helper(void) { return 1; }\nint lib_main(void) { return 0; }\n\
         static void cl(void) { trace = trace * 10 + 1; }\n\
         __attribute__((section(\".CRT$XCU\"), used)) static void (*pl)(void) = cl;\n",
    );
    mingw_cc(
        &t,
        "o.c",
        "extern int trace; int data_o = 2; __attribute__((selectany)) int pick = 2;\nint lib_helper(void);\nint use(void) { return lib_helper(); }\n\
         static void co(void) { trace = trace * 10 + 2; }\n\
         __attribute__((section(\".CRT$XCU\"), used)) static void (*po)(void) = co;\n",
    );
    ar(&t, "libl.a", &["l.o"]);
    let [(ref_out, reference), (bald_out, bald)] =
        gnu_link_both(&t, "arrival", &["-e", "start", "-L.", "m.o", "-ll", "o.o", "-lk32"]);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald: {}", stderr(&bald_out));
    assert_eq!(data_order(&reference), ["data_l", "data_o"], "GNU ld loads l.o at -ll");
    assert_eq!(data_order(&bald), data_order(&reference), ".data input order (and .CRT$XCU initializer order)");
    if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
        // GNU ld's image exits 62 (l.o's pick, l's initializer first).
        assert_eq!(actual, expected, "selectany copy and initializer order");
    }
}

/// Severity: runtime. Input: compiler-generated (MinGW gcc C; static
/// libraries named again later on the command line, as MinGW gcc's default
/// list `-lmingw32 -lgcc -lmoldname -lmingwex -lmsvcrt ... -lmingw32 -lgcc
/// ...` does, or linked as a `--start-group` group).
/// GNU ld loads a member that a later input needs from an earlier archive
/// only when it scans that archive again: at its next occurrence on the
/// command line, or on the group's next pass, which visits the archives in
/// command-line order; the default PE script places input sections in that
/// load order. `m.o -lb x.o -la -lb`, where `m.o` calls `t` (libb.a(t.o),
/// which calls `p` from liba.a(p0.o)) and `x` (x.o, which calls `s` from
/// libb.a(s.o)), loads t.o, x.o, p0.o and then s.o at the second `-lb`;
/// `m.o --start-group -l1 -l2 -l3 --end-group` (lib1: p.o, r.o; lib2: q.o,
/// t.o, s.o; lib3: x.o, with p calling q and q calling r) loads t.o and x.o
/// on the first pass, p.o, q.o and s.o on the second and r.o on the third.
/// bald's arrival-order repair (f2faf36e6) dates every member loaded for a
/// backward reference just after the input that referenced it, as one
/// event: s.o lands right after x.o, before p0.o, and in the group r.o
/// before s.o (`-l2 -l3 -l1 -l2 -l1` behaves the same), so `.data`,
/// `.text` and `.CRT$XCU` initializers follow another order.
#[test]
fn gnu_rescan_members_follow_the_archive_scan_that_loads_them() {
    if !have_mingw() {
        return;
    }
    let t = P::new();
    mingw_kernel32(&t);
    let member = |name: &str, body: &str| {
        mingw_cc(&t, &format!("{name}.c"), &format!("int data_{name} = 1;\n{body}\n"));
    };
    member("t", "int p(void); int t(void) { return p(); }");
    member("s", "int s(void) { return 1; }");
    member("x", "int s(void); int x(void) { return s(); }");
    member("p0", "int p(void) { return 1; }");
    member("p", "int q(void); int p(void) { return q(); }");
    member("q", "int r(void); int q(void) { return r(); }");
    member("r", "int r(void) { return 1; }");
    mingw_cc(
        &t,
        "m.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\nint t(void); int x(void);\n\
         void start(void) { ExitProcess(t() + x()); }\n",
    );
    ar(&t, "liba.a", &["p0.o"]);
    ar(&t, "libb.a", &["t.o", "s.o"]);
    ar(&t, "lib1.a", &["p.o", "r.o"]);
    ar(&t, "lib2.a", &["q.o", "t.o", "s.o"]);
    ar(&t, "lib3.a", &["x.o"]);
    let cases: [(&[&str], &[&str]); 2] = [
        (&["m.o", "-lb", "x.o", "-la", "-lb"], &["data_t", "data_x", "data_p0", "data_s"]),
        (
            &["m.o", "--start-group", "-l1", "-l2", "-l3", "--end-group"],
            &["data_t", "data_x", "data_p", "data_q", "data_s", "data_r"],
        ),
    ];
    for (inputs, expected) in cases {
        let mut args = vec!["-e", "start", "-L."];
        args.extend(inputs);
        args.push("-lk32");
        let [(ref_out, reference), (bald_out, bald)] = gnu_link_both(&t, "rescan", &args);
        assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
        assert!(bald_out.status.success(), "bald: {}", stderr(&bald_out));
        assert_eq!(data_order(&reference), expected, "{inputs:?}: GNU ld 2.44 load order");
        assert_eq!(data_order(&bald), data_order(&reference), "{inputs:?}: .data input order");
    }
}

/// Severity: rejection. Input: compiler-generated (MinGW gcc C: a static
/// library named before the program's objects, one object calling a
/// function that a later object defines and the library also provides).
/// GNU ld searches an archive only for the symbols undefined when it
/// reaches it and never revisits it: `mm.o -ld u.o def.o`, where `mm.o`
/// calls `g` (u.o), `u.o` calls `f1`, and both `libd.a(d.o)` and `def.o`
/// define `f1`, leaves d.o unloaded (`f1` was not yet undefined at `-ld`)
/// and links `def.o`'s `f1`. bald's MinGW GNU personality loads d.o for
/// `u.o`'s backward reference although the later `def.o` defines the name
/// and fails: "duplicate symbol `f1` defined in ./libd.a(d.o) and def.o".
/// With `def.o` before `u.o` it links; bald's ELF GNU personality links
/// both orders. An import library in `-ld`'s place fails the same way
/// ("defined in ./libdi.dll.a(libdi_dll_a_s00000.o) and def.o"), and with
/// `--allow-multiple-definition` bald then imports the DLL GNU ld never
/// names. (Round-19 MinGW fuzzer seeds 19231, through `-Bstatic -ldl`, and
/// 19291.)
#[test]
fn gnu_backward_reference_does_not_load_a_member_a_later_object_defines() {
    if !have_mingw() {
        return;
    }
    let t = P::new();
    mingw_kernel32(&t);
    mingw_cc(
        &t,
        "mm.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\nint g(void);\n\
         void start(void) { ExitProcess(g()); }\n",
    );
    mingw_cc(&t, "u.c", "int f1(void);\nint g(void) { return f1(); }\n");
    mingw_cc(&t, "def.c", "int f1(void) { return 1; }\n");
    mingw_cc(&t, "d.c", "int f1(void) { return 7; }\n");
    ar(&t, "libd.a", &["d.o"]);
    let [(ref_out, _), (bald_out, _)] =
        gnu_link_both(&t, "backward", &["-e", "start", "-L.", "mm.o", "-ld", "u.o", "def.o", "-lk32"]);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald rejects what GNU ld links: {}", stderr(&bald_out));
}

/// Keep the loading-reference rule independent of the compiler's placement of
/// COMDAT `pick` in the archive map: no other eager reference loads this member.
#[test]
fn gnu_member_arrival_is_not_dated_by_another_export() {
    if !have_mingw() {
        return;
    }
    let t = P::new();
    mingw_cc(&t, "m.c", "int lib_main(void); void start(void) { lib_main(); }\n");
    mingw_cc(&t, "l.c", "int data_l = 1; int lib_helper(void) { return 1; } int lib_main(void) { return 0; }\n");
    mingw_cc(&t, "o.c", "int data_o = 2; int lib_helper(void); int use(void) { return lib_helper(); }\n");
    ar(&t, "libl.a", &["l.o"]);
    let [(reference_output, reference), (output, image)] =
        gnu_link_both(&t, "arrival_exports", &["-e", "start", "-L.", "m.o", "-ll", "o.o"]);
    assert!(reference_output.status.success(), "reference: {}", stderr(&reference_output));
    assert!(output.status.success(), "bald: {}", stderr(&output));
    assert_eq!(data_order(&reference), ["data_l", "data_o"]);
    assert_eq!(data_order(&image), data_order(&reference));
}
