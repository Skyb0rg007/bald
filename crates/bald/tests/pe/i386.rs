//! 32-bit x86 (PE32) links in lld-link's style: SafeSEH, the PDB, delayed
//! imports and LTO, each against what lld-link writes.

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_lto::helper::native_helper;
use bald_test_support_pe::pe::{P, has, pe_command, readobj, run};
use std::path::{Path, PathBuf};
use std::process::Command;

const TARGET: &str = "i686-pc-windows-msvc";
const KERNEL32: &str = "/usr/i686-w64-mingw32/lib/libkernel32.a";

fn tools() -> bool {
    let ready = [
        "clang",
        "llvm-readobj",
        "llvm-mc",
        "llvm-pdbutil",
        "llvm-dlltool",
    ]
    .into_iter()
    .all(has)
        && Path::new(KERNEL32).exists();
    if !ready {
        eprintln!("skipping: clang/LLVM tools or i686 mingw-w64 libraries missing");
    }
    ready
}

/// bald in lld-link's syntax, with the console defaults the tests share.
fn bald_link(t: &P, out: &str, flags: &[&str], inputs: &[&Path]) -> PathBuf {
    let image = t.path(out);
    run(Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "/subsystem:console", "/nodefaultlib"])
        .args(flags)
        .arg(format!("/out:{}", image.display()))
        .args(inputs));
    image
}

/// The exit status under the PE runner, when there is one.
fn exit_code(t: &P, image: &Path) -> Option<i32> {
    let mut command = pe_command(image)?;
    Some(
        command
            .env("WINEPREFIX", t.path("wineprefix"))
            .output()
            .unwrap()
            .status
            .code()
            .unwrap(),
    )
}

const PROGRAM: &str = "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
     __declspec(dllimport) int __stdcall lstrlenA(const char *);\n\
     static const char *msg = \"hello\";\nint counter = 40;\n\
     void __cdecl entry(void) { ExitProcess(counter + lstrlenA(msg) - 3); }\n";

#[test]
fn a_freestanding_program_runs_and_its_pdb_names_real_addresses() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.cc_flags(TARGET, "m.c", PROGRAM, &["-g", "-gcodeview"]);
    let kernel32 = Path::new(KERNEL32);
    // `/entry:entry` names `_entry`; the image is PE32.
    let image = bald_link(
        &t,
        "m.exe",
        &[
            "/entry:entry",
            "/safeseh:no",
            "/debug",
            &format!("/pdb:{}", t.path("m.pdb").display()),
        ],
        &[&object, kernel32],
    );
    assert!(readobj(&["--file-headers"], &image).contains("Magic: 0x10B"));
    if let Some(code) = exit_code(&t, &image) {
        assert_eq!(code, 42);
    }
    // The debug records' SECTION/SECREL relocations are applied.
    let symbols = run(Command::new("llvm-pdbutil")
        .args(["dump", "-symbols"])
        .arg(t.path("m.pdb")));
    let entry = symbols
        .lines()
        .skip_while(|l| !l.contains("S_GPROC32"))
        .nth(1)
        .unwrap();
    assert!(entry.contains("addr = 0001:0000"), "{symbols}");
    // A GNU import library's objects carry no SafeSEH mark, so /safeseh
    // (lld-link's x86 default) refuses them, as lld-link does.
    let refused = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "/subsystem:console",
            "/nodefaultlib",
            "/entry:entry",
        ])
        .arg(format!("/out:{}", t.path("refused.exe").display()))
        .arg(&object)
        .arg(kernel32)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&refused.stderr).contains("is not compatible with SEH"));
}

#[test]
fn safeseh_tables_list_each_objects_handlers() {
    if !tools() {
        return;
    }
    let t = P::new();
    std::fs::write(
        t.path("seh.s"),
        "  .text\n  .def @feat.00; .scl 3; .type 0; .endef\n  .globl @feat.00\n  .set @feat.00, 1\n\
         \x20 .globl _entry\n_entry:\n  ret\n  .def _handler2; .scl 3; .type 32; .endef\n_handler2:\n  ret\n\
         \x20 .def _handler1; .scl 3; .type 32; .endef\n_handler1:\n  ret\n\
         \x20 .safeseh _handler1\n  .safeseh _handler2\n  .data\n  .globl __load_config_used\n  .p2align 2\n\
         __load_config_used:\n  .long 72\n  .fill 60, 1, 0\n  .long ___safe_se_handler_table\n\
         \x20 .long ___safe_se_handler_count\n",
    )
    .unwrap();
    run(Command::new("llvm-mc")
        .args(["-triple", TARGET, "-filetype=obj"])
        .arg(t.path("seh.s"))
        .arg("-o")
        .arg(t.path("seh.obj")));
    let ours = bald_link(&t, "seh.exe", &["/entry:entry"], &[&t.path("seh.obj")]);
    let theirs = t.path("lld.exe");
    run(reference_lld(Flavor::LldLink)
        .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
        .arg(format!("/out:{}", theirs.display()))
        .arg(t.path("seh.obj")));
    let table = |image: &Path| -> (Vec<String>, bool) {
        let dump = readobj(&["--file-headers", "--coff-load-config"], image);
        let entries = dump
            .lines()
            .skip_while(|l| !l.starts_with("SEHTable"))
            .skip(1)
            .take_while(|l| !l.starts_with(']'))
            .map(|l| l.trim().to_string())
            .collect();
        (entries, dump.contains("IMAGE_DLL_CHARACTERISTICS_NO_SEH"))
    };
    let (entries, no_seh) = table(&ours);
    assert_eq!(entries.len(), 2);
    assert!(!no_seh);
    assert_eq!(table(&ours), table(&theirs));
}

#[test]
fn delayed_imports_and_lto() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.cc_target(
        TARGET,
        "dl.c",
        "typedef void *HMODULE;\ntypedef int (__stdcall *FARPROC)(void);\n\
         __declspec(dllimport) HMODULE __stdcall LoadLibraryA(const char *);\n\
         __declspec(dllimport) FARPROC __stdcall GetProcAddress(HMODULE, const char *);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         __declspec(dllimport) int __stdcall StrToIntA(const char *);\n\
         typedef struct { unsigned attrs, name, module, iat, int_, bound, unload, stamp; } Descr;\n\
         extern char __ImageBase;\n\
         FARPROC __stdcall __delayLoadHelper2(const Descr *d, FARPROC *slot) {\n\
           char *base = &__ImageBase;\n  HMODULE *module = (HMODULE *)(base + d->module);\n\
           if (!*module) *module = LoadLibraryA(base + d->name);\n\
           unsigned index = (unsigned)(slot - (FARPROC *)(base + d->iat));\n\
           unsigned *names = (unsigned *)(base + d->int_);\n\
           FARPROC f = GetProcAddress(*module, base + names[index] + 2);\n  *slot = f;\n  return f;\n}\n\
         void __cdecl entry(void) { ExitProcess(StrToIntA(\"42\")); }\n",
    );
    std::fs::write(
        t.path("sh.def"),
        "LIBRARY shlwapi.dll\nEXPORTS\n  StrToIntA@4\n",
    )
    .unwrap();
    run(Command::new("llvm-dlltool")
        .args(["-m", "i386", "-k", "-d"])
        .arg(t.path("sh.def"))
        .arg("-l")
        .arg(t.path("sh.lib")));
    let kernel32 = Path::new(KERNEL32);
    let image = bald_link(
        &t,
        "dl.exe",
        &["/entry:entry", "/safeseh:no", "/delayload:shlwapi.dll"],
        &[&object, &t.path("sh.lib"), kernel32],
    );
    let imports = readobj(&["--coff-imports"], &image);
    assert!(
        imports.contains("DelayImport") && imports.contains("StrToIntA"),
        "{imports}"
    );
    if let Some(code) = exit_code(&t, &image) {
        assert_eq!(code, 42);
    }
    // bald finds libLTO itself, and the helper beside its executable.
    if native_helper(Path::new(env!("CARGO_BIN_EXE_bald"))).is_none() {
        return;
    }
    // LLVM bitcode alone names the machine, and so the entry's decoration.
    let bitcode = t.cc_flags(TARGET, "lto.c", PROGRAM, &["-flto"]);
    let image = bald_link(
        &t,
        "lto.exe",
        &["/entry:entry", "/safeseh:no"],
        &[&bitcode, kernel32],
    );
    if let Some(code) = exit_code(&t, &image) {
        assert_eq!(code, 42);
    }
}

/// An access violation recovered by a registered handler: the handler
/// moves the context's EIP past the fault and the program exits 42.
const FAULT: &str = "  .text\n  .def @feat.00; .scl 3; .type 0; .endef\n  .globl @feat.00\n\
  .set @feat.00, 1\n  .globl _entry\n_entry:\n  pushl $_handler\n  pushl %fs:0\n  movl %esp, %fs:0\n\
  xorl %eax, %eax\n  movl (%eax), %eax\n_resume:\n  movl (%esp), %eax\n  movl %eax, %fs:0\n\
  addl $8, %esp\n  pushl $42\n  calll *__imp__ExitProcess@4\n\
  .def _handler; .scl 3; .type 32; .endef\n_handler:\n  movl 12(%esp), %eax\n\
  movl $_resume, 0xb8(%eax)\n  xorl %eax, %eax\n  retl\n  .safeseh _handler\n  .data\n\
  .globl __load_config_used\n  .p2align 2\n__load_config_used:\n  .long 72\n  .fill 60, 1, 0\n\
  .long ___safe_se_handler_table\n  .long ___safe_se_handler_count\n";

#[test]
fn seh_handlers_run_and_safeseh_settings_match_lld_link() {
    if !tools() {
        return;
    }
    let t = P::new();
    std::fs::write(t.path("fault.s"), FAULT).unwrap();
    std::fs::write(
        t.path("k.def"),
        "LIBRARY kernel32.dll\nEXPORTS\n  ExitProcess@4\n",
    )
    .unwrap();
    // A short import library carries no code, so /safeseh accepts it.
    run(Command::new("llvm-dlltool")
        .args(["-m", "i386", "-k", "-d"])
        .arg(t.path("k.def"))
        .arg("-l")
        .arg(t.path("k.lib")));
    run(Command::new("llvm-mc")
        .args(["-triple", TARGET, "-filetype=obj"])
        .arg(t.path("fault.s"))
        .arg("-o")
        .arg(t.path("fault.obj")));
    let shape = |image: &Path| {
        let config = readobj(&["--coff-load-config"], image);
        let count = config
            .lines()
            .find_map(|line| line.trim().strip_prefix("SEHandlerCount:"))
            .map(|count| count.trim().to_owned());
        (
            count,
            readobj(&["--file-headers"], image).contains("NO_SEH"),
        )
    };
    // /safeseh:no still defines the load configuration's table symbols:
    // no table, as lld-link has it.
    for mode in ["/safeseh:no", "/safeseh"] {
        let ours = bald_link(
            &t,
            "ours.exe",
            &["/entry:entry", mode],
            &[&t.path("fault.obj"), &t.path("k.lib")],
        );
        let theirs = t.path("theirs.exe");
        run(reference_lld(Flavor::LldLink)
            .args(["/entry:entry", "/subsystem:console", "/nodefaultlib", mode])
            .arg(format!("/out:{}", theirs.display()))
            .arg(t.path("fault.obj"))
            .arg(t.path("k.lib")));
        assert_eq!(shape(&ours), shape(&theirs), "{mode}");
        if let Some(code) = exit_code(&t, &ours) {
            assert_eq!(code, 42, "{mode}");
        }
    }
}

/// MSVC's loadcfg.obj in miniature: i386 C names for the CFG tables, the
/// guard flags and the enclave configuration carry the extra underscore
/// lld-link's `mangle()` gives them.
const LOAD_CONFIG: &str = "extern void *__guard_fids_table; extern unsigned long __guard_fids_count;\n\
     extern unsigned long __guard_flags; extern void *__enclave_config;\n\
     extern void *__safe_se_handler_table; extern char __safe_se_handler_count;\n\
     typedef struct { unsigned size, a[15]; void *seh; unsigned sehc; void *chk, *disp, *fids;\n\
       unsigned fidsc, flags; unsigned b[12]; void *enclave; } LC;\n\
     const LC _load_config_used = { sizeof(LC), {0}, &__safe_se_handler_table,\n\
       (unsigned)&__safe_se_handler_count, 0, 0, &__guard_fids_table,\n\
       (unsigned)&__guard_fids_count, (unsigned)&__guard_flags, {0}, &__enclave_config };\n\
     static int f1(void) { return 1; }\nint (*volatile fp)(void) = f1;\n\
     int entry(void) { return fp(); }\n";

#[test]
fn an_i386_load_configuration_finds_the_decorated_guard_symbols() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.cc_flags(TARGET, "lc.c", LOAD_CONFIG, &[]);
    let fields = |image: &Path| {
        readobj(&["--coff-load-config"], image)
            .lines()
            .filter(|line| line.contains("Guard") || line.contains("SEHandler"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    for flags in [&["/entry:entry"][..], &["/entry:entry", "/guard:cf"]] {
        let ours = bald_link(&t, "ours.exe", flags, &[&object]);
        let theirs = t.path("theirs.exe");
        run(reference_lld(Flavor::LldLink)
            .args(["/subsystem:console", "/nodefaultlib"])
            .args(flags)
            .arg(format!("/out:{}", theirs.display()))
            .arg(&object));
        assert_eq!(fields(&ours), fields(&theirs), "{flags:?}");
    }
}

/// MSVC's `dllexport` directives name the decorated symbols (`/EXPORT:_add`,
/// `/EXPORT:_mul@8`). lld-link exports `add` but `_mul@8` whole, and its
/// import library offers `_add` through `__imp__add`.
#[test]
fn msvc_export_directives_export_lld_link_names() {
    if !tools() {
        return;
    }
    let t = P::new();
    let library = t.cc_flags(
        TARGET,
        "ex.c",
        "__declspec(dllexport) int add(int a, int b) { return a + b; }\n\
         __declspec(dllexport) int __stdcall mul(int a, int b) { return a * b; }\n\
         __declspec(dllexport) int __fastcall fm(int a, int b) { return a - b; }\n",
        &[],
    );
    let flags = ["/dll", "/noentry", "/safeseh:no"];
    let dll = bald_link(
        &t,
        "ex.dll",
        &[
            &flags[..],
            &[&format!("/implib:{}", t.path("ex.lib").display())],
        ]
        .concat(),
        &[&library],
    );
    let theirs = t.path("theirs.dll");
    run(reference_lld(Flavor::LldLink)
        .args(["/nodefaultlib"])
        .args(flags)
        .arg(format!("/out:{}", theirs.display()))
        .arg(format!("/implib:{}", t.path("theirs.lib").display()))
        .arg(&library));
    let exports = |image: &Path| {
        readobj(&["--coff-exports"], image)
            .lines()
            .filter(|line| line.contains("Name:"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(exports(&dll), exports(&theirs));
    let client = t.cc_flags(
        TARGET,
        "use.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         __declspec(dllimport) int add(int, int);\n\
         __declspec(dllimport) int __stdcall mul(int, int);\n\
         __declspec(dllimport) int __fastcall fm(int, int);\n\
         void __cdecl entry(void) { ExitProcess(add(2, 3) + mul(4, 5) + fm(9, 1)); }\n",
        &[],
    );
    let image = bald_link(
        &t,
        "use.exe",
        &["/entry:entry", "/safeseh:no"],
        &[&client, &t.path("ex.lib"), Path::new(KERNEL32)],
    );
    if let Some(code) = exit_code(&t, &image) {
        assert_eq!(code, 33);
    }
}

/// /safeseh, lld-link's x86 default, accepts the objects bald makes itself:
/// a `.res` file's (cvtres's `@feat.00` of 0x11) and none for /incremental,
/// which patches no 32-bit image.
#[test]
fn safeseh_accepts_resources_and_incremental_links() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.cc_flags(
        TARGET,
        "xc.c",
        "typedef void (*F)(void);\nstatic void init(void) {}\n\
         #pragma section(\".CRT$XCU\", read)\n__declspec(allocate(\".CRT$XCU\")) F p = init;\n\
         int entry(void) { return p == init ? 42 : 1; }\n",
        &[],
    );
    // A one-resource `.res`: RCDATA 1, US English, "hello".
    let mut res = vec![0, 0, 0, 0, 32, 0, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0];
    res.resize(32, 0);
    res.extend_from_slice(&5u32.to_le_bytes());
    res.extend_from_slice(&32u32.to_le_bytes());
    for value in [0xffffu16, 10, 0xffff, 1, 0, 0, 0x30, 0x409, 0, 0, 0, 0] {
        res.extend_from_slice(&value.to_le_bytes());
    }
    res.extend_from_slice(b"hello\0\0\0");
    std::fs::write(t.path("r.res"), res).unwrap();
    for (out, extra) in [
        ("res.exe", t.path("r.res")),
        ("inc.exe", "/incremental".into()),
    ] {
        let image = bald_link(&t, out, &["/entry:entry"], &[&object, &extra]);
        if let Some(code) = exit_code(&t, &image) {
            assert_eq!(code, 42, "{out}");
        }
    }
}

/// Command-line directives (/include, /alternatename, /merge, /delayload,
/// /defaultlib, ...) reach bald as a code-less object of its own, which /safeseh, as
/// lld-link, accepts.
#[test]
fn safeseh_accepts_command_line_directives() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.cc_flags(
        TARGET,
        "cl.c",
        "int kept(void) { return 42; }\nint entry(void) { return 0; }\n",
        &["-ffunction-sections"],
    );
    let flags = [
        "/entry:entry",
        "/include:_kept",
        "/alternatename:_spare=_kept",
        "/merge:.rdata=.text",
    ];
    bald_link(&t, "ours.exe", &flags, &[&object]);
    run(reference_lld(Flavor::LldLink)
        .args(["/subsystem:console", "/nodefaultlib"])
        .args(flags)
        .arg(format!("/out:{}", t.path("theirs.exe").display()))
        .arg(&object));
}

/// lld-link's /entry:name, with no `_name` defined, is the one stdcall
/// `_name@N`, from an object or a library.
#[test]
fn an_entry_name_finds_its_stdcall_definition() {
    if !tools() || !has("llvm-lib") {
        return;
    }
    let t = P::new();
    let object = t.cc_flags(
        TARGET,
        "st.c",
        "int __stdcall begin(void *peb) { (void)peb; return 42; }\n",
        &[],
    );
    let other = t.cc_flags(TARGET, "x.c", "int x;\n", &[]);
    let library = t.path("st.lib");
    run(Command::new("llvm-lib")
        .arg(format!("/out:{}", library.display()))
        .arg(&object));
    for (out, inputs) in [("o.exe", [&object, &other]), ("l.exe", [&other, &library])] {
        let ours = bald_link(&t, out, &["/entry:begin"], &[inputs[0], inputs[1]]);
        if let Some(code) = exit_code(&t, &ours) {
            assert_eq!(code, 42, "{out}");
        }
    }
}

/// lld-link's findMangle(): a command-line export or entry naming a C name
/// with no `_name` defined takes its stdcall, fastcall, vectorcall or C++
/// definition. The import library offers the decorated symbol with the
/// export's name in it, for the loader to undecorate, as lld-link's does.
#[test]
fn command_line_exports_and_entries_find_decorated_definitions() {
    if !tools() {
        return;
    }
    let t = P::new();
    let c = t.cc_flags(
        TARGET,
        "dec.c",
        "int __vectorcall vec(int a) { return a; }\n\
         int __stdcall nodecl(int a) { return a + 1; }\n\
         int __vectorcall vv(int a) { return a + 2; }\n\
         int __fastcall fadd(int a, int b) { return a + b; }\n",
        &[],
    );
    let cpp = t.cc_flags(
        TARGET,
        "decpp.cpp",
        "int cpp(int a) { return a + 3; }\n",
        &[],
    );
    let flags = [
        "/dll",
        "/noentry",
        "/safeseh:no",
        "/EXPORT:vec@@4",
        "/EXPORT:ren=nodecl",
        "/EXPORT:vv",
        "/EXPORT:cpp",
        "/EXPORT:fadd",
    ];
    let ours = bald_link(
        &t,
        "dec.dll",
        &[
            &flags[..],
            &[&format!("/implib:{}", t.path("dec.lib").display())],
        ]
        .concat(),
        &[&c, &cpp],
    );
    let theirs = t.path("theirs.dll");
    run(reference_lld(Flavor::LldLink)
        .args(["/nodefaultlib"])
        .args(flags)
        .arg(format!("/out:{}", theirs.display()))
        .arg(format!("/implib:{}", t.path("theirs.lib").display()))
        .args([&c, &cpp]));
    let exports = |image: &Path| {
        readobj(&["--coff-exports"], image)
            .lines()
            .filter(|line| line.contains("Name:"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(exports(&ours), exports(&theirs));
    let imports = |library: &Path| {
        readobj(&[], library)
            .lines()
            .filter(|line| {
                ["Symbol:", "Name type:", "Export name:"]
                    .iter()
                    .any(|k| line.contains(k))
            })
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(imports(&t.path("dec.lib")), imports(&t.path("theirs.lib")));
    let entry = t.cc_flags(
        TARGET,
        "fent.c",
        "int __fastcall fent(void *a, void *b) { (void)a; (void)b; return 42; }\n",
        &[],
    );
    let image = bald_link(&t, "fent.exe", &["/entry:fent", "/safeseh:no"], &[&entry]);
    if let Some(code) = exit_code(&t, &image) {
        assert_eq!(code, 42);
    }
}
