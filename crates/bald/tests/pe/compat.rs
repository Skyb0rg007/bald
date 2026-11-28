use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{
    P, assert_runs_42, assert_windows_exit, bald_msvc, contains_bytes, has, header_field, pe_command,
    pe_data_directory, pe_section_bytes, read_at_rva, readobj, run, run_arm64_pe_payload_on_macos, run_err, tools,
};
use std::path::{Path, PathBuf};
use std::process::Command;

fn linkers() -> [PathBuf; 2] {
    [bald_executable(), reference_lld_path(Flavor::LldLink)]
}

fn is_lld(linker: &Path) -> bool {
    linker == reference_lld_path(Flavor::LldLink)
}

/// The `llvm-readobj --sections` block of the section named `name`.
fn section_block<'a>(dump: &'a str, name: &str) -> &'a str {
    dump.split(&format!("Name: {name}")).nth(1).unwrap().split("Section {").next().unwrap()
}

/// Characteristics of the image section whose NUL-padded header name is `name`.
fn section_characteristics(image: &Path, name: &[u8; 8]) -> u32 {
    let bytes = std::fs::read(image).unwrap();
    let read16 = |at: usize| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
    let pe = Le::get_at::<u32>(&bytes, 0x3c) as usize;
    let first = pe + 24 + read16(pe + 20);
    let header = (0..read16(pe + 6)).map(|i| first + i * 40).find(|&at| bytes[at..at + 8] == *name).unwrap();
    Le::get_at::<u32>(&bytes, header + 36)
}

fn read_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

#[test]
fn section_directives_protect_pages_and_reject_unknown_embedded_options() {
    if !tools() {
        return;
    }
    let t = P::new();
    let Some(imports) = t.import_lib("kernel32", &["VirtualQuery", "VirtualProtect"]) else {
        return;
    };
    let source = r#"
#pragma section("prot$mem",read,write)
__declspec(allocate("prot$mem")) volatile int protected_value=41;
typedef unsigned long long Size;
struct Info { void *base, *allocation; unsigned allocation_protect; unsigned short partition, pad; Size size; unsigned state, protect, type, pad2; };
__declspec(dllimport) Size __stdcall VirtualQuery(const void*, struct Info*, Size);
__declspec(dllimport) int __stdcall VirtualProtect(void*, Size, unsigned, unsigned*);
int entry(void) {
  struct Info info; unsigned old;
  if (VirtualQuery((const void*)&protected_value,&info,sizeof(info))!=sizeof(info) || info.protect!=2) return 1;
  if (!VirtualProtect((void*)&protected_value,4,4,&old) || old!=2) return 2;
  protected_value++;
  if (!VirtualProtect((void*)&protected_value,4,2,&old) || old!=4) return 3;
  return protected_value;
}

"#;
    for embedded in [false, true] {
        let source =
            format!("{}\n{source}", if embedded { "#pragma comment(linker, \"/sEcTiOn:prot,r\")" } else { "" });
        let object = t.cc("protected.c", &source);
        for linker in linkers() {
            let image = t.path("protected.exe");
            let mut command = Command::new(linker);
            command
                .args(["/machine:x64", "/entry:entry", "/subsystem:console", "/nodefaultlib"])
                .arg(format!("/out:{}", image.display()))
                .args([&object, &imports]);
            if !embedded {
                command.arg("/SECTION:prot,R");
            }
            run(&mut command);
            assert_eq!(section_characteristics(&image, b"prot\0\0\0\0") & 0xfe00_0000, 0x4000_0000);
            assert_runs_42(&image);
        }
    }
    let object =
        t.cc("unknown.c", "#pragma comment(linker, \"/bald_unknown_section:prot,r\")\nint entry(void){return 0;}\n");
    let error = run_err(
        Command::new(bald_executable())
            .args(["/machine:x64", "/entry:entry", "/subsystem:console"])
            .arg(format!("/out:{}", t.path("unknown.exe").display()))
            .arg(object),
    );
    assert!(error.contains("unsupported COFF directives"));
}
#[test]
fn merged_sections_keep_destination_permissions_and_relocated_subsections() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.cc(
        "merged.c",
        r#"
#pragma section("source$z",read,write)
#pragma section("source$a",read,write)
#pragma section("target$m",read)
__declspec(allocate("source$z")) volatile int last=31;
__declspec(allocate("source$a")) volatile int first=11;
__declspec(allocate("target$m")) const volatile int prefix=7;
#pragma comment(linker,"/MERGE:source=middle")
#pragma comment(linker,"/MERGE:middle=target")
int entry(void) {
  if ((unsigned long long)&first <= (unsigned long long)&prefix) return 1;
  if ((unsigned long long)&last - (unsigned long long)&first != 4) return 2;
  return first + last;
}
"#,
    );
    for linker in linkers() {
        let image = t.path("merged.exe");
        run(Command::new(linker)
            .args(["/machine:x64", "/entry:entry", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", image.display()))
            .arg(&object));
        let dump = readobj(&["--sections"], &image);
        assert!(!dump.contains("Name: source") && !dump.contains("Name: middle"), "{dump}");
        let target = section_block(&dump, "target");
        assert!(target.contains("IMAGE_SCN_MEM_READ") && !target.contains("IMAGE_SCN_MEM_WRITE"), "{target}");
        assert_runs_42(&image);
    }
    for directive in ["/MERGE:a=b /MERGE:b=a", "/MERGE:source="] {
        let bad =
            t.cc("badmerge.c", &format!("#pragma comment(linker, \"{directive}\")\nint entry(void){{return 0;}}\n"));
        run_err(
            Command::new(bald_executable())
                .args(["/machine:x64", "/entry:entry", "/subsystem:console"])
                .arg(format!("/out:{}", t.path("badmerge.exe").display()))
                .arg(bad),
        );
    }
}

/// lld-link takes a file alignment below 512 when the section alignment
/// equals it, and the image runs.
#[test]
fn tiny_equal_section_and_file_alignment_runs() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let entry = t.cc("main.c", "int mainCRTStartup(void) { return 42; }");
    let image = t.path("tiny.exe");
    run(Command::new(bald_executable())
        .args(["--no-fork", "/ENTRY:mainCRTStartup", "/SUBSYSTEM:CONSOLE"])
        .args(["/ALIGN:16", "/FILEALIGN:16"])
        .arg(format!("/OUT:{}", image.display()))
        .arg(&entry));
    assert_eq!(header_field(&image, "SectionAlignment"), "16");
    assert_eq!(header_field(&image, "FileAlignment"), "16");
    assert_runs_42(&image);
}

/// lld-link reads `/NATVIS` files only into a PDB, and skips one it cannot
/// open with a warning.
#[test]
fn missing_natvis_warns_and_links() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let entry = t.cc("main.c", "int mainCRTStartup(void) { return 42; }");
    let missing = t.path("missing.natvis");
    for (debug, warns) in [("/DEBUG", true), ("/DEBUG:NONE", false)] {
        let output = Command::new(bald_executable())
            .args(["--no-fork", "/ENTRY:mainCRTStartup", "/SUBSYSTEM:CONSOLE", debug])
            .arg(format!("/NATVIS:{}", missing.display()))
            .arg(format!("/OUT:{}", t.path("natvis.exe").display()))
            .arg(&entry)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{debug}: {stderr}");
        let warning = format!("Cannot open input file: {}", missing.display());
        assert_eq!(stderr.contains(&warning), warns, "{debug}: {stderr}");
        assert_runs_42(&t.path("natvis.exe"));
    }
}

#[test]
fn windows_response_directives_and_natvis_reach_the_image_and_pdb() {
    if !tools() || !has("llvm-pdbutil") {
        eprintln!("skipping: LLVM PE/PDB tools unavailable");
        return;
    }
    let t = P::new();
    let entry = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "main.c",
        // Windows 6.3+ requires the CRT load configuration/security cookie.
        // Supply that runtime metadata explicitly in this freestanding fixture.
        r"int alias(void); int mainCRTStartup(void) { return alias(); }
unsigned long long cookie = 0x2b992ddfa232;
const struct { unsigned int size; char reserved[84]; unsigned long long *cookie; char rest[224]; }
_load_config_used = {320, {0}, &cookie, {0}};",
        &["-g", "-gcodeview", &format!("-fdebug-prefix-map={}=/source", t.dir.path().display())],
    );
    let helper = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "helper.c",
        "int real(void) { return 42; } int forced(void) { return 13; }",
        &["-ffunction-sections"],
    );
    let helper_lib = t.llvm_ar("helper.lib", &[&helper]);
    // MSVC CRT archives contain machine-neutral weak-alias objects.
    let neutral = t.cc("neutral.s", ".weak neutral_alias\n.set neutral_alias, real\n");
    let mut bytes = std::fs::read(&neutral).unwrap();
    bytes[..2].copy_from_slice(&0u16.to_le_bytes());
    std::fs::write(&neutral, bytes).unwrap();
    let neutral_lib = t.llvm_ar("neutral.lib", &[&neutral]);
    run(Command::new(bald_executable())
        .args([
            "--no-fork",
            "/MACHINE:X64",
            "/ENTRY:mainCRTStartup",
            "/SUBSYSTEM:CONSOLE",
            "/INCLUDE:neutral_alias",
            "/ALTERNATENAME:alias=real",
        ])
        .arg(format!("/OUT:{}", t.path("neutral.exe").display()))
        .arg(&entry)
        .arg(helper_lib)
        .arg(neutral_lib));
    assert_windows_exit(&t.path("neutral.exe"), 42);
    let natvis = r#"<?xml version="1.0"?><AutoVisualizer xmlns="http://schemas.microsoft.com/vstudio/debugger/natvis/2010"><Type Name="Sample"><DisplayString>embedded visualization</DisplayString></Type></AutoVisualizer>"#;
    std::fs::write(t.path("Symbols Display.natvis"), natvis).unwrap();
    let output = t.path("windows.exe");
    let pdb = t.path("windows.pdb");
    let args = format!(
        r#"/OUT:"{}" /PDB:"{}" /ENTRY:mainCRTStartup /MACHINE:X64 /SUBSYSTEM:CONSOLE,10.0 /OPT:REF,ICF /INCREMENTAL:NO /FIXED:NO /TIMESTAMP:1785646800 /LIBPATH:"{}" /DEFAULTLIB:helper.lib /ALTERNATENAME:alias=real /INCLUDE:forced /DEBUG:GHASH /PDBPAGESIZE:8192 /PDBALTPATH:%_PDB% /NATVIS:"{}" /EXPORT:forced /lldignoreenv "{}""#,
        output.display(),
        pdb.display(),
        t.dir.path().display(),
        t.path("Symbols Display.natvis").display(),
        entry.display()
    );
    let mut bytes = vec![0xff, 0xfe];
    for word in args.encode_utf16() {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    std::fs::write(t.path("link.rsp"), bytes).unwrap();
    run(Command::new(bald_executable())
        .args(["--no-fork", "--rsp-quoting=windows"])
        .arg(format!("@{}", t.path("link.rsp").display())));
    // Chromium puts bare SDK .lib names before its first object. Explicit
    // /MACHINE must dispatch PE and search /LIBPATH before reading them.
    let bare = t.path("bare.exe");
    run(Command::new(bald_executable())
        .current_dir(t.dir.path().parent().unwrap())
        .args([
            "--no-fork",
            "/MACHINE:X64",
            "helper.lib",
            "/ENTRY:mainCRTStartup",
            "/SUBSYSTEM:CONSOLE",
            "/ALTERNATENAME:alias=real",
        ])
        .arg(format!("/LIBPATH:{}", t.dir.path().display()))
        .arg(format!("/OUT:{}", bare.display()))
        .arg(&entry));
    assert_windows_exit(&bare, 42);
    let unused = t.cc("unused.c", "int unneeded(void) { return 0; }");
    std::fs::create_dir(t.path("thin libraries")).unwrap();
    let thin = t.path("thin libraries/helpers.lib");
    run(Command::new("llvm-ar").args(["rcsT", "--format=gnu"]).arg(&thin).arg(&helper).arg(&unused));
    // Thin members must be resolved relative to the archive and read lazily.
    std::fs::remove_file(&unused).unwrap();
    let thin_output = t.path("thin.exe");
    run(Command::new(bald_executable())
        .args(["--no-fork", "/MACHINE:X64", "/ENTRY:mainCRTStartup", "/SUBSYSTEM:CONSOLE", "/ALTERNATENAME:alias=real"])
        .arg(format!("/OUT:{}", thin_output.display()))
        .arg(&entry)
        .arg(&thin));
    assert_windows_exit(&thin_output, 42);
    let file = std::fs::read(&output).unwrap();
    let pe = Le::get_at::<u32>(&file, 60) as usize;
    assert_eq!(Le::get_at::<u32>(&file, pe + 8), 1785646800);
    assert_eq!(header_field(&output, "MajorSubsystemVersion"), "10");
    assert_eq!(Le::get_at::<u32>(&std::fs::read(&pdb).unwrap(), 32), 8192);
    let debug = readobj(&["--coff-debug-directory"], &output);
    assert!(debug.contains("PDBFileName: windows.pdb"), "{debug}");
    let export = readobj(&["--coff-exports"], &output);
    assert!(export.contains("Name: forced"), "{export}");
    let names = run(Command::new("llvm-pdbutil").args(["dump", "-named-streams"]).arg(&pdb));
    assert!(names.contains("/src/headerblock"), "{names}");
    let sources = run(Command::new("llvm-pdbutil")
        .args(["pretty", "--native", "--injected-sources", "--injected-source-content"])
        .arg(&pdb));
    assert!(sources.contains("embedded visualization"), "{sources}");
    if cfg!(windows) {
        // Exercise DIA as well as LLVM's independent PDB implementation.
        let sources = run(Command::new("llvm-pdbutil")
            .args(["pretty", "--injected-sources", "--injected-source-content"])
            .arg(&pdb));
        assert!(sources.contains("embedded visualization"), "{sources}");
    }
    assert_windows_exit(&output, 42);
}

#[test]
fn delayed_imports_preserve_arguments_unwind_and_optional_loading() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let dll_obj = t.cc("payload.c", "int _fltused=0; int sum(int a,int b,int c,int d,int e) { return a+b+c+d+e; } double mixed(double a,int b,double c,int d,int e) { return a+b+c+d+e; }");
    run(Command::new(bald_executable())
        .arg("--no-fork")
        .args(["/DLL", "/NOENTRY"])
        .arg(format!("/OUT:{}", t.path("payload.dll").display()))
        .arg(format!("/IMPLIB:{}", t.path("payload.lib").display()))
        .args(["/EXPORT:sum", "/EXPORT:mixed,@7,NONAME"])
        .arg(dll_obj));
    let Some(kernel) = t.import_lib("kernel32", &["LoadLibraryA", "GetProcAddress", "GetModuleHandleA"]) else {
        return;
    };
    let entry = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "delay.c",
        r#"
int _fltused=0;
__declspec(dllimport) void *LoadLibraryA(const char *);
__declspec(dllimport) void *GetModuleHandleA(const char *);
__declspec(dllimport) void *GetProcAddress(void *, const char *);
extern unsigned char __ImageBase;
volatile int helper_calls=0;
__declspec(noinline) void *__delayLoadHelper2(unsigned int *desc, void **slot) {
    unsigned char *base=&__ImageBase;
    void **module=(void **)(base+desc[2]);
    if (!*module) *module=LoadLibraryA((char *)(base+desc[1]));
    unsigned long long index=slot-(void **)(base+desc[3]);
    unsigned long long value=((unsigned long long *)(base+desc[4]))[index];
    const char *name=(value>>63)?(const char *)(value&65535):(char *)(base+value+2);
    void *function=GetProcAddress(*module,name);
    ++helper_calls;
    *slot=function;
    return function;
}
__declspec(dllimport) int sum(int,int,int,int,int);
__declspec(dllimport) double mixed(double,int,double,int,int);
int mainCRTStartup(void) {
    if (GetModuleHandleA("payload.dll")) return 10;
    if (sum(1,2,3,4,32)!=42) return 11;
    if (mixed(1.25,5,2.75,7,26)!=42.0) return 12;
    if (sum(1,2,3,4,32)!=42 || helper_calls!=2) return 13;
    return 42;
}
"#,
        &["-g", "-gcodeview", "-ffunction-sections"],
    );
    let output = t.path("delay.exe");
    run(Command::new(bald_executable())
        .args(["--no-fork", "/ENTRY:mainCRTStartup", "/SUBSYSTEM:CONSOLE", "/DELAYLOAD:PAYLOAD.DLL", "/OPT:REF,ICF"])
        .arg(format!("/OUT:{}", output.display()))
        // /PDB alone writes no PDB, as in lld-link; cdb needs it to resolve
        // `delay!` below.
        .arg("/DEBUG")
        .arg(format!("/PDB:{}", t.path("delay.pdb").display()))
        .arg(entry)
        .arg(t.path("payload.lib"))
        .arg(kernel));
    let dump = readobj(&["--coff-imports", "--unwind", "--coff-basereloc"], &output);
    assert!(dump.contains("DelayImport {"), "{dump}");
    let (eager, delayed) = dump.split_once("DelayImport {").unwrap();
    assert!(!eager.to_ascii_lowercase().contains("payload.dll"), "{dump}");
    assert!(delayed.contains("payload.dll"), "{dump}");
    assert!(dump.contains("ALLOC_SMALL size=104") || dump.contains("ALLOC_LARGE size=136"), "{dump}");
    let dir = pe_data_directory(&output, 13);
    assert_ne!(dir.0, 0);
    assert_eq!(dir.1, 64);
    if let Some(mut command) = pe_command(&output) {
        assert_eq!(command.current_dir(t.dir.path()).status().unwrap().code(), Some(42));
    }
    if cfg!(windows) {
        let cdb =
            PathBuf::from(std::env::var_os("ProgramFiles(x86)").unwrap()).join("Windows Kits/10/Debuggers/x64/cdb.exe");
        if cdb.exists() {
            // `q` ends the debuggee, so cdb exits with -1: read its output.
            let debugged = Command::new(cdb)
                .arg("-y")
                .arg(t.dir.path())
                .arg("-c")
                .arg("bp delay!__delayLoadHelper2;g;k;q")
                .arg(&output)
                .current_dir(t.dir.path())
                .output()
                .unwrap();
            let stack = String::from_utf8_lossy(&debugged.stdout);
            assert!(stack.contains("Breakpoint 0 hit"), "{stack}");
            assert!(stack.contains("delay!mainCRTStartup"), "{stack}");
        }
    }
}

#[test]
fn cfg_and_cet_tables_describe_live_targets_and_absolute_counts() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let code = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "cfg.c",
        r"
__declspec(noinline) int live(void) { return 42; }
__declspec(noinline) int dead(void) { return 13; }
int (*volatile callback)(void)=live;
int (*unused_callback)(void)=dead;
int mainCRTStartup(void) { return callback(); }
",
        &["-Xclang", "-cfguard", "-ffunction-sections", "-fdata-sections"],
    );
    let config = t.cc(
        "cfg-config.s",
        r#"
.text
check: retq
dispatch: jmpq *%rax
.p2align 4
untyped_target: retq
.def @feat.00; .scl 3; .type 0; .endef
.set @feat.00, 0x800
.section .gfids$y,"dr"
.symidx untyped_target
.data
.p2align 3
.globl __guard_check_icall_fptr
__guard_check_icall_fptr: .quad check
.globl __guard_dispatch_icall_fptr
__guard_dispatch_icall_fptr: .quad dispatch
.section .rdata,"dr"
.p2align 3
.globl _load_config_used
_load_config_used:
.long 192
.zero 108
.quad __guard_check_icall_fptr
.quad __guard_dispatch_icall_fptr
.quad __guard_fids_table
.quad __guard_fids_count
.long __guard_flags
.zero 12
.quad __guard_iat_table
.quad __guard_iat_count
.quad __guard_longjmp_table
.quad __guard_longjmp_count
"#,
    );
    for pdb in [false, true] {
        let output = t.path(if pdb { "cfg-pdb.exe" } else { "cfg.exe" });
        let mut cmd = Command::new(bald_executable());
        cmd.args([
            "--no-fork",
            "/ENTRY:mainCRTStartup",
            "/SUBSYSTEM:CONSOLE",
            "/OPT:REF,ICF",
            "/GUARD:CF",
            "/CETCOMPAT",
            "/EXPORT:live",
        ])
        .arg(format!("/OUT:{}", output.display()))
        .arg(&code)
        .arg(&config);
        if pdb {
            // lld-link ignores /PDB without /DEBUG.
            cmd.arg("/DEBUG").arg(format!("/PDB:{}", t.path("cfg.pdb").display()));
        }
        run(&mut cmd);
        let directory = pe_data_directory(&output, 10);
        assert_eq!(directory.1, 192);
        let config = read_at_rva(&output, u64::from(directory.0), 192);
        let count = read_u64(&config, 136);
        assert_eq!(count, 3);
        assert_eq!(Le::get_at::<u32>(&config, 144), 0x10500);
        assert_eq!(read_u64(&config, 168), 0);
        let table = read_u64(&config, 128) - 0x140000000;
        let fids = read_at_rva(&output, table, count as usize * 4);
        let values: Vec<_> = (0..fids.len()).step_by(4).map(|at| Le::get_at::<u32>(&fids, at)).collect();
        assert!(values.windows(2).all(|v| v[0] < v[1]));
        assert!(values.iter().all(|rva| rva % 16 == 0));
        let dump = readobj(&["--coff-load-config", "--coff-debug-directory", "--file-headers", "--sections"], &output);
        assert!(dump.contains("CF_INSTRUMENTED"), "{dump}");
        assert!(dump.contains("CET_COMPAT"), "{dump}");
        assert!(!dump.contains("Name: .gfids"), "{dump}");
        assert_eq!(pe_data_directory(&output, 6).1, if pdb { 56 } else { 28 });
        assert_windows_exit(&output, 42);
    }
}

#[test]
fn executable_import_library_is_optional_without_exports() {
    if !tools() {
        return;
    }
    let t = P::new();
    for exported in [false, true] {
        let obj = t.cc(
            "exe-exports.c",
            if exported {
                "__declspec(dllexport) int answer(void) { return 42; } int entry(void) { return answer(); }"
            } else {
                "int entry(void) { return 42; }"
            },
        );
        for (name, linker) in ["bald", "lld"].into_iter().zip(linkers()) {
            let image = t.path(&format!("{name}-exports.exe"));
            let library = t.path(&format!("{name}-exports.lib"));
            std::fs::write(&library, b"preserve if no exports").unwrap();
            run(Command::new(linker)
                .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE", "/NODEFAULTLIB", "/VERSION:7.42"])
                .arg(format!("/OUT:{}", image.display()))
                .arg(format!("/IMPLIB:{}", library.display()))
                .arg(&obj));
            if exported {
                let dump = readobj(&["--coff-exports"], &image);
                assert!(dump.contains("Name: answer"), "{dump}");
                let archive = std::fs::read(&library).unwrap();
                assert!(archive.starts_with(b"!<arch>\n"));
                assert!(contains_bytes(&archive, b"answer"));
            } else {
                assert_eq!(std::fs::read(&library).unwrap(), b"preserve if no exports");
            }
            let headers = readobj(&["--file-headers"], &image);
            assert!(headers.contains("MajorImageVersion: 7"), "{headers}");
            assert!(headers.contains("MinorImageVersion: 42"), "{headers}");
        }
    }
}

/// CMake's Windows executable links pass `/MANIFEST /MANIFESTFILE:...` and
/// merge the file with `mt.exe` afterwards; nothing is embedded.
#[test]
fn side_by_side_manifest_is_written_beside_or_at_manifestfile() {
    if !tools() {
        return;
    }
    let t = P::new();
    let obj = t.cc("manifest-entry.c", "int entry(void) { return 42; }");
    for (index, linker) in linkers().into_iter().enumerate() {
        let dir = t.path(&format!("manifest-{index}"));
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join("app.exe");
        let link = |extra: &[String]| {
            run(Command::new(&linker)
                .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE", "/NODEFAULTLIB", "/MANIFEST"])
                .args(extra)
                .arg(format!("/OUT:{}", image.display()))
                .arg(&obj));
        };
        link(&["/MANIFESTDEPENDENCY:type='win32' name='Example.Assembly'".into()]);
        let beside = std::fs::read_to_string(dir.join("app.exe.manifest")).unwrap();
        // XML attribute quote style and spacing before /> are immaterial.
        let normalized = beside.replace('\'', "\"").replace(" />", "/>");
        assert!(normalized.contains("<requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/>"), "{beside}");
        assert!(normalized.contains("<assemblyIdentity type=\"win32\" name=\"Example.Assembly\"/>"), "{beside}");
        let dump = readobj(&["--coff-resources"], &image);
        assert!(!dump.contains("MANIFEST"), "{dump}");
        let named = dir.join("intermediate.manifest");
        link(&[format!("/MANIFESTFILE:{}", named.display()), "/MANIFESTUAC:NO".into()]);
        let written = std::fs::read_to_string(&named).unwrap();
        assert!(!written.contains("trustInfo"), "{written}");
        link(&["/MANIFEST:NO".into()]);
        assert_eq!(std::fs::read_to_string(dir.join("app.exe.manifest")).unwrap(), beside);
    }
}

#[test]
fn explicit_manifest_resource_id_overrides_exe_and_dll_defaults() {
    if !tools() {
        return;
    }
    let t = P::new();
    let obj = t.cc("manifest-entry.c", "int entry(void) { return 42; }");
    for (dll, id) in [(false, 42), (true, 1)] {
        for linker in linkers() {
            let image = t.path(if dll { "manifest.dll" } else { "manifest.exe" });
            let mut command = Command::new(linker);
            command
                .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE", "/NODEFAULTLIB"])
                .arg(format!("/MANIFEST:EMBED,ID={id}"))
                .arg(format!("/OUT:{}", image.display()))
                .arg(&obj);
            if dll {
                command.arg("/DLL");
            }
            run(&mut command);
            let dump = readobj(&["--coff-resources"], &image);
            assert!(dump.contains(&format!("(ID {id})")), "{dump}");
            assert!(dump.contains("MANIFEST"), "{dump}");
        }
    }
}

#[test]
fn resource_inputs_merge_and_manifests_are_embedded() {
    let cvtres = if cfg!(windows) { "cvtres.exe" } else { "llvm-cvtres" };
    if !tools() || !has("llvm-rc") || !has(cvtres) {
        eprintln!("skipping: LLVM resource tools unavailable");
        return;
    }
    let t = P::new();
    let obj = t.cc("resource-entry.c", "int mainCRTStartup(void) { return 42; }");
    for (name, id, value) in [("first", 101, 171), ("second", 102, 187)] {
        let rc = t.path(&format!("{name}.rc"));
        std::fs::write(
            &rc,
            format!("LANGUAGE 9,1\n{id} RCDATA {{ {value}, 2, 3 }}\n{name}_icon RCDATA {{ 7, 8, 9 }}\n"),
        )
        .unwrap();
        run(Command::new("llvm-rc").arg("/fo").arg(t.path(&format!("{name}.res"))).arg("--").arg(rc));
    }
    std::fs::write(t.path("ui.manifest"),r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>"#).unwrap();
    std::fs::write(t.path("controls.manifest"),r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency></assembly>"#).unwrap();
    // Godot/SCons names raw resource streams .obj. File suffixes must not
    // make the PE driver try to read this null resource header as COFF.
    std::fs::rename(t.path("second.res"), t.path("second.obj")).unwrap();
    let output = t.path("resources.exe");
    let pdb = t.path("resources.pdb");
    let mut command = Command::new(bald_executable());
    command
        .args([
            "--no-fork",
            "/ENTRY:mainCRTStartup",
            "/SUBSYSTEM:CONSOLE",
            "/MANIFEST:EMBED,ID=1",
            "/MANIFESTUAC:NO",
            "/DEBUG:FULL",
        ])
        .arg(format!("/OUT:{}", output.display()))
        .arg(format!("/PDB:{}", pdb.display()))
        .arg(format!("/MANIFESTINPUT:{}", t.path("ui.manifest").display()))
        .arg(format!("/MANIFESTINPUT:{}", t.path("controls.manifest").display()))
        .arg(obj)
        .arg(t.path("first.res"))
        .arg(t.path("second.obj"));
    run(&mut command);
    let first_image = std::fs::read(&output).unwrap();
    let first_pdb = std::fs::read(&pdb).unwrap();
    // Each conversion uses a fresh temporary directory. Its invocation paths
    // must not perturb the image's CodeView identity or the generated PDB.
    run(&mut command);
    assert_eq!(std::fs::read(&output).unwrap(), first_image);
    assert_eq!(std::fs::read(&pdb).unwrap(), first_pdb);
    let dump = readobj(&["--coff-resources"], &output);
    for text in ["(ID 101)", "(ID 102)", "MANIFEST", "FIRST_ICON", "SECOND_ICON"] {
        assert!(dump.contains(text), "{dump}");
    }
    let resource = pe_section_bytes(&output, b".rsrc");
    let xml = String::from_utf8_lossy(&resource);
    assert!(xml.contains("Microsoft.Windows.Common-Controls"), "{xml}");
    assert!(xml.contains("asInvoker"), "{xml}");
    assert_ne!(pe_data_directory(&output, 2).0, 0);
    assert_windows_exit(&output, 42);
    if cfg!(windows) {
        let manifest = t.path("extracted.manifest");
        run(Command::new("mt.exe")
            .arg("/nologo")
            .arg(format!("/inputresource:{};#1", output.display()))
            .arg(format!("/out:{}", manifest.display())));
        assert!(std::fs::read_to_string(manifest).unwrap().contains("Microsoft.Windows.Common-Controls"));
    }
}

#[test]
fn standalone_manifest_resources_are_readable_for_exes_dlls_and_arm64() {
    if !tools() {
        return;
    }
    let t = P::new();
    for (machine, target) in [("X64", "x86_64-pc-windows-msvc"), ("ARM64", "aarch64-pc-windows-msvc")] {
        let object = t.cc_target(target, "manifest-entry.c", "int entry(void) { return 42; }");
        for dll in [false, true] {
            let output = t.path("manifest.exe");
            let mut command = Command::new(bald_executable());
            command
                .args(["--no-fork", "/ENTRY:entry", "/SUBSYSTEM:CONSOLE", "/MANIFEST:EMBED", "/TIMESTAMP:123"])
                .arg(format!("/MACHINE:{machine}"))
                .arg(format!("/OUT:{}", output.display()))
                .arg(&object);
            if dll {
                command.arg("/DLL");
            }
            run(&mut command);
            let dump = readobj(&["--coff-resources"], &output);
            assert!(dump.contains("MANIFEST"), "{dump}");
            let bytes = pe_section_bytes(&output, b".rsrc");
            assert!(String::from_utf8_lossy(&bytes).contains("requestedExecutionLevel"));
            if cfg!(windows) {
                let manifest = t.path("readback.xml");
                run(Command::new("mt.exe")
                    .arg("/nologo")
                    .arg(format!("/inputresource:{};#{}", output.display(), if dll { 2 } else { 1 }))
                    .arg(format!("/out:{}", manifest.display())));
                assert!(std::fs::read_to_string(manifest).unwrap().contains("asInvoker"));
            }
        }
    }
}

#[test]
fn ehcont_tables_match_lld_and_drop_dead_comdat_targets() {
    if !tools() {
        return;
    }
    let t = P::new();
    for target in ["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"] {
        let source = r#"
.def @feat.00; .scl 3; .type 0; .endef
.set @feat.00, 0x4800
.text
.globl entry
entry: nop
continuation: ret
.section .text$dead,"xr",discard,dead
.globl dead
dead: ret
.section .gehcont$y,"dr"
.symidx continuation
.symidx dead
.symidx entry
.symidx continuation
.section .rdata,"dr"
.p2align 3
.globl _load_config_used
_load_config_used:
.long 280
.zero 124
.quad __guard_fids_table
.quad __guard_fids_count
.long __guard_flags
.zero 116
.quad __guard_eh_cont_table
.quad __guard_eh_cont_count
.quad entry
.quad continuation
"#;
        let object = t.cc_target(target, "ehcont.s", source);
        for (mode, flags, count) in [
            ("/GUARD:EHCONT", 0x400500, 2),
            ("/GUARD:CF,EHCONT", 0x410500, 2),
            ("/GUARD:CF,EHCONT,NOEHCONT", 0x10500, 0),
            ("/GUARD:CF,EHCONT,NO", 0x100, 0),
        ] {
            for linker in linkers() {
                let image = t.path("ehcont.exe");
                run(Command::new(&linker)
                    .args(["/ENTRY:entry", "/NODEFAULTLIB", "/SUBSYSTEM:CONSOLE", "/OPT:REF,NOICF", mode])
                    .arg(format!("/OUT:{}", image.display()))
                    .arg(&object));
                let (rva, size) = pe_data_directory(&image, 10);
                assert_eq!(size, 280);
                let config = read_at_rva(&image, u64::from(rva), 296);
                let u64_at = |at| read_u64(&config, at);
                let actual_flags = Le::get_at::<u32>(&config, 144);
                assert_eq!(actual_flags, flags, "{linker:?} {target} {mode}");
                assert_eq!(u64_at(272), count);
                if count == 0 {
                    assert_eq!(u64_at(264), 0);
                } else {
                    let values = read_at_rva(&image, u64_at(264) - 0x140000000, 8);
                    assert_eq!(
                        [Le::get_at::<u32>(&values, 0), Le::get_at::<u32>(&values, 4)].map(u64::from),
                        [u64_at(280) - 0x140000000, u64_at(288) - 0x140000000]
                    );
                }
            }
        }
        let malformed =
            t.cc_target(target, "bad-ehcont.s", &source.replace(".symidx continuation", ".long 0x7fffffff"));
        for linker in linkers() {
            let error = run_err(
                Command::new(linker)
                    .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE", "/GUARD:EHCONT", "/WX"])
                    .arg(format!("/OUT:{}", t.path("invalid.exe").display()))
                    .arg(&malformed),
            );
            assert!(error.contains("symbol table index"), "{error}");
        }
    }
}

#[test]
fn call_graph_profiles_reorder_live_code_and_keep_grouped_sections() {
    if !tools() {
        return;
    }
    let t = P::new();
    for target in ["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"] {
        let source = r#"
.section .text,"xr",discard,cold
.globl cold
cold: nop
ret
.section .text,"xr",discard,hot
.globl hot
hot: ret
.section .text,"xr",discard,entry
.globl entry
entry: nop
nop
ret
.section .text,"xr",discard,dead
.globl dead
dead: ret
.section .data$Z,"dw"
.long 22
.section .data$A,"dw"
.long 11
.cg_profile entry,hot,1000
.cg_profile entry,hot,2000
.cg_profile dead,cold,999999
.section .rdata,"dr"
.globl addresses
addresses:
.quad entry
.quad hot
.quad cold
"#;
        let object = t.cc_target(target, "callgraph.s", source);
        let profile = t.path("calls.txt");
        std::fs::write(&profile, "cold hot 100000\n").unwrap();
        for (mode, expected) in [("/call-graph-profile-sort", [0, 1, 2]), ("/call-graph-profile-sort:no", [2, 1, 0])] {
            for linker in linkers() {
                let image = t.path("callgraph.exe");
                run(Command::new(&linker)
                    .args([
                        "/entry:entry",
                        "/nodefaultlib",
                        "/subsystem:console",
                        "/opt:ref,noicf",
                        "/include:addresses",
                        mode,
                    ])
                    .arg(format!("/out:{}", image.display()))
                    .arg(&object));
                let dump = readobj(&["--sections", "--hex-dump=.rdata", "--hex-dump=.data"], &image);
                assert!(!dump.contains("Name: .llvm.call"), "{dump}");
                let rdata = pe_section_bytes(&image, b".rdata");
                let values = [0, 8, 16].map(|at| read_u64(&rdata, at));
                let mut order = [0, 1, 2];
                order.sort_by_key(|&i| values[i]);
                // LLD still counts the very hot edge from the discarded caller.
                // bald builds its graph from live sections only.
                let expected = if is_lld(&linker) && mode == "/call-graph-profile-sort" { [2, 0, 1] } else { expected };
                assert_eq!(order, expected, "{linker:?} {mode}: {values:x?}");
                assert_eq!(&pe_section_bytes(&image, b".data")[..8], &[11, 0, 0, 0, 22, 0, 0, 0]);
            }
        }
        let image = t.path("named-profile.exe");
        run(Command::new(bald_executable())
            .args(["--no-fork", "/entry:entry", "/subsystem:console", "/opt:ref,noicf", "/include:addresses"])
            .arg(format!("/call-graph-ordering-file:{}", profile.display()))
            .arg(format!("/out:{}", image.display()))
            .arg(&object));
        let dump = run(Command::new("llvm-objdump").arg("-d").arg(&image));
        // The named cold->hot edge dominates the embedded entry->hot edge.
        let first = dump.lines().find(|line| line.contains(':') && line.contains("\tret")).unwrap();
        assert!(first.contains(if target.starts_with("aarch64") { "1004:" } else { "1001:" }), "{dump}");
        // Patch a valid object so only the profile's symbol index is malformed.
        let mut bad_bytes = std::fs::read(&object).unwrap();
        let profile_offset = {
            let parsed = bald_coff::CoffObject::parse("callgraph.obj", &bad_bytes).unwrap();
            let section = parsed
                .sections
                .iter()
                .enumerate()
                .find(|(i, _)| parsed.section_name_at(*i) == b".llvm.call-graph-profile")
                .unwrap()
                .1;
            assert!(section.size_of_raw_data >= 16);
            section.pointer_to_raw_data as usize
        };
        bad_bytes[profile_offset..profile_offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let bad = t.path("bad-callgraph.obj");
        std::fs::write(&bad, bad_bytes).unwrap();
        let error = run_err(
            Command::new(bald_executable())
                .args(["--no-fork", "/entry:entry", "/subsystem:console"])
                .arg(format!("/out:{}", image.display()))
                .arg(bad),
        );
        assert!(error.contains("call-graph symbol index is out of range"), "{error}");
    }
}

#[test]
fn fixed_images_and_optional_security_flags_match_lld() {
    if !tools() {
        return;
    }
    let t = P::new();
    for target in ["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"] {
        let object = t.cc_target(
            target,
            "fixed.c",
            "int value=42; int *volatile pointer=&value; int entry(void){return *pointer;}",
        );
        for (flags, fixed, dynamic, nx) in [
            (vec![], false, true, true),
            (vec!["/FIXED"], true, false, true),
            (vec!["/FIXED", "/FIXED:NO"], false, true, true),
            (vec!["/DYNAMICBASE:NO"], false, false, true),
            (vec!["/FIXED", "/NXCOMPAT:NO"], true, false, false),
            (vec!["/NXCOMPAT:NO"], false, true, false),
        ] {
            for linker in linkers() {
                let image = t.path("fixed.exe");
                if target.starts_with("aarch64") && !dynamic {
                    let error = run_err(
                        Command::new(&linker)
                            .args(["/ENTRY:entry", "/NODEFAULTLIB", "/SUBSYSTEM:CONSOLE"])
                            .args(&flags)
                            .arg(format!("/OUT:{}", image.display()))
                            .arg(&object),
                    );
                    assert!(
                        error.to_ascii_lowercase().contains("not compatible with arm64"),
                        "{linker:?}: {flags:?}: {error}"
                    );
                    continue;
                }
                run(Command::new(linker)
                    .args(["/ENTRY:entry", "/NODEFAULTLIB", "/SUBSYSTEM:CONSOLE", "/ALIGN:16384", "/FILEALIGN:1024"])
                    .args(&flags)
                    .arg(format!("/OUT:{}", image.display()))
                    .arg(&object));
                let bytes = std::fs::read(&image).unwrap();
                let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
                let pe = Le::get_at::<u32>(&bytes, 0x3c) as usize;
                let opt = pe + 24;
                assert_eq!(u16_at(pe + 22) & 1 != 0, fixed);
                assert_eq!(u16_at(opt + 70) & 0x40 != 0, dynamic);
                assert_eq!(u16_at(opt + 70) & 0x100 != 0, nx);
                assert_eq!(pe_data_directory(&image, 5) == (0, 0), fixed);
                assert_eq!(Le::get_at::<u32>(&bytes, opt + 32), 16384);
                assert_eq!(Le::get_at::<u32>(&bytes, opt + 36), 1024);
                if target.starts_with("aarch64") {
                    if let Some(code) = run_arm64_pe_payload_on_macos(&t, &image) {
                        assert_eq!(code, 42);
                    }
                } else if cfg!(all(windows, target_arch = "x86_64")) {
                    assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
                }
            }
        }
        for flags in [["/FIXED", "/DYNAMICBASE"], ["/DYNAMICBASE", "/FIXED"]] {
            let error = run_err(
                Command::new(bald_executable())
                    .args(["--no-fork", "/ENTRY:entry", "/SUBSYSTEM:CONSOLE"])
                    .args(flags)
                    .arg(format!("/OUT:{}", t.path("bad-fixed.exe").display()))
                    .arg(&object),
            );
            assert!(error.contains("/FIXED must not"), "{error}");
        }
    }
}

#[test]
fn exclude_symbols_directives_filter_automatic_exports() {
    if !tools() {
        return;
    }
    let t = P::new();
    // rustc's MinGW objects carry their exclusions as linker directives.
    let object = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "directive-exclusions.c",
        r#"
#pragma comment(linker, "-exclude-symbols:hidden,secret")
int api(void){return 1;} int hidden(void){return 2;} int secret(void){return 3;}
"#,
        &[],
    );
    let image = t.path("directive-exclusions.dll");
    run(Command::new(bald_executable())
        .args(["--no-fork", "/DLL", "--export-all-symbols"])
        .arg(format!("/OUT:{}", image.display()))
        .arg(&object));
    let dump = readobj(&["--coff-exports"], &image);
    let names: Vec<_> = dump.lines().filter_map(|l| l.trim().strip_prefix("Name: ")).collect();
    assert_eq!(names, ["api"], "{dump}");
}

#[test]
fn aligncomm_directives_raise_common_symbol_alignment() {
    if !tools() {
        return;
    }
    let t = P::new();
    let link = |directive: &str| {
        // GNU tools spell a common symbol's alignment this way; `a0` puts
        // `buf` at offset 4 unless the directive is honored.
        let source = format!(
            "#pragma comment(linker, \"{directive}\")\nchar a0; char buf[3];\nint api(void){{return a0+buf[0];}}\n"
        );
        let object = t.cc_flags("x86_64-pc-windows-msvc", "commons.c", &source, &["-fcommon"]);
        let image = t.path("commons.dll");
        let output = Command::new(bald_executable())
            .args(["--no-fork", "/DLL", "/NOENTRY", "/EXPORT:buf,DATA"])
            .arg(format!("/OUT:{}", image.display()))
            .arg(&object)
            .output()
            .unwrap();
        (output, image)
    };
    let (output, image) = link("-aligncomm:\\\"buf\\\",6");
    assert!(output.status.success(), "{output:?}");
    let dump = readobj(&["--coff-exports"], &image);
    let rva = dump
        .split("Export {")
        .find(|entry| entry.contains("Name: buf"))
        .and_then(|entry| entry.lines().find_map(|l| l.trim().strip_prefix("RVA: 0x")))
        .map(|rva| u64::from_str_radix(rva, 16).unwrap())
        .unwrap_or_else(|| panic!("no buf export:\n{dump}"));
    assert_eq!(rva % 64, 0, "{dump}");
    let (output, _) = link("-aligncomm:buf");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid /ALIGNCOMM"), "{output:?}");
}

#[test]
fn mingw_export_filters_and_def_sections_share_native_semantics() {
    if !tools() {
        return;
    }
    let t = P::new();
    let library_object = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "private.c",
        "int needed(void){return 40;} int keep_explicit(void){return 2;} int internal(void){return 99;}",
        &["-ffunction-sections"],
    );
    let object = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "exports.c",
        r#"
#pragma section("protect$A",read,write)
__declspec(allocate("protect$A")) volatile int guarded=42;
extern int needed(void);
int api(void){return needed();}
int hidden(void){return 11;}
"#,
        &["-ffunction-sections", "-fdata-sections"],
    );
    let definition = t.path("filtered.def");
    std::fs::write(
        &definition,
        "LIBRARY filtered\nEXPORTS keep_explicit\nSECTIONS protect READ\nSEGMENTS\n.rdata CLASS ignored READ WRITE\n",
    )
    .unwrap();
    let consumer = t.cc(
        "filtered-consumer.c",
        "__declspec(dllimport) int api(void); __declspec(dllimport) int keep_explicit(void); int entry(void){return api()+keep_explicit();}",
    );
    for thin in [false, true] {
        let library = t.path(if thin { "thin.a" } else { "private.a" });
        run(Command::new("llvm-ar").arg(if thin { "rcsT" } else { "rcs" }).arg(&library).arg(&library_object));
        for exclude in [library.file_name().unwrap().to_str().unwrap(), "ALL"] {
            let image = t.path("filtered.dll");
            let implib = t.path("filtered.lib");
            run(Command::new(bald_executable())
                .args([
                    "--no-fork",
                    "/DLL",
                    "/OPT:REF,NOICF",
                    "--export-all-symbols",
                    "--exclude-symbols=hidden:guarded",
                    "/INCLUDE:guarded",
                ])
                .arg(format!("--exclude-libs={exclude}"))
                .arg(format!("/DEF:{}", definition.display()))
                .arg(format!("/OUT:{}", image.display()))
                .arg(format!("/IMPLIB:{}", implib.display()))
                .args([&object, &library]));
            let dump = readobj(&["--coff-exports"], &image);
            let names: Vec<_> = dump.lines().filter_map(|l| l.trim().strip_prefix("Name: ")).collect();
            assert_eq!(names, ["api", "keep_explicit"]);
            let section_dump = readobj(&["--sections"], &image);
            let protected = section_block(&section_dump, "protect");
            assert!(protected.contains("IMAGE_SCN_MEM_READ"), "{protected}");
            assert!(!protected.contains("IMAGE_SCN_MEM_WRITE"), "{protected}");
            // The filtered import library remains usable, including the explicit
            // export from the otherwise excluded archive.
            t.link_bald("consumer.exe", "entry", &[&consumer, &implib]);
        }
    }
    for text in ["SECTIONS .rdata\n", "SECTIONS .rdata INVALID\n"] {
        std::fs::write(&definition, text).unwrap();
        let error = run_err(
            Command::new(bald_executable())
                .args(["-e", "entry"])
                .arg(format!("/DEF:{}", definition.display()))
                .arg(&object),
        );
        assert!(error.contains("section attribute"), "{error}");
    }
}

/// lld-link's setTlsAlignment(): the TLS directory's Characteristics carry
/// the largest `.tls` input alignment, for the loader's per-thread copies.
#[test]
fn tls_directory_carries_the_tls_alignment() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "tls.c",
        "__declspec(thread) __declspec(align(64)) char big[100] = {1};\n\
         unsigned _tls_index;\n\
         struct dir { void *start, *end, *index, *callbacks; unsigned zero, flags; };\n\
         const struct dir _tls_used = {0};\n\
         int entry(void) { volatile char *p = big; return p[1]; }\n",
    );
    let flags = |image: &Path| {
        let dump = readobj(&["--coff-tls-directory"], image);
        dump[dump.find("Characteristics").expect("a TLS directory")..]
            .lines()
            .take(2)
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let ours = t.path("tls.exe");
    run(bald_msvc("entry", &ours).arg(&object));
    let theirs = t.link_lld("tls_lld.exe", "entry", &[&object]);
    assert_eq!(flags(&ours), flags(&theirs));
    assert!(flags(&ours)[1].contains("IMAGE_SCN_ALIGN_64BYTES"), "{:?}", flags(&ours));
}

/// An uninitialized `_tls_used` has no directory bytes to patch: lld-link
/// rejects it, and patching its alignment field would write into whatever
/// section follows in the file. Here `.bss` merges after a `.data` that
/// fills one file block, so the field lands past `.data`'s raw bytes.
#[test]
fn uninitialized_tls_directory_is_rejected() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "tls.c",
        "int _tls_index;\n\
         char _tls_used[40];\n\
         __declspec(thread) long long tv = 5;\n\
         int counter[128] = {1};\n\
         int entry(void) { return (int)tv + counter[0]; }\n",
    );
    let error = run_err(bald_msvc("entry", &t.path("tls.exe")).arg(&object));
    assert!(error.contains("TLS directory"), "{error}");
}

/// The PDB as lld-link writes it: publics for each import's `__imp_` slot
/// (data) and thunk (function); an archive member's module named for the
/// member, its object for the absolute archive path; a plain object's
/// module and object its absolute path.
#[test]
fn pdb_publics_and_module_names_match_lld_link() {
    if !tools() || !has("llvm-pdbutil") || !has("llvm-lib") {
        eprintln!("skipping: tools, llvm-lib or llvm-pdbutil unavailable");
        return;
    }
    let t = P::new();
    if t.import_lib("kernel32", &["ExitProcess", "GetLastError"]).is_none() {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    }
    t.cc_flags(
        "x86_64-pc-windows-msvc",
        "k.c",
        "void ExitProcess(unsigned); int helper(void);\n\
         void entry(void) { ExitProcess(helper()); }\n",
        &["-g", "-gcodeview"],
    );
    let helper = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "helper.c",
        "int GetLastError(void); int helper(void) { return GetLastError(); }\n",
        &["-g", "-gcodeview"],
    );
    t.llvm_lib("helper.lib", &[&helper]);
    let dump = |linker: &Path, name: &str| {
        let exe = t.path(&format!("{name}.exe"));
        let pdb = t.path(&format!("{name}.pdb"));
        run(Command::new(linker)
            .current_dir(t.dir.path())
            .args(["/entry:entry", "/subsystem:console", "/nodefaultlib", "/debug"])
            .arg(format!("/out:{}", exe.display()))
            .arg(format!("/pdb:{}", pdb.display()))
            // Relative inputs: the PDB names them absolutely.
            .args(["k.obj", "helper.lib", "kernel32.lib"]));
        let publics: Vec<String> = run(Command::new("llvm-pdbutil").args(["dump", "--publics"]).arg(&pdb))
            .lines()
            .filter_map(|line| {
                let name = line.split('`').nth(1)?;
                Some(name.to_owned())
            })
            .collect();
        let modules = run(Command::new("llvm-pdbutil").args(["dump", "--modules"]).arg(&pdb));
        (publics, modules)
    };
    let [bald, lld] = linkers();
    let (ours, our_modules) = dump(&bald, "ours");
    let (theirs, their_modules) = dump(&lld, "theirs");
    let sorted = |mut names: Vec<String>| {
        names.sort();
        names
    };
    let (ours, theirs) = (sorted(ours), sorted(theirs));
    assert_eq!(ours, theirs);
    for name in ["ExitProcess", "GetLastError", "__imp_ExitProcess"] {
        assert!(ours.iter().any(|public| public == name), "{name}: {ours:?}");
    }
    let names = |modules: &str| {
        modules
            .lines()
            .filter(|line| line.contains("Mod 000") || line.contains("Obj: "))
            .take(4)
            .map(|line| line.split('`').nth(1).unwrap_or_default().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&our_modules), names(&their_modules), "{our_modules}");
}

/// lld-link keeps GCC's `.gcc_except_table` and `.data2` in sections of
/// their own; only GNU ld's script moves them into `.text` and `.data`.
#[test]
fn lld_link_keeps_gnu_script_sections_apart() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "gnu_sections.s",
        ".text\n.globl entry\nentry:\n ret\n\
         .section .gcc_except_table,\"dr\"\n.byte 5\n\
         .section .data2,\"dw\"\n.byte 6\n",
    );
    let sections = |image: &Path| {
        let mut names: Vec<String> = readobj(&["--sections"], image)
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Name: "))
            .map(|name| name.split(' ').next().unwrap().to_owned())
            .collect();
        names.sort();
        names
    };
    let image = t.path("gnu_sections.exe");
    run(Command::new(bald_executable())
        .args(["--no-fork", "/entry:entry", "/subsystem:console", "/nodefaultlib"])
        .arg(format!("/out:{}", image.display()))
        .arg(&object));
    let ours = sections(&image);
    assert!(ours.iter().any(|name| name == ".data2"), "{ours:?}");
    assert!(ours.iter().any(|name| name.starts_with(".gcc_exc")), "{ours:?}");
    let theirs = sections(&t.link_lld("gnu_sections_lld.exe", "entry", &[&object]));
    assert_eq!(ours.len(), theirs.len(), "{ours:?} {theirs:?}");
}

/// lld-link on Unix creates its image executable (0777 less the umask),
/// with or without a PDB written beside it.
#[cfg(unix)]
#[test]
fn pe_images_are_created_executable() {
    use std::os::unix::fs::PermissionsExt;
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc("mode.c", "int entry(void) { return 42; }\n");
    for (name, extra) in [("plain.exe", None), ("debug.exe", Some("/debug"))] {
        let image = t.path(name);
        run(Command::new(bald_executable())
            .args(["--no-fork", "/entry:entry", "/subsystem:console", "/nodefaultlib"])
            .args(extra)
            .arg(format!("/out:{}", image.display()))
            .arg(&object));
        let mode = std::fs::metadata(&image).unwrap().permissions().mode();
        assert_ne!(mode & 0o111, 0, "{name}: {mode:o}");
    }
}

/// Response files take Windows quoting, backslashes kept, as lld-link reads
/// them: when bald runs as `lld-link`, or when the command line is all in a
/// response file that names an lld-link output.
#[cfg(unix)]
#[test]
fn lld_link_response_files_keep_backslashes() {
    let t = P::new();
    let driver = bald_test_support_base::bald_as(t.dir.path(), "lld-link");
    let out = t.path("out.exe");
    let named = t.path("named.rsp");
    std::fs::write(&named, r"C:\nonexist\p.obj /entry:main /subsystem:console").unwrap();
    let whole = t.path("whole.rsp");
    std::fs::write(&whole, format!(r"/out:{} C:\nonexist\p.obj /entry:main", out.display())).unwrap();
    for (program, response) in [(driver, named), (bald_executable(), whole)] {
        let error = run_err(Command::new(program).arg("--no-fork").arg(format!("@{}", response.display())));
        assert!(error.contains(r"C:\nonexist\p.obj"), "{error}");
    }
}

#[test]
fn batched_ordinary_merges_preserve_thousands_of_relocated_subsections() {
    if !tools() {
        return;
    }
    let t = P::new();
    let mut source = String::from(
        "#pragma section(\"target\",read)\n__declspec(allocate(\"target\")) const volatile int prefix=7;\n",
    );
    for i in 0..4096 {
        let group = char::from(b'a' + (i / 1024) as u8);
        source.push_str(&format!(
            "#pragma section(\"{group}${i:04}\",read,write)\n__declspec(allocate(\"{group}${i:04}\")) volatile int v{i}={i};\n"
        ));
    }
    source.push_str("volatile int *refs[]={&v0,&v4095};\nint entry(void) { return *refs[0]+*refs[1]==4095 && prefix==7 ? 42 : 1; }\n");
    let object = t.cc("batch-merge.c", &source);
    let mut contents = Vec::new();
    for (index, linker) in linkers().iter().enumerate() {
        let image = t.path(&format!("batch-{index}.exe"));
        run(Command::new(linker)
            .args([
                "/machine:x64",
                "/entry:entry",
                "/subsystem:console",
                "/nodefaultlib",
                "/opt:noref",
                "/merge:a=target",
                "/merge:b=target",
                "/merge:c=target",
                "/merge:d=target",
            ])
            .arg(format!("/out:{}", image.display()))
            .arg(&object));
        let bytes = pe_section_bytes(&image, b"target");
        assert_eq!(Le::get_at::<u32>(&bytes, 0), 7);
        for i in 0..4096 {
            assert_eq!(Le::get_at::<u32>(&bytes, 4 + i * 4), i as u32);
        }
        let data = pe_section_bytes(&image, b".data");
        let first = read_u64(&data, 0);
        let last = read_u64(&data, 8);
        assert_eq!(last - first, 4095 * 4);
        assert_eq!(section_characteristics(&image, b"target\0\0") & 0x80000000, 0);
        assert_runs_42(&image);
        contents.push(bytes);
    }
    assert_eq!(contents[0], contents[1]);
}

/// `/GUARD:CF` must list a valid call target even when the image names it
/// through a weak external or an `/ALTERNATENAME` alias. lld-link resolves
/// both to the defining function; omitting them makes CFG-enforced indirect
/// calls through the export fail fast at run time.
#[test]
fn cfg_table_includes_weak_and_alternatename_export_targets() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let code = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "cfg-weak.c",
        "int __attribute__((weak)) wk(int x) { return x + 9; }\nint impl(int x) { return x + 5; }\n",
        &["-Xclang", "-cfguard"],
    );
    let config = t.cc(
        "cfg-weak-config.s",
        r#"
.data
.p2align 3
.globl __guard_check_icall_fptr
__guard_check_icall_fptr: .quad 0
.globl __guard_dispatch_icall_fptr
__guard_dispatch_icall_fptr: .quad 0
.section .rdata,"dr"
.p2align 3
.globl _load_config_used
_load_config_used:
.long 192
.zero 108
.quad __guard_check_icall_fptr
.quad __guard_dispatch_icall_fptr
.quad __guard_fids_table
.quad __guard_fids_count
.long __guard_flags
.zero 12
.quad __guard_iat_table
.quad __guard_iat_count
.quad __guard_longjmp_table
.quad __guard_longjmp_count
"#,
    );
    let output = t.path("cfg-weak.dll");
    run(Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .args([
            "/DLL",
            "/NOENTRY",
            "/NODEFAULTLIB",
            "/GUARD:CF",
            "/EXPORT:wk",
            "/EXPORT:api",
            "/ALTERNATENAME:api=impl",
        ])
        .arg(format!("/OUT:{}", output.display()))
        .arg(&code)
        .arg(&config));
    let exports = readobj(&["--coff-exports"], &output);
    let export_rva = |name: &str| {
        let block = exports.split(&format!("Name: {name}\n")).nth(1).unwrap_or_else(|| panic!("{exports}"));
        let rva = block.split("RVA: 0x").nth(1).unwrap().split_whitespace().next().unwrap();
        u32::from_str_radix(rva, 16).unwrap()
    };
    let directory = pe_data_directory(&output, 10);
    let config = read_at_rva(&output, u64::from(directory.0), 192);
    let count = read_u64(&config, 136) as usize;
    let fids: Vec<u32> = if count == 0 {
        Vec::new()
    } else {
        let table = read_at_rva(&output, read_u64(&config, 128) - 0x180000000, count * 4);
        (0..count).map(|i| Le::get_at::<u32>(&table, i * 4)).collect()
    };
    for name in ["wk", "api"] {
        let rva = export_rva(name);
        assert!(fids.contains(&rva), "export {name} at RVA {rva:#x} missing from GuardCFFunctionTable {fids:x?}");
    }
}

/// A link of many inputs on Windows returns through a worker process
/// (`bald_subprocess::early_exit`): the caller gets the output, the exit
/// status, the diagnostics and the end of its pipes as from one process.
#[test]
#[cfg(windows)]
fn many_input_links_report_through_the_early_exit_worker() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: tools or llvm-lib unavailable");
        return;
    }
    let t = P::new();
    let ok = t.cc("main.c", "int mainCRTStartup(void) { return 42; }\n");
    let bad = t.cc("bad.c", "int missing(void); int mainCRTStartup(void) { return missing(); }\n");
    let filler = t.cc("filler.c", "int filler(void) { return 1; }\n");
    t.llvm_lib("filler.lib", &[&filler]);
    // Enough direct inputs to start the worker: one archive, named again.
    let link = |object: &Path, out: &str| {
        let output = Command::new(bald_executable())
            .args(["-flavor", "link", "/nologo", "/nodefaultlib", "/subsystem:console"])
            .arg(format!("/out:{}", t.path(out).display()))
            .arg(object)
            .args(std::iter::repeat_n(t.path("filler.lib"), 300))
            .output()
            .unwrap();
        (output.status.code(), String::from_utf8_lossy(&output.stderr).into_owned())
    };
    let (status, stderr) = link(&ok, "ok.exe");
    assert_eq!(status, Some(0), "{stderr}");
    assert_eq!(Command::new(t.path("ok.exe")).status().unwrap().code(), Some(42));
    let (status, stderr) = link(&bad, "bad.exe");
    assert_eq!(status, Some(1), "{stderr}");
    assert!(stderr.contains("undefined symbol") && stderr.contains("missing"), "{stderr}");
    assert!(!t.path("bad.exe").exists());
}
