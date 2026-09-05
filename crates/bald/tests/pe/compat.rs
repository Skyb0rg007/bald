//! Replays Windows command-line and PDB options through the public driver.
use bald_test_support::{bald_executable, pe::*};
use std::process::Command;
fn run(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}
#[test]
fn windows_response_directives_and_natvis_reach_the_image_and_pdb() {
    if !tools()
        || Command::new("llvm-pdbutil")
            .arg("--version")
            .output()
            .is_err()
    {
        eprintln!("skipping: LLVM PE/PDB tools unavailable");
        return;
    }
    let t = P::new();
    let entry = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "main.c",
        // Windows 6.3+ requires the CRT load configuration/security cookie.
        // Supply that runtime metadata explicitly in this freestanding fixture.
        r#"int alias(void); int mainCRTStartup(void) { return alias(); }
unsigned long long cookie = 0x2b992ddfa232;
const struct { unsigned int size; char reserved[84]; unsigned long long *cookie; char rest[224]; }
_load_config_used = {320, {0}, &cookie, {0}};"#,
        &[
            "-g",
            "-gcodeview",
            &format!("-fdebug-prefix-map={}=/source", t.dir.path().display()),
        ],
    );
    let helper = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "helper.c",
        "int real(void) { return 42; } int forced(void) { return 13; }",
        &["-ffunction-sections"],
    );
    run(Command::new("llvm-ar")
        .arg("rcs")
        .arg(t.path("helper.lib"))
        .arg(helper));
    // MSVC CRT archives contain machine-neutral weak-alias objects.
    let neutral = t.cc(
        "neutral.s",
        ".weak neutral_alias\n.set neutral_alias, real\n",
    );
    let mut bytes = std::fs::read(&neutral).unwrap();
    bytes[..2].copy_from_slice(&0u16.to_le_bytes());
    std::fs::write(&neutral, bytes).unwrap();
    run(Command::new("llvm-ar")
        .arg("rcs")
        .arg(t.path("neutral.lib"))
        .arg(&neutral));
    run(Command::new(bald_executable())
        .args([
            "--no-fork",
            "/MACHINE:X64",
            "/ENTRY:mainCRTStartup",
            "/INCLUDE:neutral_alias",
            "/ALTERNATENAME:alias=real",
        ])
        .arg(format!("/OUT:{}", t.path("neutral.exe").display()))
        .arg(&entry)
        .arg(t.path("helper.lib"))
        .arg(t.path("neutral.lib")));
    if cfg!(windows) {
        assert_eq!(
            Command::new(t.path("neutral.exe")).status().unwrap().code(),
            Some(42)
        );
    }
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
            "/ALTERNATENAME:alias=real",
        ])
        .arg(format!("/LIBPATH:{}", t.dir.path().display()))
        .arg(format!("/OUT:{}", bare.display()))
        .arg(&entry));
    if cfg!(windows) {
        assert_eq!(Command::new(&bare).status().unwrap().code(), Some(42));
    }
    let unused = t.cc("unused.c", "int unneeded(void) { return 0; }");
    std::fs::create_dir(t.path("thin libraries")).unwrap();
    let thin = t.path("thin libraries/helpers.lib");
    run(Command::new("llvm-ar")
        .args(["rcsT", "--format=gnu"])
        .arg(&thin)
        .arg(t.path("helper.obj"))
        .arg(&unused));
    // Thin members must be resolved relative to the archive and read lazily.
    std::fs::remove_file(&unused).unwrap();
    let thin_output = t.path("thin.exe");
    run(Command::new(bald_executable())
        .args([
            "--no-fork",
            "/MACHINE:X64",
            "/ENTRY:mainCRTStartup",
            "/ALTERNATENAME:alias=real",
        ])
        .arg(format!("/OUT:{}", thin_output.display()))
        .arg(&entry)
        .arg(&thin));
    if cfg!(windows) {
        assert_eq!(
            Command::new(&thin_output).status().unwrap().code(),
            Some(42)
        );
    }
    let file = std::fs::read(&output).unwrap();
    let pe = u32::from_le_bytes(file[60..64].try_into().unwrap()) as usize;
    assert_eq!(
        u32::from_le_bytes(file[pe + 8..pe + 12].try_into().unwrap()),
        1785646800
    );
    assert_eq!(header_field(&output, "MajorSubsystemVersion"), "10");
    let p = std::fs::read(&pdb).unwrap();
    assert_eq!(u32::from_le_bytes(p[32..36].try_into().unwrap()), 8192);
    let debug = run(Command::new("llvm-readobj")
        .arg("--coff-debug-directory")
        .arg(&output));
    assert!(debug.contains("PDBFileName: windows.pdb"), "{debug}");
    let export = run(Command::new("llvm-readobj")
        .arg("--coff-exports")
        .arg(&output));
    assert!(export.contains("Name: forced"), "{export}");
    let names = run(Command::new("llvm-pdbutil")
        .args(["dump", "-named-streams"])
        .arg(&pdb));
    assert!(names.contains("/src/headerblock"), "{names}");
    let sources = run(Command::new("llvm-pdbutil")
        .args([
            "pretty",
            "--native",
            "--injected-sources",
            "--injected-source-content",
        ])
        .arg(&pdb));
    assert!(sources.contains("embedded visualization"), "{sources}");
    if cfg!(windows) {
        // Exercise DIA as well as LLVM's independent PDB implementation.
        let sources = run(Command::new("llvm-pdbutil")
            .args(["pretty", "--injected-sources", "--injected-source-content"])
            .arg(&pdb));
        assert!(sources.contains("embedded visualization"), "{sources}");
        assert_eq!(Command::new(&output).status().unwrap().code(), Some(42));
    }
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
        .arg("/DLL")
        .arg(format!("/OUT:{}", t.path("payload.dll").display()))
        .arg(format!("/IMPLIB:{}", t.path("payload.lib").display()))
        .args(["/EXPORT:sum", "/EXPORT:mixed,@7,NONAME"])
        .arg(dll_obj));
    let Some(kernel) = t.import_lib(
        "kernel32",
        &["LoadLibraryA", "GetProcAddress", "GetModuleHandleA"],
    ) else {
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
        .args([
            "--no-fork",
            "/ENTRY:mainCRTStartup",
            "/DELAYLOAD:PAYLOAD.DLL",
            "/OPT:REF,ICF",
        ])
        .arg(format!("/OUT:{}", output.display()))
        .arg(format!("/PDB:{}", t.path("delay.pdb").display()))
        .arg(entry)
        .arg(t.path("payload.lib"))
        .arg(kernel));
    let dump = run(Command::new("llvm-readobj")
        .args(["--coff-imports", "--unwind", "--coff-basereloc"])
        .arg(&output));
    assert!(dump.contains("DelayImport {"), "{dump}");
    let (eager, delayed) = dump.split_once("DelayImport {").unwrap();
    assert!(
        !eager.to_ascii_lowercase().contains("payload.dll"),
        "{dump}"
    );
    assert!(delayed.contains("payload.dll"), "{dump}");
    assert!(dump.contains("ALLOC_LARGE size=136"), "{dump}");
    let dir = pe_data_directory(&output, 13);
    assert_ne!(dir.0, 0);
    assert_eq!(dir.1, 64);
    if cfg!(windows) {
        assert_eq!(
            Command::new(&output)
                .current_dir(t.dir.path())
                .status()
                .unwrap()
                .code(),
            Some(42)
        );
        let cdb = std::env::var_os("ProgramFiles(x86)")
            .map(std::path::PathBuf::from)
            .unwrap()
            .join("Windows Kits/10/Debuggers/x64/cdb.exe");
        if cdb.exists() {
            let stack = run(Command::new(cdb)
                .arg("-y")
                .arg(t.dir.path())
                .arg("-c")
                .arg("bp delay!__delayLoadHelper2;g;k;q")
                .arg(&output)
                .current_dir(t.dir.path()));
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
        r#"
__declspec(noinline) int live(void) { return 42; }
__declspec(noinline) int dead(void) { return 13; }
int (*volatile callback)(void)=live;
int (*unused_callback)(void)=dead;
int mainCRTStartup(void) { return callback(); }
"#,
        &[
            "-Xclang",
            "-cfguard",
            "-ffunction-sections",
            "-fdata-sections",
        ],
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
            "/OPT:REF,ICF",
            "/GUARD:CF",
            "/CETCOMPAT",
            "/EXPORT:live",
        ])
        .arg(format!("/OUT:{}", output.display()))
        .arg(&code)
        .arg(&config);
        if pdb {
            cmd.arg(format!("/PDB:{}", t.path("cfg.pdb").display()));
        }
        run(&mut cmd);
        let directory = pe_data_directory(&output, 10);
        assert_eq!(directory.1, 192);
        let config = read_at_rva(&output, u64::from(directory.0), 192);
        let count = u64::from_le_bytes(config[136..144].try_into().unwrap());
        assert_eq!(count, 3);
        assert_eq!(
            u32::from_le_bytes(config[144..148].try_into().unwrap()),
            0x10500
        );
        assert_eq!(u64::from_le_bytes(config[168..176].try_into().unwrap()), 0);
        let table = u64::from_le_bytes(config[128..136].try_into().unwrap()) - 0x140000000;
        let fids = read_at_rva(&output, table, count as usize * 4);
        let values: Vec<_> = fids
            .chunks_exact(4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .collect();
        assert!(values.windows(2).all(|v| v[0] < v[1]));
        assert!(values.iter().all(|rva| rva % 16 == 0));
        let dump = run(Command::new("llvm-readobj")
            .args([
                "--coff-load-config",
                "--coff-debug-directory",
                "--file-headers",
                "--sections",
            ])
            .arg(&output));
        assert!(dump.contains("CF_INSTRUMENTED"), "{dump}");
        assert!(dump.contains("CET_COMPAT"), "{dump}");
        assert!(!dump.contains("Name: .gfids"), "{dump}");
        assert_eq!(pe_data_directory(&output, 6).1, if pdb { 56 } else { 28 });
        if cfg!(windows) {
            assert_eq!(Command::new(&output).status().unwrap().code(), Some(42));
        }
    }
}

#[test]
fn resource_inputs_merge_and_manifests_are_embedded() {
    if !tools()
        || Command::new("llvm-rc").arg("/help").output().is_err()
        || Command::new(if cfg!(windows) {
            "cvtres.exe"
        } else {
            "llvm-cvtres"
        })
        .arg("/help")
        .output()
        .is_err()
    {
        eprintln!("skipping: LLVM resource tools unavailable");
        return;
    }
    let t = P::new();
    let obj = t.cc(
        "resource-entry.c",
        "int mainCRTStartup(void) { return 42; }",
    );
    for (name, id, value) in [("first", 101, 171), ("second", 102, 187)] {
        let rc = t.path(&format!("{name}.rc"));
        std::fs::write(
            &rc,
            format!("LANGUAGE 9,1\n{id} RCDATA {{ {value}, 2, 3 }}\n"),
        )
        .unwrap();
        run(Command::new("llvm-rc")
            .arg("/fo")
            .arg(t.path(&format!("{name}.res")))
            .arg(rc));
    }
    std::fs::write(t.path("ui.manifest"),r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>"#).unwrap();
    std::fs::write(t.path("controls.manifest"),r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency></assembly>"#).unwrap();
    let output = t.path("resources.exe");
    run(Command::new(bald_executable())
        .args([
            "--no-fork",
            "/ENTRY:mainCRTStartup",
            "/MANIFEST:EMBED",
            "/MANIFESTUAC:NO",
        ])
        .arg(format!("/OUT:{}", output.display()))
        .arg(format!(
            "/MANIFESTINPUT:{}",
            t.path("ui.manifest").display()
        ))
        .arg(format!(
            "/MANIFESTINPUT:{}",
            t.path("controls.manifest").display()
        ))
        .arg(obj)
        .arg(t.path("first.res"))
        .arg(t.path("second.res")));
    let dump = run(Command::new("llvm-readobj")
        .arg("--coff-resources")
        .arg(&output));
    for text in ["(ID 101)", "(ID 102)", "MANIFEST"] {
        assert!(dump.contains(text), "{dump}");
    }
    let (_, resource) = pe_section(&output, b".rsrc");
    let xml = String::from_utf8_lossy(&resource);
    assert!(xml.contains("Microsoft.Windows.Common-Controls"), "{xml}");
    assert!(xml.contains("asInvoker"), "{xml}");
    assert_ne!(pe_data_directory(&output, 2).0, 0);
    if cfg!(windows) {
        assert_eq!(Command::new(&output).status().unwrap().code(), Some(42));
        let manifest = t.path("extracted.manifest");
        run(Command::new("mt.exe")
            .arg("/nologo")
            .arg(format!("/inputresource:{};#1", output.display()))
            .arg(format!("/out:{}", manifest.display())));
        assert!(
            std::fs::read_to_string(manifest)
                .unwrap()
                .contains("Microsoft.Windows.Common-Controls")
        );
    }
}
