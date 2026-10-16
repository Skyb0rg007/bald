//! Directory ranges survive /MERGE independently of the physical section header.
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{
    P, assert_runs_42, has, pe_command, pe_has_section, pe_section, read_at_rva, read_u32, readobj,
    run, tools,
};
use std::path::Path;
use std::process::Command;

fn directory(image: &Path, index: usize) -> (u32, u32) {
    let file = std::fs::read(image).unwrap();
    let optional = read_u32(&file, 0x3c) as usize + 24;
    let base = match u16::from_le_bytes(file[optional..optional + 2].try_into().unwrap()) {
        0x10b => 96,
        0x20b => 112,
        magic => panic!("bad PE magic {magic:x}"),
    };
    (
        read_u32(&file, optional + base + index * 8),
        read_u32(&file, optional + base + index * 8 + 4),
    )
}

#[test]
fn merged_unwind_ranges_exclude_neighboring_data_on_all_pe_targets() {
    if !tools() {
        return;
    }
    let t = P::new();
    for (target, machine) in [
        ("x86_64-pc-windows-msvc", "x64"),
        ("aarch64-pc-windows-msvc", "arm64"),
    ] {
        let object = t.cc_target(
            target,
            "unwind.c",
            r#"
const volatile int values[4] = {1,2,3,4};
__declspec(noinline) int entry(void) { volatile int x=38; return x+values[3]; }
"#,
        );
        for rule in [
            ".pdata=.rdata",
            ".rdata=.pdata",
            ".pdata=.text",
            ".pdata=middle",
            ".pdata=.bss",
        ] {
            let mut sizes = Vec::new();
            for linker in [bald_executable(), reference_lld_path(Flavor::LldLink)] {
                let image = t.path("unwind.exe");
                run(Command::new(&linker)
                    .args(["/nodefaultlib", "/entry:entry", "/subsystem:console"])
                    .arg(format!("/machine:{machine}"))
                    .arg("/safeseh:no")
                    .arg(format!("/merge:{rule}"))
                    .arg("/merge:middle=.rdata")
                    .arg(format!("/out:{}", image.display()))
                    .arg(&object));
                let (rva, size) = directory(&image, 3);
                assert!(rva != 0 && size != 0, "{target} {rule}");
                sizes.push(size);
                let record = read_at_rva(&image, rva as u64, size as usize);
                let start = read_u32(&record, 0);
                assert_ne!(start, 0);
                let source = rule.split_once('=').unwrap().0;
                assert!(!pe_has_section(&image, source.as_bytes()), "{rule}");
                if machine == "x64" {
                    assert_runs_42(&image);
                }
            }
            assert_eq!(sizes[0], sizes[1], "{target} {rule}");
        }
    }
}

#[test]
fn import_export_tls_and_zero_storage_survive_directory_merges() {
    if !tools() {
        return;
    }
    let t = P::new();
    let Some(imports) = t.import_lib("kernel32", &["GetCurrentProcessId"]) else {
        return;
    };
    let object = t.cc_flags("x86_64-pc-windows-msvc", "directories.c", r#"
__declspec(dllimport) unsigned GetCurrentProcessId(void);
#pragma section(".tls$A",read,write)
#pragma section(".tls$Z",read,write)
__declspec(allocate(".tls$A")) __declspec(align(64)) char tls_start[4]={1,2,3,4};
__declspec(allocate(".tls$Z")) char tls_end=0;
unsigned _tls_index;
struct dir { void *start,*end,*index,*callbacks; unsigned zero,flags; };
const struct dir _tls_used={tls_start,&tls_end,&_tls_index,0,0,0};
volatile int zeros[64];
int common;
__declspec(dllexport) int exported(void) { return 42; }
int entry(void) { if (!GetCurrentProcessId()) return 1; for (int i=0;i<64;i++) if(zeros[i]) return 2; return common+exported(); }
"#, &["-g", "-gcodeview", "-fcommon"]);
    for rules in [
        vec![
            ".idata=.data",
            ".edata=.data",
            ".pdata=.rdata",
            ".tls=.data",
        ],
        vec![
            ".idata=.text",
            ".edata=.text",
            ".tls=.text",
            ".bss=.text",
            ".pdata=.text",
        ],
        vec![
            ".idata=middle",
            "middle=.data",
            ".edata=.rdata",
            ".data=.tls",
        ],
    ] {
        for (i, linker) in [bald_executable(), reference_lld_path(Flavor::LldLink)]
            .iter()
            .enumerate()
        {
            let image = t.path("directories.exe");
            let pdb = t.path("directories.pdb");
            let mut command = Command::new(linker);
            command
                .args([
                    "/entry:entry",
                    "/subsystem:console",
                    "/nodefaultlib",
                    "/debug",
                    "/section:.text,ERW",
                ])
                .arg(format!("/out:{}", image.display()))
                .arg(format!("/pdb:{}", pdb.display()));
            for rule in &rules {
                command.arg(format!("/merge:{rule}"));
            }
            run(command.arg(&object).arg(&imports));
            for index in [0, 1, 3, 9, 12] {
                let (rva, size) = directory(&image, index);
                assert!(rva != 0 && size != 0, "directory {index} {rules:?}");
            }
            let imports_dump = readobj(
                &["--coff-imports", "--coff-exports", "--coff-tls-directory"],
                &image,
            );
            assert!(
                imports_dump.contains("GetCurrentProcessId")
                    && imports_dump.contains("exported")
                    && imports_dump.contains("IMAGE_SCN_ALIGN_64BYTES"),
                "{imports_dump}"
            );
            // CodeView's raw-file pointer must still point at the RSDS record.
            let (rva, _) = directory(&image, 6);
            let entry = read_at_rva(&image, rva as u64, 28);
            let raw = read_u32(&entry, 24) as usize;
            let bytes = std::fs::read(&image).unwrap();
            assert_eq!(&bytes[raw..raw + 4], b"RSDS");
            if i == 0 {
                for source in [".idata", ".edata"] {
                    assert!(!pe_has_section(&image, source.as_bytes()));
                }
            }
            if let Some(mut command) = pe_command(&image) {
                let output = command.output().unwrap();
                assert_eq!(
                    output.status.code(),
                    Some(42),
                    "linker={linker:?} rules={rules:?} output={output:?}"
                );
            }
            if has("llvm-pdbutil") {
                run(Command::new("llvm-pdbutil")
                    .args(["dump", "-summary", "-publics"])
                    .arg(pdb));
            }
        }
    }
}

#[test]
fn merged_directory_section_relocations_use_physical_numbers_and_offsets() {
    if !tools() {
        return;
    }
    let t = P::new();
    for (target, machine, prefix) in [
        ("x86_64-pc-windows-msvc", "x64", ""),
        ("i686-pc-windows-msvc", "x86", "_"),
        ("aarch64-pc-windows-msvc", "arm64", ""),
    ] {
        let asm = format!(
            r#"
.section .tls,"dw"
.long 17
.section .data,"dw"
.globl {prefix}payload
{prefix}payload: .long 42
.section .rdata,"dr"
.globl {prefix}metadata
{prefix}metadata: .secrel32 {prefix}payload
.secidx {prefix}payload
.text
.globl {prefix}entry
{prefix}entry:
"#
        );
        // Metadata relocation checks do not execute this deliberately empty entry.
        std::fs::write(t.path("section.s"), asm).unwrap();
        run(Command::new("clang")
            .arg(format!("--target={target}"))
            .args(["-c"])
            .arg(t.path("section.s"))
            .arg("-o")
            .arg(t.path("section.obj")));
        for linker in [bald_executable(), reference_lld_path(Flavor::LldLink)] {
            let image = t.path("section.exe");
            run(Command::new(linker)
                .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
                .arg(format!("/machine:{machine}"))
                .arg("/safeseh:no")
                .args(["/merge:.data=.tls", "/merge:.rdata=.tls"])
                .arg(format!("/out:{}", image.display()))
                .arg(t.path("section.obj")));
            let (_, bytes) = pe_section(&image, b".tls");
            assert_eq!(read_u32(&bytes, 0), 17);
            assert_eq!(read_u32(&bytes, 4), 42);
            assert_eq!(read_u32(&bytes, 8), 4);
            assert_ne!(u16::from_le_bytes(bytes[12..14].try_into().unwrap()), 0);
        }
    }
}

#[test]
fn merged_delay_imports_keep_their_tables_and_helper_thunks() {
    if !tools() {
        return;
    }
    let t = P::new();
    for (target, machine) in [
        ("x86_64-pc-windows-msvc", "x64"),
        ("i686-pc-windows-msvc", "x86"),
        ("aarch64-pc-windows-msvc", "arm64"),
    ] {
        let payload = t.cc_target(
            target,
            "payload.c",
            "__declspec(dllexport) int answer(void) { return 1; }",
        );
        run(Command::new(bald_executable())
            .args(["/dll", "/noentry", "/nodefaultlib", "/safeseh:no"])
            .arg(format!("/machine:{machine}"))
            .arg(format!("/out:{}", t.path("payload.dll").display()))
            .arg(format!("/implib:{}", t.path("payload.lib").display()))
            .arg(payload));
        let entry=t.cc_target(target,"delay.c",r#"
int replacement(void) { return 42; }
#ifdef __i386__
#define CALL __stdcall
#else
#define CALL
#endif
void *CALL __delayLoadHelper2(void *descriptor, void **slot) { (void)descriptor; *slot=(void*)&replacement; return *slot; }
__declspec(dllimport) int answer(void);
int entry(void) { return answer(); }
"#);
        for linker in [bald_executable(), reference_lld_path(Flavor::LldLink)] {
            let image = t.path("delay.exe");
            run(Command::new(&linker)
                .args([
                    "/entry:entry",
                    "/subsystem:console",
                    "/nodefaultlib",
                    "/safeseh:no",
                    "/delayload:payload.dll",
                    "/merge:.didat=.data",
                    "/merge:.pdata=.rdata",
                ])
                .arg(format!("/machine:{machine}"))
                .arg(format!("/out:{}", image.display()))
                .arg(&entry)
                .arg(t.path("payload.lib")));
            let (rva, size) = directory(&image, 13);
            assert_ne!(rva, 0);
            assert_eq!(size, 64);
            let dump = readobj(&["--coff-imports"], &image);
            assert!(
                dump.contains("DelayImport {") && dump.contains("payload.dll"),
                "{dump}"
            );
            if machine == "x64" {
                assert_runs_42(&image);
            }
            if linker == bald_executable() {
                assert!(!pe_has_section(&image, b".didat"));
            }
        }
    }
}

#[test]
fn merged_constructor_lists_preserve_sentinels_and_terminators() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.cc(
        "lists.c",
        r#"
extern void *__CTOR_LIST__[], *__DTOR_LIST__[];
#pragma section(".ctors",read)
#pragma section(".dtors",read)
int value;
void one(void) { value+=20; }
void two(void) { value+=22; }
__declspec(allocate(".ctors")) void (*ctor)(void)=one;
__declspec(allocate(".dtors")) void (*dtor)(void)=two;
const volatile int neighbor=17;
int entry(void) {
 if (__CTOR_LIST__[0]!=(void*)-1 || __CTOR_LIST__[2]!=0) return 1;
 if (__DTOR_LIST__[0]!=(void*)-1 || __DTOR_LIST__[2]!=0) return 2;
 ((void(*)(void))__CTOR_LIST__[1])(); ((void(*)(void))__DTOR_LIST__[1])();
 return value+neighbor-17;
}
"#,
    );
    for merge in [false, true] {
        let image = t.path("lists.exe");
        let mut command = Command::new(bald_executable());
        command
            .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", image.display()))
            .arg(&object);
        if merge {
            command.args(["/merge:.ctors=.rdata", "/merge:.dtors=.rdata"]);
        }
        run(&mut command);
        assert_runs_42(&image);
        if merge {
            assert!(!pe_has_section(&image, b".ctors") && !pe_has_section(&image, b".dtors"));
        }
    }
}
