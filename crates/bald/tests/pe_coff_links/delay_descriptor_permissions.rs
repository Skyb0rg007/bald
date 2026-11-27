//! Delay descriptors are read-only; the handle and IAT are writable on every PE target.
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, read_at_rva, read_u32, run, tools};
use std::path::Path;

fn directory(image: &Path, index: usize) -> (u32, u32) {
    let bytes = std::fs::read(image).unwrap();
    let optional = read_u32(&bytes, 0x3c) as usize + 24;
    let base = match u16::from_le_bytes(bytes[optional..optional + 2].try_into().unwrap()) {
        0x10b => 96,
        0x20b => 112,
        magic => panic!("invalid PE optional header: {magic:#x}"),
    };
    let at = optional + base + index * 8;
    (read_u32(&bytes, at), read_u32(&bytes, at + 4))
}

fn characteristics(image: &Path, rva: u32) -> u32 {
    let bytes = std::fs::read(image).unwrap();
    let pe = read_u32(&bytes, 0x3c) as usize;
    let sections = u16::from_le_bytes(bytes[pe + 6..pe + 8].try_into().unwrap());
    let optional = u16::from_le_bytes(bytes[pe + 20..pe + 22].try_into().unwrap()) as usize;
    for index in 0..sections as usize {
        let at = pe + 24 + optional + index * 40;
        let base = read_u32(&bytes, at + 12);
        let size = read_u32(&bytes, at + 8);
        if base <= rva && rva - base < size {
            return read_u32(&bytes, at + 36);
        }
    }
    panic!("RVA {rva:#x} is not in an output section");
}

#[test]
fn read_only_didat_keeps_delay_handles_and_iat_in_writable_data() {
    if !tools() {
        return;
    }
    let t = P::new();
    for (target, machine, width) in
        [("x86_64-windows-msvc", "x64", 8), ("i686-windows-msvc", "x86", 4), ("aarch64-windows-msvc", "arm64", 8)]
    {
        let payload = t.cc_target(target, "payload.c", "__declspec(dllexport) int answer(void) { return 1; }");
        let library = t.path("payload.lib");
        run(reference_lld(Flavor::LldLink)
            .args(["/dll", "/noentry", "/nodefaultlib", "/safeseh:no"])
            .arg(format!("/machine:{machine}"))
            .arg(format!("/out:{}", t.path("payload.dll").display()))
            .arg(format!("/implib:{}", library.display()))
            .arg(payload));
        let entry = t.cc_target(
            target,
            "entry.c",
            r#"
#ifdef __i386__
#define CALL __stdcall
#else
#define CALL
#endif
volatile int marker = 17;
int replacement(void) { return marker + 25; }
void *CALL __delayLoadHelper2(void *descriptor, void **slot) {
    unsigned *fields = descriptor;
    // The test checks protections and all addresses structurally below.
    (void)fields; *slot = (void *)&replacement; return *slot;
}
__declspec(dllimport) int answer(void);
int entry(void) { return answer(); }
"#,
        );
        for option in ["/merge:.didat=.rdata", "/section:.didat,R"] {
            for reference in [true, false] {
                let image = t.path("delay.exe");
                let mut command =
                    if reference { reference_lld(Flavor::LldLink) } else { bald_as_lld_link(t.dir.path()) };
                run(command
                    .args([
                        "/entry:entry",
                        "/subsystem:console",
                        "/nodefaultlib",
                        "/safeseh:no",
                        "/delayload:payload.dll",
                        option,
                    ])
                    .arg(format!("/machine:{machine}"))
                    .arg(format!("/out:{}", image.display()))
                    .arg(&entry)
                    .arg(&library));
                let (rva, size) = directory(&image, 13);
                assert_eq!(size, 64);
                assert_eq!(characteristics(&image, rva) & 0x8000_0000, 0);
                let descriptor = read_at_rva(&image, u64::from(rva), 32);
                for field in [8, 12] {
                    let pointer = read_u32(&descriptor, field);
                    assert_ne!(
                        characteristics(&image, pointer) & 0x8000_0000,
                        0,
                        "{target} {option} reference={reference} field={field}"
                    );
                    let value = read_at_rva(&image, u64::from(pointer), width);
                    assert_eq!(value.iter().all(|&byte| byte == 0), field == 8);
                }
                // The name table remains valid after separation from the IAT.
                let name_table = read_u32(&descriptor, 16);
                let bytes = read_at_rva(&image, u64::from(name_table), width);
                let hint_name = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                assert_eq!(read_at_rva(&image, u64::from(hint_name) + 2, 7), b"answer\0");
            }
        }
    }
}

#[test]
fn delay_handle_and_iat_permissions_follow_the_last_writable_contributor() {
    if !tools() {
        return;
    }
    let t = P::new();
    let cache = t.path("cache");
    for target in ["x86_64-windows-msvc", "i686-windows-msvc", "aarch64-windows-msvc"] {
        let payload = t.cc_target(target, "payload.c", "__declspec(dllexport) int answer(void){return 1;}");
        run(reference_lld(Flavor::LldLink)
            .args(["/dll", "/noentry", "/nodefaultlib", "/safeseh:no"])
            .arg(&payload)
            .arg(format!("/out:{}", t.path("payload.dll").display()))
            .arg(format!("/implib:{}", t.path("payload.lib").display())));
        let entry = t.cc_target(
            target,
            "entry.c",
            "int replacement(void){return 42;}\n#ifdef __i386__\n#define CALL __stdcall\n#else\n#define CALL\n#endif\n\
             void *CALL __delayLoadHelper2(void *d, void **slot){*slot=(void*)&replacement;return *slot;}\n\
             __declspec(dllimport) int answer(void);\nint entry(void){return answer();}\n",
        );
        let readonly = t.cc_target(target, "readonly.c", "const int ordinary_readonly=7;");
        let writable = t.cc_target(target, "writable.c", "int ordinary_writable=8;");
        for extra in [Some(&writable), None, Some(&writable), None] {
            for section in [None, Some("/section:.rdata,R")] {
                let observed: Vec<[bool; 2]> = [("reference", None), ("out", Some(&cache)), ("fresh", None)]
                    .into_iter()
                    .map(|(name, cache)| {
                        let image = t.path(&format!("{name}.exe"));
                        let mut command = if name == "reference" {
                            reference_lld(Flavor::LldLink)
                        } else {
                            let mut command = bald_as_lld_link(t.dir.path());
                            command
                                .args(["--threads=1", "--stats"])
                                .env("BALD_CACHE", cache.map_or("0".as_ref(), |c| c.as_os_str()));
                            command
                        };
                        command
                            .args(["/nodefaultlib", "/safeseh:no", "/entry:entry", "/subsystem:console"])
                            .args(["/opt:noref", "/merge:.data=.rdata"])
                            .args(section)
                            .arg("/delayload:payload.dll")
                            .arg(&entry)
                            .arg(&readonly)
                            .arg(t.path("payload.lib"))
                            .args(extra)
                            .arg(format!("/out:{}", image.display()));
                        run(&mut command);
                        let (rva, _) = directory(&image, 13);
                        assert_ne!(rva, 0);
                        let descriptor = read_at_rva(&image, u64::from(rva), 16);
                        [8, 12].map(|field| characteristics(&image, read_u32(&descriptor, field)) & 0x8000_0000 != 0)
                    })
                    .collect();
                assert!(
                    observed.windows(2).all(|pair| pair[0] == pair[1]),
                    "{target} {extra:?} {section:?}: {observed:?}"
                );
            }
        }
    }
}
