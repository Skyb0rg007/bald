//! A real system loader allocates a TLS block in each pthread. Repeated
//! compilation changes all template extents, including an empty template.

use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_base::fs::make_file_link;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::{Image, PT_TLS, SHF_TLS};
use bald_test_support_host_tools::{gnu_ld, have};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::process::Command;

#[test]
fn pthread_tls_blocks_hold_each_templates_extent_and_alignment() {
    if !elf_x86_64_host() || !have(&["gcc"]) {
        eprintln!("skipping: needs gcc on an x86-64 Linux ELF host");
        return;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    }
    let t = AsmLinks::new();
    // GCC's CRT/libc driver invokes the selected linker through -B.
    let drivers = ["gnu", "lld", "bald-gnu", "bald-lld"].map(|driver| {
        let folder = t.path(driver);
        std::fs::create_dir(&folder).unwrap();
        match driver {
            "gnu" => make_file_link(gnu_ld(), folder.join("ld")).unwrap(),
            "lld" => make_file_link(reference_lld_path(Flavor::LdLld), folder.join("ld")).unwrap(),
            "bald-gnu" => {
                bald_as(&folder, "ld");
            }
            _ => {
                bald_as(&folder, "ld.lld");
            }
        }
        (driver, folder)
    });
    for (initialized, count, alignment) in [(7, 8, 16), (19, 33, 64), (0, 1, 32u64)] {
        let last = count - 1;
        t.write(
            "tls.c",
            &format!(
                "#include <pthread.h>
__thread int initialized = {initialized};
__thread char zeros[{count}] __attribute__((aligned({alignment})));
static void *worker(void *unused) {{
 if (initialized != {initialized} || zeros[{last}] ||
     ((unsigned long)zeros % {alignment})) return (void*)1;
 initialized=99; zeros[{last}]=1; return 0;
}}
int main(void) {{ pthread_t t; void *result;
 if(pthread_create(&t,0,worker,0)||pthread_join(t,&result))return 1;
 return result || initialized!={initialized} || zeros[{last}] ? 2:42;
}}
"
            ),
        );
        for (driver, folder) in &drivers {
            let exe = format!("tls-{driver}");
            let build = |cache: std::ffi::OsString| {
                let mut gcc = Command::new("gcc");
                gcc.current_dir(t.path("")).arg(format!("-B{}/", folder.display())).args(["tls.c", "-pthread"]);
                // Explicit flavor for the second Bald personality.
                if *driver == "bald-lld" {
                    gcc.arg("-fuse-ld=lld");
                }
                let output = gcc.args(["-o", &exe]).env("BALD_CACHE", cache).output().unwrap();
                assert!(output.status.success(), "{driver}: {}", String::from_utf8_lossy(&output.stderr));
                std::fs::read(t.path(&exe)).unwrap()
            };
            let warm = build(if driver.starts_with("bald") { t.path("cache").into() } else { "0".into() });
            assert!(warm == build("0".into()), "{driver}: retained output differs from fresh");
            let image = Image::read(&t.path(&exe));
            let tls: Vec<_> = image.segments.iter().filter(|segment| segment.kind == PT_TLS).collect();
            assert_eq!(tls.len(), 1, "{driver}");
            let tls = tls[0];
            assert!(tls.align >= alignment, "{driver}");
            assert!(tls.filesz <= tls.memsz, "{driver}");
            assert!(tls.memsz >= count + 4, "{driver}");
            for section in image.sections.iter().filter(|section| section.flags & SHF_TLS != 0 && section.size != 0) {
                assert!(section.addr >= tls.vaddr, "{driver} {}", section.name);
                assert!(section.addr + section.size <= tls.vaddr + tls.memsz, "{driver} {}", section.name);
            }
            assert_eq!(t.exit_code(&exe), Some(42), "{driver} {initialized} {count} {alignment}");
        }
    }
}
