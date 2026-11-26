#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gcc_links::GccLinks;
use bald_test_support_host_tools::{gnu_ld, have};

/// GNU INSERT patterns place and bracket linker-generated sections: the
/// output section holding `*(<section>)`, renamed or not and inserted before
/// `.data` or after `.text`, spans exactly `begin`..`end`. GNU ld keeps a
/// second, default-placed `.got` beside the inserted one.
#[test]
fn insert_brackets_linker_generated_sections() {
    if !elf_x86_64_host() || !have(&["gcc"]) {
        return;
    }
    let t = GccLinks::new();
    t.write("main.c", "extern char begin[],end[]; int exported=5; int main(void){return end>begin?0:1;}");
    let linkers = [t.linker_dir("gnu", "ld.bfd", Some(&gnu_ld())), t.linker_dir("bald", "ld.bfd", None)];
    for section in [".dynsym", ".dynstr", ".gnu.hash", ".got"] {
        for host in [section, ".mydyn"] {
            for position in ["BEFORE .data", "AFTER .text"] {
                let script =
                    format!("SECTIONS {{ {host} : {{ begin = .; *({section}) end = .; }} }} INSERT {position};");
                t.write("insert.lds", &script);
                for folder in &linkers {
                    let why = format!("{section} {host} {position} {}", folder.display());
                    let args = ["-O1", "main.c", "-rdynamic", "-Wl,-T,insert.lds,--hash-style=gnu"];
                    t.link(folder, "bfd", &args, "out");
                    t.run(t.path("out"), &[]);
                    let image = Image::read(&t.path("out"));
                    let (begin, end) = (image.symbol("begin"), image.symbol("end"));
                    let spans: Vec<_> =
                        image.sections.iter().filter(|s| s.name == host).map(|s| (s.addr, s.size)).collect();
                    assert!(spans.contains(&(begin, end - begin)), "{why}: {spans:x?} vs {begin:#x}..{end:#x}");
                }
            }
        }
    }
}
