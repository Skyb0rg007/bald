#![cfg(target_os = "linux")]
use bald_elf_abi::{Ehdr, Rela, Shdr};
use bald_input_elf32::transcode;
use bald_input_storage::LinkStorage;
use std::process::Command;

fn rel_addends(name: &str, source: &str, compressions: &[&str]) {
    let unique = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let root = std::env::temp_dir().join(format!("bald-rel-addends-{name}-{}-{unique}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("input.s"), source).unwrap();
    for compression in compressions {
        let result = Command::new("as")
            .args(["--32", &format!("--compress-debug-sections={compression}"), "input.s", "-o", "input.o"])
            .current_dir(&root)
            .output()
            .expect("GNU as is required for this ELF32 regression");
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        let input = std::fs::read(root.join("input.o")).unwrap();
        let storage = LinkStorage::new();
        let output = transcode(&storage, "input.o", &input).unwrap();
        let header: Ehdr = bytemuck::pod_read_unaligned(&output[..64]);
        let mut addends = Vec::new();
        for i in 0..header.e_shnum as usize {
            let at = header.e_shoff as usize + 64 * i;
            let section: Shdr = bytemuck::pod_read_unaligned(&output[at..at + 64]);
            if section.sh_type == 4 {
                let data = &output[section.sh_offset as usize..(section.sh_offset + section.sh_size) as usize];
                for raw in data.as_chunks::<24>().0 {
                    let relocation: Rela = bytemuck::pod_read_unaligned(raw);
                    addends.push(relocation.r_addend);
                }
            }
        }
        assert_eq!(addends, [123], "compression {compression}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn rel_addends_are_read_from_inflated_debug_contents() {
    rel_addends(
        "debug",
        ".section .debug_info,\"\",@progbits\n.long .Lstr+123\n.zero 1024\n.section .debug_str,\"MS\",@progbits,1\n.Lstr:\n.asciz \"hello\"\n.zero 1024\n",
        &["none", "zlib-gabi", "zlib-gnu"],
    );
}

/// A `.zdebug_` section without its "ZLIB" header is raw, as bfd reads it,
/// so its in-place addends are kept.
#[test]
fn rel_addends_are_read_from_a_raw_zdebug_section() {
    rel_addends(
        "zdebug",
        ".section .zdebug_info,\"\",@progbits\n.long .Lstr+123\n.section .zdebug_str,\"\",@progbits\n.Lstr:\n.asciz \"hello\"\n",
        &["none"],
    );
}
