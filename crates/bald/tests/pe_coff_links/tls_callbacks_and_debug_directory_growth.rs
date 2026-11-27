//! File, RVA, debug-directory and TLS coordinates of warm incremental
//! lld-link images whose CRT callback storage begins as NOBITS and then
//! grows relocatable callback pointers, merged into `.rdata` or not, in each
//! alignment domain; scripts/test-correctness-pe-coordinates-completion.py
//! also runs these images under an emulator.

use crate::lld_link_fixture::{Image, Section};
use crate::warm_fresh_links::Twins;

/// Check `image`'s section extents, debug directory and TLS directory;
/// its TLS template, every byte of which is `fill`.
fn coordinates(twins: &Twins, image: &str, fill: u8, callback: bool) -> Vec<u8> {
    let pe = Image::load(&twins.path(image));
    let mut extents = Vec::new();
    for &Section { rva, raw: size, offset: raw, .. } in &pe.sections {
        if size > 0 {
            assert_eq!(pe.backing(rva, size), raw, "{image}");
            if pe.alignment() < 4096 {
                assert_eq!(raw, rva, "{image}");
            }
            extents.push((raw, raw + size));
        }
    }
    extents.sort_unstable();
    assert!(extents.windows(2).all(|pair| pair[0].1 <= pair[1].0), "{image}: {extents:x?}");
    let (debug, size) = pe.directory(6);
    assert!(size > 0 && size % 28 == 0, "{image}");
    let mut codeview = 0;
    for at in (debug..debug + size).step_by(28) {
        let [kind, length, rva, pointer] = [12, 16, 20, 24].map(|field| pe.integer(at + field, 4) as u32);
        assert_eq!(pointer, pe.backing(rva, length), "{image}");
        let (pointer, rva, length) = (pointer as usize, rva as usize, length as usize);
        assert_eq!(pe.data[pointer..pointer + length], pe.memory[rva..rva + length], "{image}");
        if kind == 2 {
            assert_eq!(&pe.memory[rva..rva + 4], b"RSDS", "{image}");
            codeview += 1;
        }
    }
    assert_eq!(codeview, 1, "{image}");
    let (tls, length) = pe.directory(9);
    assert_eq!(length, if pe.pe32 { 24 } else { 40 }, "{image}");
    let width = if pe.pe32 { 4 } else { 8 };
    let [start, end, _, callbacks] = [0, 1, 2, 3].map(|index| pe.pointer_at(tls + index * width) - pe.base);
    let template = pe.memory[start as usize..end as usize].to_vec();
    assert!(template.iter().all(|&byte| byte == fill), "{image}: {template:?}");
    if callback {
        assert_ne!(pe.pointer_at(callbacks as u32), 0, "{image}");
    }
    template
}

#[test]
fn tls_callback_backing_and_debug_pointers_stay_consistent_across_growth() {
    let Some(twins) = Twins::new(&[]) else { return };
    let bald = twins.bald("lld-link");
    for arch in ["x86_64", "i686", "aarch64"] {
        let (prefix, word, slot) = if arch == "i686" { ("_", ".long", 4) } else { ("", ".quad", 8) };
        let code = if arch == "aarch64" { "mov w0,#42" } else { "mov $42,%eax" };
        let callback_return = if arch == "i686" { "retl $12" } else { "ret" };
        let fixed = twins.obj(
            "fixed",
            &format!(
                ".text\n.globl {prefix}entry\n{prefix}entry:{code}\nret\n.data\nindex:.long 0\n{word} {prefix}entry\n\
                 .section .tls$AAA,\"dw\"\nstart:\n.section .tls$ZZZ,\"dw\"\nend:\n\
                 .section .CRT$XLA,\"bw\"\ncallbacks:.zero {slot}\n.section .CRT$XLZ,\"bw\"\n.zero {slot}\n\
                 .section .rdata$tls,\"dr\"\n.p2align 3\n.globl {prefix}_tls_used\n\
                 {prefix}_tls_used:{word} start,end,index,callbacks+{slot}\n.long 0,0\n"
            ),
            arch,
        );
        for align in [16, 512, 4096, 8192] {
            for merge in [false, true] {
                let pdb = format!("/pdb:{}", twins.path("image.pdb").display());
                let alignment = [format!("/align:{align}"), format!("/filealign:{}", align.min(512))];
                let mut flags = vec![
                    "/entry:entry",
                    "/subsystem:console",
                    "/safeseh:no",
                    "/nodefaultlib",
                    "/opt:noref,noicf",
                    "/timestamp:0",
                    "/debug:full",
                    &pdb,
                    "/pdbaltpath:image.pdb",
                    &alignment[0],
                    &alignment[1],
                ];
                if merge {
                    flags.push("/merge:.CRT=.rdata");
                }
                let fresh_pdb = format!("/pdb:{}", twins.path("fresh/image.pdb").display());
                for (step, count) in [0, 8, 80, 600, 0].into_iter().enumerate() {
                    let fill = step as u8 + 1;
                    let mut source = format!(".section .tls$M,\"dw\"\n.fill {},1,{fill}\n", count.max(1));
                    if count > 0 {
                        source += &format!(
                            ".text\ncb:{callback_return}\n.section .CRT$XLC,\"dr\"\n.rept {count}\n{word} cb\n.endr\n.data\n{}",
                            format!("{word} cb\n").repeat(count)
                        );
                    } else {
                        source += &format!(".section .CRT$XLC,\"bw\"\n.zero {slot}\n");
                    }
                    let edit = twins.obj("edit", &source, arch);
                    let args = [&flags[..], &[fixed.as_str(), &edit]].concat();
                    let warm = twins.link(&bald, &args, "out", true);
                    let log = String::from_utf8_lossy(&warm.stderr);
                    assert!(warm.status.success(), "{arch} {align} {merge} {count}: {log}");
                    std::fs::create_dir_all(twins.path("fresh")).unwrap();
                    let fresh_args: Vec<&str> = args
                        .iter()
                        .map(|&arg| if arg == pdb { fresh_pdb.as_str() } else { arg })
                        .chain(["/incremental"])
                        .collect();
                    twins.link_ok(&bald, &fresh_args, "fresh/out");
                    let what = format!("{arch} align {align} merge {merge} count {count}");
                    assert_eq!(
                        coordinates(&twins, "out", fill, count > 0),
                        coordinates(&twins, "fresh/out", fill, count > 0),
                        "{what}"
                    );
                    if step > 0 {
                        assert!(log.contains("patch-link:") || log.contains("declined:"), "{what}: {log}");
                    }
                }
            }
        }
    }
}
