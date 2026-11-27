//! Short unwind pointers and their search index must name the actual function.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;

/// A protected `victim` whose FDE's initial location is a two-byte pointer
/// of `encoding`.
fn object(t: &AsmLinks, encoding: u8) -> String {
    t.obj(
        "unwind",
        &format!(
            ".text\n.globl victim\n.protected victim\n.type victim,@function\nvictim:ret\n.size victim,.-victim\n\
             .section .eh_frame,\"a\",@progbits\n\
             cie:\n.long cie_end-cie_body\ncie_body:\n.long 0\n.byte 1\n.asciz \"zR\"\n.uleb128 1\n.sleb128 -8\n\
             .uleb128 16\n.uleb128 1\n.byte {encoding}\n.byte 0x0c,7,8,0x90,1\n.balign 4\ncie_end:\n\
             fde:\n.long fde_end-fde_body\nfde_body:\n.long .-cie\n.short victim-.\n.short 1\n.uleb128 0\n\
             .balign 4\nfde_end:\n.section .note.GNU-stack,\"\",@progbits\n"
        ),
    )
}

/// `.eh_frame` at 0x40000 and `.text` at `text`, entered at `victim`.
fn flags(t: &AsmLinks, personality: &'static str, text: u64) -> [&'static str; 6] {
    t.write(
        "layout.ld",
        &format!(
            "SECTIONS {{ .eh_frame 0x40000 : {{ *(.eh_frame) }} .eh_frame_hdr : {{ *(.eh_frame_hdr) }} \
             .text {text:#x} : SUBALIGN(1) {{ *(.text) }} }}\n"
        ),
    );
    [personality, "--eh-frame-hdr", "-T", "layout.ld", "-e", "victim"]
}

fn le<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    bytes[at..at + N].try_into().unwrap()
}

#[test]
fn short_unwind_pointer_signedness_and_reach_in_full_and_cached_links() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let rows: [(u8, i64, i64, [i64; 5]); 2] = [
        (0x1a, -0x8000, 0x7fff, [-0x8000, 0x4000, 0x7fff, -0x8001, 0x8000]),
        (0x12, 0, 0xffff, [0x4000, 0x8000, 0xffff, -0x4000, 0x10000]),
    ];
    for (encoding, low, high, deltas) in rows {
        let object = object(&t, encoding);
        for personality in ["--personality=gnu", "--personality=lld"] {
            for delta in deltas {
                let what = format!("encoding={encoding:#x} {personality} delta={delta:#x}");
                // This fixture's initial-location field is at .eh_frame+0x20.
                let args =
                    [&flags(&t, personality, 0x40020u64.wrapping_add_signed(delta))[..], &[object.as_str()]].concat();
                let valid = (low..=high).contains(&delta);
                let message = t.incremental_pair(&t.bald("bald"), &args, valid);
                if !valid {
                    assert!(message.contains("out of range"), "{what}: {message}");
                    continue;
                }
                let image = Image::read(&t.path("out"));
                let section = image.expect(".eh_frame");
                let frame = image.contents(section);
                let fde = 4 + u32::from_le_bytes(le(frame, 0)) as usize;
                let field = section.addr + fde as u64 + 8;
                let value = if encoding == 0x1a {
                    i64::from(i16::from_le_bytes(le(frame, fde + 8)))
                } else {
                    i64::from(u16::from_le_bytes(le(frame, fde + 8)))
                };
                let actual = image.symbol("victim");
                assert_eq!(actual as i64 - field as i64, delta, "{what}");
                assert_eq!(field.wrapping_add_signed(value), actual, "{what}");
                let header = image.expect(".eh_frame_hdr");
                let start = i32::from_le_bytes(le(image.contents(header), 12));
                assert_eq!(header.addr.wrapping_add_signed(i64::from(start)), actual, "{what}");
            }
        }
    }
}

const FIND_FDE: &str = r#"#include <dlfcn.h>
#include <stdio.h>
struct bases { void *text, *data, *function; };
extern const void *_Unwind_Find_FDE(void *, struct bases *);
int main(int argc, char **argv) {
    void *library = dlopen(argv[1], RTLD_NOW);
    if (!library) { fprintf(stderr, "%s\n", dlerror()); return 2; }
    void *victim = dlsym(library, "victim");
    struct bases bases = {0};
    if (!_Unwind_Find_FDE(victim, &bases)) return 3;
    return bases.function == victim ? 0 : 4;
}
"#;

#[test]
fn native_unwinder_finds_a_representable_short_pointer_frame() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    t.write("find.c", FIND_FDE);
    let built = std::process::Command::new("clang")
        .current_dir(t.path(""))
        .args(["find.c", "-o", "find", "-ldl", "-lgcc_s"])
        .output()
        .unwrap();
    if !built.status.success() {
        eprintln!("skipping: libgcc unwinder unavailable: {}", String::from_utf8_lossy(&built.stderr));
        return;
    }
    let object = object(&t, 0x1a);
    for personality in ["--personality=gnu", "--personality=lld"] {
        let library = format!("{}.so", &personality[14..]);
        let args = [&flags(&t, personality, 0x44000)[..], &["-shared", object.as_str()]].concat();
        t.link_to_ok(&t.bald("bald"), &library, &args, false);
        let found = std::process::Command::new(t.path("find")).arg(t.path(&library)).output().unwrap();
        assert_eq!(found.status.code(), Some(0), "{personality}: {}", String::from_utf8_lossy(&found.stderr));
        let args = [&flags(&t, personality, 0x4c000)[..], &["-shared", object.as_str()]].concat();
        t.incremental_pair(&t.bald("bald"), &args, false);
    }
}
