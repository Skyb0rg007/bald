//! How an executable's copy relocations take a library's data.

use super::*;
use bald_test_support_dynamic::driver::with_bald_in_dir;

/// LLD groups strong aliases by address and copies their largest extent.
/// GNU gives distinct strong names separate COPY slots (F1691). In either
/// mode the library's GOT must see the executable's writes to the array.
#[test]
fn a_copy_slot_holds_the_largest_object_at_its_address() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("d.s"),
        "\t.data\n\t.globl arr, first\n\t.type arr,@object\n\t.type first,@object\n\
         \t.size arr,16\n\t.size first,4\n\t.align 16\narr:\nfirst:\t.long 1,2,3,4\n\
         \t.text\n\t.globl sumarr\n\t.type sumarr,@function\n\
         sumarr:\tmovq arr@GOTPCREL(%rip),%rax\n\tmovl 4(%rax),%edx\n\taddl 12(%rax),%edx\n\
         \tmovl %edx,%eax\n\tret\n\t.section .note.GNU-stack,\"\",@progbits\n",
    )
    .unwrap();
    std::fs::write(
        t.path("f.c"),
        "extern int first; int getfirst(void) { return first; }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("m.c"),
        "#include <stdio.h>\nextern int arr[4]; int sumarr(void); int getfirst(void);\n\
         int main(void) { arr[3] = 40; printf(\"%d %d %d %d\\n\", getfirst(), arr[1], arr[3], sumarr()); return 0; }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("m2.c"),
        "#include <stdio.h>\nextern int first; int sumarr(void);\n\
         int main(void) { printf(\"%d %d\\n\", first, sumarr()); return 0; }\n",
    )
    .unwrap();
    with_bald_in_dir(&t, "gcc", &["-fPIC", "-shared", "d.s", "-o", "libd.so"]);
    // `first` is copied before `arr`, and in m2 `arr` is only its alias.
    for lld in [false, true] {
        for (exe, sources, expected) in [
            ("m", &["f.c", "m.c"][..], "1 2 40 42\n"),
            ("m2", &["m2.c"], "1 6\n"),
        ] {
            let mut args = vec!["-O1", "-fno-pie", "-no-pie"];
            args.extend(sources);
            args.extend(["-L.", "-ld", "-o", exe]);
            output_ok(
                personality_driver(&t, "gcc", lld)
                    .args(&args)
                    .current_dir(t.dir.path()),
                "link copy aliases",
            );
            let out = run_with_library_path(&t.path(exe), t.dir.path().to_str().unwrap());
            assert_eq!(String::from_utf8_lossy(&out.stdout), expected, "{out:?}");
            let records = readelf_stdout(&["-rW"], &t.path(exe));
            let mut copies: Vec<&str> = (records.lines())
                .filter(|l| l.contains("_COPY"))
                .filter_map(|l| l.split_whitespace().nth(4))
                .collect();
            copies.sort_unstable();
            let expected = if lld {
                vec!["arr"]
            } else if exe == "m" {
                vec!["arr", "first"]
            } else {
                vec!["first"]
            };
            assert_eq!(copies, expected, "{records}");
        }
    }
}
