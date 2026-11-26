use crate::support::{Ld64Pairs, debug_map_names, macho_tools, macos11_pairs};
use bald_test_support_macho::image::read_at_vmaddr;

#[test]
fn icf_keeps_each_absolute_symbols_got_slot() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for arch in ["arm64", "x86_64"] {
        let code = if arch == "x86_64" {
            "leaq local_abs@GOTPCREL(%rip),%rax\nretq\n"
        } else {
            "adr x0,Lslot\nldrsw x1,[x0]\nadd x0,x0,x1\nret\nLslot:.long local_abs@GOT - .\n"
        };
        let objects = [("first", 42), ("second", 99)].map(|(name, value)| {
            t.asm(arch, &format!(".text\n.globl _{name}\n_{name}:{code}local_abs={value}\n.subsections_via_symbols\n"))
        });
        for reference in [false, true] {
            let (image, _) = t.link_ok(arch, reference, &[&objects[0], &objects[1]], &["-dylib", "--icf=all"]);
            assert_ne!(image.value("_first"), image.value("_second"), "{arch} reference={reference}");
            for (name, value) in [("_first", 42), ("_second", 99)] {
                let start = image.value(name);
                let (field, pc) = if arch == "x86_64" { (start + 3, start + 7) } else { (start + 16, start + 16) };
                let displacement =
                    i32::from_le_bytes(read_at_vmaddr(&image.data, field, 4).unwrap().try_into().unwrap());
                let slot = pc.wrapping_add_signed(displacement.into());
                let got = u64::from_le_bytes(read_at_vmaddr(&image.data, slot, 8).unwrap().try_into().unwrap());
                assert_eq!(got, value, "{arch} {name} reference={reference}");
            }
        }
    }
}

#[test]
fn folded_functions_keep_one_debug_map_entry_unless_asked() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let obj = t.c(
        "arm64",
        "__attribute__((noinline)) int f1(int x){return x*3+1;} __attribute__((noinline)) int f2(int x){return x*3+1;} \
         static int f3(int x){return x*3+1;} int(*p3)(int)=f3; int main(int x){return f1(x)+f2(x+1)+p3(x+2);}",
        &["-g"],
    );
    for keep in [false, true] {
        for reference in [false, true] {
            let flags = [&["--icf=all"][..], if keep { &["--keep-icf-stabs"] } else { &[] }].concat();
            let image = t.link(reference, &[&obj], &flags);
            assert_eq!(image.value("_f1"), image.value("_f2"), "keep={keep} reference={reference}");
            assert_eq!(image.value("_f1"), image.value("_f3"), "keep={keep} reference={reference}");
            let functions: Vec<_> =
                debug_map_names(&image).into_iter().filter(|n| ["_f1", "_f2", "_f3"].contains(&n.as_str())).collect();
            assert_eq!(functions.len(), if keep { 3 } else { 1 }, "keep={keep} reference={reference}: {functions:?}");
        }
    }
}

#[test]
fn local_symbol_lists_override_x_and_drop_matching_stabs() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let obj = t.c(
        "arm64",
        "static int s=3; static __attribute__((noinline)) int sfn(int x){return x+s;} int main(int x){return sfn(x);}",
        &["-g"],
    );
    t.write("locals.txt", "_s\n_sfn\n");
    for reference in [false, true] {
        let kept = t.link(reference, &[&obj], &["-x", "-non_global_symbols_no_strip_list", "locals.txt"]);
        assert!(kept.has("_sfn"), "reference={reference}");
        assert!(debug_map_names(&kept).contains(&"_sfn".to_owned()), "reference={reference}");
        let dropped = t.link(reference, &[&obj], &["-non_global_symbols_strip_list", "locals.txt"]);
        assert!(!dropped.has("_sfn"), "reference={reference}");
        assert!(!debug_map_names(&dropped).contains(&"_sfn".to_owned()), "reference={reference}");
        let dropped = t.link(reference, &[&obj], &["-non_global_symbols_no_strip_list", "locals.txt", "-x"]);
        assert!(!dropped.has("_sfn"), "reference={reference}");
    }
}
