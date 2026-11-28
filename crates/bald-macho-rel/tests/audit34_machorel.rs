use bald_binary_read::endian::{ByteOrder, Le};
use std::fs;
use std::process::Command;

use bald_macho_input::parse_bytes;
use bald_macho_rel::build_reusing;

fn compile(dir: &std::path::Path, name: &str, source: &str) -> Vec<u8> {
    let input = dir.join(format!("{name}.c"));
    let output = dir.join(format!("{name}.o"));
    fs::write(&input, source).unwrap();
    let result = Command::new("clang")
        .args(["--target=x86_64-apple-macos13", "-O1", "-c"])
        .arg(&input)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    fs::read(output).unwrap()
}

/// `-r` coalesces identical constant CFStrings, as ld64 does. Each
/// descriptor's string pointer is a section-relative UNSIGNED relocation
/// whose field holds the input's own `__cstring` address, so relocating the
/// folded duplicate again would rebase it twice (ld64.lld then rejects the
/// object: "(__cstring): offset is outside the section").
#[test]
fn coalesced_cfstring_keeps_one_copy_of_its_relocations() {
    let dir = std::env::temp_dir().join(format!("bald-audit34-machorel-cfstring-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let first = compile(
        &dir,
        "first",
        "const void *a(void) { return __builtin___CFStringMakeConstantString(\"hello\"); }\n\
         const void *b(void) { return __builtin___CFStringMakeConstantString(\"world\"); }\n",
    );
    let second =
        compile(&dir, "second", "const void *c(void) { return __builtin___CFStringMakeConstantString(\"hello\"); }\n");
    let mut objects =
        [parse_bytes("first.o".into(), &first).unwrap(), parse_bytes("second.o".into(), &second).unwrap()];
    let bytes =
        build_reusing(&mut objects, (1, 0x000d0000, 0x000d0000), false, false, false, (false, 15), None).unwrap();
    let merged = parse_bytes("merged.o".into(), &bytes).unwrap();
    let cfstring = merged.sections.iter().find(|section| section.sectname == "__cfstring").unwrap();
    let cstring = merged.sections.iter().find(|section| section.sectname == "__cstring").unwrap();
    assert_eq!(cfstring.size, 64, "the two \"hello\" descriptors should be coalesced");

    let mut addresses: Vec<i32> = cfstring.relocs.iter().map(|relocation| relocation.r_address).collect();
    addresses.sort_unstable();
    let mut unique = addresses.clone();
    unique.dedup();
    assert_eq!(addresses, unique, "duplicate relocations in the merged __cfstring");

    let contents = merged.section_bytes(cfstring);
    for relocation in cfstring.relocs.iter().filter(|relocation| !relocation.is_extern()) {
        let at = relocation.r_address as usize;
        let target = Le::get_at::<u64>(contents, at);
        assert!(
            (cstring.addr..cstring.addr + cstring.size).contains(&target),
            "descriptor field at {at:#x} points at {target:#x}, outside __cstring {:#x}..{:#x}",
            cstring.addr,
            cstring.addr + cstring.size
        );
    }
    let _ = fs::remove_dir_all(&dir);
}
