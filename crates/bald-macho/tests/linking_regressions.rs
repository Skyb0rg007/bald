//! SDK-independent regressions for final links and archive selection.

use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_macho::image::{read_at_vmaddr, section};
use bald_test_support_macho::macho::{Md, assert_success, have_tools, objdump, sym_addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn link(t: &Md, name: &str, arch: &str, objects: &[&Path], flags: &[&str]) -> (PathBuf, Output) {
    let image = t.path(name);
    let output = Command::new(env!("CARGO_BIN_EXE_bald-macho"))
        .args(["--no-fork", "-arch", arch, "-platform_version", "macos", "11", "11"])
        .args(flags)
        .arg("-o")
        .arg(&image)
        .args(objects)
        .output()
        .unwrap();
    (image, output)
}

fn linked(t: &Md, name: &str, arch: &str, objects: &[&Path], flags: &[&str]) -> PathBuf {
    let (image, output) = link(t, name, arch, objects, flags);
    assert_success(&output, name);
    image
}

fn pointer(image: &Path, symbol: &str, offset: u64) -> u64 {
    let bytes = std::fs::read(image).unwrap();
    Le::get_at::<u64>(&read_at_vmaddr(&bytes, sym_addr(image, symbol) + offset, 8).unwrap(), 0)
}

fn assert_string(image: &Path, address: u64) {
    let bytes = std::fs::read(image).unwrap();
    assert_eq!(read_at_vmaddr(&bytes, address, 4).as_deref(), Some(&b"XYZ\0"[..]));
}

#[test]
fn local_constant_after_a_weak_definition_keeps_its_own_data() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let target = "arm64-apple-macos11";
    let winner = t.cc_for(
        target,
        "winner.s",
        ".text\n.globl _main\n_main: ret\n.section __DATA,__const\n\
         .globl _weak_value\n.weak_definition _weak_value\n_weak_value: .quad 1\n.quad 2\n.subsections_via_symbols\n",
    );
    let local = t.cc_for(
        target,
        "local.s",
        ".section __DATA,__const\n.globl _weak_value\n.weak_definition _weak_value\n_weak_value: .quad 1\n\
         l_payload: .quad 42\n.data\n.globl _ptr\n_ptr: .quad l_payload\n.subsections_via_symbols\n",
    );
    let image =
        linked(&t, "local-constant", "arm64", &[&winner, &local], &["-static", "-e", "_main", "--no-incremental"]);
    let bytes = std::fs::read(&image).unwrap();
    let payload = read_at_vmaddr(&bytes, pointer(&image, "_ptr", 0), 8).unwrap();
    assert_eq!(Le::get_at::<u64>(&payload, 0), 42);
}

#[test]
fn arm64e_final_images_advertise_the_versioned_userland_abi() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc_for("arm64e-apple-macos11", "pac.s", ".text\n.globl _main\n.p2align 2\n_main: ret\n");
    for flags in [&["-static", "-e", "_main"][..], &["-dylib"], &["-bundle"]] {
        let image = linked(&t, "pac", "arm64e", &[&object], flags);
        let bytes = std::fs::read(image).unwrap();
        let subtype = i32::from_le_bytes(bytes[8..12].try_into().unwrap());
        assert_eq!(subtype as u32, 0x8100_0002);
    }
}

fn prefix(t: &Md, arch: &str) -> PathBuf {
    t.cc_for(arch, "prefix.s", ".cstring\n.asciz \"abcdefg\"\n.asciz \"padding\"\n.subsections_via_symbols\n")
}

#[test]
fn x86_pointer_addends_keep_and_address_displaced_literals() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc_for("x86_64-apple-macos11", "pointer.s", ".text\n.globl _main\n_main: movq _ptr(%rip),%rax\nret\n.data\n.globl _ptr\n_ptr: .quad l_base+8\n.cstring\nl_base: .asciz \"abcdefg\"\n.asciz \"XYZ\"\n.subsections_via_symbols\n");
    for flags in [
        &["-dylib", "-dead_strip", "-no_fixup_chains"][..],
        &["-static", "-e", "_main", "--incremental", "-dead_strip"],
    ] {
        let image = linked(&t, "pointer", "x86_64", &[&object], flags);
        assert_string(&image, pointer(&image, "_ptr", 0));
    }
    let prefix = prefix(&t, "x86_64-apple-macos11");
    let image = linked(
        &t,
        "folded-pointer",
        "x86_64",
        &[&prefix, &object],
        &["-dylib", "--deduplicate-strings", "-no_fixup_chains"],
    );
    assert_string(&image, pointer(&image, "_ptr", 0));
}

#[test]
fn x86_pc_relative_addends_follow_reordered_literal_atoms() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc_for("x86_64-apple-macos11", "address.s", ".text\n.globl _main\n_main: leaq l_base+8(%rip),%rax\nret\n.cstring\nl_base: .asciz \"abcdefg\"\n.asciz \"XYZ\"\n.subsections_via_symbols\n");
    let prefix = prefix(&t, "x86_64-apple-macos11");
    for (name, objects, flags) in [
        ("address", vec![object.as_path()], vec!["-static", "-e", "_main", "--incremental", "-dead_strip"]),
        ("folded-address", vec![prefix.as_path(), object.as_path()], vec!["-dylib", "--deduplicate-strings"]),
    ] {
        let image = linked(&t, name, "x86_64", &objects, &flags);
        let bytes = std::fs::read(&image).unwrap();
        let pc = sym_addr(&image, "_main");
        let code = read_at_vmaddr(&bytes, pc, 7).unwrap();
        let disp = i32::from_le_bytes(code[3..7].try_into().unwrap());
        assert_string(&image, (pc + 7).wrapping_add_signed(i64::from(disp)));
    }
}

#[test]
fn authenticated_pointer_addends_retain_their_literal() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc_for("arm64e-apple-macos11", "auth.s", ".text\n.globl _main\n_main: ret\n.cstring\nl_base: .asciz \"abcdefg\"\n.asciz \"XYZ\"\n.data\n.globl _ptr\n_ptr: .quad (l_base+8)@AUTH(ia,0)\n.subsections_via_symbols\n");
    // Older cross assemblers accept @AUTH but emit an ordinary UNSIGNED
    // relocation. Encode the documented signing relocation explicitly so
    // this fixture always exercises authentication rather than a plain pointer.
    let mut input = std::fs::read(&object).unwrap();
    let data = section(&input, "__data").unwrap();
    assert_eq!(data.nreloc, 1);
    let at = data.reloff as usize + 4;
    let info = Le::get_at::<u32>(&input, at);
    input[at..at + 4].copy_from_slice(&((info & 0x0fff_ffff) | (11 << 28)).to_le_bytes());
    std::fs::write(&object, input).unwrap();
    let flags = ["-dylib", "-fixup_chains", "-platform_version", "macos", "13", "13"];
    let image = linked(&t, "auth", "arm64e", &[&object], &[&flags[..], &["-dead_strip"]].concat());
    let field = pointer(&image, "_ptr", 0);
    assert_ne!(field >> 63, 0, "lost authentication");
    assert_string(&image, field & u64::from(u32::MAX));
    let prefix = prefix(&t, "arm64e-apple-macos11");
    let image =
        linked(&t, "folded-auth", "arm64e", &[&prefix, &object], &[&flags[..], &["--deduplicate-strings"]].concat());
    assert_string(&image, pointer(&image, "_ptr", 0) & u64::from(u32::MAX));
}

#[test]
fn got_references_to_local_absolute_symbols_preserve_distinct_constant_addresses() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let objects: Vec<_> = [42, 77]
        .into_iter()
        .enumerate()
        .map(|(i, value)| {
            t.cc_for(
                "x86_64-apple-macos11",
                &format!("abs{i}.s"),
                &format!(".text\n.globl _get{i}\n_get{i}: movq l_abs@GOTPCREL(%rip),%rax\nret\nl_abs = {value}\n"),
            )
        })
        .collect();
    let image = linked(&t, "absolute", "x86_64", &[&objects[0], &objects[1]], &["-dylib", "-no_fixup_chains"]);
    let bytes = std::fs::read(&image).unwrap();
    for (i, value) in [42, 77].into_iter().enumerate() {
        let pc = sym_addr(&image, &format!("_get{i}"));
        let code = read_at_vmaddr(&bytes, pc, 7).unwrap();
        let disp = i32::from_le_bytes(code[3..7].try_into().unwrap());
        // LEA would add the runtime slide to an absolute value. Keep an
        // unrebased constant slot, as an absolute GOT reference requires.
        assert_eq!(&code[..3], &[0x48, 0x8b, 0x05], "absolute GOT loads must retain their constant slot");
        let slot = (pc + 7).wrapping_add_signed(i64::from(disp));
        assert_eq!(Le::get_at::<u64>(&read_at_vmaddr(&bytes, slot, 8).unwrap(), 0), value);
    }
    assert!(!objdump(&["--macho", "--rebase"], &image).contains("pointer"));
}

#[test]
fn object_indirect_aliases_resolve_and_export_the_target() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let alias = t.cc("alias.s", ".globl _alias\n_alias = _target\n.private_extern _hidden\n_hidden = _target\n");
    let target = t.cc("target.s", ".text\n.globl _target\n_target: ret\n");
    let user = t.cc("user.s", ".text\n.globl _main\n_main: b _alias\n");
    let image = linked(&t, "alias", "arm64", &[&alias, &target, &user], &["-dylib", "-dead_strip"]);
    assert_eq!(sym_addr(&image, "_alias"), sym_addr(&image, "_target"));
    let exports = objdump(&["--macho", "--exports-trie"], &image);
    assert!(exports.contains("_alias"));
    assert!(!exports.contains("_hidden"));
}

#[test]
fn archive_indirect_aliases_select_the_alias_and_target_members() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let alias = t.cc("alias.s", ".globl _alias\n_alias = _target\n");
    let target = t.cc("target.s", ".text\n.globl _target\n_target: ret\n");
    let user = t.cc("user.s", ".text\n.globl _main\n_main: b _alias\n");
    let archive = t.archive("aliases.a", &[&alias, &target]);
    let image = linked(&t, "archive", "arm64", &[&user, &archive], &["-dylib"]);
    assert_eq!(sym_addr(&image, "_alias"), sym_addr(&image, "_target"));
}

#[test]
fn every_tls_descriptor_section_gets_template_relative_offsets() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc("tls.s", ".text\n.globl _main\n_main: ret\n.section __DATA,__thread_data,thread_local_regular\n_value: .quad 42\n.section __DATA,__thread_vars,thread_local_variables\n.globl _a\n_a: .quad 0,0,_value\n.section __DATA,__other_vars,thread_local_variables\n.globl _b\n_b: .quad 0,0,_value\n");
    let image = linked(&t, "tls", "arm64", &[&object], &["-dylib", "-no_fixup_chains"]);
    assert_eq!(pointer(&image, "_a", 16), 0);
    assert_eq!(pointer(&image, "_b", 16), 0);
}

fn stub(install: &str, arch: &str, symbols: &str, dependencies: &str) -> String {
    format!(
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: {install}\n{dependencies}exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ {symbols} ]\n...\n"
    )
}

#[test]
fn unrelated_inlined_stub_documents_cannot_satisfy_imports() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc("user.s", ".data\n.globl _ptr\n_ptr: .quad _unrelated\n");
    let library = t.path("lib.tbd");
    std::fs::write(
        &library,
        stub("/private/root.dylib", "arm64", "_root", "") + &stub("/private/other.dylib", "arm64", "_unrelated", ""),
    )
    .unwrap();
    let (_, output) = link(&t, "unrelated", "arm64", &[&object, &library], &["-dylib"]);
    assert!(!output.status.success(), "bound a symbol the dependency does not export");
    assert!(String::from_utf8_lossy(&output.stderr).contains("_unrelated"));
}

#[test]
fn stub_architecture_is_checked_even_when_no_symbols_are_imported() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc("main.s", ".text\n.globl _main\n_main: ret\n");
    let library = t.path("wrong.tbd");
    std::fs::write(&library, stub("/private/wrong.dylib", "x86_64", "_other", "")).unwrap();
    let (_, output) = link(&t, "wrong", "arm64", &[&object, &library], &["-dylib"]);
    assert!(!output.status.success(), "loaded a dependency with no matching architecture");
}

#[test]
fn direct_stub_exports_take_precedence_over_inlined_reexports() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc("user.s", ".data\n.globl _ptr\n_ptr: .quad _foo\n");
    let root = t.path("root.tbd");
    let child = t.path("child.tbd");
    let child_text = stub("/usr/lib/libchild.dylib", "arm64", "_foo", "");
    std::fs::write(&child, &child_text).unwrap();
    std::fs::write(
        &root,
        stub(
            "/private/root.dylib",
            "arm64",
            "_root",
            "reexported-libraries:\n  - targets: [ arm64-macos ]\n    libraries: [ /usr/lib/libchild.dylib ]\n",
        ) + &child_text,
    )
    .unwrap();
    let image = linked(&t, "precedence", "arm64", &[&object, &root, &child], &["-dylib", "-no_fixup_chains"]);
    let binds = objdump(&["--macho", "--bind"], &image);
    let binding = binds.lines().find(|line| line.contains("_foo")).unwrap();
    assert!(binding.contains("child"), "{binds}");
}

#[test]
fn cached_x86_liveness_follows_implicit_addend_edits() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    for (addend, expected) in [(4, b"XYZ\0"), (8, b"def\0")] {
        let object = t.cc_for("x86_64-apple-macos11", "edit.s", &format!(".text\n.globl _main\n_main: movq _ptr(%rip),%rax\nret\n.data\n.globl _ptr\n_ptr: .quad l_base+{addend}\n.cstring\nl_base: .asciz \"abc\"\n.asciz \"XYZ\"\n.asciz \"def\"\n.subsections_via_symbols\n"));
        for name in ["cached", "scratch"] {
            if name == "scratch" {
                let _ = std::fs::remove_dir_all(t.path("scratch.bald-cache.d"));
            }
            let image =
                linked(&t, name, "x86_64", &[&object], &["-static", "-e", "_main", "--incremental", "-dead_strip"]);
            let bytes = std::fs::read(&image).unwrap();
            let address = pointer(&image, "_ptr", 0);
            assert_eq!(read_at_vmaddr(&bytes, address, 4).as_deref(), Some(&expected[..]));
        }
    }
}

#[test]
fn an_indirect_target_without_an_undefined_nlist_is_a_stub_import() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    // An alias-only MH_OBJECT with LC_SYMTAB, and no separate N_UNDF target.
    let strings = b"\0_alias\0_target\0";
    let mut bytes: Vec<u8> = [0xfeedfacfu32, 0x0100000c, 0, 1, 1, 24, 0, 0, 2, 24, 56, 1, 72, strings.len() as u32]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&[0xb, 0, 0, 0]);
    bytes.extend_from_slice(&8u64.to_le_bytes());
    bytes.extend_from_slice(strings);
    let alias = t.path("alias.o");
    std::fs::write(&alias, bytes).unwrap();
    let user = t.cc("user.s", ".text\n.globl _main\n_main: b _alias\n");
    let library = t.path("provider.tbd");
    std::fs::write(&library, stub("/provider.dylib", "arm64", "_target", "")).unwrap();
    let image = linked(&t, "imported-alias", "arm64", &[&user, &alias, &library], &["-dylib", "-no_fixup_chains"]);
    assert!(objdump(&["--macho", "--bind"], &image).contains("_target"));
}

#[test]
fn dead_strip_follows_live_alias_chains_and_drops_unused_undefined_aliases() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    for arch in ["arm64", "x86_64"] {
        let body = t.cc_for(
            &format!("{arch}-apple-macos11"),
            "body.s",
            ".data\n.globl _body\n_body: .quad _chain\n.comm _common,8,3\n.subsections_via_symbols\n",
        );
        // Keep the definitions in a different object: otherwise the assembler
        // resolves these into ordinary N_SECT labels, rather than N_INDR aliases.
        let object = t.cc_for(&format!("{arch}-apple-macos11"), "aliases.s",
            ".globl _main\n_main = _body\n.globl _unused\n_unused = _body\n.globl _chain\n_chain = _alias\n.globl _alias\n_alias = _common\n.globl _dead\n_dead = _missing\n");
        let image = linked(
            &t,
            arch,
            arch,
            &[&body, &object],
            &["-dylib", "-dead_strip", "-exported_symbol", "_main", "-no_fixup_chains"],
        );
        assert_eq!(pointer(&image, "_main", 0), sym_addr(&image, "_common"));
        let symbols = objdump(&["--syms"], &image);
        assert!(!symbols.lines().any(|line| line.ends_with(" _unused") || line.ends_with(" _dead")));
        let (_, failure) = link(
            &t,
            "required",
            arch,
            &[&body, &object],
            &["-dylib", "-dead_strip", "-exported_symbol", "_main", "-u", "_dead"],
        );
        assert!(!failure.status.success());
        assert!(String::from_utf8_lossy(&failure.stderr).contains("undefined symbol _dead, referenced from -u"));
        let (_, duplicate) = link(
            &t,
            "duplicate",
            arch,
            &[&body, &object],
            &[
                "-dylib",
                "-dead_strip",
                "-exported_symbol",
                "_main",
                "-alias",
                "_body",
                "_unreferenced",
                "-alias",
                "_body",
                "_unreferenced",
            ],
        );
        assert!(!duplicate.status.success());
        assert!(String::from_utf8_lossy(&duplicate.stderr).contains("duplicate symbol: _unreferenced"));
    }
}

#[test]
fn stripped_data_atoms_keep_their_alignment_modulus_across_edits() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    for arch in ["arm64", "x86_64"] {
        for byte in [4, 9] {
            let object = t.cc_for(&format!("{arch}-apple-macos11"), "modulus.s",
                &format!(".data\n_a: .space 3\n.globl _b\n_b: .byte {byte}\n.p2align 4\n_c: .quad 0\n.subsections_via_symbols\n"));
            let image = linked(
                &t,
                arch,
                arch,
                &[&object],
                &["-dylib", "-dead_strip", "-exported_symbol", "_b", "--incremental"],
            );
            let address = sym_addr(&image, "_b");
            assert_eq!(address % 16, 3);
            let bytes = std::fs::read(&image).unwrap();
            assert_eq!(read_at_vmaddr(&bytes, address, 1).unwrap(), [byte]);
        }
    }
}

#[test]
fn default_string_folding_preserves_the_strongest_alignment() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-apple-macos11");
        let low = t.cc_for(&target, "low.s", ".cstring\n.asciz \"pad\"\nLdup: .asciz \"same\"\n.data\n.globl _pa\n_pa: .quad Ldup\n.subsections_via_symbols\n");
        let high = t.cc_for(&target, "high.s", ".cstring\n.p2align 4\nLdup: .asciz \"same\"\n.data\n.globl _pb\n_pb: .quad Ldup\n.subsections_via_symbols\n");
        let image = linked(&t, arch, arch, &[&low, &high], &["-dylib", "-no_fixup_chains"]);
        let address = pointer(&image, "_pa", 0);
        assert_eq!(pointer(&image, "_pb", 0), address);
        assert_eq!(address % 16, 0);
        assert_eq!(read_at_vmaddr(&std::fs::read(&image).unwrap(), address, 5).unwrap(), b"same\0");
    }
}
