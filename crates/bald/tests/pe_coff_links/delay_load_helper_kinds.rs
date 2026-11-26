//! Delay-load thunks call `__delayLoadHelper2` however it is defined, fresh
//! and warm, against lld-link.

use crate::lld_link_fixture::ARCHES;
use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::le;
use crate::lld_link_fixture::u32_at;

#[test]
fn absolute_and_alias_delay_load_helpers_are_called() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.entry(Arch::X64, "call api\ncall unused\n");
    let first = f.imp("api", "a.dll", Arch::X64, 0);
    let second = f.imp("unused", "b.dll", Arch::X64, 0);
    for (definition, flags) in [
        (".globl __delayLoadHelper2\n__delayLoadHelper2=0x401000\n", &[][..]),
        (
            ".text\n.globl replacement\nreplacement:ret\n.data\n.quad replacement\n",
            &["/alternatename:__delayLoadHelper2=replacement"],
        ),
    ] {
        let helper = f.cc("helper", definition, Arch::X64);
        for linker in LINKERS {
            let all = [&["/base:0x400000", "/delayload:a.dll", "/delayload:b.dll"][..], flags].concat();
            let (image, _) = f.link(linker, "delay-helper", &[&entry, &helper, &first, &second], &all);
            assert!(image.directory(13).1 > 0);
            let expected = if flags.is_empty() { 0x1000 } else { image.data_pointer(8, 0) };
            assert!(image.x86_calls().contains(&expected), "{linker:?} {flags:?}");
        }
    }
}

/// Destinations of every `bl` and `adrp`/`add`/`blr` call in `.text`.
fn arm64_calls(image: &Image) -> Vec<u32> {
    let text = image.find(b".text").unwrap();
    let (start, body) = (i64::from(text.rva), image.bytes(text.rva, text.size as usize));
    let mut calls = Vec::new();
    for i in (8..body.len() - 3).step_by(4) {
        let word = u32_at(body, i);
        if word & 0xfc00_0000 == 0x9400_0000 {
            let delta = (i64::from(word & 0x3ff_ffff) << 38) >> 38;
            calls.push((start + i as i64 + delta * 4) as u32);
        }
        if word & 0xffff_fc1f == 0xd63f_0000 {
            let (page, add) = (u32_at(body, i - 8), u32_at(body, i - 4));
            let immediate = i64::from((page >> 29) & 3 | ((page >> 5) & 0x7ffff) << 2);
            let immediate = (immediate << 43) >> 43;
            calls.push((((start + i as i64 - 8) & !4095) + (immediate << 12) + i64::from((add >> 10) & 0xfff)) as u32);
        }
    }
    calls
}

#[test]
fn delay_load_helper_kinds_keep_decoration_guards_and_thunks() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    for arch in ARCHES {
        let prefix = arch.prefix();
        let helper = if arch == Arch::I386 { "___delayLoadHelper2@8" } else { "__delayLoadHelper2" };
        let (word, width) = (arch.word(), arch.width());
        let call = if arch == Arch::Arm64 { "bl" } else { "call" };
        let entry = f.entry(arch, &format!("{call} {prefix}api\n{call} {prefix}other\n"));
        let first = f.imp(&format!("{prefix}api"), "first.dll", arch, 0);
        let second = f.imp(&format!("{prefix}other"), "second.dll", arch, 0);
        let alias = format!("/alternatename:{helper}=replacement");
        for kind in ["native", "alias", "weak", "imported", "absolute", "native"] {
            let mut inputs = vec![entry.clone(), first.clone(), second.clone()];
            let mut definition = match kind {
                "imported" => {
                    inputs.push(f.imp(helper, "helpers.dll", arch, 0));
                    String::new()
                }
                "absolute" => format!(".globl \"{helper}\"\n\"{helper}\"=0x401000\n"),
                _ => {
                    let target = if kind == "native" { helper } else { "replacement" };
                    format!(".text\n.globl \"{target}\"\n\"{target}\":nop\nret\n")
                }
            };
            if kind == "weak" {
                definition += &format!(".weak \"{helper}\"\n.set \"{helper}\",replacement\n");
            }
            definition += &format!(
                ".data\n{word} \"{helper}\",{prefix}__guard_fids_table,{prefix}__guard_fids_count\n.section .gfids$y,\"dr\"\n.symidx \"{helper}\"\n"
            );
            inputs.push(f.cc("helper-kind", &definition, arch));
            let mut guards = Vec::new();
            for (linker, cached) in [(Linker::Lld, false), (Linker::Bald, false), (Linker::Bald, true)] {
                f.cache = cached.then(|| f.path(&format!("helper-cache-{}", arch.name())));
                let mut flags = vec![
                    "/base:0x400000",
                    "/delayload:first.dll",
                    "/delayload:second.dll",
                    "/incremental",
                    "/guard:cf",
                ];
                if kind == "alias" {
                    flags.push(&alias);
                }
                if linker == Linker::Bald {
                    flags.extend(["--no-fork", "--threads=1", "--stats"]);
                }
                let name = if cached { "helper-kinds-cached" } else { "helper-kinds-fresh" };
                let (image, _) = f.link(linker, name, &inputs, &flags);
                let context = format!("{arch:?} {kind} {linker:?} cached={cached}");
                let data = image.section(b".data");
                let table = image.data_pointer(width, 1);
                let count = le(&data[2 * width..3 * width]) as u32;
                guards.push(count);
                let text = image.find(b".text").unwrap();
                let (start, size) = (text.rva, text.size);
                for index in 0..count {
                    let guard = image.u32(table + index * 4);
                    assert!((start..start + size).contains(&guard), "{context}");
                }
                let expected = image.data_pointer(width, 0);
                assert_eq!(image.imports(), usize::from(kind == "imported"), "{context}");
                if ["native", "alias", "weak"].contains(&kind) {
                    let code: &[u8] = if arch == Arch::Arm64 { b"\x1f\x20\x03\xd5" } else { b"\x90\xc3" };
                    assert_eq!(image.bytes(expected, code.len()), code, "{context}");
                }
                let calls = if arch == Arch::Arm64 { arm64_calls(&image) } else { image.x86_calls() };
                assert!(
                    calls.iter().filter(|&&call| call == expected).count() >= 2,
                    "{context}: {calls:x?} {expected:#x}"
                );
                let (rva, size) = image.directory(13);
                assert!(size >= 96, "{context}");
                // Each initial delay slot carries a relocated thunk VA.
                for i in 0..2 {
                    let iat = image.u32(rva + i * 32 + 12);
                    let thunk = (le(image.bytes(iat, width)) - image.base) as u32;
                    assert!((start..start + text.size).contains(&thunk), "{context}");
                }
            }
            assert_eq!(guards[1..], [guards[0]; 2], "{arch:?} {kind}");
        }
    }
}
