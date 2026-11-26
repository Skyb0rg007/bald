//! The load-config directory follows the machine's spelling of
//! `_load_config_used`, its declared size, aliases and archive members, in
//! retained and fresh links as in lld-link; malformed ones are refused.

use crate::lld_link_fixture::ARCHES;
use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use std::path::PathBuf;

fn spellings(arch: Arch) -> (&'static str, &'static str) {
    if arch == Arch::I386 {
        ("__load_config_used", "_load_config_used")
    } else {
        ("_load_config_used", "__load_config_used")
    }
}

fn archive(f: &Fixture, name: &str, member: &PathBuf) -> PathBuf {
    let archive = f.path(name);
    let _ = std::fs::remove_file(&archive);
    f.tool("llvm-ar", &[&PathBuf::from("rcs"), &archive, member]);
    archive
}

/// The load-config directory's bytes, or its (zero) size when it is empty.
fn load_config(image: &Image) -> (u32, Vec<u8>) {
    let (rva, size) = image.directory(10);
    (size, if size == 0 { Vec::new() } else { image.bytes(rva, size as usize).to_vec() })
}

/// lld-link's, bald's retained and bald's fresh load-config directories.
fn three(f: &mut Fixture, name: &str, inputs: &[&PathBuf], flags: &[&str]) -> [(u32, Vec<u8>); 3] {
    let reference = load_config(&f.link(Linker::Lld, &format!("{name}-ref"), inputs, flags).0);
    f.cache = Some(f.path("cache"));
    let warm = load_config(&f.link(Linker::Bald, name, inputs, &[flags, &["/incremental", "--stats"]].concat()).0);
    f.cache = None;
    let fresh = load_config(&f.link(Linker::Bald, &format!("{name}-fresh"), inputs, flags).0);
    [reference, warm, fresh]
}

#[test]
fn load_config_root_extent_and_replacement() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    for arch in ARCHES {
        let (good, wrong) = spellings(arch);
        let entry = f.entry(arch, "");
        let generations = [
            (wrong, 4, String::new()),
            (good, 8, String::new()),
            (good, 16, String::new()),
            (wrong, 8, String::new()),
            (good, 4, String::new()),
            (good, 8, format!(".globl {wrong}\n{wrong}:.long 4\n")),
        ];
        for (generation, (name, size, extra)) in generations.iter().enumerate() {
            let source =
                format!(".section .rdata,\"dr\"\n.globl {name}\n{name}:.long {size}\n.space {}\n{extra}", size - 4);
            let config = f.cc("configuration", &source, arch);
            let library = archive(&f, "configuration.lib", &config);
            for inputs in [[&entry, &config], [&entry, &library]] {
                for gc in ["/opt:ref", "/opt:noref"] {
                    let [reference, warm, fresh] = three(&mut f, "config-warm", &inputs, &[gc]);
                    assert_eq!(warm, reference, "{arch:?} {generation} {inputs:?} {gc}");
                    assert_eq!(warm, fresh, "{arch:?} {generation} {inputs:?} {gc}");
                }
            }
        }
    }

    for arch in ARCHES {
        let (good, _) = spellings(arch);
        for (generation, weak) in [false, true, true, false].into_iter().enumerate() {
            let binding = if weak { ".weak" } else { ".globl" };
            let source = format!(
                ".section .rdata,\"dr\"\n.globl load_target\nload_target:.long 8,{generation}\n{binding} {good}\n.set {good},load_target\n"
            );
            let alias = f.cc("aliased-configuration", &source, arch);
            let library = archive(&f, "aliased-configuration.lib", &alias);
            for (provider, kind) in [(&alias, "obj"), (&library, "lib")] {
                let entry = f.entry(arch, "");
                let [reference, warm, fresh] =
                    three(&mut f, &format!("alias-config-{kind}"), &[&entry, provider], &["/opt:ref"]);
                assert_eq!(warm, fresh, "{arch:?} weak {weak} {kind}");
                assert_eq!(warm, reference, "{arch:?} weak {weak} {kind}");
            }
        }
    }

    for arch in ARCHES {
        let (good, _) = spellings(arch);
        for (stored, declared) in [(1, 4u32), (3, 4), (4, 16), (8, 0xffff_ffff)] {
            let mut payload = declared.to_le_bytes()[..stored.min(4)].to_vec();
            payload.resize(stored, 0);
            let bytes: Vec<String> = payload.iter().map(u8::to_string).collect();
            let source = format!(".section .rdata,\"dr\"\n.globl {good}\n{good}:\n.byte {}\n", bytes.join(","));
            let config = f.cc("malformed-config", &source, arch);
            let entry = f.entry(arch, "");
            for linker in LINKERS {
                let stderr = f.link_fails(linker, "malformed-config", &[&entry, &config], &[]);
                assert!(!stderr.contains("panicked"), "{arch:?} {stored} {declared} {linker:?}: {stderr}");
            }
        }
    }
}
