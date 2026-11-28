use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::read_at_vmaddr;
use bald_test_support_macho::lld_pairs::{Image, LldPairs};
use bald_test_support_macho::macho::{assert_success, have_tools, llvm_tool};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PAD: &str = ".text\n.globl _pad\n_pad: .space 65536\n";
const CTOR: &str = ".section __DATA,__mod_init_func,mod_init_funcs\n.p2align 3\n";
const LC_ROUTINES_64: u32 = 0x1a;
/// Converted `__init_offsets` tables keep a same-shape byte proof, not the
/// general incremental placer.
const PATCHABLE: &[&str] = &["-no_fixup_chains"];

struct Relinks {
    t: LldPairs,
    arch: &'static str,
    version: &'static str,
}

impl Relinks {
    fn new(arch: &'static str) -> Self {
        Relinks { t: LldPairs::new(), arch, version: "13" }
    }

    fn asm(&self, name: &str, source: &str) -> PathBuf {
        let target = format!("{}-apple-macos11", self.arch);
        self.t.md.compile(&["clang", "-target", &target], name, source, &[])
    }

    fn archive(&self, name: &str, members: &[&Path]) -> PathBuf {
        let path = self.t.path(name);
        let _ = std::fs::remove_file(&path);
        self.rearchive(&path, members);
        path
    }

    fn rearchive(&self, path: &Path, members: &[&Path]) {
        assert_success(&llvm_tool("llvm-ar").arg("rcs").arg(path).args(members).output().unwrap(), "llvm-ar");
    }

    fn incremental(&self, inputs: &[&Path], flags: &[&str], cache: bool) -> Output {
        let version = self.version;
        Command::new(bald_executable())
            .args(["--no-fork", "--threads=1", "-arch", self.arch, "-dylib"])
            .args(["-platform_version", "macos", version, version, "--incremental", "--stats"])
            .args(flags)
            .args(inputs)
            .arg("-o")
            .arg(self.t.path("cached.dylib"))
            .env("BALD_CACHE", if cache { self.t.path("cache") } else { PathBuf::from("0") })
            .output()
            .unwrap()
    }

    fn warm(&self, inputs: &[&Path], flags: &[&str]) -> (Image, String) {
        let out = self.incremental(inputs, flags, true);
        assert_success(&out, &format!("warm {} {flags:?}", self.arch));
        let log = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (Image::read(&self.t.path("cached.dylib")), log)
    }

    fn other(&self, reference: bool, inputs: &[&Path], flags: &[&str]) -> Image {
        self.t.link_ok(self.arch, reference, inputs, &[&["-dylib"], flags].concat()).0
    }

    fn all(&self, inputs: &[&Path], flags: &[&str]) -> ([Image; 3], String) {
        let (warm, log) = self.warm(inputs, flags);
        ([warm, self.other(false, inputs, flags), self.other(true, inputs, flags)], log)
    }
}

fn has_constructors(image: &Image) -> bool {
    image.sections().iter().any(|s| [9, 22].contains(&(s.flags & 0xff)))
}

#[test]
fn a_member_losing_its_selected_definition_is_unloaded() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        let r = Relinks::new(arch);
        let pad = r.t.asm(arch, PAD);
        let main = r.t.asm(arch, ".data\n.globl _ref\n_ref: .quad _libfn\n");
        let provider = r.t.write(
            "provider.tbd",
            &format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: /provider\nexports:\n  \
                 - targets: [ {arch}-macos ]\n    symbols: [ _libfn ]\n...\n"
            ),
        );
        let member = |definition: &str| {
            r.asm(
                "selected.s",
                &format!(".text\n.globl {definition}\n{definition}: ret\nLctor: ret\n{CTOR}.quad Lctor\n"),
            )
        };
        let obj = member("_libfn");
        let archive = r.archive("selected.a", &[&obj]);
        let inputs: [&Path; 4] = [&pad, &main, &archive, &provider];
        let (original, _) = r.warm(&inputs, PATCHABLE);
        assert!(original.sections().iter().any(|s| s.flags & 0xff == 9), "{arch}");
        member("_spare");
        r.rearchive(&archive, &[&obj]);
        for image in r.all(&inputs, PATCHABLE).0 {
            assert!(!has_constructors(&image), "{arch}");
            assert!(!image.has("_spare"), "{arch}");
        }
    }
}

#[test]
fn archive_selection_changes_drop_obsolete_constructors() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for edit in ["remove", "define", "weaken", "member", "cycle"] {
            let r = Relinks::new(arch);
            let what = format!("{arch} {edit}");
            let pad = r.t.asm(arch, &format!("{PAD}.subsections_via_symbols\n"));
            let main_source = ".data\n.globl _ref\n_ref: .quad _libfn\n";
            let main = r.asm("main.s", main_source);
            let with_helper = ["member", "cycle"].contains(&edit);
            let tail = if with_helper { ".data\n.quad _helper\n".to_owned() } else { format!("{CTOR}.quad _libfn\n") };
            let member = r.asm("member.s", &format!(".text\n.globl _libfn\n_libfn: ret\n{tail}"));
            let cycle = if edit == "cycle" { ".data\n.quad _libfn\n" } else { "" };
            let helper =
                r.asm("helper.s", &format!(".text\n.globl _helper\n_helper: ret\n{CTOR}.quad _helper\n{cycle}"));
            let members: &[&Path] = if with_helper { &[&member, &helper] } else { &[&member] };
            let archive = r.archive("lib.a", members);
            let inputs: [&Path; 3] = [&pad, &main, &archive];
            let (original, _) = r.warm(&inputs, PATCHABLE);
            let dropped = if edit == "member" { "_helper" } else { "_libfn" };
            assert!(original.has(dropped), "{what}");
            // A body edit keeping its references stays patchable.
            r.asm("main.s", &format!("{main_source}.quad 1\n"));
            let (_, log) = r.warm(&inputs, PATCHABLE);
            assert!(log.contains("patch-link:"), "{what}: {log}");
            if edit == "member" {
                r.asm("member.s", ".text\n.globl _libfn\n_libfn: ret\n");
                r.rearchive(&archive, &[&member, &helper]);
            } else {
                let replacement = match edit {
                    "define" => ".quad _libfn\n.globl _libfn\n_libfn: .quad 0\n",
                    "weaken" => ".quad _libfn\n.weak_reference _libfn\n",
                    _ => ".quad 0\n",
                };
                r.asm("main.s", &format!(".data\n.globl _ref\n_ref: {replacement}"));
            }
            let (images, log) = r.all(&inputs, PATCHABLE);
            if edit == "weaken" {
                assert!(log.contains("patch-link:"), "{what}: {log}");
            }
            for (mode, image) in ["patched", "cold", "reference"].into_iter().zip(images) {
                assert_eq!(has_constructors(&image), edit == "weaken", "{what} {mode}");
                if !["define", "weaken"].contains(&edit) {
                    assert!(!image.has(dropped), "{what} {mode}");
                }
                if edit == "define" {
                    let value = read_at_vmaddr(&image.data, image.value("_libfn"), 8).unwrap();
                    assert_eq!(Le::get_at::<u64>(&value, 0), 0, "{what} {mode}");
                }
            }
        }
    }
}

#[test]
fn redundant_archive_demands_remain_patchable() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for root in ["loose", "weak", "transitive", "command", "cycle"] {
            let r = Relinks::new(arch);
            let what = format!("{arch} {root}");
            let bridged = ["transitive", "cycle"].contains(&root);
            let pad = r.t.asm(arch, PAD);
            let main = r.asm("main.s", ".data\n.globl _ref\n_ref: .quad _libfn\n");
            let weak = if root == "weak" { ".weak_reference _libfn\n" } else { "" };
            let other =
                r.asm("other.s", &format!(".data\n.quad {}\n{weak}", if bridged { "_bridge" } else { "_libfn" }));
            let cycle = if root == "cycle" { ".data\n.quad _bridge\n" } else { "" };
            let member = r.asm("member.s", &format!(".text\n.globl _libfn\n_libfn: ret\n{CTOR}.quad _libfn\n{cycle}"));
            let bridge = r.asm("bridge.s", ".text\n.globl _bridge\n_bridge: ret\n.data\n.quad _libfn\n");
            let members: &[&Path] = if bridged { &[&member, &bridge] } else { &[&member] };
            let archive = r.archive("retained.a", members);
            let mut inputs: Vec<&Path> = vec![&pad, &main, &other, &archive];
            let mut flags = PATCHABLE.to_vec();
            if root == "command" {
                inputs.remove(2);
                flags.extend(["-u", "_libfn"]);
            }
            r.warm(&inputs, &flags);
            r.asm("main.s", ".data\n.globl _ref\n_ref: .quad 0\n");
            let (images, log) = r.all(&inputs, &flags);
            assert!(log.contains("patch-link:"), "{what}: {log}");
            for image in images {
                assert!(image.has("_libfn"), "{what}");
                assert!(has_constructors(&image), "{what}");
            }
        }
    }
}

#[test]
fn changed_roots_cannot_certify_each_other() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        let r = Relinks::new(arch);
        let pad = r.t.asm(arch, PAD);
        let roots = ["root-0.s", "root-1.s"].map(|name| r.asm(name, ".data\n.quad _libfn\n"));
        let member = r.t.asm(arch, &format!(".text\n.globl _libfn\n_libfn: ret\n{CTOR}.quad _libfn\n"));
        let archive = r.archive("roots.a", &[&member]);
        let inputs: [&Path; 4] = [&pad, &roots[0], &roots[1], &archive];
        r.warm(&inputs, &[]);
        for name in ["root-0.s", "root-1.s"] {
            r.asm(name, ".data\n.quad 0\n");
        }
        for image in [r.warm(&inputs, &[]).0, r.other(false, &inputs, &[])] {
            assert!(!image.has("_libfn"), "{arch}");
            assert!(!has_constructors(&image), "{arch}");
        }
    }
}

/// A changed root moves the demand from the selected member to the earlier
/// provider. Forcing `_alternate` from the beginning would extract both
/// strong definitions and invalidate the seed.
#[test]
fn a_competing_archive_provider_requires_replanning() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        let r = Relinks::new(arch);
        let pad = r.t.asm(arch, PAD);
        let main = r.asm("main.s", ".data\n.quad _libfn\n");
        let earlier = r.asm("earlier.s", ".text\n.globl _alternate\n_alternate: ret\n");
        let selected = r.asm(
            "selected.s",
            &format!(".text\n.globl _libfn, _alternate\n_libfn: ret\n_alternate: ret\n{CTOR}.quad _libfn\n"),
        );
        let archive = r.archive("competing.a", &[&earlier, &selected]);
        let inputs: [&Path; 3] = [&pad, &main, &archive];
        for image in [r.warm(&inputs, &[]).0, r.other(true, &inputs, &[])] {
            assert!(image.has("_libfn"), "{arch}");
        }
        r.asm("main.s", ".data\n.quad _alternate\n");
        for image in r.all(&inputs, &[]).0 {
            assert!(image.has("_alternate"), "{arch}");
            assert!(!image.has("_libfn"), "{arch}");
            assert!(!has_constructors(&image), "{arch}");
        }
    }
}

#[test]
fn a_changed_member_can_drop_a_redundant_transitive_demand() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        let r = Relinks::new(arch);
        let pad = r.t.asm(arch, PAD);
        let main = r.t.asm(arch, ".data\n.quad _left, _right\n");
        let arm = |name: &str, refers: bool| {
            let target = if refers { "_helper" } else { "0" };
            r.asm(&format!("{name}.s"), &format!(".text\n.globl _{name}\n_{name}: ret\n.data\n.quad {target}\n"))
        };
        let (left, right) = (arm("left", true), arm("right", true));
        let helper = r.t.asm(arch, &format!(".text\n.globl _helper\n_helper: ret\n{CTOR}.quad _helper\n"));
        let archive = r.archive("transitive.a", &[&left, &right, &helper]);
        let inputs: [&Path; 3] = [&pad, &main, &archive];
        r.warm(&inputs, PATCHABLE);
        arm("left", false);
        r.rearchive(&archive, &[&left, &right, &helper]);
        let (images, log) = r.all(&inputs, PATCHABLE);
        assert!(log.contains("patch-link:"), "{arch}: {log}");
        for image in images {
            assert!(image.has("_helper"), "{arch}");
            assert!(has_constructors(&image), "{arch}");
        }
    }
}

#[test]
fn a_legacy_initializer_moves_independently_of_another_export() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        let r = Relinks { version: "11", ..Relinks::new(arch) };
        let pad = r.t.asm(arch, ".text\n.globl _entry\n_entry: ret\n.space 65536\n.subsections_via_symbols\n");
        let provider = r.t.write(
            "system.tbd",
            &format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: /usr/lib/libSystem.B.dylib\n\
                 exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _unused ]\n...\n"
            ),
        );
        let mut entry = None;
        for nops in [0, 512, 0] {
            let init = r.asm(
                "init.s",
                &format!(".text\n.globl _first\n_first:\n{}ret\n.subsections_via_symbols\n", "nop\n".repeat(nops)),
            );
            let (image, log) = r.warm(&[&pad, &init, &provider], &["-init", "_first", "-no_fixup_chains"]);
            if entry.is_some() {
                assert!(log.contains("patch-link:"), "{arch} {nops}: {log}");
            }
            assert_eq!(Le::get_at::<u64>(image.commands(LC_ROUTINES_64)[0], 8), image.value("_first"), "{arch} {nops}");
            assert_eq!(*entry.get_or_insert(image.value("_entry")), image.value("_entry"), "{arch} {nops}");
        }
    }
}

/// At first only `_f` is demanded by the root, so the selected member
/// satisfies `_shared` as well. The changed root adds the competing `_shared`
/// demand before the bridge introduces `_f`.
#[test]
fn retaining_old_members_must_not_select_an_extra_provider() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        let r = Relinks::new(arch);
        let pad = r.t.asm(arch, PAD);
        let main = r.asm("main.s", ".data\n.globl _ref\n_ref: .quad _f\n");
        let earlier = r.asm("earlier.s", ".text\n.globl _shared\n_shared: ret\n");
        let selected = r.asm("selected.s", ".text\n.globl _f, _shared\n_f: ret\n_shared: ret\n");
        let bridge = r.asm("bridge.s", ".text\n.globl _c\n_c: ret\n.data\n.quad _f\n");
        let archive = r.archive("extra-provider.a", &[&earlier, &selected, &bridge]);
        let inputs: [&Path; 3] = [&pad, &main, &archive];
        let flags = ["-u", "_c"];
        for image in [r.warm(&inputs, &flags).0, r.other(true, &inputs, &flags)] {
            assert!(image.has("_f"), "{arch}");
        }
        r.asm("main.s", ".data\n.globl _ref\n_ref: .quad _shared\n");
        for cache in [true, false] {
            let out = r.incremental(&inputs, &flags, cache);
            assert!(!out.status.success(), "{arch} cache={cache}: must match the cold duplicate-definition failure");
            assert!(String::from_utf8_lossy(&out.stderr).contains("duplicate symbol"), "{arch} cache={cache}");
        }
        let (_, log) = r.t.link(arch, true, &inputs, &[&["-dylib"][..], &flags].concat(), false);
        assert!(log.contains("duplicate symbol"), "{arch}: {log}");
    }
}
