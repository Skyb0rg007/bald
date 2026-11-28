use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::segments;
use bald_test_support_macho::macho::{Md, assert_success, have_tools, sym_addr};
use std::path::{Path, PathBuf};
use std::process::Command;

struct Project {
    t: Md,
    arch: &'static str,
    chained: bool,
}

impl Project {
    fn new(arch: &'static str, chained: bool) -> Self {
        Self { t: Md::new(), arch, chained }
    }

    fn object(&self, name: &str, source: &str) {
        self.t.cc_for(if self.arch == "arm64" { "arm64-apple-macos11" } else { "x86_64-apple-macos11" }, name, source);
    }

    fn helper(&self, grow: bool, own_offset: Option<u32>) {
        let body = if self.arch == "arm64" {
            "nop\nnop\nmov w0,#42\nret\n".to_owned()
        } else {
            "nop\n".repeat(8) + "mov $42,%eax\nretq\n"
        };
        let pointer =
            own_offset.map_or_else(String::new, |offset| format!(".data\n.globl _own\n_own: .quad _helper+{offset}\n"));
        self.object(
            "helper.s",
            &format!(
                ".text\n.globl _helper\n_helper:\n{body}{}{pointer}.subsections_via_symbols\n",
                if grow { "nop\n".repeat(160) } else { String::new() },
            ),
        );
    }

    fn caller(&self, offset: u32, pointer: bool) {
        let jump = if self.arch == "arm64" { "b" } else { "jmp" };
        self.object("caller.s", &format!(
            ".text\n.globl _caller\n_caller:\n{jump} _helper+{}\n.data\n.globl _ptr\n_ptr: .quad _helper+{}\n.subsections_via_symbols\n",
            if pointer { 0 } else { offset }, if pointer { offset } else { 0 },
        ));
    }

    fn anchor(&self) {
        self.object(
            "anchor.s",
            &format!(
                ".text\n.globl _anchor\n_anchor:\n{}\n.subsections_via_symbols\n",
                if self.arch == "arm64" { "ret" } else { "retq" },
            ),
        );
    }

    fn link(&self, fresh: bool) -> (PathBuf, String) {
        let dir = self.t.path(if fresh { "fresh" } else { "cached" });
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("app.dylib");
        let version = if self.chained { "14" } else { "11" };
        let result = Command::new(bald_executable())
            .args([
                "--no-fork",
                "--stats",
                "--incremental",
                "-dylib",
                "-arch",
                self.arch,
                "-install_name",
                "/usr/lib/interior.dylib",
                "-platform_version",
                "macos",
                version,
                version,
            ])
            .arg(if self.chained { "-fixup_chains" } else { "-no_fixup_chains" })
            .args(["-o"])
            .arg(&out)
            .args([self.t.path("helper.o"), self.t.path("anchor.o"), self.t.path("caller.o")])
            .env("BALD_CACHE", if fresh { PathBuf::from("0") } else { self.t.path("cache") })
            .output()
            .unwrap();
        assert_success(&result, "incremental interior-reference link");
        (out, String::from_utf8_lossy(&result.stderr).into_owned())
    }

    fn verify(&self, image: &Path, pointer: bool, own: bool) {
        let bytes = std::fs::read(image).unwrap();
        let at = |address: u64| {
            segments(&bytes)
                .into_iter()
                .find_map(|segment| {
                    (address >= segment.vmaddr && address - segment.vmaddr < segment.filesize)
                        .then(|| (segment.fileoff + address - segment.vmaddr) as usize)
                })
                .unwrap()
        };
        let target = if pointer || own {
            // Classic images hold absolute pointers; chained pointers hold
            // an image-relative target in their low 36 bits.
            let value = Le::get_at::<u64>(&bytes, at(sym_addr(image, if own { "_own" } else { "_ptr" })));
            if self.chained {
                let base = segments(&bytes).iter().find(|s| s.name == "__TEXT").unwrap().vmaddr;
                base + (value & ((1 << 36) - 1))
            } else {
                value
            }
        } else {
            let site = sym_addr(image, "_caller");
            let field = at(site);
            if self.arch == "arm64" {
                let delta = (Le::get_at::<u32>(&bytes, field) << 6) as i32 >> 4;
                site.wrapping_add_signed(i64::from(delta))
            } else {
                assert_eq!(bytes[field], 0xe9);
                site.wrapping_add_signed(5 + i64::from(Le::get_at::<u32>(&bytes, field + 1) as i32))
            }
        };
        let expected =
            if self.arch == "arm64" { 0x5280_0540u32.to_le_bytes().to_vec() } else { vec![0xb8, 42, 0, 0, 0] };
        assert_eq!(
            &bytes[at(target)..at(target) + expected.len()],
            expected,
            "{}: displaced reference targets {target:#x}",
            self.arch
        );
    }

    fn matches_fresh(&self, pointer: bool, own: bool) {
        let (image, stats) = self.link(false);
        // Moving a body may pull its consumers into the patch. Check the
        // relocated target rather than requiring a full-link strategy.
        self.verify(&image, pointer, own);
        let (fresh, _) = self.link(true);
        self.verify(&fresh, pointer, own);
        assert!(
            stats.contains("patch-link") || std::fs::read(image).unwrap() == std::fs::read(fresh).unwrap(),
            "full fallback differs from a fresh link: {stats}"
        );
    }
}

fn projects(mut test: impl FnMut(Project)) {
    if !have_tools() {
        eprintln!("skipping: LLVM Mach-O tools unavailable");
        return;
    }
    for arch in ["x86_64", "arm64"] {
        for chained in [false, true] {
            test(Project::new(arch, chained));
        }
    }
}

#[test]
fn unchanged_displaced_references_prevent_entry_thunks() {
    for pointer in [false, true] {
        projects(|p| {
            p.helper(false, None);
            p.anchor();
            p.caller(8, pointer);
            let (image, _) = p.link(false);
            p.verify(&image, pointer, false);
            p.helper(true, None);
            p.matches_fresh(pointer, false);
        });
    }
}

#[test]
fn adding_a_displaced_reference_to_an_existing_thunk_relinks() {
    for pointer in [false, true] {
        projects(|p| {
            p.helper(false, None);
            p.anchor();
            p.caller(0, pointer);
            p.link(false);
            p.helper(true, None);
            let (_, stats) = p.link(false);
            assert!(stats.contains("patch-link"), "ordinary entry reference: {stats}");
            p.caller(8, pointer);
            p.matches_fresh(pointer, false);
        });
    }
}

#[test]
fn offsets_added_by_a_patch_pin_the_body_in_later_patches() {
    for pointer in [false, true] {
        projects(|p| {
            p.helper(false, None);
            p.anchor();
            p.caller(0, pointer);
            p.link(false);
            p.caller(8, pointer);
            let (image, stats) = p.link(false);
            assert!(stats.contains("patch-link"), "reference to an unmoved body: {stats}");
            p.verify(&image, pointer, false);
            p.helper(true, None);
            p.matches_fresh(pointer, false);
        });
    }
}

#[test]
fn new_own_displaced_references_prevent_entry_thunks() {
    projects(|p| {
        p.helper(false, Some(0));
        p.anchor();
        p.caller(0, false);
        p.link(false);
        p.helper(true, Some(8));
        p.matches_fresh(false, true);
    });
}

#[test]
fn entry_references_with_trailing_immediates_still_allow_thunks() {
    if !have_tools() {
        return;
    }
    for chained in [false, true] {
        let p = Project::new("x86_64", chained);
        p.helper(false, None);
        p.anchor();
        // SIGNED_1 carries an implicit -1 for the trailing immediate.
        p.object("caller.s", ".text\n.globl _caller\n_caller:\ncmpb $0,_helper(%rip)\njmp _helper\n.data\n.globl _ptr\n_ptr: .quad _helper\n.subsections_via_symbols\n");
        p.link(false);
        p.helper(true, None);
        let (_, stats) = p.link(false);
        assert!(stats.contains("patch-link"), "zero displacement became an interior reference: {stats}");
    }
}

/// Without `.subsections_via_symbols` a section is one atom: an edit that
/// grows its first function moves the second within the atom, re-placed
/// over its old self. The jump a patch would leave at the second's old
/// address would land in the first's new body: each name reaches its own
/// code, as in a fresh link.
#[test]
fn a_moved_name_inside_a_re_placed_atom_reaches_its_own_code() {
    projects(|p| {
        let (one, two, ret) = if p.arch == "arm64" {
            ("mov w0,#1\n", "mov w0,#2\n", "ret\n")
        } else {
            ("movl $1,%eax\n", "movl $2,%eax\n", "retq\n")
        };
        let helper = |pad: usize| {
            format!(
                ".text\n.globl _f, _g\n.p2align 4\n_f:\n{one}{}{ret}.p2align 4\n_g:\n{two}{ret}",
                "nop\n".repeat(pad)
            )
        };
        let jump = if p.arch == "arm64" { "b" } else { "jmp" };
        p.object("helper.s", &helper(0));
        p.anchor();
        p.object(
            "caller.s",
            &format!(".text\n.globl _caller\n_caller:\n{jump} _g\n.data\n.globl _ptr\n_ptr: .quad _f\n.subsections_via_symbols\n"),
        );
        p.link(false);
        p.object("helper.s", &helper(40));
        let (image, stats) = p.link(false);
        let (fresh, _) = p.link(true);
        let x86 = p.arch != "arm64";
        // The code a name reaches, through the jump a patch may leave where
        // it was: its first `size` bytes.
        let reached = |image: &Path, name: &str, size: usize| {
            let bytes = std::fs::read(image).unwrap();
            let offset = |at: u64| {
                let segment =
                    segments(&bytes).into_iter().find(|s| at >= s.vmaddr && at - s.vmaddr < s.filesize).unwrap();
                (segment.fileoff + at - segment.vmaddr) as usize
            };
            let mut at = sym_addr(image, name);
            for _ in 0..2 {
                let o = offset(at);
                if x86 && bytes[o] == 0xe9 {
                    at = at.wrapping_add_signed(5 + i64::from(Le::get_at::<u32>(&bytes, o + 1) as i32));
                } else if !x86 && Le::get_at::<u32>(&bytes, o) & 0xfc00_0000 == 0x1400_0000 {
                    at = at.wrapping_add_signed(i64::from((Le::get_at::<u32>(&bytes, o) << 6) as i32 >> 4));
                }
            }
            let o = offset(at);
            bytes[o..o + size].to_vec()
        };
        let (f, g) = if x86 { (5 + 40 + 1, 5 + 1) } else { (4 * 42, 8) };
        let context = format!("{} chained={}: {stats}", p.arch, p.chained);
        assert_eq!(reached(&image, "_f", f), reached(&fresh, "_f", f), "{context}");
        assert_eq!(reached(&image, "_g", g), reached(&fresh, "_g", g), "{context}");
    });
}

/// The assembler picks among `SIGNED`, `SIGNED_1`, `_2` and `_4` by the
/// field's value, not by what the instruction has after it:
/// `movl $7, _helper+3(%rip)` is `SIGNED_1` with -1, like `cmpb $0, _helper(%rip)`.
/// Only the instruction tells the displacement, and a nonzero one keeps
/// the body where the unchanged reference finds it.
#[test]
fn rip_relative_references_past_trailing_immediates_reach_the_body() {
    if !have_tools() {
        return;
    }
    for (store, offset) in
        [("movl $7, _helper+3(%rip)", 3), ("movl $7, _helper+4(%rip)", 4), ("movb $1, _helper+1(%rip)", 1)]
    {
        for chained in [false, true] {
            let p = Project::new("x86_64", chained);
            p.helper(false, None);
            p.anchor();
            p.object("caller.s", &format!(".text\n.globl _caller\n_caller:\n{store}\nret\n.subsections_via_symbols\n"));
            p.link(false);
            p.helper(true, None);
            let (image, stats) = p.link(false);
            let bytes = std::fs::read(&image).unwrap();
            let at = |address: u64| {
                let segment = segments(&bytes)
                    .into_iter()
                    .find(|s| address >= s.vmaddr && address - s.vmaddr < s.filesize)
                    .unwrap();
                (segment.fileoff + address - segment.vmaddr) as usize
            };
            // Both stores are a two-byte opcode and ModRM, the field, and
            // the immediate.
            let site = sym_addr(&image, "_caller");
            let length = if store.starts_with("movl") { 10 } else { 7 };
            let target = site.wrapping_add_signed(length + i64::from(Le::get_at::<u32>(&bytes, at(site) + 2) as i32));
            // `_helper`'s body starts with eight `nop`s; a thunk with a jump.
            assert_eq!(bytes[at(target - offset)], 0x90, "{store} chained={chained}: {stats}");
        }
    }
}
