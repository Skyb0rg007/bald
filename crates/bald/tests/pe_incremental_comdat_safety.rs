//! Definition selection and private data must follow current inputs after edits.
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, assert_ok, read_at_rva, readobj, stderr, tools};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Target(&'static str);
impl Target {
    fn arm(&self) -> bool {
        self.0.starts_with("aarch64")
    }
    fn narrow(&self) -> bool {
        self.0.starts_with("i686")
    }
    fn name(&self, name: &str) -> String {
        format!("{}{name}", if self.narrow() { "_" } else { "" })
    }
    fn function(&self, name: &str, value: u32, selection: Option<&str>) -> String {
        let symbol = self.name(name);
        let section = selection.map_or_else(
            || ".text\n".into(),
            |s| format!(".section .text${name},\"xr\",{s},{symbol}\n"),
        );
        let body = if self.arm() {
            format!("mov w0,#{value}; ret")
        } else {
            format!("mov ${value},%eax; ret")
        };
        format!("{section}.globl {symbol}\n{symbol}: {body}\n")
    }
    fn object(&self, t: &P, name: &str, source: &str) -> PathBuf {
        t.cc_flags(self.0, name, source, &[])
    }
    fn word(&self) -> &'static str {
        if self.narrow() { ".long" } else { ".quad" }
    }
    fn base(&self) -> u64 {
        if self.narrow() { 0x400000 } else { 0x140000000 }
    }
}
const TARGETS: &[&str] = &[
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
    "i686-pc-windows-msvc",
];

fn link(t: &P, inputs: &[&Path], fresh: bool, exported: &str) -> Output {
    link_options(t, inputs, fresh, exported, &[])
}
fn link_options(t: &P, inputs: &[&Path], fresh: bool, exported: &str, options: &[&str]) -> Output {
    let directory = t.path(if fresh { "fresh" } else { "live" });
    std::fs::create_dir_all(&directory).unwrap();
    Command::new(bald_executable())
        .args([
            "--no-fork",
            "--stats",
            "/incremental",
            "/nodefaultlib",
            "/safeseh:no",
            "/entry:entry",
            "/subsystem:console",
        ])
        .arg(format!("/export:{exported}"))
        .arg(format!("/out:{}", directory.join("app.exe").display()))
        .args(inputs)
        .args(options)
        .env_remove("BALD_INTERNAL_TEST_PE_REPLACE")
        .env(
            "BALD_CACHE",
            if fresh {
                "0".into()
            } else {
                t.path("cache").into_os_string()
            },
        )
        .output()
        .unwrap()
}
fn image(t: &P, fresh: bool) -> PathBuf {
    t.path(if fresh {
        "fresh/app.exe"
    } else {
        "live/app.exe"
    })
}
fn export(image: &Path, name: &str) -> u64 {
    readobj(&["--coff-exports"], image)
        .split("Export {")
        .skip(1)
        .find(|block| {
            block
                .lines()
                .any(|line| line.trim() == format!("Name: {name}"))
        })
        .unwrap()
        .lines()
        .find_map(|line| line.trim().strip_prefix("RVA: 0x"))
        .map(|rva| u64::from_str_radix(rva, 16).unwrap())
        .unwrap()
}
fn function_value(target: &Target, image: &Path, name: &str) -> u32 {
    let mut at = export(image, name);
    for _ in 0..8 {
        let bytes = read_at_rva(image, at, 8);
        if target.arm() {
            let instruction = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            if instruction & 0xfc000000 == 0x14000000 {
                let delta = ((instruction << 6) as i32 >> 4) as i64;
                at = at.wrapping_add_signed(delta);
                continue;
            }
            assert_eq!(instruction & 0xffe0001f, 0x52800000);
            return (instruction >> 5) & 0xffff;
        }
        if bytes[0] == 0xe9 {
            at = at.wrapping_add_signed(
                5 + i64::from(i32::from_le_bytes(bytes[1..5].try_into().unwrap())),
            );
            continue;
        }
        assert_eq!(bytes[0], 0xb8);
        return u32::from_le_bytes(bytes[1..5].try_into().unwrap());
    }
    panic!("cyclic entry thunks")
}
fn pointer_value(target: &Target, image: &Path) -> u32 {
    let bytes = read_at_rva(
        image,
        export(image, "pointer"),
        if target.narrow() { 4 } else { 8 },
    );
    let address = if target.narrow() {
        u64::from(u32::from_le_bytes(bytes.try_into().unwrap()))
    } else {
        u64::from_le_bytes(bytes.try_into().unwrap())
    };
    u32::from_le_bytes(
        read_at_rva(image, address - target.base(), 4)
            .try_into()
            .unwrap(),
    )
}

#[test]
fn a_new_comdat_definition_reconsiders_the_previous_provider() {
    if !tools() {
        return;
    }
    for &triple in TARGETS {
        let target = Target(triple);
        for archive in [false, true] {
            let t = P::new();
            let entry = target.object(
                &t,
                "entry.s",
                &(target.function("entry", 0, None)
                    + &target.function("shared", 0, Some("discard"))
                    + ".section .rdata,\"dr\"\n.space 4096\n"),
            );
            let original =
                target.function("other", 0, None) + &target.function("shared", 0, Some("discard"));
            let edited = target.object(&t, "edited.s", &original);
            let provider = target.object(
                &t,
                "provider.s",
                &target.function("foo", 41, (!archive).then_some("discard")),
            );
            let provider = if archive {
                t.llvm_ar("provider.lib", &[&provider])
            } else {
                provider
            };
            let inputs = [&entry as &Path, &edited, &provider];
            assert_ok(&link(&t, &inputs, false, "foo"));
            assert_eq!(function_value(&target, &image(&t, false), "foo"), 41);
            target.object(
                &t,
                "edited.s",
                &(original.clone() + &target.function("foo", 42, Some("discard"))),
            );
            assert_ok(&link(&t, &inputs, false, "foo"));
            assert_ok(&link(&t, &inputs, true, "foo"));
            assert_eq!(function_value(&target, &image(&t, true), "foo"), 42);
            assert_eq!(function_value(&target, &image(&t, false), "foo"), 42);
            // A new independent COMDAT must still patch, even when this object
            // edits the body of a losing copy of `shared`.
            target.object(
                &t,
                "edited.s",
                &(target.function("other", 0, None)
                    + &target.function("shared", 99, Some("discard"))
                    + &target.function("foo", 43, Some("discard"))
                    + &target.function("independent", 1, Some("discard"))),
            );
            let output = link(&t, &inputs, false, "foo");
            assert_ok(&output);
            assert!(
                stderr(&output).contains("pe-replace:"),
                "{}",
                stderr(&output)
            );
            assert_eq!(function_value(&target, &image(&t, false), "foo"), 43);
        }
    }
}

#[test]
fn retained_comdat_pointers_cannot_keep_rewritten_private_data() {
    if !tools() {
        return;
    }
    for &triple in TARGETS {
        let target = Target(triple);
        for grow in [false, true] {
            let t = P::new();
            let entry = target.object(
                &t,
                "entry.s",
                &(target.function("entry", 0, None) + ".section .rdata,\"dr\"\n.space 4096\n"),
            );
            let pointer = format!(
                ".section .rdata$pointer,\"dr\",discard,{}\n.globl {}\n{}: {} local\n",
                target.name("pointer"),
                target.name("pointer"),
                target.name("pointer"),
                target.word()
            );
            let source = |value, padding, include| {
                format!(
                    "{}.data\nlocal: .long {value}\n.space {padding}\n{}",
                    target.function("other", 0, None),
                    if include { pointer.as_str() } else { "" }
                )
            };
            let edited = target.object(&t, "edited.s", &source(42, 0, true));
            let alternate = target.object(
                &t,
                "alternate.s",
                &(".data\nlocal: .long 42\n".to_owned() + &pointer),
            );
            let inputs = [&entry as &Path, &edited, &alternate];
            assert_ok(&link(&t, &inputs, false, "pointer,DATA"));
            if grow {
                target.object(&t, "edited.s", &source(42, 4096, true));
                let output = link(&t, &inputs, false, "pointer,DATA");
                assert_ok(&output);
                assert!(
                    stderr(&output).contains("pe-replace:"),
                    "{}",
                    stderr(&output)
                );
                assert_eq!(pointer_value(&target, &image(&t, false)), 42);
            }
            target.object(
                &t,
                "edited.s",
                &source(7, if grow { 4096 } else { 0 }, false),
            );
            assert_ok(&link(&t, &inputs, false, "pointer,DATA"));
            assert_ok(&link(&t, &inputs, true, "pointer,DATA"));
            assert_eq!(pointer_value(&target, &image(&t, true)), 42);
            assert_eq!(pointer_value(&target, &image(&t, false)), 42);
        }
    }
}

#[test]
fn duplicate_comdat_edits_keep_the_fresh_link_diagnostic() {
    if !tools() {
        return;
    }
    for &triple in TARGETS {
        let target = Target(triple);
        for (change_selection, moved) in [(false, false), (true, false), (true, true)] {
            let t = P::new();
            let entry = target.object(
                &t,
                "entry.s",
                &(target.function("entry", 0, None) + ".section .rdata,\"dr\"\n.space 4096\n"),
            );
            let original = target.function("other", 0, None)
                + &if change_selection {
                    target.function("foo", 41, Some("discard"))
                } else {
                    String::new()
                };
            let edited = target.object(&t, "edited.s", &original);
            let provider = target.object(
                &t,
                "provider.s",
                &target.function(
                    "foo",
                    41,
                    Some(if change_selection {
                        "discard"
                    } else {
                        "one_only"
                    }),
                ),
            );
            let inputs = [&entry as &Path, &edited, &provider];
            assert_ok(&link(&t, &inputs, false, "foo"));
            if moved {
                target.object(&t, "edited.s", &(original + ".space 4096\n"));
                let output = link(&t, &inputs, false, "foo");
                assert_ok(&output);
                assert!(
                    stderr(&output).contains("pe-replace:"),
                    "{}",
                    stderr(&output)
                );
                assert_eq!(function_value(&target, &image(&t, false), "foo"), 41);
            }
            target.object(
                &t,
                "edited.s",
                &(target.function("other", 0, None)
                    + &target.function("foo", 42, Some("one_only"))),
            );
            let fresh = link(&t, &inputs, true, "foo");
            assert!(!fresh.status.success(), "{}", stderr(&fresh));
            let cached = link(&t, &inputs, false, "foo");
            assert!(
                !cached.status.success(),
                "cached link hid a COMDAT error: {}",
                stderr(&cached)
            );
            assert!(
                stderr(&cached).contains(if change_selection {
                    "conflicting COMDAT"
                } else {
                    "duplicate COMDAT"
                }),
                "{}",
                stderr(&cached)
            );
        }
    }
}

#[test]
fn collected_shared_sections_do_not_block_independent_body_patches() {
    if !tools() {
        return;
    }
    for &triple in TARGETS {
        let target = Target(triple);
        let t = P::new();
        let dead = target.function("dead", 0, Some("discard"));
        let entry = target.object(
            &t,
            "entry.s",
            &(target.function("entry", 0, None) + &dead + ".section .rdata,\"dr\"\n.space 4096\n"),
        );
        let edited = target.object(&t, "edited.s", &(target.function("foo", 41, None) + &dead));
        let inputs = [&entry as &Path, &edited];
        let options = ["/opt:ref,noicf"];
        assert_ok(&link_options(&t, &inputs, false, "foo", &options));
        target.object(&t, "edited.s", &(target.function("foo", 42, None) + &dead));
        let output = link_options(&t, &inputs, false, "foo", &options);
        assert_ok(&output);
        assert!(
            stderr(&output).contains("pe-replace:"),
            "{}",
            stderr(&output)
        );
        assert_ok(&link_options(&t, &inputs, true, "foo", &options));
        assert_eq!(function_value(&target, &image(&t, false), "foo"), 42);
        assert_eq!(function_value(&target, &image(&t, true), "foo"), 42);
    }
}

#[test]
fn private_data_proofs_clear_when_the_shared_section_stops_using_them() {
    if !tools() {
        return;
    }
    for &triple in TARGETS {
        let target = Target(triple);
        let t = P::new();
        let stable = target.name("stable");
        let entry = target.object(
            &t,
            "entry.s",
            &(target.function("entry", 0, None)
                + &format!(
                    ".section .rdata,\"dr\"\n.globl {stable}\n{stable}: .long 42\n.space 4096\n"
                )),
        );
        let pointer = |to: &str| {
            format!(
                ".section .rdata$pointer,\"dr\",discard,{}\n.globl {}\n{}: {} {to}\n",
                target.name("pointer"),
                target.name("pointer"),
                target.name("pointer"),
                target.word()
            )
        };
        let source = |value, to: Option<&str>| {
            target.function("other", 0, None)
                + &format!(".data\nlocal: .long {value}\n")
                + &to.map_or_else(String::new, pointer)
        };
        let edited = target.object(&t, "edited.s", &source(42, Some("local")));
        let alternate = target.object(
            &t,
            "alternate.s",
            &(".data\nlocal: .long 42\n".to_owned() + &pointer("local")),
        );
        let inputs = [&entry as &Path, &edited, &alternate];
        assert_ok(&link(&t, &inputs, false, "pointer,DATA"));
        for to in [Some(stable.as_str()), None] {
            target.object(&t, "edited.s", &source(7, to));
            let output = link(&t, &inputs, false, "pointer,DATA");
            assert_ok(&output);
            assert!(
                stderr(&output).contains("pe-replace:"),
                "{}",
                stderr(&output)
            );
            assert_eq!(pointer_value(&target, &image(&t, false)), 42);
        }
        assert_ok(&link(&t, &inputs, true, "pointer,DATA"));
        assert_eq!(pointer_value(&target, &image(&t, true)), 42);
    }
}

#[test]
fn native_archive_additions_refresh_future_import_choices() {
    if !tools() {
        return;
    }
    for (&triple, native_first) in TARGETS.iter().flat_map(|t| [(t, true), (t, false)]) {
        let target = Target(triple);
        let t = P::new();
        let provider = target.object(&t, "provider.s", &target.function("foo", 99, None));
        let import = t.path("provider.lib");
        assert_ok(
            &Command::new(bald_executable())
                .args([
                    "--no-fork",
                    "/dll",
                    "/noentry",
                    "/nodefaultlib",
                    "/safeseh:no",
                    "/export:foo",
                ])
                .arg(format!("/out:{}", t.path("provider.dll").display()))
                .arg(format!("/implib:{}", import.display()))
                .arg(provider)
                .env("BALD_CACHE", "0")
                .output()
                .unwrap(),
        );
        let entry_source =
            target.function("entry", 0, None) + ".section .rdata,\"dr\"\n.space 32768\n";
        let entry = target.object(&t, "entry.s", &entry_source);
        let keeper = target.object(&t, "keeper.s", &target.function("keeper", 42, None));
        let unused = target.object(&t, "unused.s", &target.function("unused", 0, None));
        let archive = t.llvm_ar("native.lib", &[&keeper, &unused]);
        let inputs = if native_first {
            [&entry as &Path, &archive, &import]
        } else {
            [&entry as &Path, &import, &archive]
        };
        assert_ok(&link(&t, &inputs, false, "keeper"));
        target.object(
            &t,
            "unused.s",
            &(target.function("unused", 0, None) + &target.function("foo", 42, None)),
        );
        t.llvm_ar("native.lib", &[&keeper, &unused]);
        let edited = link(&t, &inputs, false, "keeper");
        assert_ok(&edited);
        if !native_first {
            assert!(
                stderr(&edited).contains("patch-link:"),
                "{}",
                stderr(&edited)
            );
        }
        let call = if target.arm() {
            "bl foo"
        } else if target.narrow() {
            "call _foo"
        } else {
            "call foo"
        };
        target.object(&t, "entry.s", &(entry_source + ".text\n" + call + "\n"));
        let output = link(&t, &inputs, false, "keeper");
        assert_ok(&output);
        assert_ok(&link(&t, &inputs, true, "keeper"));
        for fresh in [true, false] {
            let imports = readobj(&["--coff-imports"], &image(&t, fresh));
            assert!(
                imports.contains("Symbol: foo") != native_first,
                "{triple} fresh={fresh} native_first={native_first} chose the wrong provider: {}",
                stderr(&output)
            );
        }
    }
}
