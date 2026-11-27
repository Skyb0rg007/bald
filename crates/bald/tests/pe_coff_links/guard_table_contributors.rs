//! Control-flow-guard tables as their contributors come and go across warm
//! incremental links, load-config size warnings, per-table target
//! eligibility and malformed `.symidx` rows, against the reference lld-link.

use crate::lld_link_fixture::Image;
use crate::warm_fresh_links::Twins;

const FEAT: &str = ".def @feat.00; .scl 3; .type 0; .endef\n.globl @feat.00\n.set @feat.00,0x4801\n";
const ARCHES: [&str; 3] = ["x86_64", "i686", "aarch64"];

/// The prefix, pointer directive and width of `arch`.
fn shape(arch: &str) -> (&'static str, &'static str, u32) {
    if arch == "i686" { ("_", ".long", 4) } else { ("", ".quad", 8) }
}

/// A 0x140-byte `_load_config_used` with `table`'s address and count at
/// `field`, then `tail` and zeros, after `@feat.00` when `feat`.
fn config(twins: &Twins, arch: &str, size: u32, field: u32, table: &str, tail: &str, feat: bool) -> String {
    let (prefix, word, width) = shape(arch);
    let rest = 0x140 - field - 2 * width - if tail.is_empty() { 0 } else { 4 };
    twins.obj(
        "config",
        &format!(
            "{}.section .rdata$config,\"dr\"\n.p2align 3\n.globl {prefix}_load_config_used\n{prefix}_load_config_used:\n\
             .long {size}\n.zero {}\n{word} {prefix}__{table}_table,{prefix}__{table}_count\n{tail}.zero {rest}\n",
            if feat { FEAT } else { "" },
            field - 4
        ),
        arch,
    )
}

/// The load config's size, and the value of `width` bytes at `field`.
fn config_field(image: &str, twins: &Twins, field: u32, width: usize) -> (u32, u64) {
    let image = Image::load(&twins.path(image));
    let (config, size) = image.directory(10);
    (size, image.integer(config + field, width))
}

#[test]
fn guard_fids_follow_their_contributors_through_comdat_and_merge_edits() {
    let Some(twins) = Twins::new(&[]) else { return };
    let bald = twins.bald("lld-link");
    for arch in ARCHES {
        let (prefix, _, width) = shape(arch);
        let call = if arch == "aarch64" { "bl" } else { "call" };
        let main = twins.obj(
            "entry",
            &format!(
                "{FEAT}.text\n.def {prefix}entry; .scl 2; .type 32; .endef\n.globl {prefix}entry\n{prefix}entry:{call} {prefix}target\nret\n"
            ),
            arch,
        );
        let winners: Vec<String> = (0..2)
            .map(|n| {
                let source = format!(
                    "{FEAT}.section .text$target,\"xr\",discard,{prefix}target\n.def {prefix}target; .scl 2; .type 32; .endef\n\
                     .globl {prefix}target\n{prefix}target:\n{}ret\n",
                    "nop\n".repeat(n)
                );
                twins.obj(&format!("winner{n}"), &source, arch)
            })
            .collect();
        let (table_field, flags_field) = if width == 4 { (0x50, 0x58) } else { (0x80, 0x90) };
        let guard_flags = format!(".long {prefix}__guard_flags\n");
        let config = config(&twins, arch, 0x140, table_field, "guard_fids", &guard_flags, true);
        for merge in [false, true] {
            let mut flags = vec![
                "/entry:entry",
                "/subsystem:console",
                "/nodefaultlib",
                "/guard:cf",
                "/safeseh:no",
                "/opt:ref,noicf",
                "/timestamp:0",
            ];
            if merge {
                flags.push("/merge:.rdata=.text");
            }
            for (step, owners) in
                [[true, true], [false, true], [false, false], [true, false], [true, true]].iter().enumerate()
            {
                let hints: Vec<String> = owners
                    .iter()
                    .enumerate()
                    .map(|(index, &present)| {
                        let row = if present { format!(".symidx {prefix}target\n") } else { String::new() };
                        twins.obj(
                            &format!("hint{index}"),
                            &format!("{FEAT}.globl {prefix}target\n.section .gfids$y,\"dr\"\n{row}"),
                            arch,
                        )
                    })
                    .collect();
                let mut args: Vec<&str> = flags.clone();
                args.extend([main.as_str(), &config, &hints[0], &hints[1]]);
                if step % 2 == 0 {
                    args.extend([winners[0].as_str(), &winners[1]]);
                } else {
                    args.extend([winners[1].as_str(), &winners[0]]);
                }
                let log = twins.compare(&bald, &args, true);
                twins.link_ok(&twins.lld_link(), &args, "ref");
                for image in ["out", "ref"] {
                    let loaded = Image::load(&twins.path(image));
                    let (config, size) = loaded.directory(10);
                    assert_eq!(size, 0x140);
                    let count = loaded.integer(config + table_field + width, width as usize);
                    let what = (arch, merge, owners, image);
                    assert_eq!(count, 1 + u64::from(owners.iter().any(|&owner| owner)), "{what:?}");
                    let table = (loaded.integer(config + table_field, width as usize) - loaded.base) as u32;
                    let values: Vec<u32> =
                        (0..count as u32).map(|index| loaded.integer(table + index * 4, 4) as u32).collect();
                    assert!(values.windows(2).all(|pair| pair[0] < pair[1]), "{what:?}: {values:?}");
                    assert_eq!(loaded.integer(config + flags_field, 4) & 0x500, 0x500, "{what:?}");
                    for rva in values {
                        loaded.backing(rva, 1);
                    }
                }
                if step > 0 {
                    let routes =
                        ["patch-link:", "fell back", "declined:", "ignoring '/incremental' because REF is enabled"];
                    assert!(routes.iter().any(|route| log.contains(route)), "{log}");
                }
            }
        }
    }
}

/// Only the declared size controls these warnings: the guard fields stay
/// valid, and the other guard tables and their counts are empty.
#[test]
fn load_config_size_warnings_refresh_after_size_edits() {
    let Some(twins) = Twins::new(&[]) else { return };
    let bald = twins.bald("lld-link");
    let warnings = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|line| line.contains("warning:") && line.contains("load_config_used"))
            .map(|line| line.split_once("warning:").unwrap().1.to_owned())
            .collect()
    };
    for arch in ARCHES {
        let (prefix, _, _) = shape(arch);
        let (table_field, ends) = if arch == "i686" { (0x50, [0x5c, 0x78, 0xac]) } else { (0x80, [0x94, 0xc0, 0x118]) };
        let entry = twins.obj(
            "entry",
            &format!(".text\n.def {prefix}entry; .scl 2; .type 32; .endef\n.globl {prefix}entry\n{prefix}entry:ret\n"),
            arch,
        );
        let flags = [
            "/entry:entry",
            "/subsystem:console",
            "/nodefaultlib",
            "/guard:cf,longjmp,ehcont",
            "/safeseh:no",
            "/timestamp:0",
        ];
        let sizes = [&[0x140, 0x20, 0x20, 0x140][..], &ends.map(|end| end - 1), &ends, &[0x140]].concat();
        for size in sizes {
            let config =
                config(&twins, arch, size, table_field, "guard_fids", &format!(".long {prefix}__guard_flags\n"), false);
            let args = [&flags[..], &[entry.as_str(), &config]].concat();
            let log = twins.compare(&bald, &args, true);
            let fresh = twins.link(&bald, &[&args[..], &["/incremental"]].concat(), "fresh/out", false);
            assert!(fresh.status.success());
            let found = warnings(&log);
            assert_eq!(found, warnings(&String::from_utf8_lossy(&fresh.stderr)), "{arch} {size:#x}");
            let names = ["GuardFlags", "GuardLongJumpTargetCount", "GuardEHContinuationCount"];
            let missing = if size == 0x140 { None } else { names.iter().zip(ends).find(|&(_, end)| size < end) };
            assert_eq!(!found.is_empty(), missing.is_some(), "{arch} {size:#x}: {log}");
            if let Some((name, _)) = missing {
                assert!(found[0].contains(name), "{found:?}");
            }
        }
    }
}

/// Explicit compiler metadata and implicit address-taken function discovery
/// have different rules; LLD is the per-table oracle.
#[test]
fn each_guard_table_admits_the_targets_lld_admits() {
    let Some(twins) = Twins::new(&[]) else { return };
    let flags = [
        "/entry:entry",
        "/subsystem:console",
        "/nodefaultlib",
        "/guard:cf,longjmp,ehcont",
        "/safeseh:no",
        "/opt:noref",
    ];
    for (kind, field, table) in [
        (".gfids$y", 0x80, "fids"),
        (".giats$y", 0xa0, "iat"),
        (".gljmp$y", 0xb0, "longjmp"),
        (".gehcont$y", 0x108, "eh_cont"),
    ] {
        let config = config(&twins, "x86_64", 0x140, field, &format!("guard_{table}"), "", true);
        for (executable, typed, local) in (0..8).map(|bits| (bits & 4 != 0, bits & 2 != 0, bits & 1 != 0)) {
            let source = format!(
                "{FEAT}.text\n.def entry; .scl 2; .type 32; .endef\n.globl entry\nentry:ret\n\
                 .section .target,\"{}\"\n.def target; .scl {}; .type {}; .endef\n{}target:ret\n.section {kind},\"dr\"\n.symidx target\n",
                if executable { "xr" } else { "dw" },
                if local { 3 } else { 2 },
                if typed { 32 } else { 0 },
                if local { "" } else { ".globl target\n" },
            );
            let object = twins.obj("eligibility", &source, "x86_64");
            let args = [&flags[..], &[object.as_str(), &config]].concat();
            let counts: Vec<u64> = [twins.lld_link(), twins.bald("lld-link")]
                .iter()
                .map(|linker| {
                    twins.link_ok(linker, &args, "eligibility");
                    config_field("eligibility", &twins, field + 8, 8).1
                })
                .collect();
            assert_eq!(counts[0], counts[1], "{kind} {executable} {typed} {local}");
        }
    }
}

/// The table's raw bytes in `object`: its symbol table offset and count,
/// the index of the first auxiliary row, and the section header row and raw
/// data offset of `name`.
fn layout(object: &[u8], name: &str) -> (u32, usize, usize, usize) {
    let word = |at: usize| u32::from_le_bytes(object[at..at + 4].try_into().unwrap());
    let (symbols, count) = (word(8) as usize, word(12));
    let mut index = 0;
    let auxiliary = loop {
        assert!(index < count as usize, "no auxiliary row");
        let rows = usize::from(object[symbols + index * 18 + 17]);
        if rows > 0 {
            break index + 1;
        }
        index += rows + 1;
    };
    let sections = usize::from(u16::from_le_bytes([object[2], object[3]]));
    let row = (0..sections)
        .map(|index| 20 + index * 40)
        .find(|&row| {
            let short = &object[row..row + 8];
            let short = &short[..short.iter().position(|&byte| byte == 0).unwrap_or(8)];
            let full = match short.strip_prefix(b"/") {
                Some(offset) => {
                    let start =
                        symbols + count as usize * 18 + std::str::from_utf8(offset).unwrap().parse::<usize>().unwrap();
                    object[start..].split(|&byte| byte == 0).next().unwrap()
                }
                None => short,
            };
            full == name.as_bytes()
        })
        .expect("metadata section missing");
    (count, auxiliary, row, word(row + 20) as usize)
}

/// LLD skips auxiliary rows silently, and ignores a malformed index section
/// or an out-of-range index with a warning. These are accepted inputs; the
/// emitted guard counts and diagnostics must match.
#[test]
fn guard_rows_naming_auxiliary_short_or_missing_symbols_match_lld() {
    let Some(twins) = Twins::new(&[]) else { return };
    let bald = twins.bald("lld-link");
    let kinds = [
        (".gfids$y", "guard_fids", 0x50, 0x80),
        (".giats$y", "guard_iat", 0x68, 0xa0),
        (".gljmp$y", "guard_longjmp", 0x70, 0xb0),
        (".gehcont$y", "guard_eh_cont", 0xa4, 0x108),
        (".sxdata", "safe_se_handler", 0x40, 0),
    ];
    for arch in ARCHES {
        let (prefix, _, width) = shape(arch);
        for (kind, table, pe32_field, pe64_field) in kinds {
            if kind == ".sxdata" && arch != "i686" {
                continue;
            }
            let field = if width == 4 { pe32_field } else { pe64_field };
            let source = format!(
                "{FEAT}.text\n.globl {prefix}entry\n{prefix}entry:ret\n.globl {prefix}target\n{prefix}target:ret\n\
                 .section {kind},\"dr\"\n.symidx {prefix}target\n"
            );
            let good = std::fs::read(twins.path(&twins.obj("good", &source, arch))).unwrap();
            let config = config(&twins, arch, 0x140, field, table, "", true);
            let (count, auxiliary, row, raw) = layout(&good, kind);
            let edited = |at: usize, value: u32| {
                let mut bytes = good.clone();
                bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
                bytes
            };
            let cases = [
                ("good", good.clone(), false),
                ("auxiliary", edited(raw, auxiliary as u32), false),
                ("short", edited(row + 16, 3), true),
                ("missing", edited(raw, count + 99), true),
                ("good-again", good.clone(), false),
            ];
            for merge in [false, true] {
                let mut flags = vec![
                    "/entry:entry",
                    "/subsystem:console",
                    "/nodefaultlib",
                    "/guard:cf,longjmp,ehcont",
                    if kind == ".sxdata" { "/safeseh" } else { "/safeseh:no" },
                    "/timestamp:0",
                ];
                if merge {
                    flags.push("/merge:.rdata=.text");
                }
                flags.extend(["bad.obj", &config]);
                let mut baseline = 0;
                for (label, payload, warn) in &cases {
                    let what = (arch, kind, merge, label);
                    std::fs::write(twins.path("bad.obj"), payload).unwrap();
                    let log = twins.compare(&bald, &flags, true);
                    let reference = twins.link(&twins.lld_link(), &flags, "reference", false);
                    let reference_log = String::from_utf8_lossy(&reference.stderr);
                    assert!(reference.status.success(), "{what:?}: {reference_log}");
                    for diagnostic in [log.as_str(), &reference_log] {
                        let warnings: Vec<&str> =
                            diagnostic.lines().filter(|line| line.contains("symbol table index")).collect();
                        assert_eq!(!warnings.is_empty(), *warn, "{what:?}: {diagnostic}");
                        if *warn {
                            assert!(warnings.iter().any(|warning| warning.contains(kind)), "{what:?}: {diagnostic}");
                        }
                    }
                    let counts: Vec<u64> = ["out", "reference"]
                        .map(|image| {
                            let (size, count) = config_field(image, &twins, field + width, width as usize);
                            assert_eq!(size, 0x140);
                            count
                        })
                        .to_vec();
                    assert_eq!(counts[0], counts[1], "{what:?}");
                    match *label {
                        "good" => {
                            baseline = counts[0];
                            assert!(baseline > 0);
                        }
                        "good-again" => assert_eq!(counts[0], baseline, "{what:?}"),
                        _ => assert_eq!(counts[0], baseline - 1, "{what:?}"),
                    }
                }
            }
        }
    }
}
