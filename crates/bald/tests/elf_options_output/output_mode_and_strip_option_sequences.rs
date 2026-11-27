//! Sequences of two and three output-mode (`-shared`, `-pie`, `-no-pie`,
//! `-static`, `-r`) and strip/discard options: bald's output kind,
//! interpreter, symbols and debug sections match GNU ld 2.44's or LLD's, and
//! warm links match fresh ones.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;

const SOURCE: &str = ".text\n.globl _start\n_start: ret\n.globl global\nglobal: ret\nlocal: ret\n.Ltemporary: ret\n\
                      .data\n.quad global\n.section .debug_info,\"\",@progbits\n.byte 1,2,3,4\n";

fn input(t: &AsmLinks) -> String {
    t.obj_for("a", "x86_64-linux-gnu", &["-Wa,-L"], SOURCE)
}

fn sequences<'a>(options: &[&'a str], count: u32) -> Vec<Vec<&'a str>> {
    let total = options.len().pow(count);
    (0..total)
        .map(|mut index| {
            (0..count)
                .map(|_| {
                    let option = options[index % options.len()];
                    index /= options.len();
                    option
                })
                .collect()
        })
        .collect()
}

/// GNU can keep `-r`'s builtin header layout after `-no-pie`, leaving its
/// PHDR uncovered; a header-covering script keeps such mode comparisons
/// meaningful.
type Observed = Vec<(bool, Option<(u16, bool)>)>;

const MODES_SCRIPT: &str = "PHDRS { header PT_PHDR PHDRS; interp PT_INTERP; load PT_LOAD FILEHDR PHDRS; \
                            dynamic PT_DYNAMIC; } SECTIONS { . = SIZEOF_HEADERS; .interp : { *(.interp) } :load :interp \
                            .text : { *(.text*) } :load .data : { *(.data*) } :load \
                            .dynamic : { *(.dynamic) } :load :dynamic .bss : { *(.bss*) } :load }";

#[test]
fn output_mode_sequences_match_the_reference() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let obj = input(&t);
    t.write("modes.ld", MODES_SCRIPT);
    let options = ["-shared", "-pie", "-no-pie", "-static", "-r"];
    for flags in [sequences(&options, 2), sequences(&options, 3)].concat() {
        for pair in t.pairs() {
            let observe = |script: &[&str]| -> (Observed, String) {
                let mut reference_error = String::new();
                let observed = pair
                    .iter()
                    .enumerate()
                    .map(|(index, linker)| {
                        let image = format!("out{index}");
                        let args =
                            [&["--dynamic-linker=/lib64/ld-linux-x86-64.so.2"], script, &flags[..], &[&obj]].concat();
                        let output = t.link_to(linker, &image, &args, false);
                        if index == 0 {
                            reference_error = String::from_utf8_lossy(&output.stderr).into_owned();
                        }
                        let kind = output.status.success().then(|| {
                            let data = std::fs::read(t.path(&image)).unwrap();
                            (
                                u16::from_le_bytes([data[16], data[17]]),
                                Image::read(&t.path(&image)).segments.iter().any(|s| s.kind == 3),
                            )
                        });
                        (output.status.success(), kind)
                    })
                    .collect();
                (observed, reference_error)
            };
            let (mut observed, error) = observe(&[]);
            if error.contains("PHDR segment not covered by LOAD segment") {
                observed = observe(&["-T", "modes.ld"]).0;
            }
            assert_eq!(observed[0], observed[1], "{}: {flags:?}", pair[0].display());
        }
    }
}

#[test]
fn strip_and_discard_sequences_keep_the_reference_symbols() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    let obj = input(&t);
    let options = ["-s", "-S", "-x", "-X", "--discard-none"];
    for flags in [sequences(&options, 2), sequences(&options, 3)].concat() {
        for partial in [false, true] {
            for pair in t.pairs() {
                let observed: Vec<_> = pair
                    .iter()
                    .enumerate()
                    .map(|(index, linker)| {
                        let image = format!("out{index}");
                        let mode: &[&str] = if partial { &["-r"] } else { &[] };
                        t.link_to_ok(linker, &image, &[mode, &flags[..], &[&obj]].concat(), false);
                        let mut names: Vec<String> = t
                            .tool("readelf", &["-sW", &image])
                            .lines()
                            .filter(|line| {
                                line.trim_start().split(':').next().is_some_and(|n| n.parse::<u32>().is_ok())
                            })
                            .filter_map(|line| line.split_whitespace().last())
                            .filter(|name| ["global", "_start", "local", ".Ltemporary"].contains(name))
                            .map(str::to_owned)
                            .collect();
                        names.sort();
                        assert!(!t.tool("readelf", &["-rW", &image]).contains("bad symbol"), "{}", linker.display());
                        (names, t.tool("readelf", &["-SW", &image]).contains(".debug_info"))
                    })
                    .collect();
                assert_eq!(observed[0], observed[1], "{}: partial={partial} {flags:?}", pair[0].display());
            }
        }
    }
}

#[test]
fn warm_strip_and_mode_changes_match_fresh_links() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let obj = input(&t);
    std::fs::create_dir(t.path("fresh")).unwrap();
    let bald = t.bald("ld.lld");
    for flags in [
        &["-s"][..],
        &["-S"],
        &["-x"],
        &["--discard-none"],
        &["-pie"],
        &["-no-pie"],
        &["-r", "-s"],
        &["-r", "-S"],
        &["-r", "-x"],
        &["-r", "--discard-none"],
    ] {
        let args = [&["--incremental", "--stats"], flags, &[&obj]].concat();
        let warm = t.link_to_ok(&bald, "warm", &args, true);
        assert!(warm == t.link_to_ok(&bald, "fresh/warm", &args, false), "{flags:?}");
    }
}
