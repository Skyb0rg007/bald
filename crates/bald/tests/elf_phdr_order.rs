//! Program headers in the reference linker's order: GNU ld 2.44 run as ld
//! (DYNAMIC, NOTEs, TLS, GNU_PROPERTY, GNU_EH_FRAME, GNU_STACK, GNU_RELRO;
//! RISCV_ATTRIBUTES after PHDR and INTERP) and LLD 23 run as ld.lld (TLS,
//! DYNAMIC, GNU_RELRO, GNU_EH_FRAME, GNU_STACK, GNU_PROPERTY, NOTEs, then
//! RISCV_ATTRIBUTES). bald wrote GNU_RELRO, DYNAMIC, GNU_PROPERTY, NOTEs,
//! GNU_EH_FRAME, TLS, GNU_STACK in both personalities. The first test
//! compares only the order of the types both images have; the second which
//! PT_PHDR and PT_NOTE headers exist.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_elf::elf_script::system_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

/// The distinct program-header types of `image`, in table order.
fn order(image: &Path) -> Vec<String> {
    let mut types: Vec<String> = Vec::new();
    for line in readelf_stdout(&["-lW"], image).lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() > 2 && f[1].starts_with("0x") && types.last().is_none_or(|t| t != f[0]) {
            types.push(f[0].to_owned());
        }
    }
    types
}

/// `a` and `b` each restricted to the types both have.
fn common(a: &[String], b: &[String]) -> (Vec<String>, Vec<String>) {
    let keep = |x: &[String], y: &[String]| -> Vec<String> {
        x.iter().filter(|t| y.contains(t)).cloned().collect()
    };
    (keep(a, b), keep(b, a))
}

/// A directory with `ld`, `ld.bfd` and `ld.lld` all naming `program`, for
/// gcc's `-B`.
fn tool_dir(t: &TestDir, name: &str, program: &Path) -> String {
    let dir = t.path(name);
    std::fs::create_dir_all(&dir).unwrap();
    for tool in ["ld", "ld.bfd", "ld.lld"] {
        std::os::unix::fs::symlink(program, dir.join(tool)).unwrap();
    }
    format!("-B{}/", dir.display())
}

fn gcc(gcc: &str, tools: &str, fuse: &str, args: &[&str], out: &Path) {
    let output = Command::new(gcc)
        .env("BALD_CACHE", "off")
        .args([tools, fuse])
        .args(args)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{tools} {fuse} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn program_headers_follow_the_reference_order() {
    if !elf_x86_64_host() {
        return;
    }
    let Some(gnu) = system_ld() else {
        return;
    };
    let t = TestDir::new();
    let program = t.path("p.c");
    std::fs::write(
        &program,
        "#include <stdio.h>\n__thread int t = 3;\n__thread int tb;\n\
         int main(void) { printf(\"%d\\n\", t + tb); return 0; }\n",
    )
    .unwrap();
    let library = t.path("lib.c");
    std::fs::write(
        &library,
        "__thread int lt = 1;\nint f(void) { return lt; }\n",
    )
    .unwrap();
    let (program, library) = (program.to_str().unwrap(), library.to_str().unwrap());
    let gnu = which(gnu);
    let reference = [
        (tool_dir(&t, "gnu", &gnu), "-fuse-ld=bfd"),
        (
            tool_dir(&t, "lld", &reference_lld_path(Flavor::LdLld)),
            "-fuse-ld=lld",
        ),
    ];
    let ours = tool_dir(&t, "bald", &bald_executable());
    let configs: [&[&str]; 5] = [
        &["-static", "-no-pie", program],
        &["-no-pie", program],
        &["-pie", "-fPIE", program],
        &["-static-pie", "-fPIE", program],
        &["-shared", "-fPIC", library],
    ];
    for (tools, fuse) in &reference {
        for config in configs {
            let args = [&["-Wl,--build-id"][..], config].concat();
            let (theirs, mine) = (t.path("theirs"), t.path("ours"));
            gcc("gcc", tools, fuse, &args, &theirs);
            gcc("gcc", &ours, fuse, &args, &mine);
            let (mine, theirs) = common(&order(&mine), &order(&theirs));
            assert_eq!(mine, theirs, "{fuse} {config:?}");
        }
    }
    // RISC-V's attributes header: GNU ld puts it after PHDR and INTERP,
    // lld after everything else.
    let have = |tool: &str| Command::new(tool).arg("--version").output().is_ok();
    if have("riscv64-linux-gnu-gcc") && have("riscv64-linux-gnu-ld") {
        let riscv_gnu = tool_dir(&t, "riscv-gnu", &which("riscv64-linux-gnu-ld"));
        let args = [
            "-nostdlib",
            "-shared",
            "-fPIC",
            "-ftls-model=initial-exec",
            library,
        ];
        for (tools, fuse) in [
            (riscv_gnu.as_str(), "-fuse-ld=bfd"),
            (reference[1].0.as_str(), "-fuse-ld=lld"),
        ] {
            let (theirs, mine) = (t.path("theirs"), t.path("ours"));
            gcc("riscv64-linux-gnu-gcc", tools, fuse, &args, &theirs);
            gcc("riscv64-linux-gnu-gcc", &ours, fuse, &args, &mine);
            let (mine, theirs) = common(&order(&mine), &order(&theirs));
            assert!(theirs.iter().any(|t| t.starts_with("RISCV")), "{theirs:?}");
            assert_eq!(mine, theirs, "riscv {fuse}");
        }
    }
}

/// Each program header's type and the sections it covers, in table order.
fn segments(image: &Path) -> Vec<(String, Vec<String>)> {
    let text = readelf_stdout(&["-lW"], image);
    let types = text.lines().filter_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        (f.len() > 2 && f[1].starts_with("0x")).then(|| f[0].to_owned())
    });
    let mapping = text.split("Segment Sections...").nth(1).unwrap_or("");
    let sections = (mapping.lines().skip(1))
        .map(|line| line.split_whitespace().skip(1).map(str::to_owned).collect());
    types.zip(sections).collect()
}

/// PT_PHDR: GNU ld writes it only beside PT_INTERP (no shared library or
/// static PIE has one), lld whenever the headers are loaded, a static
/// executable's too. PT_NOTE: each covers a run of adjacent, equally aligned
/// notes, so lld's note order (the inputs', then `.note.gnu.build-id`, then
/// `.note.gnu.property`) gives a glibc program two of them, not three. GNU
/// ld 2.44's default script puts `.note.gnu.build-id` first and
/// `.note.ABI-tag` and `.note.package` after `.eh_frame`; the other notes
/// join the build ID, most aligned first (`.note.gnu.property`, then 8- and
/// 4-aligned input notes around the build ID): three. Without a build ID
/// they join the ABI tag instead. Each PT_NOTE's
/// sections, and the LOAD holding each note, are compared exactly against
/// 2.44; older GNU ld (Ubuntu's cross linkers are 2.42) has no notes in its
/// script, so nothing is compared with it. The images still run, and the
/// libraries still load, without PT_PHDR.
#[test]
fn program_header_and_note_headers_match_the_reference() {
    if !elf_x86_64_host() {
        return;
    }
    let Some(gnu) = system_ld() else {
        return;
    };
    let t = TestDir::new();
    let program = t.path("p.c");
    std::fs::write(
        &program,
        "#include <stdio.h>\n__thread int t = 3;\n\
         int main(void) { printf(\"%d\\n\", t); return 0; }\n",
    )
    .unwrap();
    let library = t.path("lib.c");
    std::fs::write(&library, "int f(void) { return 42; }\n").unwrap();
    let loader = t.path("dl.c");
    std::fs::write(
        &loader,
        "#include <dlfcn.h>\n#include <stdio.h>\n\
         int main(int c, char **v) { void *h = dlopen(v[1], RTLD_NOW);\n\
         if (!h) { puts(dlerror()); return 1; }\n\
         printf(\"%d\\n\", ((int (*)(void))dlsym(h, \"f\"))()); return 0; }\n",
    )
    .unwrap();
    let dl = t.path("dl");
    let built = Command::new("gcc").arg(&loader).arg("-o").arg(&dl).status();
    assert!(built.unwrap().success());
    let (program, library) = (program.to_str().unwrap(), library.to_str().unwrap());
    let ours = tool_dir(&t, "bald", &bald_executable());
    let lld = tool_dir(&t, "lld", &reference_lld_path(Flavor::LdLld));
    // Input notes aligned to 4 and 8, for GNU ld to sort around its own.
    let extra = t.path("notes.c");
    std::fs::write(
        &extra,
        r#"__asm__(".pushsection .note.four,\"a\",@note\n.p2align 2\n"
        ".long 4,4,1\n.asciz \"XYZ\"\n.long 0\n.popsection\n"
        ".pushsection .note.eight,\"a\",@note\n.p2align 3\n"
        ".long 4,8,1\n.asciz \"ABC\"\n.quad 0\n.popsection\n");
"#,
    )
    .unwrap();
    let extra_object = t.path("notes.o");
    let built = Command::new("gcc")
        .args(["-fcf-protection=full", "-c"])
        .arg(&extra)
        .arg("-o")
        .arg(&extra_object)
        .status();
    assert!(built.unwrap().success());
    let extra_object = extra_object.to_str().unwrap();
    let gnu_extras: [&[&str]; 3] = [
        &[],
        &[extra_object, r#"-Wl,--package-metadata={"a":1}"#],
        &[extra_object, "-Wl,--build-id=none"],
    ];
    // (driver, its GNU ld, flags giving it a GNU property note, native,
    // whether that ld's script places notes as 2.44's does)
    let mut targets = vec![(
        "gcc".to_owned(),
        tool_dir(&t, "gnu", &which(gnu)),
        "-fcf-protection=full",
        true,
        script_places_notes(&which(gnu)),
    )];
    let have = |tool: &str| Command::new(tool).arg("--version").output().is_ok();
    for cross in ["aarch64-linux-gnu", "riscv64-linux-gnu"] {
        let (cc, ld) = (format!("{cross}-gcc"), format!("{cross}-ld"));
        if have(&cc) && have(&ld) {
            let tools = tool_dir(&t, cross, &which(&ld));
            targets.push((cc, tools, "-O0", false, script_places_notes(&which(&ld))));
        }
    }
    let configs: [&[&str]; 5] = [
        &["-static", "-no-pie", program],
        &["-no-pie", program],
        &["-pie", "-fPIE", program],
        &["-static-pie", "-fPIE", program],
        &["-shared", "-fPIC", library],
    ];
    let phdr = |s: &[(String, Vec<String>)]| s.iter().any(|(ty, _)| ty == "PHDR");
    let notes = |s: &[(String, Vec<String>)]| -> Vec<Vec<String>> {
        let notes = s.iter().filter(|(ty, _)| ty == "NOTE");
        notes.map(|(_, sections)| sections.clone()).collect()
    };
    for (cc, gnu, property, native, script_notes) in &targets {
        for (tools, fuse) in [
            (gnu.as_str(), "-fuse-ld=bfd"),
            (lld.as_str(), "-fuse-ld=lld"),
        ] {
            let gnu = fuse.ends_with("bfd");
            let extras = &gnu_extras[..if *native && gnu { 3 } else { 1 }];
            let runs = configs
                .iter()
                .flat_map(|c| extras.iter().map(move |e| (*c, *e)));
            for (config, extra) in runs {
                // This riscv64 glibc has no rcrt1.o.
                if cc.starts_with("riscv") && config[0] == "-static-pie" {
                    continue;
                }
                let args = [&["-Wl,--build-id", property][..], extra, config].concat();
                let (theirs, mine) = (t.path("theirs"), t.path("ours"));
                gcc(cc, tools, fuse, &args, &theirs);
                gcc(cc, &ours, fuse, &args, &mine);
                let (theirs, mine) = (segments(&theirs), segments(&mine));
                let what = format!("{cc} {fuse} {config:?} {extra:?}");
                assert_eq!(phdr(&mine), phdr(&theirs), "PT_PHDR: {what}");
                if !gnu || *script_notes {
                    assert_eq!(notes(&mine), notes(&theirs), "PT_NOTE: {what}");
                }
                if gnu && *script_notes {
                    assert_eq!(note_loads(&mine), note_loads(&theirs), "LOAD: {what}");
                }
                if !native {
                    continue;
                }
                let shared = config[0] == "-shared";
                let run = if shared {
                    Command::new(&dl).arg(t.path("ours")).output()
                } else {
                    Command::new(t.path("ours")).output()
                };
                let stdout = String::from_utf8(run.unwrap().stdout).unwrap();
                assert_eq!(stdout, if shared { "42\n" } else { "3\n" }, "{what}");
            }
        }
    }
}

/// Each allocated note section and the index of the LOAD holding it.
fn note_loads(segments: &[(String, Vec<String>)]) -> Vec<(String, usize)> {
    let loads = segments.iter().filter(|(ty, _)| ty == "LOAD").enumerate();
    let notes = loads.flat_map(|(i, (_, sections))| {
        let notes = sections.iter().filter(|s| s.starts_with(".note"));
        notes.map(move |s| (s.clone(), i))
    });
    notes.collect()
}

/// Whether GNU ld `program`'s default script names `.note.ABI-tag`, as
/// 2.44's does; Ubuntu's 2.42 leaves it an orphan.
fn script_places_notes(program: &Path) -> bool {
    let output = Command::new(program).arg("--verbose").output().unwrap();
    String::from_utf8_lossy(&output.stdout).contains(".note.ABI-tag :")
}

/// The absolute path of `tool`, searched in `PATH` when it has no slash.
fn which(tool: &str) -> std::path::PathBuf {
    if tool.contains('/') {
        return tool.into();
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .map(|dir| dir.join(tool))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| panic!("{tool} not in PATH"))
}
