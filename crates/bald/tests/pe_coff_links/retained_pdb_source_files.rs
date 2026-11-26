//! A retained PDB keeps each module's source-file list, checksums and line
//! file references equal to lld-link's and to a fresh link's, as headers are
//! renamed, dropped, reordered and debug info disappears.

use crate::lld_link_fixture::ARCHES;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use std::collections::BTreeMap;
use std::path::PathBuf;

type Modules = BTreeMap<String, Vec<String>>;

/// Module source files and line-file identities from `--files --modules -l`,
/// ignoring addresses and stream numbers.
fn decode(f: &Fixture, linker: Linker, name: &str, inputs: &[&PathBuf], incremental: bool) -> (Modules, Modules) {
    let pdb = format!("/pdb:{name}.pdb");
    let mut flags = vec!["/debug:full", "/opt:noref,noicf", &pdb];
    if incremental {
        flags.extend(["/incremental", "--stats"]);
    }
    f.link(linker, name, inputs, &flags);
    let dump = f.tool("llvm-pdbutil", &["dump", "--files", "--modules", "-l", &format!("{name}.pdb")]);
    let dump = String::from_utf8_lossy(&dump.stdout).into_owned();
    let (mut mode, mut module) = ("", String::new());
    let (mut files, mut lines, mut counts) = (Modules::new(), Modules::new(), BTreeMap::new());
    for line in dump.lines() {
        if let heading @ ("Modules" | "Files" | "Lines") = line.trim() {
            mode = heading;
            continue;
        }
        if let Some((_, rest)) = line.split_once("| `")
            && line.trim_start().starts_with("Mod ")
        {
            let path = rest.split('`').next().unwrap();
            module = path.rsplit(['/', '\\']).next().unwrap().to_owned();
            match mode {
                "Files" => drop(files.insert(module.clone(), Vec::new())),
                "Lines" => drop(lines.insert(module.clone(), Vec::new())),
                _ => {}
            }
        }
        if mode == "Modules"
            && let Some((_, count)) = line.split_once("# files: ")
        {
            let count: String = count.chars().take_while(char::is_ascii_digit).collect();
            counts.insert(module.clone(), count.parse::<usize>().unwrap());
        }
        if mode == "Files"
            && let Some(source) = line.strip_prefix("- ")
        {
            files.get_mut(&module).unwrap().push(source.to_owned());
        }
        if mode == "Lines" && line.contains("(MD5:") {
            lines.get_mut(&module).unwrap().push(line.trim().to_owned());
        }
    }
    for (module, sources) in &files {
        assert_eq!(counts[module], sources.len(), "{dump}");
        for identity in lines.get(module).into_iter().flatten() {
            let (file, checksum) = identity.split_once(" (MD5: ").unwrap();
            assert!(sources.contains(&format!("(MD5: {checksum} {file}")), "{identity}:\n{dump}");
        }
    }
    (files, lines)
}

#[test]
fn retained_pdb_source_lists_follow_header_edits() {
    if !available(&["llvm-pdbutil"]) {
        return;
    }
    let mut f = Fixture::new();
    for arch in ARCHES {
        let target = format!("{}-windows-msvc", arch.name());
        let objects = [f.path("one.obj"), f.path("two.obj")];
        let steps = [
            (Some("shared.h"), Some("shared.h"), false),
            (Some("renamed.h"), Some("shared.h"), false),
            (Some("renamed.h"), None, false),
            (None, None, true),
            (Some("shared.h"), Some("shared.h"), true),
        ];
        for (step, (first, second, reverse)) in steps.into_iter().enumerate() {
            for header in ["shared.h", "renamed.h"] {
                std::fs::write(f.path(header), format!("static int helper(void) {{ return {}; }}\n", step + 42))
                    .unwrap();
            }
            for (i, header) in [first, second].into_iter().enumerate() {
                let object = objects[i].display().to_string();
                if step == 3 && i == 1 {
                    std::fs::write(f.path("two-no-debug.s"), ".data\n.globl anonymous\nanonymous:.long 42\n").unwrap();
                    f.tool("clang", &["-target", &target, "-c", "two-no-debug.s", "-o", &object]);
                    continue;
                }
                let file = match (i, step) {
                    (0, 2) => "renamed-one.c",
                    (0, _) => "one.c",
                    _ => "two.c",
                };
                let function = if i == 0 { "entry" } else { "other" };
                let source = match header {
                    Some(header) => format!("#include \"{header}\"\nint {function}(void) {{ return helper(); }}\n"),
                    None => format!("int {function}(void) {{ return {step}; }}\n"),
                };
                std::fs::write(f.path(file), source).unwrap();
                f.tool("clang", &["-target", &target, "-g", "-gcodeview", "-O0", "-c", file, "-o", &object]);
            }
            let mut inputs: Vec<&PathBuf> = objects.iter().collect();
            if reverse {
                inputs.reverse();
            }
            let expected = decode(&f, Linker::Lld, "pdb-ref", &inputs, false);
            f.cache = Some(f.path("cache"));
            let warm = decode(&f, Linker::Bald, "pdb-warm", &inputs, true);
            f.cache = None;
            let fresh = decode(&f, Linker::Bald, "pdb-fresh", &inputs, false);
            assert_eq!(warm, expected, "{arch:?} step {step}");
            assert_eq!(warm, fresh, "{arch:?} step {step}");
        }
    }
}
