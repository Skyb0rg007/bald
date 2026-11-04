use bald_coff::CoffObject;
use bald_pe_write_plan::PeOptions;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

type Publics = BTreeMap<String, (String, bool)>;
fn run(command: &mut Command) -> Vec<u8> {
    let result = command.output().unwrap();
    assert!(result.status.success(), "{command:?}: {}", String::from_utf8_lossy(&result.stderr));
    result.stdout
}
fn publics(path: &Path) -> Publics {
    let dump = String::from_utf8(run(Command::new("llvm-pdbutil").args(["dump", "--publics"]).arg(path))).unwrap();
    let mut lines = dump.lines();
    let mut result = BTreeMap::new();
    while let Some(line) = lines.next() {
        if line.contains("S_PUB32") {
            let name = line.split('`').nth(1).unwrap().to_owned();
            let detail = lines.next().unwrap();
            result.insert(name, (detail.split("addr = ").nth(1).unwrap().to_owned(), detail.contains("function")));
        }
    }
    result
}
fn coff_publics(image: &[u8]) -> BTreeMap<String, (i16, u32, u16)> {
    let u32_at = |at| u32::from_le_bytes(image[at..at + 4].try_into().unwrap());
    let pe = u32_at(60) as usize;
    let start = u32_at(pe + 12) as usize;
    let count = u32_at(pe + 16) as usize;
    let strings = start + count * 18;
    let mut result = BTreeMap::new();
    let mut index = 0;
    while index < count {
        let at = start + index * 18;
        let name = if u32_at(at) == 0 { &image[strings + u32_at(at + 4) as usize..] } else { &image[at..at + 8] };
        let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
        if image[at + 16] == 2 {
            result.insert(
                String::from_utf8(name.to_vec()).unwrap(),
                (
                    i16::from_le_bytes(image[at + 12..at + 14].try_into().unwrap()),
                    u32_at(at + 8),
                    u16::from_le_bytes(image[at + 14..at + 16].try_into().unwrap()),
                ),
            );
        }
        index += 1 + usize::from(image[at + 17]);
    }
    result
}
#[test]
fn materialized_alternates_match_reference_publics_and_function_types() {
    let reference = std::env::var_os("BALD_REFERENCE_LLD").map(std::path::PathBuf::from).unwrap_or_else(|| {
        let root = String::from_utf8(run(Command::new("rustc").args(["--print", "sysroot"]))).unwrap();
        let version = String::from_utf8(run(Command::new("rustc").arg("-vV"))).unwrap();
        let host = version.lines().find_map(|line| line.strip_prefix("host: ")).unwrap();
        Path::new(root.trim())
            .join("lib/rustlib")
            .join(host)
            .join("bin")
            .join(format!("rust-lld{}", std::env::consts::EXE_SUFFIX))
    });
    let dir = tempfile::tempdir().unwrap();
    for (arch, machine, prefix) in [("x86_64", 0x8664, ""), ("i686", 0x14c, "_"), ("aarch64", 0xaa64, "")] {
        for case in ["used", "unused", "override", "data", "forced"] {
            let data = case == "data";
            let used = case == "used" || data;
            let source = format!(
                "{}\n#pragma comment(linker, \"/alternatename:{prefix}hook={prefix}hook_default\")\n{}\n{}\n__declspec(dllexport) int call_hook(void) {{ return {} + 1; }}\n",
                if data {
                    "int hook_default = 5;"
                } else {
                    "__declspec(noinline) int hook_default(void) { return 5; }"
                },
                if data { "extern int hook;" } else { "int hook(void);" },
                if case == "override" {
                    "int hook(void) { return 9; }".to_owned()
                } else if case == "forced" {
                    format!("#pragma comment(linker, \"/include:{prefix}hook\")")
                } else {
                    String::new()
                },
                if data {
                    "hook"
                } else if used || case == "override" {
                    "hook()"
                } else {
                    "hook_default()"
                }
            );
            let file = dir.path().join("input.c");
            let object = dir.path().join("input.obj");
            std::fs::write(&file, source).unwrap();
            run(Command::new("clang")
                .args(["-target", &format!("{arch}-pc-windows-msvc"), "-O1", "-c"])
                .arg(&file)
                .arg("-o")
                .arg(&object));
            let bytes = std::fs::read(&object).unwrap();
            let objects = [CoffObject::parse("input.obj", &bytes).unwrap()];
            let pdb = dir.path().join("ours.pdb");
            let opts = PeOptions {
                machine,
                image_base: if machine == 0x14c { 0x400000 } else { 0x180000000 },
                dll: true,
                entry: String::new(),
                pdb_path: Some(pdb.to_str().unwrap().into()),
                coff_symbols: true,
                runtime_pseudo_reloc: false,
                stdcall: bald_pe_write_types::StdcallExports { msvc: true, ..Default::default() },
                ..PeOptions::default()
            };
            let mut timer = bald_timing::Timer::new(false, false, std::time::Instant::now(), None, None);
            let output = bald_pe_write_link::link_with_pdb_timed(&objects, &[], &opts, &mut timer, None).unwrap();
            std::fs::write(&pdb, output.pdb.unwrap()).unwrap();
            let reference_pdb = dir.path().join("ref.pdb");
            run(Command::new(&reference)
                .args(["-flavor", "link", "/dll", "/noentry", "/debug", "/debug:symtab"])
                .arg(format!("/pdb:{}", reference_pdb.display()))
                .arg(format!("/out:{}", dir.path().join("ref.dll").display()))
                .arg(&object));
            let ours = publics(&pdb);
            let expected = publics(&reference_pdb);
            let key = format!("{prefix}hook");
            let target = format!("{prefix}hook_default");
            assert_eq!(ours.keys().collect::<Vec<_>>(), expected.keys().collect::<Vec<_>>(), "{arch}/{case}");
            let coff = coff_publics(&output.image);
            assert_eq!(ours.contains_key(&key), case != "unused", "{arch}/{case}");
            if case != "unused" {
                assert_eq!(ours[&key].1, !data, "{arch}/{case}");
                assert_eq!(ours[&key].0 == ours[&target].0, case != "override", "{arch}/{case}");
                assert_eq!(coff[&key].2, if data { 0 } else { 0x20 }, "{arch}/{case}");
                assert_eq!(coff[&key] == coff[&target], case != "override", "{arch}/{case}");
            } else {
                assert!(!coff.contains_key(&key));
            }
        }
    }
}
