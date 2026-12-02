//! Bitcode files holding several LLVM modules (`llvm-cat -b`), and modules
//! whose serialized symbol tables are missing or corrupt, through direct,
//! archive and partial routes of bald and LLD.

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::have;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_lto::helper::native_helper;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Modules {
    t: AsmLinks,
    lld: PathBuf,
}

impl Modules {
    /// `first.bc` (calling `second`), `second.bc` (returning 41), `unused.bc`
    /// and `start.o`, whose `_start` exits with `first()`.
    fn ready() -> Option<Self> {
        if !elf_x86_64_host() {
            eprintln!("skipping: needs an x86-64 Linux ELF host");
            return None;
        }
        let tools = ["clang", "as", "llvm-cat", "llvm-ar", "llvm-nm", "llvm-dis", "llvm-as", "llvm-bcanalyzer"];
        if !have(&tools) || native_helper(&bald_bfd_executable()).is_none() {
            return None;
        }
        let modules = Self { t: AsmLinks::new(), lld: reference_lld_path(Flavor::LdLld) };
        for (name, text) in [
            ("first", "extern int second(void); int first(void){return second()+1;}"),
            ("second", "__attribute__((noinline,used)) int second(void){return 41;}"),
            ("unused", "int third(void){return 13;}"),
        ] {
            modules.bitcode(name, &[], text);
        }
        modules.t.write(
            "start.s",
            ".text\n.globl _start\n_start: call first\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n",
        );
        modules.tool("as", &["start.s", "-o", "start.o"]);
        Some(modules)
    }

    /// bald under its own and the ld.lld personality, then LLD.
    fn linkers(&self) -> [PathBuf; 3] {
        [self.t.bald("ld.bfd"), self.t.bald("ld.lld"), self.lld.clone()]
    }

    fn is_bald(&self, linker: &Path) -> bool {
        *linker != self.lld
    }

    fn tool(&self, program: &str, args: &[&str]) -> String {
        self.t.tool(program, args)
    }

    /// `<name>.c` compiled with `clang -flto -O1 <flags>` into `<name>.bc`.
    fn bitcode(&self, name: &str, flags: &[&str], text: &str) {
        self.t.write(&format!("{name}.c"), text);
        let (source, output) = (format!("{name}.c"), format!("{name}.bc"));
        self.tool("clang", &[&["-flto", "-O1"], flags, &["-c", &source, "-o", &output]].concat());
    }

    fn native(&self, name: &str, text: &str) {
        self.t.write(&format!("{name}.c"), text);
        self.tool("clang", &["-O1", "-c", &format!("{name}.c"), "-o", &format!("{name}.o")]);
    }

    fn run(&self, linker: &Path, args: &[&str], cache: &str) -> (bool, String) {
        let cache = if cache == "0" { "0".into() } else { self.t.path(cache).into_os_string() };
        let output = self.t.run_cached(linker, args, cache);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(!stderr.contains("panicked"), "{} {args:?}:\n{stderr}", linker.display());
        (output.status.success(), stderr)
    }

    /// `linker [--threads=1 -m elf_x86_64] <flags> <inputs> -o <output>`,
    /// which must succeed; its stderr.
    fn link_cached(&self, linker: &Path, inputs: &[&str], flags: &[&str], output: &str, cache: &str) -> String {
        let own: &[&str] = if self.is_bald(linker) { &["--threads=1", "-m", "elf_x86_64"] } else { &[] };
        let args = [own, flags, inputs, &["-o", output]].concat();
        let (success, stderr) = self.run(linker, &args, cache);
        assert!(success, "{} {args:?}:\n{stderr}", linker.display());
        stderr
    }

    fn link(&self, linker: &Path, inputs: &[&str], flags: &[&str], output: &str) -> String {
        self.link_cached(linker, inputs, flags, output, "0")
    }

    /// `linker [--threads=1] <args>`, which must fail; its stderr.
    fn fails(&self, linker: &Path, args: &[&str]) -> String {
        let own: &[&str] = if self.is_bald(linker) { &["--threads=1"] } else { &[] };
        let args = [own, args].concat();
        let (success, stderr) = self.run(linker, &args, "0");
        assert!(!success, "{} {args:?} succeeded", linker.display());
        stderr
    }

    fn exits_42(&self, image: &str, what: &str) {
        assert_eq!(self.t.exit_code(image), Some(42), "{what}");
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.t.path(name)).unwrap()
    }
}

/// `payload` behind a bitcode wrapper header.
fn wrapped(payload: &[u8]) -> Vec<u8> {
    let header = [0x0b17_c0de, 0, 20, payload.len() as u32, 0x0100_0007];
    [header.iter().flat_map(|word: &u32| word.to_le_bytes()).collect(), payload.to_vec()].concat()
}

fn definitions(stderr: &str, name: &str) -> usize {
    stderr.lines().filter(|line| line.ends_with(&format!("definition of {name}"))).count()
}

#[test]
fn later_modules_are_not_hidden_by_the_first_summary() {
    let Some(m) = Modules::ready() else { return };
    let [bald, _, lld] = m.linkers();
    for count in [2, 3] {
        let mut cat = vec!["-b", "first.bc", "second.bc"];
        if count == 3 {
            cat.push("unused.bc");
        }
        m.tool("llvm-cat", &[&cat[..], &["-o", "all.bc"]].concat());
        let raw = m.read("all.bc");
        for wrap in [false, true] {
            std::fs::write(m.t.path("all.bc"), if wrap { wrapped(&raw) } else { raw.clone() }).unwrap();
            let _ = std::fs::remove_file(m.t.path("all.a"));
            m.tool("llvm-ar", &["rcs", "all.a", "all.bc"]);
            let names = m.tool("llvm-nm", &["all.bc"]);
            assert!(names.contains("first") && names.contains("second"), "{names}");
            for input in ["all.bc", "all.a"] {
                for partial in [None, Some(&bald), Some(&lld)] {
                    let what = format!("count={count} wrapped={wrap} {input} partial={partial:?}");
                    let mut selected = vec!["start.o", input];
                    if let Some(partial) = partial {
                        m.link(partial, &selected, &["-r"], "partial.o");
                        selected = vec!["partial.o"];
                    }
                    for last in [&bald, &lld] {
                        m.link(last, &selected, &["-static"], "out");
                        m.exits_42("out", &what);
                        let table = m.tool("llvm-nm", &["out"]);
                        assert!(table.contains("first") && table.contains("second"), "{what}: {table}");
                    }
                }
            }
        }
    }
}

/// A later module's dependent library calls an otherwise unused IR
/// definition, which merely appending that library after codegen loses.
#[test]
fn later_dependency_requests_replay_original_ir_and_selected_members() {
    let Some(m) = Modules::ready() else { return };
    let sources = [
        (
            "first",
            "extern int second(void); int first(void){return second()+1;} __attribute__((noinline)) int preserved(void){return 34;} int unneeded_by_dependency(void){return 99;} __attribute__((weak,noinline)) int choice(void){return 7;} int shared_common;",
        ),
        ("second", "#pragma comment(lib, \"extra\")\nextern int dep(void); int second(void){return dep()+1;}"),
        (
            "extra",
            "extern int preserved(void), shared_common; int choice(void){return 6;} int dep(void){return preserved()+choice()+shared_common;}",
        ),
        (
            "unselected",
            "#pragma comment(lib, \"missing_dependency_must_stay_lazy\")\nint never_called(void){return 19;}",
        ),
    ];
    for (name, text) in sources {
        m.bitcode(name, &["-fcommon"], text);
    }
    m.tool("clang", &["-O1", "-c", "extra.c", "-o", "extra.o"]);
    m.tool("llvm-cat", &["-b", "first.bc", "second.bc", "-o", "all.bc"]);
    // llvm-cat removes the fast summary even for one module.
    m.tool("llvm-cat", &["-b", "unselected.bc", "-o", "unselected-container.bc"]);
    m.tool("llvm-ar", &["rcs", "all.a", "all.bc", "unselected-container.bc", "unselected.bc"]);
    m.native(
        "tail",
        "#pragma comment(lib, \"extra\")\nextern int preserved(void), shared_common; extern int choice(void); int tail(void){return preserved()+choice()+shared_common;}",
    );
    m.tool("llvm-ar", &["rcs", "libtail.a", "tail.o"]);
    let routes: [&[&str]; 3] = [&["first.bc", "second.bc"], &["all.bc"], &["all.a"]];
    let [bald, _, lld] = m.linkers();
    for provider in ["extra.o", "extra.bc"] {
        if provider == "extra.bc" {
            m.bitcode(
                "extra",
                &[],
                "#pragma comment(lib, \"tail\")\nextern int tail(void); int choice(void){return 6;} int dep(void){return tail();}",
            );
        }
        let _ = std::fs::remove_file(m.t.path("libextra.a"));
        m.tool("llvm-ar", &["rcs", "libextra.a", provider]);
        for inputs in routes {
            for linker in m.linkers() {
                let what = format!("{provider} {inputs:?} {}", linker.display());
                m.link(&linker, &[&["start.o"], inputs].concat(), &["-static", "-L."], "out");
                m.exits_42("out", &what);
                let args = [&["-static", "-L.", "--no-dependent-libraries", "start.o"], inputs, &["-o", "disabled"]];
                assert!(m.fails(&linker, &args.concat()).contains("dep"), "{what}");
            }
        }
        let mut traced = None;
        for inputs in routes {
            let flags = ["-static", "-L.", "-y", "first", "-y", "preserved"];
            let stderr = m.link(&bald, &[&["start.o"], inputs].concat(), &flags, "out");
            let counts = [definitions(&stderr, "first"), definitions(&stderr, "preserved")];
            match traced {
                None => assert!(counts.iter().all(|count| *count > 0), "{stderr}"),
                Some(traced) => assert_eq!(counts, traced, "{inputs:?}: {stderr}"),
            }
            traced = Some(counts);
            m.exits_42("out", &format!("{provider} traced {inputs:?}"));
        }
        for producer in [&bald, &lld] {
            m.link(producer, &["start.o", "all.bc"], &["-r", "-L."], "partial.o");
            for consumer in [&bald, &lld] {
                m.link(consumer, &["partial.o"], &["-static", "-L."], "out");
                m.exits_42("out", &format!("{provider} {} then {}", producer.display(), consumer.display()));
            }
        }
    }
    std::fs::create_dir(m.t.path("dso")).unwrap();
    m.t.write("tail-dso.c", "extern int preserved(void); int tail(void){return preserved()+6;}");
    m.t.write("extra-dso.c", "extern int tail(void); int dep(void){return tail();}");
    m.tool("clang", &["-shared", "-fPIC", "-nostdlib", "tail-dso.c", "-Wl,-soname,libtail.so", "-o", "dso/libtail.so"]);
    m.tool(
        "clang",
        &["-shared", "-fPIC", "-nostdlib", "extra-dso.c", "-Ldso", "-Wl,--no-as-needed", "-ltail"]
            .into_iter()
            .chain(["-Wl,-rpath,$ORIGIN", "-Wl,-soname,libextra.so", "-o", "dso/libextra.so"])
            .collect::<Vec<_>>(),
    );
    let dso = m.t.path("dso");
    let dso = dso.to_str().unwrap();
    let search = format!("-L{dso}");
    let dynamic = ["-pie", &search, "--dynamic-linker=/lib64/ld-linux-x86-64.so.2", "-rpath", dso, "-rpath-link", dso];
    for inputs in routes {
        for linker in m.linkers() {
            // GNU's LLVMgold plugin and LLD can omit an unannotated callback
            // used only by an indirect DSO; export it explicitly.
            let flags = [&dynamic[..], &["-L.", "--export-dynamic-symbol=preserved"]].concat();
            m.link(&linker, &[&["start.o"], inputs].concat(), &flags, "out");
            let symbols = m.tool("llvm-nm", &["-D", "out"]);
            let what = format!("{inputs:?} {}", linker.display());
            assert!(symbols.contains("preserved") && !symbols.contains("unneeded_by_dependency"), "{what}: {symbols}");
            m.exits_42("out", &what);
        }
    }
    // Linking succeeds without an explicit export, as with GNU LLVMgold and
    // LLD, but codegen has dropped the callback the loader still needs.
    for linker in m.linkers() {
        m.link(&linker, &["start.o", "all.bc"], &dynamic, "out");
        assert!(!m.tool("llvm-nm", &["-D", "out"]).contains("preserved"), "{}", linker.display());
        let split = Command::new(m.t.path("out")).output().unwrap();
        assert_eq!(split.status.code(), Some(127), "{}", linker.display());
        assert!(String::from_utf8_lossy(&split.stderr).contains("undefined symbol: preserved"));
    }
}

/// The SYMTAB blob `llvm-bcanalyzer --dump --show-binary-blobs` prints,
/// decoding its escapes.
fn symbol_table_blob(dump: &str) -> Vec<u8> {
    let block = &dump[dump.find("<SYMTAB_BLOCK").unwrap()..];
    let mut chars = block[block.find("blob data = '").unwrap() + 13..].chars();
    let mut blob = Vec::new();
    while let Some(c) = chars.next() {
        match c {
            '\'' => return blob,
            '\\' => match chars.next().unwrap() {
                'x' => {
                    let digits: String = chars.by_ref().take(2).collect();
                    blob.push(u8::from_str_radix(&digits, 16).unwrap());
                }
                'n' => blob.push(b'\n'),
                't' => blob.push(b'\t'),
                'r' => blob.push(b'\r'),
                other => blob.extend(other.to_string().bytes()),
            },
            other => blob.extend(other.to_string().bytes()),
        }
    }
    panic!("unterminated blob")
}

/// `llvm-dis` text of `path` without its module ID or input paths.
fn ir(m: &Modules, path: &str) -> String {
    let text = m.tool("llvm-dis", &[path, "-o", "-"]);
    let mut lines = Vec::new();
    for line in text.lines().filter(|line| !line.starts_with("; ModuleID =")) {
        let mut kept = String::new();
        let mut rest = line;
        while let Some(at) = rest.find("path: \"") {
            kept.push_str(&rest[..at]);
            kept.push_str("path: \"<input>\"");
            let tail = &rest[at + 7..];
            rest = &tail[tail.find('"').map_or(tail.len(), |end| end + 1)..];
        }
        kept.push_str(rest);
        lines.push(kept);
    }
    lines.join("\n")
}

/// LLVM's IR decoder ignores the serialized linker tables, so corrupting
/// them keeps the program; bald must reconstruct the symbol summary and its
/// dependency metadata, at any thread count and with a warm cache.
#[test]
fn corrupt_serialized_tables_reconstruct_valid_ir() {
    let Some(m) = Modules::ready() else { return };
    m.bitcode(
        "second",
        &[],
        "#pragma comment(lib, \"extra\")\nextern int dep(void); int second(void){return dep()+1;}",
    );
    m.native("extra", "int dep(void){return 40;}");
    m.tool("llvm-ar", &["rcs", "libextra.a", "extra.o"]);
    let original = m.read("second.bc");
    let table = symbol_table_blob(&m.tool("llvm-bcanalyzer", &["--dump", "--show-binary-blobs", "second.bc"]));
    assert!(table.len() >= 76);
    let found: Vec<usize> =
        original.windows(table.len()).enumerate().filter(|(_, w)| *w == table).map(|(i, _)| i).collect();
    assert_eq!(found.len(), 1);
    let at = found[0];
    let word = |offset: usize| u32::from_le_bytes(table[offset..offset + 4].try_into().unwrap()) as usize;
    assert!(word(72) > 0);
    let mutations = [
        ("version", 0, 99),
        ("modules", 16, 2),
        ("symbols_range", 28, 0xffff_fff0),
        ("symbols_count", 32, 0xffff_ffff),
        ("symbol_name", word(28), 0xffff_ffff),
        ("dependency_count", 72, 0xffff_ffff),
        ("dependency_name", word(68), 0xffff_ffff),
    ];
    let expected_ir = ir(&m, "second.bc");
    let bald = m.t.bald("ld.bfd");
    for (label, field, value) in mutations {
        let mut data = original.clone();
        data[at + field..at + field + 4].copy_from_slice(&u32::to_le_bytes(value));
        for wrap in [false, true] {
            let what = format!("{label} wrapped={wrap}");
            let payload = if wrap { wrapped(&data) } else { data.clone() };
            std::fs::write(m.t.path("mutant.bc"), &payload).unwrap();
            assert_eq!(ir(&m, "mutant.bc"), expected_ir, "{what}");
            m.tool("llvm-dis", &["mutant.bc", "-o", "canonical.ll"]);
            m.tool("llvm-as", &["canonical.ll", "-o", "canonical.bc"]);
            m.link(&m.lld, &["start.o", "first.bc", "canonical.bc"], &["-static", "-L."], "reference");
            m.exits_42("reference", &what);
            let valid = if wrap { wrapped(&original) } else { original.clone() };
            std::fs::write(m.t.path("valid.bc"), &valid).unwrap();
            m.tool("llvm-ar", &["rcs", "valid.a", "valid.bc"]);
            let archive = m.read("valid.a");
            let at = archive.windows(valid.len()).position(|w| w == valid).unwrap();
            assert!(archive[at + 1..].windows(valid.len()).all(|w| w != valid), "{what}");
            // Keep a valid independently generated archive index; the
            // reference archiver is not asked to interpret corrupt tables.
            std::fs::write(m.t.path("mutant.a"), [&archive[..at], &payload, &archive[at + valid.len()..]].concat())
                .unwrap();
            for input in ["mutant.bc", "mutant.a"] {
                for (workers, cache) in [(1, "0"), (4, "0"), (1, "cache"), (1, "cache")] {
                    let threads = format!("--threads={workers}");
                    let flags = ["-static", "-L.", "--verbose", &threads];
                    let stderr = m.link_cached(&bald, &["start.o", "first.bc", input], &flags, "out", cache);
                    assert!(stderr.contains("reconstructing LLVM symbol summary"), "{what} {input}: {stderr}");
                    assert!(
                        stderr.contains("replaying LTO after reconstructed dependency metadata"),
                        "{what}: {stderr}"
                    );
                    m.exits_42("out", &what);
                }
            }
            std::fs::write(m.t.path("mutant.bc"), &valid).unwrap();
            let flags = ["-static", "-L.", "--verbose"];
            let stderr = m.link_cached(&bald, &["start.o", "first.bc", "mutant.bc"], &flags, "out", "cache");
            assert!(!stderr.contains("reconstructing LLVM symbol summary"), "{what}: {stderr}");
            m.exits_42("out", &what);
        }
    }
}

/// A metadata-only module's dependent library is required when the module
/// is loaded eagerly or through `--whole-archive`, but not from a lazy
/// archive member nothing selects.
#[test]
fn metadata_only_requests_obey_eager_lazy_and_whole_archive_scope() {
    let Some(m) = Modules::ready() else { return };
    m.bitcode("meta", &[], "#pragma comment(lib, \"required_missing_dependency\")\n");
    m.tool("llvm-cat", &["-b", "meta.bc", "-o", "opaque-meta.bc"]);
    m.tool("llvm-ar", &["rcs", "meta.a", "opaque-meta.bc"]);
    m.t.write("native.s", ".text\n.globl first\nfirst: mov $42,%eax; ret\n.section .note.GNU-stack,\"\",@progbits\n");
    m.tool("as", &["native.s", "-o", "native.o"]);
    for linker in m.linkers() {
        for inputs in [&["meta.bc"][..], &["opaque-meta.bc"], &["--whole-archive", "meta.a"]] {
            let args = [&["-static", "start.o", "native.o"], inputs, &["-o", "bad"]].concat();
            let stderr = m.fails(&linker, &args);
            assert!(stderr.contains("required_missing_dependency"), "{} {inputs:?}: {stderr}", linker.display());
        }
        m.link(&linker, &["start.o", "native.o", "meta.a"], &["-static"], "out");
        m.exits_42("out", &linker.display().to_string());
    }
}

#[test]
fn explicit_and_pattern_roots_select_reconstructed_archive_symbols() {
    let Some(m) = Modules::ready() else { return };
    m.tool("llvm-cat", &["-b", "unused.bc", "-o", "opaque-third.bc"]);
    m.tool("llvm-ar", &["rcs", "third.a", "opaque-third.bc"]);
    m.t.write("native.s", ".text\n.globl first\nfirst: mov $42,%eax; ret\n.section .note.GNU-stack,\"\",@progbits\n");
    m.tool("as", &["native.s", "-o", "native.o"]);
    for linker in m.linkers() {
        for flags in [["-u", "third"].as_slice(), &["--undefined-glob=th*"]] {
            let what = format!("{} {flags:?}", linker.display());
            m.link(&linker, &["start.o", "native.o", "third.a"], &[&["-static"], flags].concat(), "out");
            assert!(m.tool("llvm-nm", &["out"]).contains("third"), "{what}: reconstructed definition disappeared");
            m.exits_42("out", &what);
        }
    }
}

/// LLD coalesces identical modules within one llvm-cat container, but every
/// frontend rejects independent conflicting input files; bald also rejects
/// the duplicate inside one container.
#[test]
fn duplicate_definitions_in_a_later_module_are_diagnosed() {
    let Some(m) = Modules::ready() else { return };
    let duplicate = |stderr: &str| {
        let lower = stderr.to_lowercase();
        lower.contains("duplicate") || lower.contains("multiply defined")
    };
    m.tool("llvm-cat", &["-b", "first.bc", "second.bc", "second.bc", "-o", "duplicate.bc"]);
    let bald = m.t.bald("ld.bfd");
    let stderr = m.fails(&bald, &["-m", "elf_x86_64", "-r", "duplicate.bc", "-o", "bad.o"]);
    assert!(duplicate(&stderr), "{stderr}");
    m.link(&m.lld, &["duplicate.bc"], &["-r"], "reference-duplicate.o");
    m.bitcode("conflict", &[], "int second(void){return 99;}");
    for linker in m.linkers() {
        let own: &[&str] = if m.is_bald(&linker) { &["-m", "elf_x86_64"] } else { &[] };
        let args = [own, &["-r", "-y", "second", "second.bc", "conflict.bc", "-o", "bad.o"]].concat();
        let stderr = m.fails(&linker, &args);
        if linker == bald {
            assert_eq!(definitions(&stderr, "second"), 2, "{stderr}");
        }
        assert!(duplicate(&stderr), "{}: {stderr}", linker.display());
    }
}
