#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! `.gdb_index` v7 decoded independently of any linker reader: hash-table
//! capacity transitions, every probe sequence, and real GDB lookups, compared
//! with LLD and between fresh, warm and parallel bald links.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::have;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

const OTHER: &str = "int auxiliary_value=7; int helper(void){return 3;}";
const DWARF4_GNU_PUBNAMES: &[&str] = &["-gdwarf-4", "-ggnu-pubnames"];

/// Each indexed name's CU vector.
type Names = BTreeMap<String, Vec<u32>>;

fn le32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}

fn le64(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
}

/// GDB's published case-insensitive name hash.
fn gdb_hash(name: &str) -> u32 {
    name.bytes()
        .fold(0u32, |h, byte| h.wrapping_mul(67).wrapping_add(u32::from(byte.to_ascii_lowercase())).wrapping_sub(113))
}

/// The names, slot count and CU count of `path`'s little-endian v7 index,
/// checking its layout, CU and address tables, and that each name is found
/// by GDB's odd-step probe sequence before an empty slot.
fn decode(path: &Path) -> (Names, usize, usize) {
    let image = Image::read(path);
    let data = image.contents(image.expect(".gdb_index"));
    let [version, cus, tus, addresses, symbols, pool] = std::array::from_fn(|n| le32(data, 4 * n) as usize);
    assert_eq!(version, 7);
    assert!(
        24 <= cus && cus <= tus && tus <= addresses && addresses <= symbols && symbols <= pool && pool <= data.len()
    );
    assert!((tus - cus) % 16 == 0 && (addresses - tus) % 24 == 0 && (symbols - addresses) % 20 == 0);
    let cu_count = (tus - cus) / 16 + (addresses - tus) / 24;
    let debug_info = image.expect(".debug_info").size;
    for at in (cus..tus).step_by(16) {
        let (offset, size) = (le64(data, at), le64(data, at + 8));
        assert!(size != 0 && offset + size <= debug_info, "CU {offset:#x}+{size:#x}");
    }
    let slots: Vec<(u32, u32)> = (symbols..pool).step_by(8).map(|at| (le32(data, at), le32(data, at + 4))).collect();
    assert!(slots.len() >= 1024 && slots.len().is_power_of_two(), "{} slots", slots.len());
    assert!(slots.contains(&(0, 0)));
    for at in (addresses..symbols).step_by(20) {
        assert!(le64(data, at) < le64(data, at + 8) && (le32(data, at + 16) as usize) < cu_count);
    }
    let mask = slots.len() - 1;
    let mut names = Names::new();
    for (at, &(name_offset, vector_offset)) in slots.iter().enumerate() {
        if (name_offset, vector_offset) == (0, 0) {
            continue;
        }
        let start = pool + name_offset as usize;
        assert!(start < data.len() && vector_offset % 4 == 0);
        let end = start + data[start..].iter().position(|&byte| byte == 0).unwrap();
        let name = String::from_utf8(data[start..end].to_vec()).unwrap();
        assert!(!name.is_empty() && !names.contains_key(&name), "{name:?}");
        let vector = pool + vector_offset as usize;
        assert!(vector + 4 <= data.len());
        let length = le32(data, vector) as usize;
        assert!(length > 0 && vector + 4 + length * 4 <= data.len());
        let values: Vec<u32> = (0..length).map(|n| le32(data, vector + 4 + 4 * n)).collect();
        assert!(values.iter().all(|value| ((value & 0xff_ffff) as usize) < cu_count));
        assert_eq!(values.iter().collect::<HashSet<_>>().len(), values.len(), "{name}");
        let hashed = gdb_hash(&name) as usize;
        let mut position = hashed & mask;
        let step = (hashed.wrapping_mul(17) & mask) | 1;
        let reached = (0..slots.len()).any(|_| {
            assert!(slots[position] != (0, 0), "unreachable name {name}");
            let found = position == at;
            position = (position + step) & mask;
            found
        });
        assert!(reached, "nonterminating probe for {name}");
        names.insert(name, values);
    }
    (names, slots.len(), cu_count)
}

struct Case {
    t: AsmLinks,
    lld: PathBuf,
    extra_names: Vec<String>,
    with_local: bool,
    gdb_stderr: String,
}

impl Case {
    fn new() -> Option<Self> {
        let lld = reference_lld_path(Flavor::LdLld);
        if !have(&["gdb", "clang", "llvm-nm", "as"]) || !lld.is_file() {
            eprintln!("skipping: needs gdb, clang, llvm-nm, as and the reference LLD");
            return None;
        }
        let t = AsmLinks::new();
        t.write(
            "entry.s",
            ".text\n.globl _start\n_start: mov $42,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n",
        );
        t.tool("as", &["entry.s", "-o", "entry.o"]);
        let case = Self { t, lld, extra_names: Vec::new(), with_local: false, gdb_stderr: String::new() };
        case.t.write("other.c", OTHER);
        case.compile("other", DWARF4_GNU_PUBNAMES);
        Some(case)
    }

    fn compile(&self, name: &str, debug: &[&str]) {
        let (source, object) = (format!("{name}.c"), format!("{name}.o"));
        self.t.tool("clang", &[&["-g"], debug, &["-O0", "-c", &source, "-o", &object]].concat());
    }

    fn names(&self, count: usize) -> Vec<String> {
        let audited = (0..count).map(|i| format!("Audited_Debug_Symbol_With_A_Long_Name_{i:05}"));
        audited.chain(self.extra_names.iter().cloned()).collect()
    }

    fn source(&self, count: usize, value: u32) {
        let mut text = format!("int global_value={value};\n");
        for name in self.names(count) {
            text += &format!("int {name}(void){{return 42;}}\n");
        }
        if self.with_local {
            text += "__attribute__((used)) static int shared_local=3;\n";
        }
        self.t.write("input.c", &text);
        self.compile("input", DWARF4_GNU_PUBNAMES);
    }

    fn bald(&self) -> PathBuf {
        self.t.bald("ld.bfd")
    }

    /// Link with `--gdb-index` into `output`; bald also runs incrementally
    /// with `--stats` and `threads`, and with the warm cache when `warm`.
    fn link(&self, linker: &Path, output: &str, warm: bool, threads: u32) -> PathBuf {
        let inputs = ["--gdb-index", "entry.o", "input.o", "other.o"];
        if linker == self.lld {
            self.t.link_to_ok(linker, output, &inputs, false);
        } else {
            let threads = format!("--threads={threads}");
            self.t.link_to_ok(
                linker,
                output,
                &[&[threads.as_str(), "--stats", "--incremental"][..], &inputs].concat(),
                warm,
            );
        }
        self.t.path(output)
    }

    /// Each name's defining file as GDB finds it, checking its address with
    /// `llvm-nm` and, with `with_local`, both files' `shared_local`. GDB may
    /// warn only that it ignores `.debug_names` when `allow_index_warning`.
    fn debugger(&mut self, image: &Path, count: usize, allow_index_warning: bool) -> BTreeMap<String, String> {
        let mut names = self.names(count);
        names.extend(["global_value", "auxiliary_value", "helper"].map(String::from));
        let quoted: Vec<String> = names.iter().map(|name| format!("{name:?}")).collect();
        let mut script = format!(
            "set pagination off\npython\nimport gdb,json\nresult={{}}\nfor name in [{}]:\n  \
             symbol=gdb.lookup_global_symbol(name)\n  assert symbol is not None, name\n  \
             result[name]=[symbol.symtab.filename, int(symbol.value().address)]\n",
            quoted.join(",")
        );
        if self.with_local {
            script += "rows=gdb.lookup_static_symbols(\"shared_local\")\n\
                       result[\"@static\"]=[[x.symtab.filename,int(x.value().address)] for x in rows]\n";
        }
        script += "print(\"AUDIT:\"+json.dumps(result,sort_keys=True))\nend\n";
        self.t.write("lookup.gdb", &script);
        let output = Command::new("gdb")
            .current_dir(self.t.path(""))
            .env("DEBUGINFOD_URLS", "")
            .args(["-q", "-nx", "-batch"])
            .arg(image)
            .args(["-x", "lookup.gdb"])
            .output()
            .unwrap();
        let (stdout, stderr) = (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        );
        assert!(output.status.success(), "gdb: {stderr}");
        let line = stdout.lines().find_map(|line| line.strip_prefix("AUDIT:")).unwrap_or_else(|| panic!("{stdout}"));
        let mut found: BTreeMap<String, serde_json::Value> = serde_json::from_str(line).unwrap();
        let table = self.t.tool("llvm-nm", &["--defined-only", image.to_str().unwrap()]);
        let rows: Vec<Vec<&str>> =
            table.lines().map(|row| row.split_whitespace().collect::<Vec<_>>()).filter(|row| row.len() == 3).collect();
        let addresses: HashMap<&str, u64> =
            rows.iter().map(|row| (row[2], u64::from_str_radix(row[0], 16).unwrap())).collect();
        let basename = |value: &serde_json::Value| {
            Path::new(value.as_str().unwrap()).file_name().unwrap().to_string_lossy().into_owned()
        };
        let statics = found.remove("@static");
        if self.with_local {
            let statics = statics.expect("no shared_local lookups");
            let statics = statics.as_array().unwrap();
            let mut files: Vec<String> = statics.iter().map(|row| basename(&row[0])).collect();
            files.sort();
            assert_eq!(files, ["input.c", "other.c"]);
            let mut found_addresses: Vec<u64> = statics.iter().map(|row| row[1].as_u64().unwrap()).collect();
            found_addresses.sort_unstable();
            let mut expected: Vec<u64> = rows
                .iter()
                .filter(|row| row[2] == "shared_local")
                .map(|row| u64::from_str_radix(row[0], 16).unwrap())
                .collect();
            expected.sort_unstable();
            assert_eq!(found_addresses, expected);
        }
        let mut membership = BTreeMap::new();
        for (name, row) in &found {
            let file = basename(&row[0]);
            let owner = if name == "auxiliary_value" || name == "helper" { "other.c" } else { "input.c" };
            assert_eq!(file, owner, "{name}");
            assert_eq!(row[1].as_u64(), Some(addresses[name.as_str()]), "{name}");
            membership.insert(name.clone(), file);
        }
        let warnings: Vec<String> =
            stderr.lines().map(str::to_lowercase).filter(|line| line.contains("warning:")).collect();
        if allow_index_warning {
            assert!(warnings.iter().all(|line| line.contains("ignoring .debug_names")), "{stderr}");
        } else {
            assert!(warnings.is_empty(), "{stderr}");
        }
        self.gdb_stderr = stderr;
        membership
    }
}

#[test]
fn every_capacity_boundary_indexes_and_finds_each_name_like_lld() {
    let Some(mut case) = Case::new() else { return };
    // `count` functions plus four other names: the slot count doubles when
    // the names pass three quarters of it, and is at least 1024.
    let counts =
        [(0, 1024), (511, 1024), (763, 1024), (764, 2048), (1531, 2048), (1532, 4096), (3067, 4096), (3068, 8192)];
    for (count, slot_count) in counts {
        case.source(count, 5);
        let mut expected = None;
        for linker in [case.lld.clone(), case.bald()] {
            let out = case.link(&linker, "out", false, 1);
            let (symbols, slots, cus) = decode(&out);
            assert_eq!(cus, 2, "{count} {}", linker.display());
            assert_eq!(slots, slot_count, "{count} {}", linker.display());
            for name in case.names(count) {
                assert!(symbols.contains_key(&name), "{count} {}: {name}", linker.display());
            }
            let membership = case.debugger(&out, count, false);
            assert_eq!(
                *expected.get_or_insert((membership.clone(), symbols.clone())),
                (membership, symbols),
                "{count}"
            );
        }
    }
}

/// `as` and `b0` collide under GDB's hash; both make valid C identifiers.
#[test]
fn colliding_names_shared_vectors_and_parallel_plans_match_lld() {
    let Some(mut case) = Case::new() else { return };
    case.extra_names = vec!["Collision_Long_Symbol_Prefix_as".into(), "Collision_Long_Symbol_Prefix_b0".into()];
    case.with_local = true;
    assert_eq!(gdb_hash(&case.extra_names[0]), gdb_hash(&case.extra_names[1]));
    case.source(16384, 5);
    case.t.write("other.c", &format!("{OTHER}\n__attribute__((used)) static int shared_local=2;\n"));
    case.compile("other", DWARF4_GNU_PUBNAMES);
    let mut expected = None;
    let mut previous: Option<Vec<u8>> = None;
    for (linker, threads) in [(case.lld.clone(), 1), (case.bald(), 1), (case.bald(), 4)] {
        let out = case.link(&linker, "out", false, threads);
        let (symbols, _, _) = decode(&out);
        assert!(symbols.len() >= 16384, "{}", symbols.len());
        let membership = case.debugger(&out, 16384, false);
        assert!(*expected.get_or_insert((symbols.clone(), membership.clone())) == (symbols, membership), "{threads}");
        if linker != case.lld {
            let image = Image::read(&out);
            let raw = image.contents(image.expect(".gdb_index")).to_vec();
            assert!(previous.as_ref().is_none_or(|previous| *previous == raw), "threads={threads}");
            previous = Some(raw);
        }
    }
}

#[test]
fn other_debug_name_sources_keep_every_lookup() {
    let Some(mut case) = Case::new() else { return };
    case.source(16, 5);
    let styles: [(&str, &[&str], &[&str]); 4] = [
        ("dwarf5-gnu", &["-gdwarf-5", "-ggnu-pubnames"], &["-gdwarf-5", "-ggnu-pubnames"]),
        ("no-pubs", &["-gdwarf-4"], &["-gdwarf-4"]),
        ("debug-names", &["-gdwarf-5", "-gpubnames"], &["-gdwarf-5", "-gpubnames"]),
        ("mixed-coverage", DWARF4_GNU_PUBNAMES, &["-gdwarf-4"]),
    ];
    for (style, first, second) in styles {
        case.compile("input", first);
        case.compile("other", second);
        let debug_names = style == "debug-names";
        if debug_names {
            let reference = case.link(&case.lld, "reference", false, 1);
            case.debugger(&reference, 16, true);
            assert!(case.gdb_stderr.contains("ignoring .debug_names"), "{}", case.gdb_stderr);
        }
        let out = case.link(&case.bald(), "out", false, 1);
        if Image::read(&out).has(".gdb_index") {
            let symbols = decode(&out).0;
            let mut wanted = case.names(16);
            wanted.extend(["global_value", "auxiliary_value", "helper"].map(String::from));
            if !symbols.is_empty() {
                assert!(wanted.iter().all(|name| symbols.contains_key(name)), "{style}");
            }
        }
        case.debugger(&out, 16, debug_names);
    }
}

#[test]
fn an_edited_warm_index_matches_fresh_lookups() {
    let Some(mut case) = Case::new() else { return };
    let bald = case.bald();
    for (count, value) in [(763, 5), (764, 5), (763, 5), (763, 9), (764, 9)] {
        case.source(count, value);
        let warm = case.link(&bald, "warm", true, 1);
        let warm_names = decode(&warm).0;
        let warm_membership = case.debugger(&warm, count, false);
        let fresh = case.link(&bald, "fresh", false, 1);
        assert_eq!(decode(&fresh).0, warm_names, "{count} {value}");
        assert_eq!(case.debugger(&fresh, count, false), warm_membership, "{count} {value}");
    }
}
