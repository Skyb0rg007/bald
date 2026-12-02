#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Indexed DWARF 5 forms reached through `DW_FORM_indirect` chains keep their
//! semantic class in `.gdb_index`, and edited warm indexes match fresh ones.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::have;

const MAIN: &str = ".text\n.globl _start\n_start:\n.rept 32\nnop\n.endr\nmov $60,%eax; mov $23,%edi; syscall\n";
const DW_FORM_INDIRECT: u8 = 0x16;
const DW_FORM_RNGLISTX: u8 = 0x23;

/// A DWARF 5 CU whose high PC (`DW_FORM_addrx*`) or ranges
/// (`DW_FORM_rnglistx`) use `form`, behind `depth` indirections, with its
/// `.debug_addr`, `.debug_rnglists` and empty GNU pubnames.
fn fixture(form: u8, depth: usize) -> [(&'static str, Vec<u8>); 6] {
    let ranges = form == DW_FORM_RNGLISTX;
    let attribute = if ranges { 0x55 } else { 0x12 };
    let abbrev = vec![
        1,
        0x11,
        0,
        0x11,
        1,
        attribute,
        if depth > 0 { DW_FORM_INDIRECT } else { form },
        0x73,
        0x17,
        0x74,
        0x17,
        0,
        0,
        0,
    ];
    let width = match form {
        0x2a => 2,
        0x2b => 3,
        0x2c => 4,
        _ => 1,
    };
    let mut body = vec![5, 0, 1, 8, 0, 0, 0, 0, 1];
    body.extend(0x401000u64.to_le_bytes());
    if depth > 0 {
        body.extend(std::iter::repeat_n(DW_FORM_INDIRECT, depth - 1));
        body.push(form);
    }
    body.extend(&u32::from(!ranges).to_le_bytes()[..width]);
    body.extend([8u32, 12].iter().flat_map(|base| base.to_le_bytes()));
    let mut info = (body.len() as u32).to_le_bytes().to_vec();
    info.extend(body);
    let mut addr = vec![20, 0, 0, 0, 5, 0, 8, 0];
    addr.extend([0x401000u64, 0x401020].iter().flat_map(|a| a.to_le_bytes()));
    let mut rnglists = vec![30, 0, 0, 0, 5, 0, 8, 0, 1, 0, 0, 0, 4, 0, 0, 0, 6];
    rnglists.extend([0x401000u64, 0x401020].iter().flat_map(|a| a.to_le_bytes()));
    rnglists.push(0);
    let mut pubs = vec![14, 0, 0, 0, 2, 0, 0, 0, 0, 0];
    pubs.extend((info.len() as u32).to_le_bytes());
    pubs.extend([0, 0, 0, 0]);
    [
        (".debug_info", info),
        (".debug_abbrev", abbrev),
        (".debug_addr", addr),
        (".debug_rnglists", rnglists),
        (".debug_gnu_pubnames", pubs.clone()),
        (".debug_gnu_pubtypes", pubs),
    ]
}

fn bytes(lines: &mut Vec<String>, data: &[u8]) {
    if !data.is_empty() {
        lines.push(format!(".byte {}", data.iter().map(u8::to_string).collect::<Vec<_>>().join(",")));
    }
}

/// `debug.o`: the program and a fixture whose addresses are relocated
/// against `_start`, covering `end` bytes.
fn object(t: &AsmLinks, form: u8, depth: usize, end: u32) {
    let mut lines = vec![MAIN.to_owned()];
    let addresses = format!(".quad _start, _start+{end}");
    for (name, data) in fixture(form, depth) {
        lines.push(format!(".section {name},\"\",@progbits"));
        match name {
            ".debug_info" => {
                bytes(&mut lines, &data[..13]);
                lines.push(".quad _start".into());
                bytes(&mut lines, &data[21..]);
            }
            ".debug_addr" => {
                bytes(&mut lines, &data[..8]);
                lines.push(addresses.clone());
            }
            ".debug_rnglists" => {
                bytes(&mut lines, &data[..17]);
                lines.push(addresses.clone());
                bytes(&mut lines, &data[33..]);
            }
            _ => bytes(&mut lines, &data),
        }
    }
    t.write("debug.s", &lines.join("\n"));
    t.tool("as", &["debug.s", "-o", "debug.o"]);
    t.tool("llvm-dwarfdump", &["--verify", "debug.o"]);
}

fn address_ranges(t: &AsmLinks, output: &str) -> Vec<(u64, u64, u32)> {
    let image = Image::read(&t.path(output));
    let index = image.contents(image.expect(".gdb_index"));
    let word = |at: usize| u32::from_le_bytes(index[at..at + 4].try_into().unwrap()) as usize;
    let wide = |at: usize| u64::from_le_bytes(index[at..at + 8].try_into().unwrap());
    (word(12)..word(16)).step_by(20).map(|at| (wide(at), wide(at + 8), word(at + 16) as u32)).collect()
}

/// Link `debug.o` into `output` with `--gdb-index`, the warm cache and
/// `--stats` when `warm`; the index covers `_start` to `_start+end` in CU 0
/// and the program exits 23. The link's stderr.
fn link(t: &AsmLinks, output: &str, warm: bool, end: u32) -> String {
    let stats: &[&str] = if warm { &["--stats"] } else { &[] };
    let args = [&["--threads=1", "--gdb-index", "-Ttext=0x401000", "debug.o"][..], stats].concat();
    let result = t.link_to(&t.bald("ld.bfd"), output, &args, warm);
    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
    assert!(result.status.success(), "{args:?}: {stderr}");
    assert_eq!(address_ranges(t, output), [(0x401000, 0x401000 + u64::from(end), 0)]);
    assert_eq!(t.exit_code(output), Some(23));
    stderr
}

#[test]
fn edited_warm_indexes_of_indirect_forms_match_fresh() {
    if !have(&["as", "llvm-dwarfdump"]) {
        return;
    }
    let t = AsmLinks::new();
    let mut traces = String::new();
    for (form, depth, end) in [(0x29, 1, 16), (DW_FORM_RNGLISTX, 2, 32), (0x29, 0, 16), (0x1b, 64, 32)] {
        object(&t, form, depth, end);
        traces += &link(&t, "out", true, end);
        link(&t, "fresh", false, end);
        assert!(std::fs::read(t.path("out")).unwrap() == std::fs::read(t.path("fresh")).unwrap(), "{form:#x} {depth}");
        traces += &link(&t, "out", true, end);
    }
    assert!(traces.contains("debug-index"), "{traces}");
}
