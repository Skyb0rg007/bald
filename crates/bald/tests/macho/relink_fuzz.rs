//! Mach-O relink differential fuzzing: generated C programs compiled for
//! arm64 macOS, edited step by step, and linked through a relink cache and
//! from scratch (against a stand-in libSystem when there is no SDK) after
//! every edit. Patches without `--incremental` must write the scratch
//! link's bytes. An `--incremental` patch re-places atoms, so it matches
//! only in behaviour: it is compared symbolically, with every branch,
//! ADRP pair and pointer named by the symbol it reaches, and its symbols,
//! global data, fixups, exports and unwind entries likewise. On an arm64
//! Mac the programs also run. See `bald-test-support-relink` and the long
//! mode in `scripts/README.md`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_macho::image::{
    LC_DYLD_CHAINED_FIXUPS, MachoSection, le32, load_commands, macho_sections, symbol_table,
};
use bald_test_support_macho::macho::{can_execute_macho, have_tools, objdump, sdk_path};
use bald_test_support_relink::exec::checked;
use bald_test_support_relink::session::{Format, LinkRun, Same, Spec, bytes_equal, fuzz, scenario};
use bald_test_support_relink_program::edits::{Edit, HIDDEN_VISIBILITIES};
use bald_test_support_relink_program::program::{Dialect, Kind};

const MAIN: &str = "int printf(const char *, ...);\n\
    int main(void) { printf(\"%08x\\n\", fuzz_check()); return 0; }\n";

const FLAGS: &[&str] = &["--incremental", "-dead_strip", "-platform_version macos 14.0 14.0", "-export_dynamic"];

const TBD: &str = "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
    install-name: '/usr/lib/libSystem.B.dylib'\ncurrent-version: 1319\n\
    exports:\n  - targets: [ arm64-macos ]\n    \
    symbols: [ _printf, _puts, dyld_stub_binder, __tlv_bootstrap ]\n...\n";

struct Macho {
    dialect: Dialect,
    /// The real SDK, when `xcrun` has one.
    sdk: Option<String>,
}

impl Format for Macho {
    fn name(&self) -> String {
        "macho arm64".into()
    }

    fn dialect(&self) -> &Dialect {
        &self.dialect
    }

    fn setup(&self, dir: &Path) -> Result<(), String> {
        let lib = dir.join("aux/sdk/usr/lib");
        std::fs::create_dir_all(&lib).map_err(|e| e.to_string())?;
        for name in ["libSystem.tbd", "libSystem.B.tbd"] {
            std::fs::write(lib.join(name), TBD).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn compile(&self, source: &Path, object: &Path, flags: &[&str]) -> Result<(), String> {
        let mut command = Command::new("clang");
        command.args(["-target", "arm64-apple-macos11", "-c"]);
        for flag in flags {
            match *flag {
                "-g" => command.args(["-O0", "-g"]),
                flag => command.arg(flag),
            };
        }
        checked(command.arg(source).arg("-o").arg(object), 120).map(drop)
    }

    fn archive(&self, archive: &Path, members: &[PathBuf]) -> Result<(), String> {
        checked(Command::new("ar").arg("rcs").arg(archive).args(members), 60).map(drop)
    }

    fn link_flags(&self) -> &[&'static str] {
        FLAGS
    }

    fn has_order(&self) -> bool {
        true
    }

    fn write_aux(&self, spec: &Spec) -> Result<(), String> {
        if let Some(names) = spec.ordered_functions() {
            let text: String = names.iter().map(|n| format!("_{n}\n")).collect();
            let path = spec.aux.join("order.txt");
            bald_test_support_base::fs::write_if_changed(&path, &text).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn link(&self, spec: &Spec, out: &Path, cache: bool) -> LinkRun {
        let mut command = bald_test_support_macho::macho::link_command();
        if cache {
            command.env("BALD_CACHE", out.join("prog.cache"));
        } else {
            command.env("BALD_CACHE", "0");
        }
        let sdk = self.sdk.clone().unwrap_or_else(|| spec.aux.join("sdk").display().to_string());
        command
            .args(["--no-fork", "--stats", "-arch", "arm64", "-syslibroot", &sdk, "-lSystem"])
            .args(spec.flags(FLAGS).iter().flat_map(|f| f.split(' ')));
        if spec.config.order.is_some() {
            command.arg("-order_file").arg(spec.aux.join("order.txt"));
        }
        command.arg("-o").arg(out.join("prog")).arg(spec.hub).args(spec.objects).args(spec.archive);
        let mut run = LinkRun::default();
        run.run(&mut command);
        run.outputs.push("prog".into());
        run
    }

    fn compare(&self, live: &Path, scratch: &Path, verdicts: &[&str], spec: &Spec) -> Result<Same, String> {
        let bytes = bytes_equal(live, scratch);
        let incremental = spec.flags(FLAGS).contains(&"--incremental");
        let patched = verdicts.iter().any(|v| *v == "patch" || *v == "diverged");
        if bytes.is_ok() || !(incremental && patched) {
            return bytes.map(|()| Same::Bytes);
        }
        let (a, b) = (Image::read(live)?, Image::read(scratch)?);
        // A patch keeps atoms a scratch -dead_strip link drops.
        let dead_strip = spec.flags(FLAGS).contains(&"-dead_strip");
        let kept = |x: Vec<String>, y: &[String]| {
            let first = |line: &str| line.split([' ', ':', '+']).next().unwrap_or("").to_owned();
            let names: std::collections::BTreeSet<String> = y.iter().map(|l| first(l)).collect();
            x.into_iter().filter(|l| !dead_strip || names.contains(&first(l))).collect()
        };
        let (symbols, code) = (b.symbol_view(), b.code_view());
        let (exports, unwind) = (b.export_view(), b.unwind_view());
        for (what, x, y) in [
            ("symbols", kept(a.symbol_view(), &symbols), symbols),
            ("code", kept(a.code_view(), &code), code),
            ("data", a.data_view(spec), b.data_view(spec)),
            ("fixups", a.fixup_view(), b.fixup_view()),
            ("exports", kept(a.export_view(), &exports), exports),
            ("unwind", kept(a.unwind_view(), &unwind), unwind),
        ] {
            if x != y {
                let first = x.iter().zip(&y).position(|(p, q)| p != q).unwrap_or(x.len().min(y.len()));
                return Err(format!(
                    "{}: {what} differ from the scratch link symbolically at entry {first}:\n  live    {:?}\n  scratch {:?}",
                    live.display(),
                    x.get(first),
                    y.get(first)
                ));
            }
        }
        Ok(Same::Behaviour)
    }

    fn run(&self, out: &Path) -> Option<Result<String, String>> {
        can_execute_macho().then(|| checked(&mut Command::new(out.join("prog")), 60))
    }
}

/// What the instructions so far left in each register.
#[derive(Default)]
struct Decoder {
    /// Pages ADRP loaded.
    pages: [Option<u64>; 32],
    /// Addresses ADR, ADRP+ADD or a GOT load computed.
    addresses: [Option<u64>; 32],
}

impl Decoder {
    fn set(&mut self, register: usize, page: Option<u64>, address: Option<u64>) {
        self.pages[register] = page;
        self.addresses[register] = address;
    }
}

/// A linked image, read for symbolic comparison.
struct Image {
    path: PathBuf,
    data: Vec<u8>,
    sections: Vec<MachoSection>,
    /// Defined symbols by address.
    symbols: BTreeMap<u64, String>,
    /// Stub and GOT slots, by the import (or `LOCAL`) they serve.
    indirect: BTreeMap<u64, String>,
    chained: bool,
    /// Where a function a patch moved now starts, by its name: its symbol
    /// keeps the old address, which holds a jump there.
    moved: BTreeMap<u64, String>,
}

fn hex(token: &str) -> Option<u64> {
    u64::from_str_radix(token.strip_prefix("0x")?, 16).ok()
}

/// Cut a function at the slack the incremental layout fills: trailing
/// fill, the first two trap words in a row (code never has them), or a
/// trap word straight after a return or unconditional branch (code never
/// falls into one there), after which a patch may have left a jump to where
/// a function moved.
fn trim_fill(words: &mut Vec<u32>) {
    let trap = |w: &u32| [0, 0xd420_0000, 0xd420_0020].contains(w);
    // ret, retaa, retab, br and b.
    let leaves = |w: u32| {
        w & 0xffff_fc1f == 0xd65f_0000
            || w & 0xffff_fbff == 0xd65f_0bff
            || w & 0xffff_fc1f == 0xd61f_0000
            || w & 0xfc00_0000 == 0x1400_0000
    };
    let fill = words.windows(2).position(|pair| pair.iter().all(trap) || (leaves(pair[0]) && trap(&pair[1])));
    if let Some(at) = fill {
        // Keep a return or branch; cut from the first fill word.
        words.truncate(if trap(&words[at]) { at } else { at + 1 });
    }
    while words.last().is_some_and(|w| trap(w) || *w == 0xd503_201f) {
        words.pop();
    }
}

fn sign_extend(value: u64, bits: u32) -> i64 {
    ((value << (64 - bits)) as i64) >> (64 - bits)
}

impl Image {
    fn read(path: &Path) -> Result<Image, String> {
        let data = std::fs::read(path).map_err(|e| e.to_string())?;
        let sections = macho_sections(&data).1;
        let mut symbols = BTreeMap::new();
        for symbol in symbol_table(&data) {
            let defined = symbol.n_type & 0xe0 == 0 && symbol.n_type & 0x0e == 0x0e;
            if defined && !symbol.name.starts_with("ltmp") && !symbol.name.starts_with('l') {
                symbols.insert(symbol.n_value, symbol.name);
            }
        }
        let mut indirect = BTreeMap::new();
        for line in objdump(&["--macho", "--indirect-symbols"], path).lines() {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if let (Some(address), Some(name)) = (tokens.first().and_then(|t| hex(t)), tokens.last()) {
                indirect.insert(address, (*name).to_owned());
            }
        }
        let chained = load_commands(&data).iter().any(|c| c.cmd == LC_DYLD_CHAINED_FIXUPS);
        let mut image =
            Image { path: path.to_owned(), chained, data, sections, symbols, indirect, moved: BTreeMap::new() };
        image.moved = image.moved_bodies();
        Ok(image)
    }

    /// Functions whose code is a single jump to an unnamed address in `__text`.
    fn moved_bodies(&self) -> BTreeMap<u64, String> {
        let mut moved = BTreeMap::new();
        for text in self.sections.iter().filter(|s| s.name == "__text") {
            let limit = text.address + text.size;
            let starts: Vec<(&u64, &String)> = self.symbols.range(text.address..limit).collect();
            for (index, &(&start, name)) in starts.iter().enumerate() {
                let end = starts.get(index + 1).map_or(limit, |n| *n.0);
                let mut words = self.words(text, start, end);
                trim_fill(&mut words);
                if let [jump] = words[..]
                    && jump & 0xfc00_0000 == 0x1400_0000
                {
                    let body = self
                        .through_jumps(start.wrapping_add_signed(sign_extend(u64::from(jump) & 0x3ff_ffff, 26) * 4));
                    if text.address <= body && body < limit && !self.symbols.contains_key(&body) {
                        moved.insert(body, name.clone());
                    }
                }
            }
        }
        moved
    }

    fn words(&self, text: &MachoSection, start: u64, end: u64) -> Vec<u32> {
        let bytes = self.bytes(text, start, (end - start) as usize);
        bytes.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect()
    }

    /// Whether an indirect-table name is this image's own.
    fn local(&self, name: &str) -> bool {
        name == "LOCAL" || self.symbols.values().any(|n| n == name)
    }

    /// An empty section (an incremental image's unused reserve) shares its
    /// address with the next one, which owns what is there.
    fn section_of(&self, address: u64) -> Option<&MachoSection> {
        (self.sections.iter().find(|s| s.address <= address && address < s.address + s.size))
            .or_else(|| self.sections.iter().find(|s| s.size == 0 && s.address == address))
    }

    fn bytes(&self, section: &MachoSection, address: u64, len: usize) -> Vec<u8> {
        if section.file_offset == 0 {
            return vec![0; len];
        }
        let start = section.file_offset as usize + (address - section.address) as usize;
        self.data[start..(start + len).min(self.data.len())].to_vec()
    }

    /// Name an address by what is there.
    fn name(&self, address: u64) -> String {
        if let Some(import) = self.indirect.get(&address) {
            return format!("[{import}]");
        }
        let Some(section) = self.section_of(address) else {
            return format!("{address:#x}");
        };
        // Literal pools are deduplicated and appended to: name by value.
        if let Some(size) = section.name.strip_prefix("__literal").and_then(|n| n.parse().ok()) {
            return format!("literal {:02x?}", self.bytes(section, address, size));
        }
        if section.name == "__cstring" {
            let text = self.bytes(section, address, 64);
            let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
            return format!("{:?}", String::from_utf8_lossy(&text[..end]));
        }
        let symbol = self.symbols.range(section.address..=address).next_back();
        let moved = self.moved.range(section.address..=address).next_back();
        let nearest = match (symbol, moved) {
            (Some(symbol), Some(moved)) => Some(if moved.0 > symbol.0 { moved } else { symbol }),
            (symbol, moved) => symbol.or(moved),
        };
        match nearest {
            Some((start, name)) => format!("{name}+{:#x}", address - start),
            None => format!("{}+{:#x}", section.name, address - section.address),
        }
    }

    fn symbol_view(&self) -> Vec<String> {
        let mut view: Vec<String> = symbol_table(&self.data)
            .into_iter()
            .filter(|s| s.n_type & 0xe0 == 0 && !s.name.starts_with("ltmp"))
            .map(|s| {
                let section = (s.n_sect > 0)
                    .then(|| self.sections.get(s.n_sect as usize - 1))
                    .flatten()
                    .map_or("", |section| section.name.as_str());
                format!("{} {:#x} {section}", s.name, s.n_type)
            })
            .collect();
        view.sort();
        view
    }

    /// Every function's instructions, PC-relative operands named.
    fn code_view(&self) -> Vec<String> {
        // By function name: a patch may have moved functions.
        let mut functions: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let texts = self.sections.iter().filter(|s| s.name == "__text");
        for text in texts {
            let starts: Vec<(&u64, &String)> = self.symbols.range(text.address..text.address + text.size).collect();
            for (index, &(&start, name)) in starts.iter().enumerate() {
                let end = starts.get(index + 1).map_or(text.address + text.size, |n| *n.0);
                // A moved function's code is where its jump goes.
                let (start, end) = match self.moved.iter().find(|(_, moved)| *moved == name) {
                    Some((&body, _)) => {
                        let next = self.symbols.range(body + 1..).next().map(|(&at, _)| at);
                        let next_moved = self.moved.range(body + 1..).next().map(|(&at, _)| at);
                        let limit = text.address + text.size;
                        (body, next.into_iter().chain(next_moved).fold(limit, u64::min))
                    }
                    None => (start, end),
                };
                let mut words = self.words(text, start, end);
                trim_fill(&mut words);
                let mut state = Decoder::default();
                let view = functions.entry((*name).clone()).or_default();
                for (at, &word) in words.iter().enumerate() {
                    let pc = start + 4 * at as u64;
                    if let Some(text) = self.decode(pc, word, &mut state) {
                        view.push(format!("{name}: {text}"));
                    }
                }
            }
        }
        functions.into_values().flatten().collect()
    }

    /// One instruction, its PC-relative operand named. Linkers may
    /// rewrite ADRP+ADD to NOP+ADR, ADRP+LDR (and ADRP+ADD+LDR) to an LDR
    /// literal, and a GOT load of a local address to that address, so
    /// address computations print nothing: the registers they fill are
    /// tracked, and a load through one prints as a load from its target.
    fn decode(&self, pc: u64, word: u32, state: &mut Decoder) -> Option<String> {
        let w = u64::from(word);
        let target = |offset: i64| pc.wrapping_add_signed(offset);
        if word == 0xd503_201f {
            return None;
        }
        // A call clobbers the argument and temporary registers.
        if word & 0xfc00_0000 == 0x9400_0000 || word & 0xffff_fc1f == 0xd63f_0000 {
            *state = Decoder::default();
        }
        if word & 0x7c00_0000 == 0x1400_0000 {
            let to = self.through_jumps(target(sign_extend(w & 0x3ff_ffff, 26) * 4));
            return Some(format!("{:08x} {}", word & 0xfc00_0000, self.name(to)));
        }
        if word & 0xff00_0010 == 0x5400_0000 || word & 0x7e00_0000 == 0x3400_0000 {
            let to = target(sign_extend((w >> 5) & 0x7ffff, 19) * 4);
            return Some(format!("{:08x} {}", word & 0xff00_001f, self.name(to)));
        }
        if word & 0x7e00_0000 == 0x3600_0000 {
            let to = target(sign_extend((w >> 5) & 0x3fff, 14) * 4);
            return Some(format!("{:08x} {}", word & 0xfff8_001f, self.name(to)));
        }
        let rd = (word & 31) as usize;
        let rn = ((word >> 5) & 31) as usize;
        let immediate = (((w >> 5) & 0x7ffff) << 2) | ((w >> 29) & 3);
        if word & 0x9f00_0000 == 0x1000_0000 {
            state.set(rd, None, Some(target(sign_extend(immediate, 21))));
            return None;
        }
        if word & 0x9f00_0000 == 0x9000_0000 {
            let page = (pc & !0xfff).wrapping_add_signed(sign_extend(immediate, 21) << 12);
            state.set(rd, Some(page), None);
            return None;
        }
        if word & 0xffc0_0000 == 0x9100_0000
            && let Some(page) = state.pages[rn]
        {
            state.set(rd, None, Some(page + ((w >> 10) & 0xfff)));
            return None;
        }
        // LDR (literal): opc 00 is 32-bit, 01 64-bit, 10 LDRSW.
        if word & 0x3b00_0000 == 0x1800_0000 {
            let to = target(sign_extend((w >> 5) & 0x7ffff, 19) * 4);
            let kind = ["ldr32", "ldr64", "ldrsw", "prfm"][(w >> 30) as usize];
            let kind = if word & 0x0400_0000 != 0 { "vector" } else { kind };
            return self.load(kind, rd, to, state);
        }
        if word & 0x3b00_0000 == 0x3900_0000
            && let Some(base) = state.addresses[rn].or(state.pages[rn])
        {
            let size = w >> 30;
            let opc = (w >> 22) & 3;
            let vector = word & 0x0400_0000 != 0;
            let scale = if vector && size == 0 && opc & 2 != 0 { 4 } else { size };
            let to = base + (((w >> 10) & 0xfff) << scale);
            let kind = match (vector, size, opc) {
                (false, 2, 1) => "ldr32",
                (false, 3, 1) => "ldr64",
                (false, 2, 2) => "ldrsw",
                _ => {
                    if !vector && opc != 0 {
                        state.set(rd, None, None);
                    }
                    return Some(format!("{:08x} {}", word & 0xffc0_001f, self.name(to)));
                }
            };
            return self.load(kind, rd, to, state);
        }
        // LDP/STP (signed offset) through a known address.
        if word & 0x3a00_0000 == 0x2800_0000
            && (w >> 23) & 3 == 2
            && let Some(base) = state.addresses[rn]
        {
            // opc: 32/64-bit (and LDPSW), or S/D/Q registers.
            let opc = w >> 30;
            let scale = if (w >> 26) & 1 == 1 { 2 + opc } else { 2 + (opc >> 1) };
            let to = base.wrapping_add_signed(sign_extend((w >> 15) & 0x7f, 7) << scale);
            if word & 0x0040_0000 != 0 {
                state.set(rd, None, None);
                state.set(((w >> 10) & 31) as usize, None, None);
            }
            return Some(format!("{:08x} {}", word & 0xffc0_7c1f, self.name(to)));
        }
        Some(format!("{word:08x}"))
    }

    /// Where a branch to `to` ends up: a patch that moves a function may
    /// leave a jump to it at its old address.
    fn through_jumps(&self, mut to: u64) -> u64 {
        for _ in 0..4 {
            if self.symbols.contains_key(&to) {
                break;
            }
            let Some(section) = self.section_of(to).filter(|s| s.name == "__text") else {
                break;
            };
            let word = u32::from_le_bytes(self.bytes(section, to, 4).try_into().unwrap());
            if word & 0xfc00_0000 != 0x1400_0000 {
                break;
            }
            to = to.wrapping_add_signed(sign_extend(u64::from(word) & 0x3ff_ffff, 26) * 4);
        }
        to
    }

    /// A load of `rt` from `from`. A 64-bit load of a GOT or thread-pointer
    /// slot that holds a local address fills `rt` with that address.
    fn load(&self, kind: &str, rt: usize, from: u64, state: &mut Decoder) -> Option<String> {
        let section = self.section_of(from);
        let local_slot = self.indirect.get(&from).is_some_and(|name| self.local(name))
            || section.is_some_and(|s| s.name == "__thread_ptrs");
        if kind == "ldr64"
            && local_slot
            && let Some(section) = section
        {
            let raw = u64::from_le_bytes(self.bytes(section, from, 8).try_into().unwrap());
            // Classic images hold the address; chained ones (64-bit
            // offset format) its offset in the low 36 bits.
            let to = if self.chained {
                let target = raw & 0xf_ffff_ffff;
                if target >= 0x1_0000_0000 { target } else { 0x1_0000_0000 + target }
            } else {
                raw
            };
            state.set(rt, None, Some(to));
            return None;
        }
        if kind != "vector" {
            state.set(rt, None, None);
        }
        Some(format!("{kind} r{rt} {}", self.name(from)))
    }

    /// The model's globals, element by element.
    fn data_view(&self, spec: &Spec) -> Vec<String> {
        let by_name: BTreeMap<&str, u64> = self.symbols.iter().map(|(a, n)| (n.as_str(), *a)).collect();
        let mut view = Vec::new();
        for unit in &spec.program.units {
            for global in &unit.globals {
                let name = match global.kind {
                    Kind::Tls => format!("_{}$tlv$init", global.name),
                    Kind::Data | Kind::Rodata | Kind::Bss => format!("_{}", global.name),
                };
                let Some(&address) = by_name.get(name.as_str()) else {
                    continue;
                };
                let section = self.section_of(address).unwrap();
                let bytes = self.bytes(section, address, global.values.len() * 4);
                view.push(format!("{name}: {bytes:02x?}"));
            }
        }
        view
    }

    fn fixup_view(&self) -> Vec<String> {
        let mut text = String::new();
        for flag in ["--dyld-info", "--bind", "--weak-bind", "--lazy-bind", "--rebase"] {
            text.push_str(&objdump(&["--macho", flag], &self.path));
        }
        let mut view: Vec<String> = text
            .lines()
            .filter(|line| line.starts_with("__"))
            .map(|line| {
                line.split_whitespace()
                    .filter(|t| t.len() != 18 || !t.starts_with("0x"))
                    .map(|t| match hex(t) {
                        Some(address) if address >= 0x1_0000_0000 => self.name(address),
                        _ => t.to_owned(),
                    })
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            // GOT and thread-pointer slots for local addresses are a layout
            // choice; the code view follows every load through them.
            .filter(|line| {
                // `--bind` lines name no kind; `--dyld-info` rebases have as many fields.
                let bind = line.contains(" bind ") || (line.split(' ').count() >= 6 && !line.contains(" rebase "));
                !line.contains("__thread_ptrs") && (bind || !line.contains("__got"))
            })
            .collect();
        view.sort();
        view.dedup();
        view
    }

    fn export_view(&self) -> Vec<String> {
        let mut view: Vec<String> = objdump(&["--macho", "--exports-trie"], &self.path)
            .lines()
            .filter_map(|line| {
                let (address, rest) = line.split_once(' ')?;
                Some(format!("{} {}", rest.trim(), self.name(hex(address)?)))
            })
            .collect();
        view.sort();
        view
    }

    fn unwind_view(&self) -> Vec<String> {
        let base = self.sections.iter().find(|s| s.segment == "__TEXT").map_or(0, |s| s.address & !0xffff_ffff);
        let mut view: Vec<String> = objdump(&["--macho", "--unwind-info"], &self.path)
            .lines()
            .filter_map(|line| {
                let offset = line.split("function offset=").nth(1)?;
                let offset = hex(offset.split(',').next()?)?;
                let encoding = line.split("encoding").nth(1)?.split('=').nth(1)?;
                let encoding = hex(encoding.split_whitespace().next()?)?;
                (encoding != 0).then(|| format!("{} {encoding:#x}", self.name(base + offset)))
            })
            .collect();
        view.sort();
        view.dedup();
        view
    }
}

fn macho() -> Option<Macho> {
    if !have_tools() {
        eprintln!("skipping: arm64 toolchain unavailable");
        return None;
    }
    Some(Macho {
        dialect: Dialect {
            tls: true,
            weak: true,
            visibilities: HIDDEN_VISIBILITIES,
            opt_levels: &["-O1", "-O2", "-Os", "-g"],
            hub_tail: MAIN,
            call_hook: None,
            table: None,
            imports: &[],
            elf: false,
        },
        sdk: sdk_path(),
    })
}

#[test]
fn macho_relinks_match_scratch_links() {
    if let Some(macho) = macho() {
        fuzz(&macho, 3, 12);
    }
}

/// The symbolic comparison is not vacuous: retargeting one branch, keeping
/// every byte's position, is a difference.
#[test]
fn symbolic_comparison_sees_a_misdirected_call() {
    let Some(macho) = macho() else { return };
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::create_dir_all(path("aux")).unwrap();
    macho.setup(dir.path()).unwrap();
    std::fs::write(
        path("a.c"),
        "__attribute__((noinline)) int f(int x) { return x + 1; }\n\
         __attribute__((noinline)) int g(int x) { return x + 2; }\n\
         int main(int argc, char **argv) { return f(argc); }\n",
    )
    .unwrap();
    macho.compile(&path("a.c"), &path("a.o"), &["-O1"]).unwrap();
    let link = bald_test_support_macho::macho::link_command()
        .args(["-arch", "arm64", "-syslibroot"])
        .arg(path("aux/sdk"))
        .args(["-lSystem", "-o"])
        .arg(path("prog"))
        .arg(path("a.o"))
        .output()
        .unwrap();
    assert!(link.status.success(), "{}", String::from_utf8_lossy(&link.stderr));
    let mut bytes = std::fs::read(path("prog")).unwrap();
    let symbols = symbol_table(&bytes);
    let at = |name: &str| symbols.iter().find(|s| s.name == name).unwrap().n_value;
    let text = macho_sections(&bytes).1.into_iter().find(|s| s.name == "__text").unwrap();
    let offset = |address: u64| (address - text.address + u64::from(text.file_offset)) as usize;
    let call = (at("_main")..at("_main") + 64)
        .step_by(4)
        .find(|&pc| le32(&bytes, offset(pc)) & 0x7c00_0000 == 0x1400_0000)
        .unwrap();
    let opcode = le32(&bytes, offset(call)) & 0xfc00_0000;
    let word = opcode | ((at("_g").wrapping_sub(call) >> 2) as u32 & 0x3ff_ffff);
    bytes[offset(call)..offset(call) + 4].copy_from_slice(&word.to_le_bytes());
    std::fs::write(path("misdirected"), bytes).unwrap();
    let (good, bad) = (Image::read(&path("prog")).unwrap(), Image::read(&path("misdirected")).unwrap());
    assert_eq!(good.code_view(), Image::read(&path("prog")).unwrap().code_view());
    assert_ne!(good.code_view(), bad.code_view());
}

const SCENARIO: &[Edit] = &[
    Edit::BodyConstant(0, 0),
    Edit::DataValues(0, 0),
    Edit::ToggleArchive(1),
    Edit::BodyConstant(1, 0),
    Edit::Touch(0),
    Edit::Racy(0, 0),
    Edit::ToggleSymlink(0),
    Edit::BodyConstant(0, 0),
    Edit::Revert(0),
    Edit::Order,
    // --incremental: atoms grow, move and appear.
    Edit::LinkFlag(0),
    Edit::BodyResize(0, 0),
    Edit::BodyResize(1, 0),
    Edit::AddFunc(0),
    Edit::Rewire(0, 0),
    Edit::GlobalResize(0, 0),
    Edit::AddGlobal(1),
    Edit::ToggleWeak(0, 0),
    Edit::Visibility(1, 0),
    Edit::RemoveFunc(1, 0),
    Edit::LinkFlag(2),
    Edit::BodyResize(0, 1),
    Edit::DataValues(1, 0),
];

#[test]
fn macho_scenarios_match_scratch_links() {
    if let Some(macho) = macho() {
        for seed in [401, 402] {
            eprintln!("{:?}", scenario(&macho, seed, SCENARIO));
        }
    }
}

/// A patch that moved the next function may leave a single fill word after a
/// `ret` and then a forwarding `b`: that is slack, not code to compare.
#[test]
fn fill_after_a_return_ends_the_function() {
    let (ret, b, nop) = (0xd65f_03c0, 0x1400_0010, 0xd503_201f);
    let mut words = vec![0x1100_0400, ret, 0, b];
    trim_fill(&mut words);
    assert_eq!(words, [0x1100_0400, ret]);
    let mut words = vec![0x1100_0400, ret, 0xd420_0020, nop, b];
    trim_fill(&mut words);
    assert_eq!(words, [0x1100_0400, ret]);
    // A call that does not return is followed by a trap the code keeps.
    let mut words = vec![0x9400_0010, 0xd420_0020, 0x1100_0400, ret];
    trim_fill(&mut words);
    assert_eq!(words, [0x9400_0010, 0xd420_0020, 0x1100_0400, ret]);
}
