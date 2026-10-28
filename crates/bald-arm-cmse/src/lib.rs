//! ARMv8-M Security Extensions (CMSE) as GNU ld links them. Each entry
//! function `foo` that its object also defines as `__acle_se_foo` gets a
//! Secure Gateway veneer, `sg; b.w __acle_se_foo`, in `.gnu.sgstubs`, and
//! `foo` names the veneer in the output's symbol table (calls within the
//! image still go to the function). The veneers come from a generated
//! object (`veneer_object`); `--cmse-implib --out-implib` writes them as
//! absolute symbols (`import_library`) from the layout, whether or not the
//! image keeps a symbol table, and `--in-implib` keeps the addresses an
//! earlier import library gave them.

use anyhow::{Result, bail};
use bald_elf_abi::Sym;
use bald_input_types::ObjectFile;
use rustc_hash::FxHashMap;

mod elf;

/// The generated object's name, by which layout finds its veneer symbols.
pub const OBJECT_NAME: &str = "<secure gateway veneers>";
/// The special symbols' prefix.
pub const PREFIX: &[u8] = b"__acle_se_";
/// Bytes of one veneer.
pub const VENEER_SIZE: u64 = 8;

const STT_FUNC: u8 = 2;
const STB_WEAK: u8 = 2;
const SHN_UNDEF: u16 = 0;
const SHN_ABS: u16 = 0xfff1;

/// The entry functions of `objects` needing a veneer, in input order,
/// checked as GNU ld's `cmse_scan` checks them: both `foo` and
/// `__acle_se_foo` are the definitions the link resolves the names to, a
/// strong one over a weak one, else the first.
struct Entry<'a> {
    name: &'a [u8],
    file: usize,
    symbol: usize,
    binding: u8,
    veneer: bool,
}

pub fn entries<'link>(objects: &[&ObjectFile<'link>]) -> Result<Vec<&'link [u8]>> {
    Ok(scan(objects)?
        .into_iter()
        .filter(|e| e.veneer)
        .map(|e| e.name)
        .collect())
}

fn scan<'link>(objects: &[&ObjectFile<'link>]) -> Result<Vec<Entry<'link>>> {
    let special = |obj: &ObjectFile<'link>, sym: &Sym| obj.sym_name(sym).starts_with(PREFIX);
    if !objects
        .iter()
        .any(|obj| obj.symbols.iter().skip(1).any(|sym| special(obj, sym)))
    {
        return Ok(Vec::new());
    }
    // Global definitions: (object, symbol).
    let mut defined: FxHashMap<&[u8], (usize, usize, &Sym)> = FxHashMap::default();
    let weak = |sym: &Sym| sym.st_info >> 4 == STB_WEAK;
    for (file, obj) in objects.iter().enumerate() {
        for (index, sym) in obj.symbols.iter().enumerate().skip(obj.first_global.max(1)) {
            if sym.st_shndx != SHN_UNDEF {
                let resolved = defined
                    .entry(obj.sym_name(sym))
                    .or_insert((file, index, sym));
                if weak(resolved.2) && !weak(sym) {
                    *resolved = (file, index, sym);
                }
            }
        }
    }
    let mut names = Vec::new();
    let mut errors = Vec::new();
    for (file, obj) in objects.iter().enumerate() {
        for (index, sym) in obj.symbols.iter().enumerate().skip(1) {
            let name = obj.sym_name(sym);
            let Some(entry) = name.strip_prefix(PREFIX) else {
                continue;
            };
            let shown = String::from_utf8_lossy(name);
            if index < obj.first_global
                || sym.st_shndx == SHN_UNDEF
                || sym.st_info & 0xf != STT_FUNC
            {
                if index < obj.first_global || sym.st_shndx != SHN_UNDEF {
                    errors.push(format!(
                        "{}: invalid special symbol `{shown}'; it must be a global or weak \
                         function symbol",
                        obj.name
                    ));
                }
                continue;
            }
            // Another definition of the special symbol is the one resolved.
            if !defined
                .get(name)
                .is_some_and(|&(owner, _, special)| owner == file && std::ptr::eq(special, sym))
            {
                continue;
            }
            let entry_shown = String::from_utf8_lossy(entry);
            let Some(&(owner, standard_index, standard)) = defined.get(entry) else {
                let local = obj.symbols[..obj.first_global]
                    .iter()
                    .any(|local| obj.sym_name(local) == entry);
                errors.push(if local {
                    format!(
                        "{}: invalid standard symbol `{entry_shown}'; it must be a global or \
                         weak function symbol",
                        obj.name
                    )
                } else {
                    format!("{}: absent standard symbol `{entry_shown}'", obj.name)
                });
                continue;
            };
            if standard.st_info & 0xf != STT_FUNC {
                errors.push(format!(
                    "{}: invalid standard symbol `{entry_shown}'; it must be a global or weak \
                     function symbol",
                    obj.name
                ));
                continue;
            }
            if owner != file || standard.st_shndx != sym.st_shndx {
                errors.push(format!(
                    "{}: `{entry_shown}' and its special symbol are in different sections",
                    obj.name
                ));
                continue;
            }
            if standard.st_size == 0 {
                errors.push(format!(
                    "{}: entry function `{entry_shown}' is empty",
                    obj.name
                ));
                continue;
            }
            let veneer = standard.st_value == sym.st_value;
            if !veneer {
                let section = obj
                    .sym_real_section(standard_index)
                    .ok_or_else(|| anyhow::anyhow!("invalid secure entry section"))?;
                let bytes = obj.section_bytes(section.index())?;
                let at = usize::try_from(standard.st_value & !1).unwrap_or(usize::MAX);
                if !bytes
                    .get(at..)
                    .is_some_and(|bytes| bytes.starts_with(&[0x7f, 0xe9, 0x7f, 0xe9]))
                {
                    errors.push(format!(
                        "{}: `{entry_shown}' refers to a non entry function",
                        obj.name
                    ));
                    continue;
                }
            }
            names.push(Entry {
                name: entry,
                file,
                symbol: standard_index,
                binding: standard.st_info >> 4,
                veneer,
            });
        }
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("\n"));
    }
    Ok(names)
}

/// A veneer from an earlier import library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Previous {
    pub name: Vec<u8>,
    pub address: u64,
    pub binding: u8,
}

/// The veneers of `--in-implib`'s library `bytes`.
pub fn read_import_library(path: &str, bytes: &[u8]) -> Result<Vec<Previous>> {
    let file = elf::File::parse(bytes).map_err(|error| anyhow::anyhow!("{path}: {error}"))?;
    let mut veneers = Vec::new();
    for (name, sym) in file.symbols()? {
        if sym.st_shndx != SHN_ABS
            || sym.st_info >> 4 == 0
            || sym.st_info & 0xf != STT_FUNC
            || sym.st_value & 1 == 0
        {
            bail!(
                "{path}: invalid import library entry: `{}'; symbol should be absolute, global \
                 and refer to Thumb functions",
                String::from_utf8_lossy(name)
            );
        }
        if sym.st_size == 0 {
            bail!(
                "{path}: incorrect size for symbol `{}'",
                String::from_utf8_lossy(name)
            );
        }
        veneers.push(Previous {
            name: name.to_vec(),
            address: sym.st_value & !1,
            binding: sym.st_info >> 4,
        });
    }
    Ok(veneers)
}

/// Where each veneer goes: `(name, offset)` in `.gnu.sgstubs`, the earlier
/// library's veneers where they were and new ones after them, with the
/// section's size and the start address the earlier library requires.
pub struct Plan<'a> {
    pub veneers: Vec<(&'a [u8], u64)>,
    pub size: u64,
    pub start: Option<u64>,
    /// Entry functions the earlier library lists that are gone.
    pub disappeared: Vec<Vec<u8>>,
    /// Entry functions it does not list.
    pub new: Vec<&'a [u8]>,
}

pub fn plan<'a>(entries: &[&'a [u8]], previous: &[Previous]) -> Result<Plan<'a>> {
    let start = previous.iter().map(|veneer| veneer.address).min();
    let mut veneers = Vec::with_capacity(entries.len());
    let mut disappeared = Vec::new();
    let mut next = 0;
    for veneer in previous {
        let offset = veneer.address - start.unwrap_or(0);
        if offset % VENEER_SIZE != 0 {
            bail!(
                "offset of veneer for entry function `{}' not a multiple of its size",
                String::from_utf8_lossy(&veneer.name)
            );
        }
        next = next.max(offset + VENEER_SIZE);
        match entries.iter().find(|&&name| name == veneer.name) {
            Some(&name) => veneers.push((name, offset)),
            None => disappeared.push(veneer.name.clone()),
        }
    }
    let mut new = Vec::new();
    for &name in entries {
        if !previous.iter().any(|veneer| veneer.name == name) {
            veneers.push((name, next));
            next += VENEER_SIZE;
            new.push(name);
        }
    }
    Ok(Plan {
        veneers,
        size: next.div_ceil(32) * 32,
        start,
        disappeared,
        new,
    })
}

/// The generated object holding `plan`'s veneers: `.gnu.sgstubs` (kept by
/// `SHF_GNU_RETAIN`), each veneer a local `foo` branching to the global
/// `__acle_se_foo` through R_ARM_THM_JUMP24.
pub fn veneer_object(plan: &Plan<'_>) -> Vec<u8> {
    let mut code = vec![0u8; plan.size as usize];
    let mut symbols = elf::Symbols::default();
    symbols.push(b"", 3 /* STT_SECTION */, 1, 0, 0);
    symbols.push(b"$t", 0, 1, 0, 0);
    for &(name, offset) in &plan.veneers {
        let at = offset as usize;
        code[at..at + 8].copy_from_slice(&[0x7f, 0xe9, 0x7f, 0xe9, 0xff, 0xf7, 0xfe, 0xbf]);
        symbols.push(name, STT_FUNC, 1, offset | 1, VENEER_SIZE);
    }
    let first_global = symbols.len();
    let mut relocations = Vec::new();
    for (k, &(name, offset)) in plan.veneers.iter().enumerate() {
        let mut special = PREFIX.to_vec();
        special.extend_from_slice(name);
        symbols.push_global(&special, 0, SHN_UNDEF, 0, 0);
        const R_ARM_THM_JUMP24: u32 = 30;
        relocations.push((
            offset as u32 + 4,
            ((first_global + k) as u32) << 8 | R_ARM_THM_JUMP24,
        ));
    }
    elf::relocatable(&code, &relocations, &symbols, first_global)
}

/// A veneer of the linked image: its entry function's name and binding,
/// and its address (Thumb bit set), which the function's global names.
#[derive(Clone, Copy, Debug)]
pub struct Veneer<'a> {
    pub name: &'a [u8],
    pub binding: u8,
    pub value: u64,
    pub size: u64,
}

/// What the link knows of its veneers, for `finish`.
pub struct Linked<'a> {
    pub veneers: Vec<Veneer<'a>>,
    /// `.gnu.sgstubs`' address, if the image has one.
    pub section: Option<u64>,
    /// The image's `e_flags`.
    pub flags: u32,
}

/// The veneers named by the generated object `obj` (see `veneer_object`):
/// its local functions, at the addresses `value` gives each symbol index,
/// bound as `binding` says each entry function is.
pub fn veneers<'a>(
    obj: &ObjectFile<'a>,
    value: impl Fn(usize) -> Option<u64>,
    binding: impl Fn(&[u8]) -> u8,
) -> Vec<Veneer<'a>> {
    obj.symbols[..obj.first_global]
        .iter()
        .enumerate()
        .filter(|(_, sym)| sym.st_info & 0xf == STT_FUNC)
        .filter_map(|(index, sym)| {
            let name = obj.sym_name(sym);
            Some(Veneer {
                name,
                binding: binding(name),
                value: value(index)?,
                size: VENEER_SIZE,
            })
        })
        .collect()
}

/// `--cmse-implib`'s import library: each entry function absolute at its
/// veneer.
pub fn import_library(veneers: &[Veneer<'_>], flags: u32) -> Vec<u8> {
    let mut symbols = elf::Symbols::default();
    for veneer in veneers {
        let info = veneer.binding << 4 | STT_FUNC;
        symbols.push_bound(veneer.name, info, SHN_ABS, veneer.value, veneer.size);
    }
    elf::symbols_only(&symbols, flags)
}

/// Append the generated veneer object to a final link's loaded `files`
/// when its ARM objects define entry functions, and say whether it did.
/// Called once archive members are selected, so an entry function an
/// extracted member defines gets its veneer, as GNU ld's `cmse_scan` walks
/// every loaded input: the veneer object only defines local symbols and
/// refers to definitions already loaded, so it extracts nothing itself.
pub fn append<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    in_implib: Option<&std::path::Path>,
    files: &mut Vec<&'link ObjectFile<'link>>,
) -> Result<bool> {
    const EM_ARM: u16 = 40;
    let objects: Vec<&ObjectFile<'link>> = files
        .iter()
        .copied()
        .filter(|obj| obj.e_machine == EM_ARM)
        .collect();
    let all_entries = scan(&objects)?;
    let entries: Vec<&[u8]> = all_entries
        .iter()
        .filter(|entry| entry.veneer)
        .map(|entry| entry.name)
        .collect();
    let previous = match in_implib {
        Some(path) => {
            let shown = path.display().to_string();
            let bytes = std::fs::read(path)
                .map_err(|error| anyhow::anyhow!("cannot read {shown}: {error}"))?;
            read_import_library(&shown, &bytes)?
        }
        None => Vec::new(),
    };
    for entry in &previous {
        if let Some(current) = all_entries
            .iter()
            .find(|current| current.name == entry.name)
        {
            if current.binding != entry.binding {
                bail!(
                    "visibility of symbol `{}` has changed",
                    String::from_utf8_lossy(&entry.name)
                );
            }
        } else if objects.iter().any(|object| {
            object
                .symbols
                .iter()
                .skip(object.first_global)
                .any(|symbol| symbol.st_shndx != SHN_UNDEF && object.sym_name(symbol) == entry.name)
        }) {
            bail!(
                "`{}` refers to a non entry function",
                String::from_utf8_lossy(&entry.name)
            );
        } else {
            eprintln!(
                "bald: warning: entry function `{}` disappeared from secure code",
                String::from_utf8_lossy(&entry.name)
            );
        }
    }
    let previous: Vec<Previous> = previous
        .into_iter()
        .filter(|old| entries.iter().any(|&name| name == old.name))
        .collect();
    if entries.is_empty() && previous.is_empty() {
        return Ok(false);
    }
    let plan = plan(&entries, &previous)?;
    for name in &plan.disappeared {
        eprintln!(
            "bald: warning: entry function `{}' disappeared from secure code",
            String::from_utf8_lossy(name)
        );
    }
    let object = storage.retain(veneer_object(&plan)).as_slice();
    files.push(bald_input_parse::parse_object(
        storage,
        OBJECT_NAME,
        object,
    )?);
    Ok(true)
}

/// After the link: check the start address an earlier import library
/// requires, report entry functions it lacks when no new library is
/// written, and make `--out-implib`'s library from the `linked` veneers.
pub fn finish(
    linked: &Linked<'_>,
    in_implib: Option<&std::path::Path>,
    out_implib: Option<&std::path::Path>,
) -> Result<Option<Vec<u8>>> {
    if let Some(path) = in_implib {
        let shown = path.display().to_string();
        let previous = read_import_library(&shown, &std::fs::read(path)?)?;
        for old in &previous {
            if let Some(current) = linked
                .veneers
                .iter()
                .find(|current| current.name == old.name)
                && current.value & !1 != old.address
            {
                bail!(
                    "address of secure entry function `{}` is different from previous link",
                    String::from_utf8_lossy(&old.name)
                );
            }
        }
        if out_implib.is_none() {
            let new: Vec<String> = (linked.veneers.iter())
                .filter(|new| !previous.iter().any(|veneer| veneer.name == new.name))
                .map(|new| String::from_utf8_lossy(new.name).into_owned())
                .collect();
            if !new.is_empty() {
                eprintln!(
                    "bald: warning: new entry function(s) introduced but no output import \
                     library specified:\n  {}",
                    new.join("\n  ")
                );
            }
        }
    }
    Ok(out_implib.map(|_| import_library(&linked.veneers, linked.flags)))
}

/// All linked secure entry points, including functions with their own SG.
pub fn linked_entries<'a>(
    files: &[&ObjectFile<'a>],
    value: impl Fn(usize, usize) -> Option<u64>,
    binding: impl Fn(&[u8]) -> u8,
) -> Result<Vec<Veneer<'a>>> {
    let mut linked = Vec::new();
    for (file, object) in files.iter().enumerate() {
        if object.name == OBJECT_NAME {
            linked.extend(veneers(object, |index| value(file, index), &binding));
        }
    }
    for entry in scan(files)?.into_iter().filter(|entry| !entry.veneer) {
        if let Some(address) = value(entry.file, entry.symbol) {
            linked.push(Veneer {
                name: entry.name,
                binding: entry.binding,
                value: address,
                size: files[entry.file].symbols[entry.symbol].st_size,
            });
        }
    }
    Ok(linked)
}
