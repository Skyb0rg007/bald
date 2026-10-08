//! ARMv8-M Security Extensions (CMSE) as GNU ld links them. Each entry
//! function `foo` that its object also defines as `__acle_se_foo` gets a
//! Secure Gateway veneer, `sg; b.w __acle_se_foo`, in `.gnu.sgstubs`, and
//! `foo` names the veneer in the output's symbol table (calls within the
//! image still go to the function). The veneers come from a generated
//! object (`veneer_object`); `--cmse-implib --out-implib` writes them as
//! absolute symbols (`import_library`), and `--in-implib` keeps the
//! addresses an earlier import library gave them.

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
const SHN_UNDEF: u16 = 0;
const SHN_ABS: u16 = 0xfff1;

/// The entry functions of `objects` needing a veneer, in input order,
/// checked as GNU ld's `cmse_scan` checks them.
pub fn entries<'link>(objects: &[&ObjectFile<'link>]) -> Result<Vec<&'link [u8]>> {
    let special = |obj: &ObjectFile<'link>, sym: &Sym| obj.sym_name(sym).starts_with(PREFIX);
    if !objects
        .iter()
        .any(|obj| obj.symbols.iter().skip(1).any(|sym| special(obj, sym)))
    {
        return Ok(Vec::new());
    }
    // Global definitions: (object, symbol).
    let mut defined: FxHashMap<&[u8], (usize, &Sym)> = FxHashMap::default();
    for (file, obj) in objects.iter().enumerate() {
        for sym in &obj.symbols[obj.first_global.max(1)..] {
            if sym.st_shndx != SHN_UNDEF {
                defined.entry(obj.sym_name(sym)).or_insert((file, sym));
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
            let entry_shown = String::from_utf8_lossy(entry);
            let Some(&(owner, standard)) = defined.get(entry) else {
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
            // A different address: an entry function starting with SG.
            if standard.st_value != sym.st_value {
                continue;
            }
            if standard.st_size == 0 {
                errors.push(format!(
                    "{}: entry function `{entry_shown}' is empty",
                    obj.name
                ));
                continue;
            }
            names.push(entry);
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
        if sym.st_size != VENEER_SIZE {
            bail!(
                "{path}: incorrect size for symbol `{}'",
                String::from_utf8_lossy(name)
            );
        }
        veneers.push(Previous {
            name: name.to_vec(),
            address: sym.st_value & !1,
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

/// `--cmse-implib`'s import library for the linked `image`: each global
/// function `foo` with an `__acle_se_foo` beside it, absolute at its veneer.
pub fn import_library(image: &[u8]) -> Result<Vec<u8>> {
    let file = elf::File::parse(image)?;
    let all = file.symbols()?;
    let functions: FxHashMap<&[u8], &Sym> = all
        .iter()
        .filter(|(_, sym)| sym.st_info >> 4 != 0 && sym.st_info & 0xf == STT_FUNC)
        .map(|&(name, ref sym)| (name, sym))
        .collect();
    let mut symbols = elf::Symbols::default();
    for (name, sym) in &all {
        if sym.st_info >> 4 == 0 || sym.st_info & 0xf != STT_FUNC || name.starts_with(PREFIX) {
            continue;
        }
        let mut special = PREFIX.to_vec();
        special.extend_from_slice(name);
        if functions
            .get(special.as_slice())
            .is_some_and(|special| special.st_shndx != SHN_UNDEF)
        {
            symbols.push_bound(name, sym.st_info, SHN_ABS, sym.st_value, sym.st_size);
        }
    }
    Ok(elf::symbols_only(&symbols, file.flags()))
}

/// The address of the image's `.gnu.sgstubs`, to check against the start an
/// earlier import library requires.
pub fn veneer_section_address(image: &[u8]) -> Result<Option<u64>> {
    elf::File::parse(image)?.section_address(b".gnu.sgstubs")
}

/// Append the generated veneer object to a final link's `raw` inputs when
/// its ARM objects define entry functions. Archive members are not
/// scanned: an entry function's object must be on the command line.
pub fn append<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    in_implib: Option<&std::path::Path>,
    raw: &mut Vec<bald_input_types::RawInput<'link>>,
) -> Result<()> {
    const EM_ARM: u16 = 40;
    let objects: Vec<&ObjectFile<'link>> = raw
        .iter()
        .filter_map(|unit| match unit {
            bald_input_types::RawInput::Object(obj) if obj.e_machine == EM_ARM => Some(*obj),
            _ => None,
        })
        .collect();
    let entries = entries(&objects)?;
    let previous = match in_implib {
        Some(path) => {
            let shown = path.display().to_string();
            let bytes = std::fs::read(path)
                .map_err(|error| anyhow::anyhow!("cannot read {shown}: {error}"))?;
            read_import_library(&shown, &bytes)?
        }
        None => Vec::new(),
    };
    if entries.is_empty() && previous.is_empty() {
        return Ok(());
    }
    let plan = plan(&entries, &previous)?;
    for name in &plan.disappeared {
        eprintln!(
            "bald: warning: entry function `{}' disappeared from secure code",
            String::from_utf8_lossy(name)
        );
    }
    let object = storage.retain(veneer_object(&plan)).as_slice();
    raw.push(bald_input_types::RawInput::Object(
        bald_input_parse::parse_object(storage, OBJECT_NAME, object)?,
    ));
    Ok(())
}

/// After the link: check the start address an earlier import library
/// requires, report entry functions it lacks when no new library is
/// written, and write `--out-implib`'s library from `image`.
pub fn finish(
    image: &[u8],
    in_implib: Option<&std::path::Path>,
    out_implib: Option<&std::path::Path>,
) -> Result<Option<Vec<u8>>> {
    if let Some(path) = in_implib {
        let shown = path.display().to_string();
        let previous = read_import_library(&shown, &std::fs::read(path)?)?;
        if let Some(start) = previous.iter().map(|veneer| veneer.address).min()
            && veneer_section_address(image)? != Some(start)
        {
            bail!("start address of `.gnu.sgstubs' is different from previous link");
        }
        if out_implib.is_none() {
            let new: Vec<String> = import_names(image)?
                .into_iter()
                .filter(|name| !previous.iter().any(|veneer| &veneer.name == name))
                .map(|name| String::from_utf8_lossy(&name).into_owned())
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
    out_implib.map(|_| import_library(image)).transpose()
}

fn import_names(image: &[u8]) -> Result<Vec<Vec<u8>>> {
    let library = import_library(image)?;
    Ok(elf::File::parse(&library)?
        .symbols()?
        .into_iter()
        .map(|(name, _)| name.to_vec())
        .collect())
}
