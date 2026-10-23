//! Input file loading and zero-copy object file parsing.
//!
//! Files are mmapped and retained by one link's [`LinkStorage`]. The CLI keeps
//! that storage until process exit, preserving the one-shot linker's cheap
//! teardown, while library callers can drop it after all derived views die.

use anyhow::{Context, Result, bail};
use bald_error::{ErrorKind, ResultExt as _};
use rayon::prelude::*;
use std::borrow::Cow;
use std::path::{Path, PathBuf};

use bald_input_libsearch::{LibrarySearch, Target, probe};
use bald_input_load::{InputContext, mmap_input, mmap_input_meta_mode};
use bald_input_parse::{parse_object, parse_object_or_lto};
use bald_input_scan::{MemberScan, is_bitcode, scan_member_retained};
use bald_input_script::ImplicitScript;
use bald_input_storage::LinkStorage;
use bald_input_types::{ExpandedInputs, LtoUnit, MemberUnit, RawInput};

use bald_input_archive as archive;
use bald_input_cache_format::Key;
use bald_input_cache_state as cache;
use bald_input_elf32 as elf32;
use bald_input_load::InputTime;

use bald_ar::{ARCHIVE_MAGIC, THIN_MAGIC};

use bald_args_common::{Input, InputKind};
use bald_elf_abi::{Ehdr, Shdr, Sym};
use bald_elf_types::{
    ELF_MAGIC, ET_DYN, ET_REL, EV_CURRENT, SHF_ALLOC, SHF_WRITE, SHN_ABS, SHT_PROGBITS, SHT_STRTAB,
    SHT_SYMTAB, STB_GLOBAL, STT_NOTYPE,
};
/// Expand `-l` names and archives into a flat list of raw input units,
/// preserving command-line order. Splitting this from the parse lets the
/// driver interpose an LTO claim pass between expansion and parsing.
///
/// The inputs rank after every one of `preceding`, the link's inputs read
/// before them (a plugin's or `.deplibs` libraries).
pub fn expand_inputs<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
    preceding: &[RawInput<'link>],
) -> bald_error::Result<Vec<RawInput<'link>>> {
    let base = bald_input_rank::rank_after(preceding);
    expand_inputs_mode(
        input_context,
        inputs,
        lib_dirs,
        static_mode,
        false,
        Some(base),
    )
    .map(|expanded| expanded.units)
    .with_kind(ErrorKind::MalformedInput)
}
/// Expand inputs and retain their object-like byte volume for routing.
pub fn expand_inputs_with_stats<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> bald_error::Result<ExpandedInputs<'link>> {
    expand_inputs_mode(input_context, inputs, lib_dirs, static_mode, false, None)
        .with_kind(ErrorKind::MalformedInput)
}
/// Known-length expansion variant that also retains routing statistics.
pub fn expand_inputs_known_lengths_with_stats<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> bald_error::Result<ExpandedInputs<'link>> {
    expand_inputs_mode(input_context, inputs, lib_dirs, static_mode, true, None)
        .with_kind(ErrorKind::MalformedInput)
}

#[derive(Clone, Copy)]
struct ExpansionPath<'link> {
    path: &'link str,
    dso_name: Option<&'link str>,
    as_needed: bool,
    /// Under `--copy-dt-needed-entries`.
    copy_needed: bool,
    whole_archive: bool,
    binary: bool,
    lazy: bool,
    /// Under a positional `-Bstatic`.
    link_static: bool,
    /// The input's place in the archive scan (`Origin::rank`).
    rank: u32,
    /// Read in a group: a script's entries share `rank`.
    grouped: bool,
    /// A `-T` script's (not a command-line token's): GNU ld knows its
    /// INPUT and GROUP entries when it opens the output, and refuses one
    /// that is the output. It reads an input that is a script only later,
    /// so that script's entries are not checked.
    checks_entries: bool,
    script_applied: bool,
}

struct ExpansionContext<'work, 'link> {
    input: &'work InputContext<'link>,
    libraries: &'work LibrarySearch<'work>,
    static_mode: bool,
    prefer_known_len: bool,
}

fn expand_inputs_mode<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
    prefer_known_len: bool,
    after: Option<u32>,
) -> Result<ExpandedInputs<'link>> {
    // Only the command line's own expansion collects statistics.
    let collect_stats = after.is_none();
    let mut ranks = bald_input_rank::scan_ranks(inputs, after.unwrap_or(0));
    // Library search probes the filesystem. Resolution and expansion share
    // one parallel pass, so opening files never waits on the slowest `-l`
    // lookup; failures surface in command-line order in the flatten below.
    let libraries = LibrarySearch::new(lib_dirs).with_target(library_target(input_context, inputs));
    let context = ExpansionContext {
        input: input_context,
        libraries: &libraries,
        static_mode,
        prefer_known_len,
    };
    let resolve = |(input, &rank): (&Input<'arg>, &u32)| -> Result<ExpansionPath<'link>> {
        // A -l resolves static-only under the global -static or a positional
        // -Bstatic region; a directly-named file is taken as given
        // (borrowed — no clone, no revalidation). Resolved library paths
        // (a handful per link) are retained by this link's storage.
        let (p, dso_name): (&'link str, Option<&'link str>) = match &input.kind {
            InputKind::File(Cow::Borrowed(p)) => (*p, None),
            InputKind::File(Cow::Owned(p)) => {
                (retain_string(input_context.storage(), p.clone()), None)
            }
            InputKind::Lib(name) => {
                let resolved =
                    libraries.find(input_context, name, static_mode || input.link_static)?;
                searched_library(input_context.storage(), name, resolved)
            }
            // Frameworks are a Mach-O concept; reaching here means the
            // link was routed to the ELF backend, which cannot use one.
            InputKind::Framework(name) => {
                bail!("-framework {name} is a Mach-O option, but this is an ELF link")
            }
        };
        Ok(ExpansionPath {
            path: p,
            dso_name,
            as_needed: input.as_needed,
            copy_needed: input.copy_needed,
            whole_archive: input.whole_archive,
            binary: input.binary,
            // --whole-archive takes an archive's members, not objects
            // between --start-lib and --end-lib, which stay lazy as in
            // ld.lld and gold.
            lazy: input.lazy,
            link_static: input.link_static,
            rank,
            grouped: input.group != 0,
            checks_entries: !input.direct,
            script_applied: input.script_applied,
        })
    };

    // Dropped when expansion has read every input.
    let _prefetch = (inputs.len() >= bald_input_prefetch::MIN_INPUTS).then(|| {
        bald_input_prefetch::start(
            inputs
                .iter()
                .filter_map(|input| match &input.kind {
                    InputKind::File(path) => Some(PathBuf::from(&**path)),
                    _ => None,
                })
                .collect(),
        )
    });
    // Collect into `Vec<Result<..>>`, not `Result<Vec<..>>`: the fallible
    // collect drops rayon to the unindexed path, funneling every `RawGroup`
    // through per-thread buffers and tree merges. The indexed collect writes
    // each slot once; errors surface in the serial flatten below.
    let groups: Vec<Result<RawGroup<'link>>> = inputs
        .par_iter()
        .zip(&ranks)
        .map(|input| {
            let input = resolve(input)?;
            if input.binary {
                return binary_input(input_context, input.path, input.rank);
            }
            expand_path(input, &context, 0, &mut { input.rank })
        })
        .collect();
    let cap = groups
        .iter()
        .map(|g| g.as_ref().map_or(0, RawGroup::len))
        .sum();
    let object_bytes = if collect_stats {
        groups.iter().fold(0u64, |bytes, group| {
            bytes.saturating_add(group.as_ref().map_or(0, RawGroup::object_bytes))
        })
    } else {
        0
    };
    let mut out = Vec::with_capacity(cap);
    let mut scripts = Vec::new();
    let storage = input_context.storage();
    // A script's entries take a rank each after the script's own, which can
    // run past the next input's: move that input and the rest after them.
    let mut renumber = bald_input_rank::Renumber::default();
    for (g, slot) in groups.into_iter().zip(&mut ranks) {
        let rank = *slot;
        *slot = u32::try_from(out.len()).context("too many expanded inputs")?;
        let g = g?;
        let g = match renumber.place(rank, g.last_rank()) {
            Some(0) => Some(g),
            Some(shift) => g.shifted(storage, shift),
            None => None,
        };
        g.context("too many inputs to order")?
            .push_into(&mut out, &mut scripts);
    }
    let removed = bald_input_dedup::repeated_members_positioned(&mut out, object_bytes, &mut ranks);
    Ok(ExpandedInputs {
        input_positions: ranks,
        units: out,
        object_bytes: object_bytes.saturating_sub(removed),
        scripts,
    })
}
/// The target `-l` libraries must suit: the first directly named ELF
/// file's. Searches without one take whatever they find.
fn library_target(input_context: &InputContext<'_>, inputs: &[Input<'_>]) -> Option<Target> {
    if !inputs
        .iter()
        .any(|input| matches!(input.kind, InputKind::Lib(_)))
    {
        return None;
    }
    inputs.iter().find_map(|input| {
        let InputKind::File(path) = &input.kind else {
            return None;
        };
        let mut head = [0u8; 20];
        let mut file = std::fs::File::open(input_context.resolve(Path::new(&**path))).ok()?;
        std::io::Read::read_exact(&mut file, &mut head).ok()?;
        Target::of(&head)
    })
}
/// Result of expanding one path: almost always a single unit (an object), so
/// the common case carries it inline instead of heap-allocating a Vec per
/// input file. Archives return the general form, and linker scripts that
/// with what they ask of the link besides their files.
enum RawGroup<'link> {
    One(RawInput<'link>, u64),
    Many(Vec<RawInput<'link>>, u64),
    /// The units, object bytes and directives of a script, and the last
    /// rank its entries took.
    Script(Vec<RawInput<'link>>, u64, Vec<ImplicitScript>, u32),
}

impl<'link> RawGroup<'link> {
    fn len(&self) -> usize {
        match self {
            RawGroup::One(_, _) => 1,
            RawGroup::Many(v, _) | RawGroup::Script(v, _, _, _) => v.len(),
        }
    }

    fn push_into(self, out: &mut Vec<RawInput<'link>>, scripts: &mut Vec<ImplicitScript>) {
        match self {
            RawGroup::One(r, _) => out.push(r),
            RawGroup::Many(v, _) => out.extend(v),
            RawGroup::Script(v, _, s, _) => {
                out.extend(v);
                scripts.extend(s);
            }
        }
    }

    fn object_bytes(&self) -> u64 {
        match self {
            RawGroup::One(_, bytes)
            | RawGroup::Many(_, bytes)
            | RawGroup::Script(_, bytes, _, _) => *bytes,
        }
    }

    /// The last rank a script's entries took; zero for any other input.
    fn last_rank(&self) -> u32 {
        match self {
            RawGroup::Script(_, _, _, last) => *last,
            _ => 0,
        }
    }

    /// The group with every known rank `shift` later.
    #[cold]
    fn shifted(self, storage: &'link LinkStorage, shift: u32) -> Option<Self> {
        let shift_all = |units: Vec<RawInput<'link>>| {
            (units.into_iter())
                .map(|unit| bald_input_rank::shifted(storage, unit, shift))
                .collect::<Option<Vec<_>>>()
        };
        Some(match self {
            RawGroup::One(unit, bytes) => {
                RawGroup::One(bald_input_rank::shifted(storage, unit, shift)?, bytes)
            }
            RawGroup::Many(units, bytes) => RawGroup::Many(shift_all(units)?, bytes),
            RawGroup::Script(units, bytes, scripts, last) => {
                RawGroup::Script(shift_all(units)?, bytes, scripts, last)
            }
        })
    }
}
/// A library `-l<name>` found at `resolved`, and the name it goes by:
/// -lfoo and -l:filename name a searched library rather than directly
/// naming the path found below a -L entry. If it is a DSO without
/// DT_SONAME, GNU records libfoo.so / filename in DT_NEEDED, not that
/// resolved path. Static archives never consume this identity.
fn searched_library<'link>(
    storage: &'link LinkStorage,
    name: &str,
    resolved: PathBuf,
) -> (&'link str, Option<&'link str>) {
    let identity = name.strip_prefix(':').map_or_else(
        || {
            resolved
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| resolved.to_string_lossy().into_owned())
        },
        str::to_string,
    );
    (
        retain_path(storage, resolved),
        Some(retain_string(storage, identity)),
    )
}

fn retain_string(storage: &LinkStorage, value: String) -> &str {
    storage.retain(value).as_str()
}

fn retain_path(storage: &LinkStorage, path: PathBuf) -> &str {
    let value = path
        .into_os_string()
        .into_string()
        .unwrap_or_else(|os| os.to_string_lossy().into_owned());
    retain_string(storage, value)
}
/// An LTO unit for bitcode `scan` describes.
fn lto_unit<'link>(
    storage: &'link LinkStorage,
    name: &'link str,
    data: &'link [u8],
    scan: MemberScan<'link>,
    lazy: bool,
    (archive_name_len, rank): (u32, u32),
) -> RawInput<'link> {
    // SAFETY: metadata teardown does not read borrowed input.
    RawInput::Lto(storage.with_arena(|arena| unsafe {
        arena.boxed_borrowed(LtoUnit {
            name,
            archive_name_len,
            rank,
            data,
            syms: scan.summary_known.then_some(scan.symbols),
            meta: scan.metadata,
            lazy,
        })
    }))
}
/// A unit that joins the link only if it defines something still needed.
fn lazy_unit<'link>(
    storage: &'link LinkStorage,
    name: &'link str,
    data: &'link [u8],
    (archive_name_len, rank): (u32, u32),
) -> Result<RawInput<'link>> {
    let scan = scan_member_retained(storage, name, data)?;
    if scan.is_lto {
        let origin = (archive_name_len, rank);
        return Ok(lto_unit(storage, name, data, scan, true, origin));
    }
    // SAFETY: metadata teardown does not read borrowed input.
    Ok(RawInput::Member(storage.with_arena(|arena| unsafe {
        arena.boxed_borrowed(MemberUnit {
            name,
            archive_name_len,
            rank,
            read_until: rank.into(),
            data,
            syms: scan.symbols,
            meta: scan.metadata,
        })
    })))
}

/// An object, or bitcode for an unconditional LTO unit.
#[inline]
fn eager_unit<'link>(
    storage: &'link LinkStorage,
    recorder: cache::CacheRecorder<'link>,
    name: &'link str,
    data: &'link [u8],
    cache_key: Option<Key<'link>>,
    (archive_name_len, rank): (u32, u32),
) -> Result<RawInput<'link>> {
    Ok(
        match parse_object_or_lto(storage, recorder, name, data, cache_key)? {
            Some(object) => {
                object.origin = (object.origin)
                    .with_archive_name_len(archive_name_len)
                    .with_rank(rank);
                RawInput::Object(object)
            }
            None => {
                let scan = scan_member_retained(storage, name, data)?;
                lto_unit(storage, name, data, scan, false, (archive_name_len, rank))
            }
        },
    )
}

/// One object between `--start-lib` and `--end-lib`: an archive member in
/// everything but where it lives.
///
/// The object joins the link only if it defines something the link still
/// needs, which is what an archive member does — and is why rustc's lld
/// invocations bracket rlib objects this way instead of building archives.
/// Nothing downstream has to know: the extraction fixpoint already speaks in
/// members. An archive or shared library there is linked as it would be
/// anywhere else, as lld does.
fn lazy_object<'link>(
    storage: &'link LinkStorage,
    path: &'link str,
    data: &'link [u8],
    rank: u32,
) -> Result<RawGroup<'link>> {
    Ok(RawGroup::One(
        lazy_unit(storage, path, data, (0, rank))?,
        data.len() as u64,
    ))
}

/// One `-b binary` input: the file's bytes, wrapped in an object.
fn binary_input<'link>(
    input_context: &InputContext<'link>,
    path: &'link str,
    rank: u32,
) -> Result<RawGroup<'link>> {
    let data = mmap_input(input_context, Path::new(path))?;
    let storage = input_context.storage();
    let obj = binary_object(storage, path, data);
    let object = parse_object(storage, path, obj)?;
    object.origin = object.origin.with_rank(rank);
    Ok(RawGroup::One(RawInput::Object(object), obj.len() as u64))
}

/// The object `-b binary` makes of a data file.
///
/// A build that wants a blob in its image — a firmware payload, a font, a
/// canned page of HTML — hands the file to the linker and reads it through
/// `_binary_<name>_start`. What ld does is wrap it in a relocatable object,
/// so that is what this does too, and everything downstream (resolution,
/// placement, the symbol table) sees an ordinary input.
///
/// `e_machine` is left at zero: the bytes have no architecture, and saying
/// so keeps the file usable in a cross link, where claiming the host's
/// would be a mismatch.
fn binary_object<'link>(storage: &'link LinkStorage, path: &str, data: &[u8]) -> &'link [u8] {
    // ld's name mangling: the path as written, with everything that is not
    // alphanumeric turned into an underscore.
    let stem: String = path
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                b as char
            } else {
                '_'
            }
        })
        .collect();
    let names = [
        format!("_binary_{stem}_start"),
        format!("_binary_{stem}_end"),
        format!("_binary_{stem}_size"),
    ];

    let mut strtab = vec![0u8];
    let mut name_offs = Vec::new();
    for n in &names {
        name_offs.push(strtab.len() as u32);
        strtab.extend_from_slice(n.as_bytes());
        strtab.push(0);
    }
    let mut shstrtab = vec![0u8];
    let mut sh_name = |text: &str| -> u32 {
        let off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(text.as_bytes());
        shstrtab.push(0);
        off
    };
    let (n_data, n_symtab, n_strtab, n_shstrtab) = (
        sh_name(".data"),
        sh_name(".symtab"),
        sh_name(".strtab"),
        sh_name(".shstrtab"),
    );

    let size = data.len() as u64;
    // start and end bracket the content; size is the length itself, an
    // absolute symbol — which is why reading it takes the ADDRESS of
    // `_binary_..._size`, not its contents.
    let syms = [
        Sym {
            st_name: 0,
            st_info: 0,
            st_other: 0,
            st_shndx: 0,
            st_value: 0,
            st_size: 0,
        },
        Sym {
            st_name: name_offs[0],
            st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
            st_other: 0,
            st_shndx: 1,
            st_value: 0,
            st_size: 0,
        },
        Sym {
            st_name: name_offs[1],
            st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
            st_other: 0,
            st_shndx: 1,
            st_value: size,
            st_size: 0,
        },
        Sym {
            st_name: name_offs[2],
            st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
            st_other: 0,
            st_shndx: SHN_ABS,
            st_value: size,
            st_size: 0,
        },
    ];

    let ehdr_size = std::mem::size_of::<Ehdr>() as u64;
    let shdr_size = std::mem::size_of::<Shdr>() as u64;
    let align8 = |v: u64| (v + 7) & !7;
    let data_off = ehdr_size;
    let symtab_off = align8(data_off + size);
    let symtab_size = (syms.len() * std::mem::size_of::<Sym>()) as u64;
    let strtab_off = symtab_off + symtab_size;
    let shstrtab_off = strtab_off + strtab.len() as u64;
    let shoff = align8(shstrtab_off + shstrtab.len() as u64);

    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(b"\x7fELF");
    ident[4] = 2; // ELFCLASS64
    ident[5] = 1; // ELFDATA2LSB
    ident[6] = EV_CURRENT;
    let ehdr = Ehdr {
        e_ident: ident,
        e_type: ET_REL,
        e_machine: 0,
        e_version: 1,
        e_entry: 0,
        e_phoff: 0,
        e_shoff: shoff,
        e_flags: 0,
        e_ehsize: ehdr_size as u16,
        e_phentsize: 0,
        e_phnum: 0,
        e_shentsize: shdr_size as u16,
        e_shnum: 5,
        e_shstrndx: 4,
    };
    let empty = Shdr {
        sh_name: 0,
        sh_type: 0,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: 0,
        sh_size: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 0,
        sh_entsize: 0,
    };
    let shdrs = [
        empty,
        Shdr {
            sh_name: n_data,
            sh_type: SHT_PROGBITS,
            sh_flags: SHF_ALLOC | SHF_WRITE,
            sh_offset: data_off,
            sh_size: size,
            sh_addralign: 1,
            ..empty
        },
        Shdr {
            sh_name: n_symtab,
            sh_type: SHT_SYMTAB,
            sh_offset: symtab_off,
            sh_size: symtab_size,
            sh_link: 3,
            sh_info: 1, // one local (the null entry)
            sh_addralign: 8,
            sh_entsize: std::mem::size_of::<Sym>() as u64,
            ..empty
        },
        Shdr {
            sh_name: n_strtab,
            sh_type: SHT_STRTAB,
            sh_offset: strtab_off,
            sh_size: strtab.len() as u64,
            sh_addralign: 1,
            ..empty
        },
        Shdr {
            sh_name: n_shstrtab,
            sh_type: SHT_STRTAB,
            sh_offset: shstrtab_off,
            sh_size: shstrtab.len() as u64,
            sh_addralign: 1,
            ..empty
        },
    ];

    let mut out = vec![0u8; (shoff + shdrs.len() as u64 * shdr_size) as usize];
    out[..ehdr_size as usize].copy_from_slice(bytemuck::bytes_of(&ehdr));
    out[data_off as usize..][..data.len()].copy_from_slice(data);
    out[symtab_off as usize..][..symtab_size as usize].copy_from_slice(bytemuck::cast_slice(&syms));
    out[strtab_off as usize..][..strtab.len()].copy_from_slice(&strtab);
    out[shstrtab_off as usize..][..shstrtab.len()].copy_from_slice(&shstrtab);
    out[shoff as usize..].copy_from_slice(bytemuck::cast_slice(&shdrs));
    storage.retain(out).as_slice()
}

fn expand_object<'link>(
    input_context: &InputContext<'link>,
    path: &'link str,
    data: &'link [u8],
    time: InputTime,
    rank: u32,
) -> Result<RawGroup<'link>> {
    let recorder = input_context.cache_recorder();
    let key = recorder.is_enabled().then_some(Key {
        path,
        mtime_ns: time.time.mtime_ns,
        stamp: time.time.stamp,
        racy: time.racy,
    });
    let unit = eager_unit(
        input_context.storage(),
        recorder,
        path,
        data,
        key,
        (0, rank),
    )?;
    Ok(RawGroup::One(unit, data.len() as u64))
}

fn expand_archive<'link>(
    input_context: &InputContext<'link>,
    path: &'link str,
    data: &'link [u8],
    thin: bool,
    whole_archive: bool,
    rank: u32,
) -> Result<RawGroup<'link>> {
    let storage = input_context.storage();
    let archive::ExpandedArchive {
        members,
        member_bytes,
    } = archive::parse_archive_with_stats(input_context, path, data, thin)?;
    let min_len = bald_performance_policy::extraction::PRODUCTION.archive_expansion_min_len(
        thin,
        members.len(),
        data.len(),
        rayon::current_num_threads,
    );
    let archive_name_len = u32::try_from(path.len()).context("archive path length overflow")?;
    let rlib = path.ends_with(".rlib");
    members
        .into_par_iter()
        .with_min_len(min_len)
        .map(|member| {
            if whole_archive {
                let recorder = cache::CacheRecorder::disabled();
                return eager_unit(
                    storage,
                    recorder,
                    member.name,
                    member.data,
                    None,
                    (archive_name_len, rank),
                );
            }
            // Neither ELF nor bitcode: a README, an empty file, a BSD
            // `__.SYMDEF` index. ld.bfd and mold ignore such members (lld
            // warns), and none can define a symbol, so it never extracts.
            let foreign = !member.data.starts_with(b"\x7fELF") && !is_bitcode(member.data);
            if foreign || (rlib && member.name.ends_with("(lib.rmeta)")) {
                // SAFETY: metadata teardown does not read borrowed input.
                return Ok(RawInput::Member(storage.with_arena(|arena| unsafe {
                    arena.boxed_borrowed(MemberUnit {
                        name: member.name,
                        archive_name_len,
                        rank,
                        read_until: rank.into(),
                        data: member.data,
                        syms: &[],
                        meta: &[],
                    })
                })));
            }
            lazy_unit(storage, member.name, member.data, (archive_name_len, rank))
        })
        .collect::<Result<_>>()
        .map(|units| RawGroup::Many(units, member_bytes))
}
fn expand_shared_object<'link>(
    storage: &'link LinkStorage,
    path: &'link str,
    dso_name: Option<&'link str>,
    (as_needed, copy_needed): (bool, bool),
    data: &'link [u8],
    static_mode: bool,
    (rank, grouped): (u32, bool),
) -> Result<RawGroup<'link>> {
    if static_mode {
        bail!("attempted static link of dynamic object `{path}`");
    }
    let data = if elf32::needs_transcoding(data) {
        elf32::transcode(storage, path, data)?
    } else {
        data
    };
    let mut dso = bald_dynamic::SharedObject::parse(
        storage,
        path.to_string(),
        dso_name.unwrap_or(path),
        data,
        as_needed,
    )?;
    dso.copy_needed = copy_needed;
    (dso.rank, dso.grouped) = (rank, grouped);
    Ok(RawGroup::One(RawInput::Dso(Box::new(dso)), 0))
}

/// `cursor` is the last rank taken so far, which each entry outside a group
/// moves on.
fn expand_input_script<'link>(
    input: ExpansionPath<'link>,
    data: &'link [u8],
    context: &ExpansionContext<'_, 'link>,
    depth: u32,
    cursor: &mut u32,
) -> Result<RawGroup<'link>> {
    let ExpansionPath {
        path,
        as_needed,
        whole_archive,
        link_static,
        rank,
        grouped,
        lazy,
        checks_entries,
        ..
    } = input;
    let parent = Path::new(path).parent().unwrap_or_else(|| Path::new("."));
    // `INCLUDE "file"`: next to the script, then in the -L directories, as
    // a `-T` script's; the file read is an input of the relink cache.
    let load = |name: &str| -> bald_error::Result<String> {
        let found = std::iter::once(parent.join(name))
            .chain(context.libraries.dirs().iter().map(|dir| dir.join(name)))
            .find_map(|candidate| probe(context.input, candidate).ok())
            .unwrap_or_else(|| PathBuf::from(name));
        let text = mmap_input(context.input, &found)
            .and_then(|data| Ok(std::str::from_utf8(data)?.to_owned()))
            .with_context(|| format!("cannot read INCLUDEd script {}", found.display()))
            .with_kind(ErrorKind::Environment)?;
        Ok(text)
    };
    let Some(mut script) = bald_input_script::parse_for(data, Some(&load), context.input.lld())
        .with_context(|| format!("{path}: invalid linker script"))?
    else {
        bail!("{path}: unrecognized file type");
    };
    let mut scripts = if input.script_applied {
        Vec::new()
    } else {
        vec![bald_input_script::directives(path, &mut script)?]
    };
    let mut units = Vec::new();
    let mut object_bytes = 0u64;
    // SEARCH_DIR adds to the end of the path, for this script's libraries
    // and the ones the scripts it names name.
    let (dirs, libraries, searched);
    context.input.note_search_dirs(rank, &script.search_dirs);
    let context = match script.search_dirs.is_empty() {
        true => context,
        false => {
            dirs = (context.libraries.dirs().iter().cloned())
                .chain(script.search_dirs.iter().map(PathBuf::from))
                .collect::<Vec<_>>();
            libraries = LibrarySearch::new(&dirs).with_target(context.libraries.target());
            searched = ExpansionContext {
                libraries: &libraries,
                ..*context
            };
            &searched
        }
    };
    // GNU ld reads INPUT's entries in turn but rescans a GROUP whole: each
    // INPUT entry and each GROUP takes the next rank, and the entries of a
    // script it names take theirs before the next entry. A script read in a
    // group leaves every entry in the group.
    let mut last = 0;
    for entry in script.inputs {
        let previous = std::mem::replace(&mut last, entry.group);
        if !grouped && (entry.group == 0 || entry.group != previous) {
            *cursor = cursor.checked_add(2).context("too many inputs to order")?;
        }
        let at = if grouped { rank } else { *cursor };
        let storage = context.input.storage();
        // A script's -l is searched like the command line's, under the
        // -Bstatic in force where the script was read.
        let (resolved, dso_name) = if let Some(lib) = entry.path.strip_prefix("-l") {
            let found =
                (context.libraries).find(context.input, lib, context.static_mode || link_static)?;
            searched_library(storage, lib, found)
        } else {
            let direct = context
                .input
                .script_input_path(Path::new(path), Path::new(&entry.path));
            // A relative entry: next to the script, then in the working
            // directory, then on the -L path, as GNU ld and lld search.
            let resolved = if direct.is_absolute() {
                probe(context.input, direct).unwrap_or_else(|path| path)
            } else {
                probe(context.input, parent.join(&entry.path))
                    .or_else(|_| probe(context.input, direct.clone()))
                    .unwrap_or_else(|_| {
                        context
                            .libraries
                            .dirs()
                            .iter()
                            .map(|dir| dir.join(&entry.path))
                            .find_map(|candidate| probe(context.input, candidate).ok())
                            .unwrap_or(direct)
                    })
            };
            if checks_entries {
                context.input.check_not_output(&entry.path, &resolved)?;
            }
            (retain_path(storage, resolved), None)
        };
        let group = expand_path(
            ExpansionPath {
                path: resolved,
                dso_name,
                as_needed: as_needed || entry.as_needed,
                copy_needed: input.copy_needed,
                whole_archive,
                binary: entry.binary,
                lazy,
                link_static,
                rank: at,
                grouped: grouped || entry.group != 0,
                checks_entries: false,
                script_applied: false,
            },
            context,
            depth + 1,
            cursor,
        )?;
        object_bytes = object_bytes.saturating_add(group.object_bytes());
        group.push_into(&mut units, &mut scripts);
    }
    Ok(RawGroup::Script(units, object_bytes, scripts, *cursor))
}

fn expand_path<'link>(
    input: ExpansionPath<'link>,
    context: &ExpansionContext<'_, 'link>,
    depth: u32,
    cursor: &mut u32,
) -> Result<RawGroup<'link>> {
    let ExpansionPath {
        path,
        dso_name,
        as_needed,
        copy_needed,
        whole_archive,
        link_static,
        lazy,
        rank,
        ..
    } = input;
    if depth > 8 {
        bail!("{path}: linker scripts nested too deeply");
    }
    // A script's entry under `TARGET(binary)`.
    if input.binary {
        return binary_input(context.input, path, rank);
    }
    // A command-line input (not a -l search, which GNU ld exempts) must not
    // be the output; a script's entries are checked by the name it gives
    // them, when GNU ld would (`checks_entries`).
    let named = depth == 0 && dso_name.is_none();
    let (data, time) = mmap_input_meta_mode(
        context.input,
        Path::new(path),
        context.prefer_known_len,
        named,
    )?;
    match detect_kind(data) {
        Kind::Object | Kind::Bitcode if lazy => {
            lazy_object(context.input.storage(), path, data, rank)
        }
        Kind::Object => expand_object(context.input, path, data, time, rank),
        Kind::Archive => expand_archive(context.input, path, data, false, whole_archive, rank),
        Kind::ThinArchive => expand_archive(context.input, path, data, true, whole_archive, rank),
        Kind::SharedObject => expand_shared_object(
            context.input.storage(),
            path,
            dso_name,
            (as_needed, copy_needed),
            data,
            context.static_mode || link_static,
            (rank, input.grouped),
        ),
        Kind::Bitcode => {
            let storage = context.input.storage();
            let scan = scan_member_retained(storage, path, data)?;
            Ok(RawGroup::One(
                lto_unit(storage, path, data, scan, false, (0, rank)),
                data.len() as u64,
            ))
        }
        Kind::Unknown => expand_input_script(input, data, context, depth, cursor),
    }
}

enum Kind {
    Object,
    Archive,
    ThinArchive,
    SharedObject,
    Bitcode,
    Unknown,
}

fn detect_kind(data: &[u8]) -> Kind {
    if data.starts_with(ARCHIVE_MAGIC) {
        return Kind::Archive;
    }
    if data.starts_with(THIN_MAGIC) {
        return Kind::ThinArchive;
    }
    if is_bitcode(data) {
        return Kind::Bitcode;
    }
    if data.starts_with(&ELF_MAGIC)
        && let Some(e_type) = bald_binary_read::read_u16_le(data, 16)
            // e_type in a big-endian file's own order.
            .map(|e_type| {
                if data[5] == bald_elf_types::ELFDATA2MSB {
                    e_type.swap_bytes()
                } else {
                    e_type
                }
            })
    {
        return match e_type {
            ET_REL => Kind::Object,
            ET_DYN => Kind::SharedObject,
            _ => Kind::Unknown,
        };
    }
    Kind::Unknown
}
