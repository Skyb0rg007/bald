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

use bald_input_libsearch::{LibrarySearch, probe};
use bald_input_load::{InputContext, mmap_input, mmap_input_meta_mode};
use bald_input_parse::{parse_object, parse_object_or_lto};
use bald_input_scan::{MemberScan, is_bitcode, scan_member_retained};
use bald_input_storage::LinkStorage;
use bald_input_types::{ExpandedInputs, LtoUnit, MemberUnit, RawInput};

use bald_input_archive as archive;
use bald_input_cache_format::Key;
use bald_input_cache_state as cache;
use bald_input_elf32 as elf32;

use bald_ar::{ARCHIVE_MAGIC, THIN_MAGIC};

use bald_args_common::{Input, InputKind};
use bald_elf::{
    ELF_MAGIC, ET_DYN, ET_REL, EV_CURRENT, SHF_ALLOC, SHF_WRITE, SHN_ABS, SHT_PROGBITS, SHT_STRTAB,
    SHT_SYMTAB, STB_GLOBAL, STT_NOTYPE,
};
use bald_elf_abi::{Ehdr, Shdr, Sym};

/// Expand `-l` names and archives into a flat list of raw input units,
/// preserving command-line order. Splitting this from the parse lets the
/// driver interpose an LTO claim pass between expansion and parsing.
pub fn expand_inputs<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> bald_error::Result<Vec<RawInput<'link>>> {
    expand_inputs_mode(input_context, inputs, lib_dirs, static_mode, false, false)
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
    expand_inputs_mode(input_context, inputs, lib_dirs, static_mode, false, true)
        .with_kind(ErrorKind::MalformedInput)
}

/// Known-length expansion variant that also retains routing statistics.
pub fn expand_inputs_known_lengths_with_stats<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> bald_error::Result<ExpandedInputs<'link>> {
    expand_inputs_mode(input_context, inputs, lib_dirs, static_mode, true, true)
        .with_kind(ErrorKind::MalformedInput)
}

#[derive(Clone, Copy)]
struct ExpansionPath<'link> {
    path: &'link str,
    dso_name: Option<&'link str>,
    as_needed: bool,
    whole_archive: bool,
    binary: bool,
    lazy: bool,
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
    collect_stats: bool,
) -> Result<ExpandedInputs<'link>> {
    // Library search probes the filesystem. Resolution and expansion share
    // one parallel pass, so opening files never waits on the slowest `-l`
    // lookup; failures surface in command-line order in the flatten below.
    let libraries = LibrarySearch::new(lib_dirs);
    let context = ExpansionContext {
        input: input_context,
        libraries: &libraries,
        static_mode,
        prefer_known_len,
    };
    let resolve = |input: &Input<'arg>| -> Result<ExpansionPath<'link>> {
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
                // -lfoo and -l:filename name a searched library rather
                // than directly naming the path found below a -L entry.
                // If it is a DSO without DT_SONAME, GNU records
                // libfoo.so / filename in DT_NEEDED, not that resolved
                // path. Static archives never consume this identity.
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
                    retain_path(input_context.storage(), resolved),
                    Some(retain_string(input_context.storage(), identity)),
                )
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
            whole_archive: input.whole_archive,
            binary: input.binary,
            // --whole-archive over --start-lib: an object the link line
            // says to take unconditionally is not a candidate.
            lazy: input.lazy && !input.whole_archive,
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
        .map(|input| {
            let input = resolve(input)?;
            if input.binary {
                return binary_input(input_context, input.path);
            }
            if input.lazy {
                return lazy_object_input(input_context, input.path, prefer_known_len);
            }
            expand_path(input, &context, 0)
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
    for g in groups {
        g?.push_into(&mut out);
    }
    let removed = bald_input_dedup::repeated_members(&mut out, object_bytes);
    Ok(ExpandedInputs {
        units: out,
        object_bytes: object_bytes.saturating_sub(removed),
    })
}

/// Result of expanding one path: almost always a single unit (an object), so
/// the common case carries it inline instead of heap-allocating a Vec per
/// input file. Archives and linker scripts return the general form.
enum RawGroup<'link> {
    One(RawInput<'link>, u64),
    Many(Vec<RawInput<'link>>, u64),
}

impl<'link> RawGroup<'link> {
    fn len(&self) -> usize {
        match self {
            RawGroup::One(_, _) => 1,
            RawGroup::Many(v, _) => v.len(),
        }
    }

    fn push_into(self, out: &mut Vec<RawInput<'link>>) {
        match self {
            RawGroup::One(r, _) => out.push(r),
            RawGroup::Many(v, _) => out.extend(v),
        }
    }

    fn object_bytes(&self) -> u64 {
        match self {
            RawGroup::One(_, bytes) | RawGroup::Many(_, bytes) => *bytes,
        }
    }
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
) -> RawInput<'link> {
    RawInput::Lto(storage.with_arena(|arena| {
        arena.boxed(LtoUnit {
            name,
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
) -> Result<RawInput<'link>> {
    let scan = scan_member_retained(storage, name, data)?;
    if scan.is_lto {
        return Ok(lto_unit(storage, name, data, scan, true));
    }
    Ok(RawInput::Member(storage.with_arena(|arena| {
        arena.boxed(MemberUnit {
            name,
            data,
            syms: scan.symbols,
            meta: scan.metadata,
        })
    })))
}

/// An object, or bitcode for an unconditional LTO unit.
fn eager_unit<'link>(
    storage: &'link LinkStorage,
    recorder: cache::CacheRecorder<'link>,
    name: &'link str,
    data: &'link [u8],
    cache_key: Option<Key<'link>>,
) -> Result<RawInput<'link>> {
    Ok(
        match parse_object_or_lto(storage, recorder, name, data, cache_key)? {
            Some(object) => RawInput::Object(object),
            None => {
                let scan = scan_member_retained(storage, name, data)?;
                lto_unit(storage, name, data, scan, false)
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
/// members.
fn lazy_object_input<'link>(
    input_context: &InputContext<'link>,
    path: &'link str,
    prefer_known_len: bool,
) -> Result<RawGroup<'link>> {
    let (data, _) = mmap_input_meta_mode(input_context, Path::new(path), prefer_known_len)?;
    let unit = lazy_unit(input_context.storage(), path, data)?;
    Ok(RawGroup::One(unit, data.len() as u64))
}

/// One `-b binary` input: the file's bytes, wrapped in an object.
fn binary_input<'link>(
    input_context: &InputContext<'link>,
    path: &'link str,
) -> Result<RawGroup<'link>> {
    let data = mmap_input(input_context, Path::new(path))?;
    let storage = input_context.storage();
    let obj = binary_object(storage, path, data);
    Ok(RawGroup::One(
        RawInput::Object(parse_object(storage, path, obj)?),
        obj.len() as u64,
    ))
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
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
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
    mtime_ns: u64,
) -> Result<RawGroup<'link>> {
    let recorder = input_context.cache_recorder();
    let key = recorder.is_enabled().then_some(Key { path, mtime_ns });
    let unit = eager_unit(input_context.storage(), recorder, path, data, key)?;
    Ok(RawGroup::One(unit, data.len() as u64))
}

fn expand_archive<'link>(
    input_context: &InputContext<'link>,
    path: &'link str,
    data: &'link [u8],
    thin: bool,
    whole_archive: bool,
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
    let rlib = path.ends_with(".rlib");
    members
        .into_par_iter()
        .with_min_len(min_len)
        .map(|member| {
            if whole_archive {
                let recorder = cache::CacheRecorder::disabled();
                return eager_unit(storage, recorder, member.name, member.data, None);
            }
            if rlib && member.name.ends_with("(lib.rmeta)") {
                return Ok(RawInput::Member(storage.with_arena(|arena| {
                    arena.boxed(MemberUnit {
                        name: member.name,
                        data: member.data,
                        syms: &[],
                        meta: &[],
                    })
                })));
            }
            lazy_unit(storage, member.name, member.data)
        })
        .collect::<Result<_>>()
        .map(|units| RawGroup::Many(units, member_bytes))
}

fn expand_shared_object<'link>(
    storage: &'link LinkStorage,
    path: &'link str,
    dso_name: Option<&'link str>,
    as_needed: bool,
    data: &'link [u8],
    static_mode: bool,
) -> Result<RawGroup<'link>> {
    if static_mode {
        bail!("{path}: cannot link a shared object with -static");
    }
    let data = if elf32::needs_transcoding(data) {
        elf32::transcode(storage, path, data)?
    } else {
        data
    };
    Ok(RawGroup::One(
        RawInput::Dso(Box::new(bald_dynamic::SharedObject::parse(
            storage,
            path.to_string(),
            dso_name.unwrap_or(path),
            data,
            as_needed,
        )?)),
        0,
    ))
}

fn expand_input_script<'link>(
    path: &'link str,
    data: &'link [u8],
    as_needed: bool,
    whole_archive: bool,
    context: &ExpansionContext<'_, 'link>,
    depth: u32,
) -> Result<RawGroup<'link>> {
    let Some(script) =
        parse_input_script(data).with_context(|| format!("{path}: invalid linker script"))?
    else {
        bail!("{path}: unrecognized file type");
    };
    let mut units = Vec::new();
    let mut object_bytes = 0u64;
    if let Some(sections) = &script.sections {
        let Some(assignments) = sections.only_assignments() else {
            bail!(
                "{path}: this linker script has a SECTIONS command; pass it as \
                 `-T {path}` so its layout applies"
            );
        };
        let object = absolute_symbols(path, &assignments)?;
        let object = context.input.storage().retain(object).as_slice();
        object_bytes += object.len() as u64;
        units.push(RawInput::Object(parse_object(
            context.input.storage(),
            path,
            object,
        )?));
    }
    let parent = Path::new(path).parent().unwrap_or_else(|| Path::new("."));
    for entry in script.inputs {
        let resolved = if let Some(lib) = entry.path.strip_prefix("-l") {
            context
                .libraries
                .find(context.input, lib, context.static_mode)?
        } else {
            let direct = context
                .input
                .script_input_path(Path::new(path), Path::new(&entry.path));
            if direct.is_absolute() {
                probe(context.input, direct).unwrap_or_else(|path| path)
            } else {
                probe(context.input, parent.join(&entry.path)).unwrap_or_else(|_| {
                    context
                        .libraries
                        .dirs()
                        .iter()
                        .map(|dir| dir.join(&entry.path))
                        .find_map(|candidate| probe(context.input, candidate).ok())
                        .unwrap_or(direct)
                })
            }
        };
        let group = expand_path(
            ExpansionPath {
                path: retain_path(context.input.storage(), resolved),
                dso_name: None,
                as_needed: as_needed || entry.as_needed,
                whole_archive,
                binary: false,
                lazy: false,
            },
            context,
            depth + 1,
        )?;
        object_bytes = object_bytes.saturating_add(group.object_bytes());
        group.push_into(&mut units);
    }
    Ok(RawGroup::Many(units, object_bytes))
}

fn expand_path<'link>(
    input: ExpansionPath<'link>,
    context: &ExpansionContext<'_, 'link>,
    depth: u32,
) -> Result<RawGroup<'link>> {
    let ExpansionPath {
        path,
        dso_name,
        as_needed,
        whole_archive,
        ..
    } = input;
    if depth > 8 {
        bail!("{path}: linker scripts nested too deeply");
    }
    let (data, mtime_ns) =
        mmap_input_meta_mode(context.input, Path::new(path), context.prefer_known_len)?;
    match detect_kind(data) {
        Kind::Object => expand_object(context.input, path, data, mtime_ns),
        Kind::Archive => expand_archive(context.input, path, data, false, whole_archive),
        Kind::ThinArchive => expand_archive(context.input, path, data, true, whole_archive),
        Kind::SharedObject => expand_shared_object(
            context.input.storage(),
            path,
            dso_name,
            as_needed,
            data,
            context.static_mode,
        ),
        Kind::Bitcode => Ok(RawGroup::One(
            RawInput::Lto(context.input.storage().with_arena(|arena| {
                arena.boxed(LtoUnit {
                    name: path,
                    data,
                    syms: None,
                    meta: &[],
                    lazy: false,
                })
            })),
            data.len() as u64,
        )),
        Kind::Unknown => expand_input_script(path, data, as_needed, whole_archive, context, depth),
    }
}

/// A text input that is not an object, archive or shared object: a linker
/// script. Parsed in full (`bald_script`) so a real script's braces and
/// commands are understood, but only its INPUT/GROUP file list is used from
/// here — a script that also lays out the image has to arrive through `-T`,
/// where layout can see it. Returns None for text that parses but contains no
/// script commands, or for data that cannot be a script. Syntax and feature
/// errors remain errors so their precise parser diagnostics are not replaced
/// by a generic "unrecognized file type" message.
fn parse_input_script(data: &[u8]) -> Result<Option<bald_script_types::Script>> {
    // Scripts are text and small; the bound keeps a stray binary out of the
    // parser rather than describing any real script.
    if data.len() > (1 << 20) || !data.is_ascii() {
        return Ok(None);
    }
    let text = std::str::from_utf8(data).expect("ASCII input is valid UTF-8");
    let script = bald_script::parse(text).map_err(bald_error::Error::into_anyhow)?;
    let empty = script.inputs.is_empty() && script.sections.is_none() && script.entry.is_none();
    Ok((!empty).then_some(script))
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
                if data[5] == bald_elf::ELFDATA2MSB {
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

/// The object an implicit script's `name = value;` lines define, the last
/// assignment to a name winning as in ld. Values must be constants: what
/// such a script defines is not tied to any section.
fn absolute_symbols(path: &str, assignments: &[&bald_script_expr::Assign]) -> Result<Vec<u8>> {
    let mut symbols: Vec<bald_input_abs_object::Absolute<'_>> = Vec::new();
    for assignment in assignments {
        if assignment.provide {
            bail!("{path}: PROVIDE in an implicit linker script is not supported");
        }
        let folded = bald_script_expr::eval::fold_constants(assignment.expr.clone())
            .map_err(bald_error::Error::into_anyhow)?;
        let bald_script_expr::Expr::Num(value) = folded else {
            bail!(
                "{path}: `{}` is not a constant; an implicit linker script's \
                 assignments must be",
                assignment.name
            );
        };
        symbols.retain(|s| s.name != assignment.name);
        symbols.push(bald_input_abs_object::Absolute {
            name: &assignment.name,
            value,
            hidden: assignment.hidden,
        });
    }
    Ok(bald_input_abs_object::object(&symbols))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_script_preserves_as_needed_scope() {
        let script = parse_input_script(
            b"OUTPUT_FORMAT(\"elf64-x86-64\") GROUP(\"a path.o\" AS_NEEDED(libx.so liby.so) elf-helper.o)",
        )
        .unwrap()
        .unwrap();
        let got: Vec<_> = script
            .inputs
            .iter()
            .map(|entry| (entry.path.as_str(), entry.as_needed))
            .collect();
        assert_eq!(
            got,
            [
                ("a path.o", false),
                ("libx.so", true),
                ("liby.so", true),
                ("elf-helper.o", false),
            ]
        );
    }

    #[test]
    fn input_script_preserves_syntax_errors() {
        for malformed in [&b"GROUP(a.o AS_NEEDED(libx.so)"[..], &b"GROUP a.o"[..]] {
            let error = parse_input_script(malformed).unwrap_err().to_string();
            assert!(
                error.contains("expected"),
                "parser diagnostic was lost: {error}"
            );
        }
    }
}
