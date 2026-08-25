//! Input file loading and zero-copy object file parsing.
//!
//! Files are mmapped and intentionally leaked: a linker is a short-lived
//! process and the kernel reclaims everything at exit. Leaking gives us
//! `&'static [u8]` views, which keeps every downstream data structure free of
//! lifetime plumbing and lets us share slices across rayon tasks with zero
//! overhead. mold does the same thing (it never frees input buffers).

use anyhow::{Result, bail};
use rayon::prelude::*;
use std::path::{Path, PathBuf};

pub use bald_input_name::{c_str_hash, c_str_hash2, name_bytes_hash, name_confirm};
pub use bald_input_scan::{is_bitcode, scan_lazy_symbols, scan_member};
pub use bald_input_parse::{parse_object, parse_object_or_lto, parse_relocatable_lto_object};
pub use bald_input_load::*;
pub use bald_input_materialize::*;
pub(crate) use bald_input_scan::scan_member_retained;
pub use bald_input_storage::*;
pub use bald_input_types::*;

pub use bald_input_archive as archive;
pub use bald_input_cache as cache;
pub use bald_input_elf32 as elf32;

use archive::{ARCHIVE_MAGIC, THIN_MAGIC};

use bald_args::{Input, InputKind};
use bald_elf::*;

/// Merge RISC-V processor flags according to the ELF psABI. Capability bits
/// accumulate, while fields that select an incompatible calling convention
/// must match. Unknown bits are deliberately treated as ABI selectors: until
/// their merge rule is known, accepting a disagreement would be unsafe.
pub fn merge_riscv_eflags(flags: impl IntoIterator<Item = u32>) -> Result<u32> {
    let union_mask = EF_RISCV_RVC | EF_RISCV_TSO;
    let abi_mask = EF_RISCV_FLOAT_ABI | EF_RISCV_RVE | EF_RISCV_RV64ILP32;
    let mut flags = flags.into_iter();
    let Some(first) = flags.next() else {
        return Ok(0);
    };
    let mut merged = first;
    for next in flags {
        if (first ^ next) & EF_RISCV_FLOAT_ABI != 0 {
            bail!("incompatible RISC-V floating-point ABIs in input files");
        }
        if (first ^ next) & EF_RISCV_RVE != 0 {
            bail!("cannot link RISC-V base and embedded ABIs together");
        }
        if (first ^ next) & EF_RISCV_RV64ILP32 != 0 {
            bail!("cannot link RISC-V LP64 and RV64ILP32 ABIs together");
        }
        let known = union_mask | abi_mask;
        if (first ^ next) & !known != 0 {
            bail!("incompatible unknown RISC-V ELF header flags");
        }
        merged |= next & union_mask;
    }
    Ok(merged)
}

/// Processor-specific flags for the output image/object.
pub fn merged_e_flags(files: &[FileRef], arch: Arch) -> Result<u32> {
    let matching = files
        .iter()
        .filter(|f| f.e_machine == arch.e_machine())
        .map(|f| f.e_flags);
    if arch == Arch::Riscv64 {
        merge_riscv_eflags(matching)
    } else {
        Ok(matching.into_iter().next().unwrap_or(0))
    }
}

/// Cast a byte range of `data` to a slice of `T`, validating bounds. Never
/// fails on alignment: if the range is already naturally aligned (the common
/// case, and always so for command-line objects and aligned archive members)
/// it borrows in place; otherwise it copies just this table into a leaked
/// 8-byte-aligned buffer. This lets a 2-byte-aligned archive member keep its
/// bulk section *content* borrowed from the original mmap while only its small
/// structural tables (headers/symbols/relocations) are copied — replacing the
/// old whole-member copy, which duplicated megabytes of alignment-agnostic
/// debug bytes for nothing.
/// Expand `-l` names and archives into a flat list of raw input units,
/// preserving command-line order. Splitting this from the parse lets the
/// driver interpose an LTO claim pass between expansion and parsing.
pub fn expand_inputs(
    inputs: &[Input],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> Result<Vec<RawInput>> {
    expand_inputs_mode(inputs, lib_dirs, static_mode, false, false).map(|expanded| expanded.units)
}

/// Expand inputs and retain their object-like byte volume for routing.
pub fn expand_inputs_with_stats(
    inputs: &[Input],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> Result<ExpandedInputs> {
    expand_inputs_mode(inputs, lib_dirs, static_mode, false, true)
}

/// Expansion variant for links whose sampled inputs are predominantly
/// larger than the arena-read cutoff. It trades the optimistic probe for one
/// size lookup and supplies that size to mmap, avoiding both the probe read
/// and memmap2's otherwise-internal fstat.
pub fn expand_inputs_known_lengths(
    inputs: &[Input],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> Result<Vec<RawInput>> {
    expand_inputs_mode(inputs, lib_dirs, static_mode, true, false).map(|expanded| expanded.units)
}

/// Known-length expansion variant that also retains routing statistics.
pub fn expand_inputs_known_lengths_with_stats(
    inputs: &[Input],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> Result<ExpandedInputs> {
    expand_inputs_mode(inputs, lib_dirs, static_mode, true, true)
}

#[derive(Clone, Copy)]
struct ExpansionPath {
    path: &'static str,
    dso_name: Option<&'static str>,
    as_needed: bool,
    whole_archive: bool,
    binary: bool,
    lazy: bool,
}

struct ExpansionContext<'a> {
    lib_dirs: &'a [PathBuf],
    static_mode: bool,
    prefer_known_len: bool,
}

fn expand_inputs_mode(
    inputs: &[Input],
    lib_dirs: &[PathBuf],
    static_mode: bool,
    prefer_known_len: bool,
    collect_stats: bool,
) -> Result<ExpandedInputs> {
    let paths: Vec<ExpansionPath> = inputs
        .iter()
        .map(|input| {
            // A -l resolves static-only under the global -static or a positional
            // -Bstatic region; a directly-named file is taken as given
            // (borrowed — no clone, no revalidation). Resolved library paths
            // (a handful per link) are leaked for the same 'static lifetime.
            let (p, dso_name): (&'static str, Option<&'static str>) = match &input.kind {
                InputKind::File(p) => (p, None),
                InputKind::Lib(name) => {
                    let resolved = find_library(name, lib_dirs, static_mode || input.link_static)?;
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
                    (leak_path(resolved), Some(String::leak(identity)))
                }
                // Frameworks are a Mach-O concept; reaching here means the
                // link was routed to the ELF backend, which cannot use one.
                InputKind::Framework(name) => {
                    anyhow::bail!("-framework {name} is a Mach-O option, but this is an ELF link")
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
        })
        .collect::<Result<_>>()?;
    let context = ExpansionContext {
        lib_dirs,
        static_mode,
        prefer_known_len,
    };

    // Collect into `Vec<Result<..>>`, NOT `Result<Vec<..>>`: the fallible
    // collect drops rayon to the unindexed path, which funnels every
    // `RawGroup` through per-thread buffers and tree merges — measured as
    // ~4k Vec growths and ~1M instructions on a 2000-object link. The
    // indexed collect writes each slot exactly once; errors surface in the
    // serial flatten below.
    let groups: Vec<Result<RawGroup>> = paths
        .par_iter()
        .map(|&input| {
            if input.binary {
                return binary_input(input.path);
            }
            if input.lazy {
                return lazy_object_input(input.path, prefer_known_len);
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
    Ok(ExpandedInputs {
        units: out,
        object_bytes,
    })
}

/// Result of expanding one path: almost always a single unit (an object), so
/// the common case carries it inline instead of heap-allocating a Vec per
/// input file. Archives and linker scripts return the general form.
enum RawGroup {
    One(RawInput, u64),
    Many(Vec<RawInput>, u64),
}

impl RawGroup {
    fn len(&self) -> usize {
        match self {
            RawGroup::One(_, _) => 1,
            RawGroup::Many(v, _) => v.len(),
        }
    }

    fn push_into(self, out: &mut Vec<RawInput>) {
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

/// Resolve -l names against the search path, mmap every input, expand
/// archives into their members, and parse everything in parallel.
pub fn load_all(
    inputs: &[Input],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> Result<Vec<LoadedFile>> {
    materialize_raw(expand_inputs(inputs, lib_dirs, static_mode)?)
}

fn leak_path(p: PathBuf) -> &'static str {
    match p.into_os_string().into_string() {
        Ok(s) => String::leak(s),
        Err(os) => String::leak(os.to_string_lossy().into_owned()),
    }
}

/// One object between `--start-lib` and `--end-lib`: an archive member in
/// everything but where it lives.
///
/// The object joins the link only if it defines something the link still
/// needs, which is what an archive member does — and is why rustc's lld
/// invocations bracket rlib objects this way instead of building archives.
/// Nothing downstream has to know: the extraction fixpoint already speaks in
/// members.
fn lazy_object_input(path: &'static str, prefer_known_len: bool) -> Result<RawGroup> {
    let (data, _) = mmap_input_meta_mode(Path::new(path), prefer_known_len)?;
    let (syms, meta, lto, summary_known) = scan_member_retained(path, data)?;
    let unit = if lto {
        RawInput::Lto(arena_box(LtoUnit {
            name: path,
            data,
            syms: summary_known.then_some(syms),
            meta,
            lazy: true,
        }))
    } else {
        RawInput::Member(arena_box(MemberUnit {
            name: path,
            data,
            syms,
            meta,
        }))
    };
    Ok(RawGroup::One(unit, data.len() as u64))
}

/// One `-b binary` input: the file's bytes, wrapped in an object.
fn binary_input(path: &'static str) -> Result<RawGroup> {
    let data = mmap_input(Path::new(path))?;
    let obj = binary_object(path, data);
    Ok(RawGroup::One(
        RawInput::Object(parse_object(path, obj)?),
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
fn binary_object(path: &str, data: &[u8]) -> &'static [u8] {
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
    Vec::leak(out)
}

fn expand_path(
    input: ExpansionPath,
    context: &ExpansionContext<'_>,
    depth: u32,
) -> Result<RawGroup> {
    let ExpansionPath {
        path,
        dso_name,
        as_needed,
        whole_archive,
        ..
    } = input;
    let lib_dirs = context.lib_dirs;
    let static_mode = context.static_mode;
    let prefer_known_len = context.prefer_known_len;
    if depth > 8 {
        bail!("{path}: linker scripts nested too deeply");
    }
    let (data, mtime_ns) = mmap_input_meta_mode(Path::new(path), prefer_known_len)?;
    match detect_kind(data) {
        // `.gnu.lto_*` objects defer to the plugin claim pass; everything
        // else parses right here, while the just-read bytes are hot. The
        // path IS the display name — no copy, no UTF-8 revalidation — and
        // one fused walk both classifies and parses. Whole regular files
        // carry a cache key (path + mtime); archive members don't — the
        // warm-relink hash cache only covers standalone objects.
        // The key is only worth carrying when the cache exists: the probe it
        // gates hashes the whole symtab + shstrtab per file (both to serve
        // cached tables AND to record fresh ones), which is pure waste under
        // BALD_CACHE=0.
        Kind::Object => match parse_object_or_lto(
            path,
            data,
            cache::enabled().then_some(cache::Key { path, mtime_ns }),
        )? {
            Some(obj) => Ok(RawGroup::One(RawInput::Object(obj), data.len() as u64)),
            None => Ok(RawGroup::One(
                {
                    let (syms, meta, _, summary_known) = scan_member_retained(path, data)?;
                    RawInput::Lto(arena_box(LtoUnit {
                        name: path,
                        data,
                        syms: summary_known.then_some(syms),
                        meta,
                        lazy: false,
                    }))
                },
                data.len() as u64,
            )),
        },
        Kind::Archive | Kind::ThinArchive => {
            let thin = detect_kind(data) == Kind::ThinArchive;
            // Per-member work (summary scan, or full parse under
            // --whole-archive) fans out: a single big archive would otherwise
            // hold one worker while the rest idle.
            let archive::ExpandedArchive {
                members,
                member_bytes,
            } = archive::parse_archive_with_stats(path, data, thin)?;
            let min_len = if !thin
                && !members.is_empty()
                && rayon::current_num_threads() > 32
                && data.len() / members.len() <= archive::TINY_MEMBER_BYTES
            {
                256
            } else {
                32
            };
            let scan_rmeta = std::env::var_os("BALD_SCAN_RMETA").is_some_and(|v| v == "1");
            let rust_rlib = path.ends_with(".rlib");
            members
                .into_par_iter()
                .with_min_len(min_len)
                .map(|m| {
                    if whole_archive {
                        return Ok(match parse_object_or_lto(m.name, m.data, None)? {
                            Some(obj) => RawInput::Object(obj),
                            None => {
                                let (syms, meta, _, summary_known) =
                                    scan_member_retained(m.name, m.data)?;
                                RawInput::Lto(arena_box(LtoUnit {
                                    name: m.name,
                                    data: m.data,
                                    syms: summary_known.then_some(syms),
                                    meta,
                                    lazy: false,
                                }))
                            }
                        });
                    }
                    // rustc puts one metadata-only ELF member named
                    // `lib.rmeta` in every rlib. It has no global symbols and
                    // SHF_EXCLUDE keeps its payload out of the link, so it can
                    // never trigger archive extraction. Mise has 795 of these
                    // (568 MB of payload in total); represent them by the same
                    // empty lazy summary without walking their ELF headers.
                    if rust_rlib && !scan_rmeta && m.name.ends_with("(lib.rmeta)") {
                        return Ok(RawInput::Member(arena_box(MemberUnit {
                            name: m.name,
                            data: m.data,
                            syms: &[],
                            meta: &[],
                        })));
                    }
                    // One header walk yields both the LTO verdict and the
                    // extraction-fixpoint summary.
                    let (syms, meta, lto, summary_known) = scan_member_retained(m.name, m.data)?;
                    if lto {
                        return Ok(RawInput::Lto(arena_box(LtoUnit {
                            name: m.name,
                            data: m.data,
                            syms: summary_known.then_some(syms),
                            meta,
                            lazy: true,
                        })));
                    }
                    Ok(RawInput::Member(arena_box(MemberUnit {
                        name: m.name,
                        data: m.data,
                        syms,
                        meta,
                    })))
                })
                .collect::<Result<_>>()
                .map(|units| RawGroup::Many(units, member_bytes))
        }
        Kind::SharedObject => {
            if static_mode {
                bail!("{path}: cannot link a shared object with -static");
            }
            // A 32-bit library is widened like a 32-bit object: the reader
            // below wants a symbol table and a `.dynamic`, not a width.
            let data = if elf32::is_elf32(data) {
                elf32::widen(path, data)?
            } else {
                data
            };
            Ok(RawGroup::One(
                RawInput::Dso(bald_dynamic::SharedObject::parse(
                    path.to_string(),
                    dso_name.unwrap_or(path),
                    data,
                    as_needed,
                )?),
                0,
            ))
        }
        // Slim LLVM/GCC bitcode: defer, don't reject. It must reach `lto::run`
        // so the linker plugin can claim it and hand back machine code. Only if
        // no plugin claims it does `parse_object` reject it (in materialize).
        Kind::Bitcode => Ok(RawGroup::One(
            RawInput::Lto(arena_box(LtoUnit {
                name: path,
                data,
                syms: None,
                meta: &[],
                lazy: false,
            })),
            data.len() as u64,
        )),
        Kind::Unknown => {
            // glibc ships tiny ld scripts as .a stubs, e.g.
            // libm.a = "GROUP(libm-2.39.a libmvec.a)". Support the
            // GROUP/INPUT file-list subset; anything else is an error.
            let Some(script) = parse_input_script(data) else {
                bail!("{path}: unrecognized file type");
            };
            // A script that lays the image out has to be seen before layout
            // runs, which means the command line has to say so. Reading it
            // here and using only its file list would apply half of it.
            if script.sections.is_some() {
                bail!(
                    "{path}: this linker script has a SECTIONS command; pass it as \
                     `-T {path}` so its layout applies"
                );
            }
            let entries: Vec<ScriptEntry> = script
                .inputs
                .into_iter()
                .map(|i| ScriptEntry {
                    path: i.path,
                    as_needed: i.as_needed,
                })
                .collect();
            let parent = Path::new(path).parent().unwrap_or_else(|| Path::new("."));
            let mut out = Vec::new();
            let mut object_bytes = 0u64;
            for entry in entries {
                let p = if let Some(lib) = entry.path.strip_prefix("-l") {
                    find_library(lib, lib_dirs, static_mode)?
                } else {
                    let direct = PathBuf::from(&entry.path);
                    if direct.is_absolute() {
                        match probe(direct) {
                            Ok(p) => p,
                            Err(p) => p, // fails at open with the right error
                        }
                    } else {
                        // Bare names resolve against the script's directory,
                        // then the library search path (GNU ld semantics).
                        match probe(parent.join(&entry.path)) {
                            Ok(rel) => rel,
                            Err(_) => lib_dirs
                                .iter()
                                .map(|d| d.join(&entry.path))
                                .find_map(|p| probe(p).ok())
                                .unwrap_or(direct),
                        }
                    }
                };
                let group = expand_path(
                    ExpansionPath {
                        path: leak_path(p),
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
                group.push_into(&mut out);
            }
            Ok(RawGroup::Many(out, object_bytes))
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ScriptEntry {
    path: String,
    as_needed: bool,
}

/// A text input that is not an object, archive or shared object: a linker
/// script. Parsed in full (`bald_script`) so a real script's braces and
/// commands are understood, but only its INPUT/GROUP file list is used from
/// here — a script that also lays out the image has to arrive through `-T`,
/// where layout can see it. Returns None for anything that is not a script,
/// which is what turns a genuinely unrecognized file into a clear error.
fn parse_input_script(data: &[u8]) -> Option<bald_script::Script> {
    // Scripts are text and small; the bound keeps a stray binary out of the
    // parser rather than describing any real script.
    if data.len() > (1 << 20) || !data.is_ascii() {
        return None;
    }
    let script = bald_script::Script::parse(&String::from_utf8_lossy(data)).ok()?;
    let empty = script.inputs.is_empty() && script.sections.is_none() && script.entry.is_none();
    (!empty).then_some(script)
}

/// The INPUT/GROUP file list of a script, with each entry's AS_NEEDED scope.
#[cfg(test)]
fn parse_script_file_list(data: &[u8]) -> Option<Vec<ScriptEntry>> {
    let script = parse_input_script(data)?;
    if script.inputs.is_empty() {
        return None;
    }
    Some(
        script
            .inputs
            .into_iter()
            .map(|i| ScriptEntry {
                path: i.path,
                as_needed: i.as_needed,
            })
            .collect(),
    )
}

#[derive(PartialEq)]
enum Kind {
    Object,
    Archive,
    ThinArchive,
    SharedObject,
    Bitcode,
    Unknown,
}

/// LLVM bitcode: raw magic "BC\xc0\xde" or the 0x0B17C0DE wrapper header.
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
    if data.len() >= 18 && data[..4] == ELF_MAGIC {
        let e_type = u16::from_le_bytes([data[16], data[17]]);
        return match e_type {
            ET_REL => Kind::Object,
            ET_DYN => Kind::SharedObject,
            _ => Kind::Unknown,
        };
    }
    Kind::Unknown
}

/// `exists`, with failed probes fed to the null-link ledger: `-l`
/// resolution is a function of which candidate paths exist, so a file
/// APPEARING at an earlier-probed path must defeat the null link.
fn probe(path: PathBuf) -> std::result::Result<PathBuf, PathBuf> {
    if path.exists() {
        Ok(path)
    } else {
        // --verbose: the misses are the interesting half — this is the trace
        // someone reads to find out why a -l did not resolve to the library
        // they meant.
        if verbose_enabled() {
            eprintln!("bald: attempt to open {} failed", path.display());
        }
        cache::note_miss(&path);
        Err(path)
    }
}

fn find_library(name: &str, dirs: &[PathBuf], static_mode: bool) -> Result<PathBuf> {
    // "-l:exact_filename" searches for the literal name.
    if let Some(exact) = name.strip_prefix(':') {
        for dir in dirs {
            if let Ok(path) = probe(dir.join(exact)) {
                return Ok(path);
            }
        }
        bail!("cannot find -l{name}");
    }
    // GNU search order per directory: lib<name>.so then lib<name>.a
    // (reversed under -static, which forbids .so entirely).
    for dir in dirs {
        if !static_mode && let Ok(so) = probe(dir.join(format!("lib{name}.so"))) {
            return Ok(so);
        }
        if let Ok(a) = probe(dir.join(format!("lib{name}.a"))) {
            return Ok(a);
        }
    }
    bail!(
        "cannot find -l{name} (searched {} director{})",
        dirs.len(),
        if dirs.len() == 1 { "y" } else { "ies" }
    );
}

#[cfg(test)]
mod hash_tests {
    use super::*;

    // xorshift so the test needs no dev-dependencies; coverage matters more
    // than the quality of the randomness here.
    fn rng(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    /// The combined metadata producer must agree with the two separate
    /// producers (`c_str_hash` for routing, `name_confirm` for keyed identity)
    /// for every name length — probe-time equality
    /// compares values from both, so any divergence is silent misresolution.
    #[test]
    fn combined_metadata_matches_separate_lanes() {
        let mut state = 0x1234_5678_9abc_def0u64;
        // Every length through several NH pair/word/chunk boundaries, the 8KB
        // chunk edge (8185..8200 crosses the recursive fallback), and a deep
        // multi-chunk name.
        let lengths: Vec<usize> = (0..64)
            .chain([100, 255, 1000, 4095, 4096, 4097])
            .chain(8185..8200)
            .chain([16384, 40000])
            .collect();
        for &len in &lengths {
            for pad in [1usize, 9] {
                // strtab = [prefix byte][name][NUL][pad garbage] so reads are
                // exercised both mid-buffer and near the end (pad=1: the NUL
                // is the final byte, forcing the scalar tail).
                let mut strtab = vec![0xA5u8; 1 + len + pad];
                for b in &mut strtab[1..1 + len] {
                    *b = (rng(&mut state) % 255) as u8 + 1; // non-NUL
                }
                strtab[1 + len] = 0;
                let (name, h, c) = c_str_hash2(&strtab, 1);
                let (name1, h1) = c_str_hash(&strtab, 1);
                assert_eq!(name, name1);
                assert_eq!(name.len(), len);
                assert_eq!(h, h1, "routing lane diverged at len {len} pad {pad}");
                assert_eq!(
                    c,
                    name_confirm(name),
                    "confirm lane diverged at len {len} pad {pad}"
                );
                assert_eq!(h, name_bytes_hash(name));
            }
        }
        // Degenerate offsets: empty name, offset at/past the end.
        let strtab = b"\0abc\0";
        assert_eq!(
            c_str_hash2(strtab, 0),
            (&b""[..], c_str_hash(strtab, 0).1, name_confirm(b""))
        );
        assert_eq!(c_str_hash2(strtab, 5).2, name_confirm(b""));
        assert_eq!(c_str_hash2(strtab, 9).2, name_confirm(b""));
        // Unterminated name running to the end of the strtab.
        let strtab = b"xhello";
        let (name, h, c) = c_str_hash2(strtab, 1);
        assert_eq!(name, b"hello");
        assert_eq!(h, c_str_hash(strtab, 1).1);
        assert_eq!(c, name_confirm(b"hello"));
    }

    #[test]
    fn route_collision_keeps_distinct_keyed_identity() {
        // The route deliberately samples [0..8], [36..44], and [72..80].
        // A difference elsewhere must be allowed to collide there while the
        // keyed identity lane still distinguishes the two symbol names.
        let a = [b'x'; 80];
        let mut b = a;
        b[16] = b'y';
        assert_eq!(name_bytes_hash(&a), name_bytes_hash(&b));
        assert_ne!(name_confirm(&a), name_confirm(&b));
    }

    #[test]
    fn input_script_preserves_as_needed_scope() {
        let entries = parse_script_file_list(
            b"OUTPUT_FORMAT(\"elf64-x86-64\") GROUP(\"a path.o\" AS_NEEDED(libx.so liby.so) elf-helper.o)",
        )
        .unwrap();
        let got: Vec<_> = entries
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
    fn input_script_rejects_unbalanced_groups() {
        assert!(parse_script_file_list(b"GROUP(a.o AS_NEEDED(libx.so)").is_none());
        assert!(parse_script_file_list(b"GROUP a.o").is_none());
    }
}
