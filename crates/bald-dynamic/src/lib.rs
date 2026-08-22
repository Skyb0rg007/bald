//! Shared object (DSO) inputs: parse the dynamic symbol table and soname.
//!
//! A DSO contributes definitions to symbol resolution (at lower precedence
//! than any regular definition) and a DT_NEEDED entry; nothing of its
//! contents is copied into the output.

use anyhow::{Context, Result, bail};
use rustc_hash::FxHashMap;

use bald_elf::*;

#[derive(Clone, Copy)]
pub struct DsoSym {
    pub weak: bool,
    pub sym_type: u8,
    pub size: u64,
    /// Address within the DSO — used to find aliases for COPY relocations.
    pub value: u64,
    /// Version name (e.g. b"GLIBC_2.14") this default definition carries, or
    /// None if the symbol is unversioned. References must bind to this exact
    /// version at runtime.
    pub version: Option<&'static [u8]>,
}

impl DsoSym {
    /// An IFUNC is a resolver-bearing definition in its defining DSO, but a
    /// consumer describes the undefined callable symbol as an ordinary FUNC.
    /// The runtime linker discovers IFUNC semantics from the provider.
    #[inline]
    pub fn import_type(self) -> u8 {
        if self.sym_type == STT_GNU_IFUNC {
            STT_FUNC
        } else {
            self.sym_type
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DsoRefKind {
    Strong,
    Weak,
    Needed,
}

#[derive(Clone, Copy)]
pub struct DsoRef {
    pub name: &'static [u8],
    pub kind: DsoRefKind,
    /// ELF type from an undefined dynsym entry. DT_NEEDED records share this
    /// compact representation and use STT_NOTYPE.
    pub sym_type: u8,
}

pub struct SharedObject {
    pub name: String,
    pub soname: String,
    pub defs: FxHashMap<&'static [u8], DsoSym>,
    /// Dynamic references: strong/weak undefined symbols and DT_NEEDED
    /// library names. They share one vector so recording dependency edges
    /// does not grow this hot per-DSO structure.
    pub refs: Vec<DsoRef>,
    /// Loaded under --as-needed: only record DT_NEEDED if actually used.
    pub as_needed: bool,
    /// Whether this DSO defines the GLIBC_ABI_DT_RELR version in its
    /// .gnu.version_d — a bare version no imported symbol references, but
    /// which a dynamic output using DT_RELR must depend on so an old loader
    /// refuses to map it rather than mis-relocating. A single bool (not the
    /// full version-name list) keeps `SharedObject`'s layout minimal:
    /// growing this hot struct perturbs ThinLTO's whole-program codegen.
    pub provides_relr_ver: bool,
    /// ELF machine used both to infer DSO-only output targets and to reject a
    /// DSO from a different architecture than the regular inputs.
    pub e_machine: u16,
    /// Processor-specific ELF flags used when a DSO selects the target and to
    /// enforce RISC-V ABI compatibility across every input kind.
    pub e_flags: u32,
}

fn cast_slice<T: bytemuck::Pod>(
    data: &'static [u8],
    off: u64,
    count: usize,
    what: &str,
) -> Result<&'static [T]> {
    let start = off as usize;
    let len = count
        .checked_mul(std::mem::size_of::<T>())
        .context("size overflow")?;
    let end = start.checked_add(len).context("overflow")?;
    if end > data.len() {
        bail!("{what} out of bounds");
    }
    bytemuck::try_cast_slice(&data[start..end])
        .map_err(|e| anyhow::anyhow!("{what}: bad cast: {e}"))
}

impl SharedObject {
    pub fn parse(
        name: String,
        fallback_soname: &str,
        data: &'static [u8],
        as_needed: bool,
    ) -> Result<Self> {
        let ehdr: &Ehdr = &cast_slice(data, 0, 1, "ELF header")?[0];
        if ehdr.e_ident[..4] != ELF_MAGIC {
            bail!("{name}: not an ELF file");
        }
        if ehdr.e_ident[4] != ELFCLASS64 || ehdr.e_ident[5] != ELFDATA2LSB {
            bail!("{name}: only 64-bit little-endian ELF shared objects are supported");
        }
        if ehdr.e_type != ET_DYN {
            // Copied to a local: `ehdr` is a packed ELF record, so the field
            // cannot be borrowed (which formatting would do).
            let e_type = ehdr.e_type;
            bail!("{name}: not a shared object (e_type={e_type})");
        }
        if Arch::from_machine(ehdr.e_machine).is_none() {
            // Copied to a local: `ehdr` is a packed ELF record, so the field
            // cannot be borrowed (which formatting would do).
            let machine = ehdr.e_machine;
            bail!("{name}: shared object has unsupported machine {machine}");
        }
        // e_shnum == 0 means the real count is stored in section header 0.
        // This is mandatory once the count reaches ELF's reserved-index
        // range, but producers may use the extended encoding below it too.
        let shnum = if ehdr.e_shnum == 0 && ehdr.e_shoff != 0 {
            let first: &[Shdr] = cast_slice(data, ehdr.e_shoff, 1, "section header 0")
                .with_context(|| format!("{name}: bad section header 0"))?;
            first[0].sh_size as usize
        } else {
            ehdr.e_shnum as usize
        };
        let sections: &'static [Shdr] = cast_slice(data, ehdr.e_shoff, shnum, "section headers")
            .with_context(|| format!("{name}: bad section headers"))?;

        let mut defs: FxHashMap<&'static [u8], DsoSym> = FxHashMap::default();
        let mut refs: Vec<DsoRef> = Vec::new();
        let mut soname: Option<String> = None;

        // Locate the version sections first so dynsym parsing can attach the
        // version name to each definition.
        let verdef_names = parse_verdef(data, sections)?;
        let provides_relr_ver = verdef_names.values().any(|v| *v == b"GLIBC_ABI_DT_RELR");
        let versym: Option<&'static [u16]> = sections
            .iter()
            .find(|s| s.sh_type == SHT_GNU_VERSYM)
            .map(|s| cast_slice(data, s.sh_offset, (s.sh_size / 2) as usize, "versym"))
            .transpose()?;

        for shdr in sections {
            match shdr.sh_type {
                SHT_DYNSYM => {
                    let count = (shdr.sh_size / 24) as usize;
                    let syms: &[Sym] = cast_slice(data, shdr.sh_offset, count, "dynsym")
                        .with_context(|| format!("{name}: bad dynsym"))?;
                    let strtab_hdr = sections
                        .get(shdr.sh_link as usize)
                        .with_context(|| format!("{name}: bad dynsym strtab link"))?;
                    let start = strtab_hdr.sh_offset as usize;
                    let strtab = start
                        .checked_add(strtab_hdr.sh_size as usize)
                        .and_then(|end| data.get(start..end))
                        .with_context(|| format!("{name}: dynstr out of range"))?;
                    // Pre-size to the dynsym count (libc etc. export thousands
                    // of symbols) so the maps don't grow-and-rehash repeatedly.
                    // `defs` also holds a "base@version" key per versioned symbol
                    // — nearly all of glibc — so it needs room for ~2x count, or
                    // it rehashes once the versioned keys push it past `count`.
                    defs.reserve(2 * count);
                    // Versioned symbols are indexed under a second "base@version"
                    // key. Rather than leak each key separately (thousands of
                    // tiny allocations for glibc), collect them and pack every
                    // key into one buffer below.
                    let mut versioned: Vec<(&'static [u8], &'static [u8], DsoSym)> = Vec::new();
                    for (i, sym) in syms.iter().enumerate().skip(1) {
                        if sym.binding() == STB_LOCAL {
                            continue;
                        }
                        if sym.is_undef() {
                            let nm = c_str(strtab, sym.st_name);
                            if !nm.is_empty() {
                                refs.push(DsoRef {
                                    name: nm,
                                    kind: if sym.binding() == STB_WEAK {
                                        DsoRefKind::Weak
                                    } else {
                                        DsoRefKind::Strong
                                    },
                                    sym_type: sym.sym_type(),
                                });
                            }
                            continue;
                        }
                        let nm = c_str(strtab, sym.st_name);
                        if nm.is_empty() {
                            continue;
                        }
                        // versym index: strip the hidden bit; a hidden entry
                        // is a non-default (compat) version, not the default
                        // this name should bind to. Index 0/1 = unversioned.
                        let raw = versym.and_then(|v| v.get(i).copied()).unwrap_or(0);
                        let hidden = raw & VERSYM_HIDDEN != 0;
                        let vndx = raw & !VERSYM_HIDDEN;
                        let version = if vndx > 1 {
                            verdef_names.get(&vndx).copied()
                        } else {
                            None
                        };
                        let entry = DsoSym {
                            weak: sym.binding() == STB_WEAK,
                            sym_type: sym.sym_type(),
                            size: sym.st_size,
                            value: sym.st_value,
                            version,
                        };
                        // A hidden versym is a non-default compatibility
                        // definition (`name@VERSION`). It may satisfy an
                        // explicit versioned reference below, but it cannot
                        // satisfy an ordinary reference to `name`; the runtime
                        // loader deliberately excludes it from base-name
                        // lookup. Index only unversioned/default definitions
                        // under the base name, preferring strong over weak.
                        if !hidden {
                            let better = match defs.get(nm) {
                                None => true,
                                Some(cur) => cur.weak && !entry.weak,
                            };
                            if better {
                                defs.insert(nm, entry);
                            }
                        }
                        // Defer the explicit versioned name (`base@version`),
                        // which lets a client request a specific version via
                        // `.symver` — including a non-default one the base-name
                        // entry above would hide.
                        if let Some(v) = version {
                            versioned.push((nm, v, entry));
                        }
                    }
                    // Pack every `base@version` key into one leaked buffer and
                    // index the deferred entries, first-of-a-key winning (matching
                    // the previous entry().or_insert order).
                    let total: usize = versioned
                        .iter()
                        .map(|(nm, v, _)| nm.len() + 1 + v.len())
                        .sum();
                    let mut buf: Vec<u8> = Vec::with_capacity(total);
                    for (nm, v, _) in &versioned {
                        buf.extend_from_slice(nm);
                        buf.push(b'@');
                        buf.extend_from_slice(v);
                    }
                    let buf: &'static [u8] = Vec::leak(buf);
                    let mut off = 0;
                    for (nm, v, entry) in &versioned {
                        let end = off + nm.len() + 1 + v.len();
                        defs.entry(&buf[off..end]).or_insert(*entry);
                        off = end;
                    }
                }
                SHT_DYNAMIC => {
                    let count = (shdr.sh_size / 16) as usize;
                    let dyns: &[Dyn] = cast_slice(data, shdr.sh_offset, count, ".dynamic")
                        .with_context(|| format!("{name}: bad .dynamic"))?;
                    let strtab_hdr = sections
                        .get(shdr.sh_link as usize)
                        .with_context(|| format!("{name}: bad .dynamic strtab link"))?;
                    let ds = strtab_hdr.sh_offset as usize;
                    let strtab = ds
                        .checked_add(strtab_hdr.sh_size as usize)
                        .and_then(|e| data.get(ds..e))
                        .with_context(|| format!("{name}: .dynamic strtab out of range"))?;
                    for d in dyns {
                        match d.d_tag {
                            DT_SONAME => {
                                soname = Some(
                                    String::from_utf8_lossy(c_str(strtab, d.d_val as u32))
                                        .into_owned(),
                                );
                            }
                            DT_NEEDED => {
                                let needed = c_str(strtab, d.d_val as u32);
                                if !needed.is_empty() {
                                    refs.push(DsoRef {
                                        name: needed,
                                        kind: DsoRefKind::Needed,
                                        sym_type: STT_NOTYPE,
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }

        // With no DT_SONAME the input's linker-visible name becomes its
        // dependency identity. Direct files retain their exact path; a -l
        // search retains the requested library filename rather than the
        // filesystem path found through -L.
        let soname = soname.unwrap_or_else(|| fallback_soname.to_string());
        Ok(SharedObject {
            name,
            soname,
            provides_relr_ver,
            e_machine: ehdr.e_machine,
            e_flags: ehdr.e_flags,
            defs,
            refs,
            as_needed,
        })
    }
}

/// Parse a DSO's .gnu.version_d into a map from version index to version
/// name. The first Verdaux of each Verdef holds the name; index 1 is the
/// library's own base version (treated as unversioned).
fn parse_verdef(
    data: &'static [u8],
    sections: &'static [Shdr],
) -> Result<FxHashMap<u16, &'static [u8]>> {
    let mut names = FxHashMap::default();
    let Some(vd_hdr) = sections.iter().find(|s| s.sh_type == SHT_GNU_VERDEF) else {
        return Ok(names);
    };
    let strtab_hdr = sections
        .get(vd_hdr.sh_link as usize)
        .context("bad verdef strtab link")?;
    let vstart = strtab_hdr.sh_offset as usize;
    let strtab = vstart
        .checked_add(strtab_hdr.sh_size as usize)
        .and_then(|e| data.get(vstart..e))
        .context("verdef strtab out of range")?;
    let base = vd_hdr.sh_offset as usize;
    let end = base
        .checked_add(vd_hdr.sh_size as usize)
        .filter(|&e| e <= data.len())
        .context("verdef section out of range")?;
    let mut pos = base;
    // Bounded by section size; vd_next==0 terminates.
    while pos + std::mem::size_of::<Verdef>() <= end {
        let vd: &Verdef = &cast_slice(data, pos as u64, 1, "verdef")?[0];
        let aux_off = pos + vd.vd_aux as usize;
        if aux_off + std::mem::size_of::<Verdaux>() <= data.len() {
            let aux: &Verdaux = &cast_slice(data, aux_off as u64, 1, "verdaux")?[0];
            names.insert(vd.vd_ndx, c_str(strtab, aux.vda_name));
        }
        if vd.vd_next == 0 {
            break;
        }
        pos += vd.vd_next as usize;
    }
    Ok(names)
}

fn c_str(strtab: &[u8], off: u32) -> &[u8] {
    let off = off as usize;
    let rest = strtab.get(off..).unwrap_or(b"");
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    &rest[..end]
}
