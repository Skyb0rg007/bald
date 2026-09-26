//! Emit Mach-O symbol/linkedit tables, load commands, UUID, signature, and file.

use anyhow::{Context, Result};
use bald_arithmetic::align_up_pow2 as align_up;
use bald_macho::INDIRECT_SYMBOL_LOCAL;
use bald_macho_commands::{
    CommandHeader, CommandInputs, CommandLinkedit, CommandSegments, write_header_and_commands,
};
use bald_macho_core::{Arch, Def, MachoPlacements, OutSec, OutputMode, SegOut};
use bald_macho_dylib::MachoDylib;
use bald_macho_finish_dyld::DyldBlobs;
use bald_macho_ids::{OutputSectionId, OutputSymbolId, TlvpSlotId};
use bald_macho_input::MachoObject;
use bald_macho_link_util::find_uuid_field;
use bald_macho_map::{MapInputs, render_map};
use bald_macho_names::{NameId, NameTable, ObjectNames};
use bald_macho_write::{BuiltSymtab, SymtabInputs, build_symtab};
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::Path;

pub struct EmitContext<'a> {
    pub output: &'a Path,
    pub options: EmitOptions<'a>,
    pub objects: &'a [MachoObject<'a>],
    pub dylibs: &'a [MachoDylib],
    pub placements: &'a MachoPlacements,
    pub names: &'a NameTable,
    pub object_names: &'a ObjectNames,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub hidden_weak: &'a FxHashSet<NameId>,
}

#[derive(Clone, Copy)]
pub struct EmitOptions<'a> {
    pub symbols: EmitSymbolOptions<'a>,
    pub commands: EmitCommandOptions<'a>,
    pub map: bool,
}

#[derive(Clone, Copy)]
pub struct EmitSymbolOptions<'a> {
    pub discard_locals: bool,
    pub debug_map: bool,
    pub ast_paths: &'a [String],
    pub exported: Option<&'a [String]>,
    pub unexported: Option<&'a [String]>,
    pub aliases: &'a [(String, String)],
}

#[derive(Clone, Copy)]
pub struct EmitCommandOptions<'a> {
    pub flat_namespace: bool,
    pub compatibility_version: Option<u32>,
    pub current_version: Option<u32>,
    pub platform_version: (u32, u32, u32),
    pub rpaths: &'a [String],
}

pub struct EmitSymbols<'a> {
    pub dyld: DyldBlobs,
    /// The encoded export trie.
    pub export: Vec<u8>,
    /// MH_WEAK_DEFINES; see `bald_macho_exports::Exports::weak_defines`.
    pub weak_defines: bool,
    pub common: &'a [(NameId, u64, u8)],
    pub local_got_names: &'a [NameId],
    pub tlvp_names: &'a [NameId],
    pub tlvp_imports: &'a [(TlvpSlotId, NameId)],
    pub stub_names: &'a [NameId],
    pub got_names: &'a [NameId],
    pub tlvp_section: Option<OutputSectionId>,
    pub stubs_section: Option<OutputSectionId>,
    pub got_section: Option<OutputSectionId>,
}

pub struct EmitImage {
    pub output: Vec<u8>,
    pub sections: Vec<OutSec>,
    pub text_sections: Vec<OutputSectionId>,
    pub data_sections: Vec<OutputSectionId>,
    pub section_order: Vec<OutputSectionId>,
    pub data_segments: Vec<SegOut>,
    pub entry_addr: u64,
    pub text_filesize: u64,
    pub text_vmsize: u64,
    pub data_vmaddr: u64,
    pub data_vmsize: u64,
    pub linkedit_fileoff: u64,
}

pub struct EmitConfig {
    pub arch: Arch,
    pub mode: OutputMode,
    pub page: u64,
    pub chained: bool,
    pub install_name: String,
    pub sizeofcmds: u32,
    pub weak_dylibs: Vec<bool>,
}

pub struct EmitInput<'a> {
    pub context: EmitContext<'a>,
    pub symbols: EmitSymbols<'a>,
    pub image: EmitImage,
    pub config: EmitConfig,
}

/// An image whose UUID and ad-hoc code signature are still zero. Both
/// digest the signature's page hashes, so a caller can hash (and write the
/// other pages) before completing them; see `complete_signature`.
pub struct EmitOutput {
    /// The file up to its link-edit data.
    pub image: Vec<u8>,
    /// The rest of the file, from `image.len()`.
    pub linkedit: Vec<u8>,
    pub map: Option<String>,
    pub signature: PendingSignature,
    /// What `emit` already wrote to the output, if it was given one.
    pub early: Option<EarlyWrite>,
}

/// `image[start..]` is already in the output file, at the same offset, and
/// these are its code-signature page hashes.
pub struct EarlyWrite {
    pub start: usize,
    pub hashes: Vec<[u8; 32]>,
}

/// What signing an emitted image needs besides its page hashes.
pub struct PendingSignature {
    identifier: String,
    code_signature: usize,
    size: usize,
    exec_limit: u64,
    main_binary: bool,
}

impl PendingSignature {
    /// The signed prefix of the image, whose page hashes signing takes.
    pub fn signed<'a>(&self, image: &'a [u8]) -> &'a [u8] {
        &image[..self.code_signature]
    }

    /// The bytes `complete_signature` writes: whole hashing pages holding the
    /// UUID field, and the signature. Every other byte is final already.
    pub fn deferred(&self, image: &[u8]) -> [std::ops::Range<usize>; 2] {
        let page = 1usize << bald_macho::CS_PAGE_SIZE_LOG2;
        let uuid = find_uuid_field(image).map_or(0..0, |field| {
            let start = field / page * page;
            start
                ..(field + 16)
                    .div_ceil(page)
                    .saturating_mul(page)
                    .min(self.code_signature)
        });
        [uuid, self.code_signature..self.code_signature + self.size]
    }
}

/// Write the UUID derived from `hashes`, the `page_hashes` of the file's
/// signed prefix with the UUID still zero, then sign it. `image` and
/// `linkedit` are the file's two parts (see `EmitOutput`); the UUID is in
/// the first and the signature at the end of the second.
pub fn complete_signature(
    image: &mut [u8],
    linkedit: &mut [u8],
    signature: &PendingSignature,
    mut hashes: Vec<[u8; 32]>,
) -> Result<()> {
    let code_signature = signature.code_signature;
    if let Some(field) = write_uuid(image, &hashes)? {
        bald_macho_sign::rehash_pages(image, &mut hashes, field);
    }
    let blob = bald_macho_sign::build_with_hashes(
        &signature.identifier,
        image.len() + linkedit.len(),
        code_signature as u64,
        0,
        signature.exec_limit,
        signature.main_binary,
        &hashes,
    )?;
    if blob.len() != signature.size {
        anyhow::bail!(
            "Mach-O code-signature plan reserved {} bytes, but the signer produced {}",
            signature.size,
            blob.len()
        );
    }
    let at = code_signature
        .checked_sub(image.len())
        .context("Mach-O code signature precedes the link-edit data")?;
    linkedit
        .get_mut(at..at + blob.len())
        .context("Mach-O code signature exceeds the image")?
        .copy_from_slice(&blob);
    Ok(())
}

/// The page hashes `complete_signature` takes, of the file's signed prefix,
/// reusing `early`'s where the output was written early.
pub fn signed_page_hashes(
    image: &[u8],
    linkedit: &[u8],
    signature: &PendingSignature,
    early: Option<EarlyWrite>,
) -> Vec<[u8; 32]> {
    let signed_linkedit = &linkedit[..signature.code_signature - image.len()];
    let (head, early_hashes) = match early {
        Some(early) => (&image[..early.start], early.hashes),
        None => (image, Vec::new()),
    };
    let (mut hashes, tail) = rayon::join(
        || bald_macho_sign::page_hashes(head),
        || bald_macho_sign::page_hashes(signed_linkedit),
    );
    hashes.extend(early_hashes);
    hashes.extend(tail);
    hashes
}

/// `emit`. Given the output file, it writes the image past the page holding
/// its load commands, and hashes those pages, while the symbol table and
/// commands are built: the segments are final by now, and on a debug link
/// they are half the file.
pub fn emit(
    mut input: EmitInput<'_>,
    early_output: Option<&std::fs::File>,
    phase: &mut dyn FnMut(&str),
) -> Result<EmitOutput> {
    let mut image = std::mem::take(&mut input.image.output);
    let page = 1usize << bald_macho::CS_PAGE_SIZE_LOG2;
    let split = (32 + input.config.sizeofcmds as usize)
        .next_multiple_of(page)
        .min(image.len());
    let (head, tail) = image.split_at_mut(split);
    let (emitted, early) = std::thread::scope(|scope| {
        let early = early_output.filter(|_| !tail.is_empty()).map(|file| {
            let tail: &[u8] = tail;
            scope.spawn(move || -> std::io::Result<Vec<[u8; 32]>> {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::FileExt as _;
                    let (written, hashes) = rayon::join(
                        || file.write_all_at(tail, split as u64),
                        || bald_macho_sign::page_hashes(tail),
                    );
                    written.map(|()| hashes)
                }
                #[cfg(not(unix))]
                {
                    let _ = (file, tail);
                    Err(std::io::Error::other("early output needs unix"))
                }
            })
        });
        let emitted = emit_parts(input, head, split + tail.len(), phase);
        let early = early.map(|writer| writer.join().expect("early output writer panicked"));
        (emitted, early)
    });
    let (linkedit, map, signature) = emitted?;
    let early = early
        .transpose()
        .context("cannot write the output image")?
        .map(|hashes| EarlyWrite {
            start: split,
            hashes,
        });
    Ok(EmitOutput {
        image,
        linkedit,
        map,
        signature,
        early,
    })
}

/// Everything `emit` does besides the early write, on the image's first
/// `head.len()` bytes; the image is `image_len` long. Returns the link-edit
/// data, the map and the pending signature.
fn emit_parts(
    input: EmitInput<'_>,
    head: &mut [u8],
    image_len: usize,
    phase: &mut dyn FnMut(&str),
) -> Result<(Vec<u8>, Option<String>, PendingSignature)> {
    let EmitInput {
        context:
            EmitContext {
                output,
                options,
                objects,
                dylibs,
                placements,
                names,
                object_names,
                globals,
                hidden_weak,
            },
        symbols:
            EmitSymbols {
                dyld,
                export,
                weak_defines,
                common,
                local_got_names,
                tlvp_names,
                tlvp_imports,
                stub_names,
                got_names,
                tlvp_section,
                stubs_section,
                got_section,
            },
        image:
            EmitImage {
                output: _,
                mut sections,
                text_sections,
                data_sections,
                section_order,
                data_segments,
                entry_addr,
                text_filesize,
                text_vmsize,
                data_vmaddr,
                data_vmsize,
                linkedit_fileoff,
            },
        config:
            EmitConfig {
                arch,
                mode,
                page,
                chained,
                install_name,
                sizeofcmds,
                weak_dylibs,
            },
    } = input;
    let dylib = mode.is_dylib_like();
    let base = mode.base();
    let DyldBlobs {
        rebase,
        bind,
        chained: chained_fixups,
        function_starts,
        import_symbols,
        import_ordinals,
    } = dyld;

    let symtab = build_symtab(&SymtabInputs {
        out_secs: &sections,
        sec_order: &section_order,
        placements,
        objects,
        names,
        object_names,
        common_syms: common,
        import_syms: &import_symbols,
        import_ordinal: &import_ordinals,
        globals,
        hidden_weak,
        dylib,
        base,
        discard_locals: options.symbols.discard_locals,
        debug_map: options.symbols.debug_map,
        ast_paths: options.symbols.ast_paths,
        exported: options.symbols.exported,
        unexported: options.symbols.unexported,
        aliases: options.symbols.aliases,
    });
    let BuiltSymtab {
        nlists,
        strtab,
        import_index,
        nlocal,
        ndef,
    } = symtab?;

    let map = options.map.then(|| {
        render_map(&MapInputs {
            output,
            arch,
            objects,
            dylibs,
            out_secs: &sections,
            sec_order: &section_order,
            placements,
            names,
            common_syms: common,
        })
    });
    phase("macho-symtab");

    let indirect = build_indirect_symbols(IndirectInputs {
        import_index: &import_index,
        stub_names,
        got_names,
        local_got_names,
        tlvp_names,
        tlvp_imports,
        stubs_section,
        got_section,
        tlvp_section,
    })?;
    assign_indirect_starts(
        &mut sections,
        stubs_section,
        got_section,
        tlvp_section,
        stub_names.len(),
        got_names.len() + local_got_names.len(),
    )?;

    let symbol_bytes: &[u8] = bytemuck::cast_slice(&nlists);
    let indirect_bytes: &[u8] = bytemuck::cast_slice(&indirect);
    let payload = LinkeditPayload {
        rebase: &rebase,
        bind: &bind,
        chained: &chained_fixups,
        export: &export,
        function_starts: &function_starts,
        symtab: symbol_bytes,
        indirect: indirect_bytes,
        strtab: &strtab,
    };
    let layout = LinkeditLayout::new(linkedit_fileoff, &payload, output)?;
    let file_end = usize::try_from(layout.file_end).context("Mach-O output size exceeds usize")?;
    let mut linkedit = Vec::new();
    layout.append(&mut linkedit, image_len, &payload, file_end)?;

    let rebase_size = u32::try_from(rebase.len()).context("Mach-O rebase info exceeds 4 GiB")?;
    let bind_size = u32::try_from(bind.len()).context("Mach-O bind info exceeds 4 GiB")?;
    let export_size = u32::try_from(export.len()).context("Mach-O exports exceed 4 GiB")?;
    let chained_size =
        u32::try_from(chained_fixups.len()).context("Mach-O chained fixups exceed 4 GiB")?;
    let function_starts_size =
        u32::try_from(function_starts.len()).context("Mach-O function starts exceed 4 GiB")?;
    let symbol_count = u32::try_from(nlists.len()).context("Mach-O symbol count exceeds u32")?;
    let undefined_count =
        u32::try_from(import_symbols.len()).context("Mach-O undefined-symbol count exceeds u32")?;
    let indirect_count =
        u32::try_from(indirect.len()).context("Mach-O indirect-symbol count exceeds u32")?;
    let string_table_size =
        u32::try_from(strtab.len()).context("Mach-O string table exceeds 4 GiB")?;

    let linkedit_vmaddr = data_vmaddr + data_vmsize;
    let commands = CommandInputs {
        header: CommandHeader {
            flat_namespace: options.commands.flat_namespace,
            compatibility_version: options.commands.compatibility_version,
            current_version: options.commands.current_version,
            platform_version: options.commands.platform_version,
            mode,
            install_name: &install_name,
            weak_dylibs,
            weak_defines,
            dylib_names: dylibs
                .iter()
                .map(|dylib| dylib.install_name.clone())
                .collect(),
            dylib_versions: dylibs
                .iter()
                .map(|dylib| (dylib.compatibility_version, dylib.current_version))
                .collect(),
            rpaths: options.commands.rpaths.to_vec(),
            chained,
            cputype: arch.cputype(),
            cpusubtype: arch.cpusubtype(),
            arch,
        },
        segments: CommandSegments {
            sizeofcmds,
            text_vmsize,
            text_filesize,
            data_segs: data_segments,
            linkedit_fileoff,
            linkedit_vmaddr,
            linkedit_vmsize: align_up(layout.linkedit_size, page),
            linkedit_size: layout.linkedit_size,
            entry_addr,
            base,
            page,
        },
        linkedit: CommandLinkedit {
            rebase_off: layout.rebase,
            rebase_size,
            bind_off: layout.bind,
            bind_size,
            export_off: layout.export,
            export_size,
            chained_off: layout.chained,
            chained_size,
            func_starts_off: layout.function_starts,
            func_starts_size: function_starts_size,
            symoff: layout.symtab,
            nsyms: symbol_count,
            nlocal,
            ndef,
            nundef: undefined_count,
            indirect_off: layout.indirect,
            nindirect: indirect_count,
            stroff: layout.strtab,
            strsize: string_table_size,
            code_sig_off: layout.code_signature,
            code_sig_size: layout.code_signature_size,
        },
    };
    write_header_and_commands(head, &commands, &sections, &text_sections, &data_sections)?;
    let code_signature = usize::try_from(layout.code_signature)
        .context("Mach-O code-signature offset exceeds usize")?;
    let signature = PendingSignature {
        identifier: layout.signature_identifier.clone(),
        code_signature,
        size: usize::try_from(layout.code_signature_size)
            .context("Mach-O code-signature size exceeds usize")?,
        exec_limit: text_filesize,
        main_binary: !dylib,
    };
    anyhow::ensure!(
        code_signature >= image_len
            && code_signature + signature.size <= image_len + linkedit.len(),
        "Mach-O code signature exceeds the image"
    );
    phase("macho-commands");
    Ok((linkedit, map, signature))
}

struct IndirectInputs<'a> {
    import_index: &'a FxHashMap<NameId, OutputSymbolId>,
    stub_names: &'a [NameId],
    got_names: &'a [NameId],
    local_got_names: &'a [NameId],
    tlvp_names: &'a [NameId],
    tlvp_imports: &'a [(TlvpSlotId, NameId)],
    stubs_section: Option<OutputSectionId>,
    got_section: Option<OutputSectionId>,
    tlvp_section: Option<OutputSectionId>,
}

fn build_indirect_symbols(input: IndirectInputs<'_>) -> Result<Vec<u32>> {
    let IndirectInputs {
        import_index,
        stub_names,
        got_names,
        local_got_names,
        tlvp_names,
        tlvp_imports,
        stubs_section,
        got_section,
        tlvp_section,
    } = input;
    let mut indirect = Vec::new();
    if stubs_section.is_some() {
        for name in stub_names {
            indirect.push(
                import_index
                    .get(name)
                    .context("Mach-O stub has no symbol-table import index")?
                    .raw(),
            );
        }
    }
    if got_section.is_some() {
        for name in got_names {
            indirect.push(
                import_index
                    .get(name)
                    .context("Mach-O GOT entry has no symbol-table import index")?
                    .raw(),
            );
        }
        indirect.extend(std::iter::repeat_n(
            INDIRECT_SYMBOL_LOCAL,
            local_got_names.len(),
        ));
    }
    if tlvp_section.is_some() {
        let imported: FxHashMap<TlvpSlotId, NameId> = tlvp_imports
            .iter()
            .map(|(index, name)| (*index, *name))
            .collect();
        for index in 0..tlvp_names.len() {
            match imported
                .get(&TlvpSlotId::from_usize_unchecked(index))
                .and_then(|name| import_index.get(name))
            {
                Some(&symbol) => indirect.push(symbol.raw()),
                None => indirect.push(INDIRECT_SYMBOL_LOCAL),
            }
        }
    }
    Ok(indirect)
}

fn assign_indirect_starts(
    sections: &mut [OutSec],
    stubs: Option<OutputSectionId>,
    got: Option<OutputSectionId>,
    tlvp: Option<OutputSectionId>,
    stub_count: usize,
    got_count: usize,
) -> Result<()> {
    let mut cursor = 0u32;
    if let Some(section) = stubs {
        sections
            .get_mut(section.index())
            .context("Mach-O stubs reference a missing output section")?
            .reserved1 = cursor;
        cursor = cursor
            .checked_add(u32::try_from(stub_count).context("too many Mach-O stubs")?)
            .context("Mach-O indirect-symbol index overflows u32")?;
    }
    if let Some(section) = got {
        sections
            .get_mut(section.index())
            .context("Mach-O GOT references a missing output section")?
            .reserved1 = cursor;
        cursor = cursor
            .checked_add(u32::try_from(got_count).context("too many Mach-O GOT entries")?)
            .context("Mach-O indirect-symbol index overflows u32")?;
    }
    if let Some(section) = tlvp {
        sections
            .get_mut(section.index())
            .context("Mach-O TLVP table references a missing output section")?
            .reserved1 = cursor;
    }
    Ok(())
}

struct LinkeditLayout {
    rebase: u32,
    bind: u32,
    chained: u32,
    export: u32,
    function_starts: u32,
    symtab: u32,
    indirect: u32,
    strtab: u32,
    code_signature: u32,
    code_signature_size: u32,
    linkedit_size: u64,
    file_end: u64,
    signature_identifier: String,
}

struct LinkeditPayload<'a> {
    rebase: &'a [u8],
    bind: &'a [u8],
    chained: &'a [u8],
    export: &'a [u8],
    function_starts: &'a [u8],
    symtab: &'a [u8],
    indirect: &'a [u8],
    strtab: &'a [u8],
}

impl LinkeditLayout {
    fn new(fileoff: u64, payload: &LinkeditPayload<'_>, output: &Path) -> Result<Self> {
        let LinkeditPayload {
            rebase,
            bind,
            chained,
            export,
            function_starts,
            symtab,
            indirect,
            strtab,
        } = payload;
        let add_payload = |offset: u32, bytes: &[u8], name: &str| -> Result<u32> {
            offset
                .checked_add(
                    u32::try_from(bytes.len())
                        .with_context(|| format!("Mach-O {name} payload exceeds 4 GiB"))?,
                )
                .with_context(|| format!("Mach-O {name} offset exceeds u32"))
        };
        let rebase_offset =
            u32::try_from(fileoff).context("Mach-O __LINKEDIT offset exceeds u32")?;
        let bind_offset = add_payload(rebase_offset, rebase, "rebase")?;
        let chained_offset = add_payload(bind_offset, bind, "bind")?;
        let export_offset = add_payload(chained_offset, chained, "chained-fixup")?;
        let function_starts_offset = add_payload(export_offset, export, "export")?;
        let symtab_offset =
            add_payload(function_starts_offset, function_starts, "function-starts")?;
        let indirect_offset = add_payload(symtab_offset, symtab, "symbol-table")?;
        let strtab_offset = add_payload(indirect_offset, indirect, "indirect-symbol")?;
        let signature_identifier = output
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("a.out")
            .to_string();
        let string_end = add_payload(strtab_offset, strtab, "string-table")?;
        let code_signature = string_end
            .checked_add(15)
            .map(|offset| offset & !15)
            .context("Mach-O code-signature offset exceeds u32")?;
        let slots = bald_macho_sign::n_code_slots(u64::from(code_signature))?;
        let code_signature_size = u32::try_from(bald_macho_sign::signature_size(
            &signature_identifier,
            slots,
        )?)
        .context("Mach-O code signature exceeds 4 GiB")?;
        let file_end = u64::from(code_signature)
            .checked_add(u64::from(code_signature_size))
            .context("Mach-O file size overflows u64")?;
        Ok(Self {
            rebase: rebase_offset,
            bind: bind_offset,
            chained: chained_offset,
            export: export_offset,
            function_starts: function_starts_offset,
            symtab: symtab_offset,
            indirect: indirect_offset,
            strtab: strtab_offset,
            code_signature,
            code_signature_size,
            linkedit_size: file_end
                .checked_sub(fileoff)
                .context("Mach-O __LINKEDIT end precedes its start")?,
            file_end,
            signature_identifier,
        })
    }

    /// Append the payload to `image`, which ends where the link-edit data
    /// starts, zeroing only the padding between pieces and the signature
    /// space: zeroing the whole region first, only to overwrite it, was
    /// most of this step on a 180 MB image.
    fn append(
        &self,
        image: &mut Vec<u8>,
        base: usize,
        payload: &LinkeditPayload<'_>,
        file_end: usize,
    ) -> Result<()> {
        // `image` holds the file from `base`, which is where the link-edit
        // data starts; offsets below are the file's.
        let file_end = file_end
            .checked_sub(base)
            .context("Mach-O link-edit data precedes the image")?;
        let LinkeditPayload {
            rebase,
            bind,
            chained,
            export,
            function_starts,
            symtab,
            indirect,
            strtab,
        } = payload;
        let mut pieces = [
            (self.rebase, *rebase),
            (self.bind, *bind),
            (self.chained, *chained),
            (self.export, *export),
            (self.function_starts, *function_starts),
            (self.symtab, *symtab),
            (self.indirect, *indirect),
            (self.strtab, *strtab),
        ];
        pieces.sort_by_key(|&(offset, _)| offset);
        image.reserve(file_end.saturating_sub(image.len()));
        if append_parallel(image, base, &pieces, file_end)? {
            return Ok(());
        }
        for (offset, bytes) in pieces {
            let start = usize::try_from(offset)
                .context("Mach-O linkedit offset exceeds usize")?
                .checked_sub(base)
                .context("Mach-O link-edit piece precedes the link-edit data")?;
            let end = start
                .checked_add(bytes.len())
                .context("Mach-O linkedit range overflows usize")?;
            if start < image.len() {
                if end > image.len() {
                    image.resize(end, 0);
                }
                image[start..end].copy_from_slice(bytes);
            } else {
                image.resize(start, 0);
                image.extend_from_slice(bytes);
            }
        }
        anyhow::ensure!(
            image.len() <= file_end,
            "Mach-O linkedit payload exceeds the image"
        );
        image.resize(file_end, 0);
        Ok(())
    }

    #[cfg(test)]
    fn write(&self, output: &mut [u8], payload: &LinkeditPayload<'_>) -> Result<()> {
        let LinkeditPayload {
            rebase,
            bind,
            chained,
            export,
            function_starts,
            symtab,
            indirect,
            strtab,
        } = payload;
        for (offset, bytes) in [
            (self.rebase, rebase),
            (self.bind, bind),
            (self.chained, chained),
            (self.export, export),
            (self.function_starts, function_starts),
            (self.symtab, symtab),
            (self.indirect, indirect),
            (self.strtab, strtab),
        ] {
            let start = usize::try_from(offset).context("Mach-O linkedit offset exceeds usize")?;
            let end = start
                .checked_add(bytes.len())
                .context("Mach-O linkedit range overflows usize")?;
            output
                .get_mut(start..end)
                .context("Mach-O linkedit payload exceeds the image")?
                .copy_from_slice(bytes);
        }
        Ok(())
    }
}

/// `LinkeditLayout::append` on several threads, when the pieces follow the
/// image and one another: the link-edit data is new memory, and first
/// touching 120 MB of it from one thread took 8 ms of a debug link. Returns
/// false, having written nothing, when the layout is not that simple.
fn append_parallel(
    image: &mut Vec<u8>,
    file_base: usize,
    pieces: &[(u32, &[u8])],
    file_end: usize,
) -> Result<bool> {
    use rayon::prelude::*;
    use std::mem::MaybeUninit;
    const CHUNK: usize = 1 << 20;
    let base = image.len();
    // (destination offset from `base`, source bytes or zeros, length)
    let mut jobs: Vec<(usize, Option<&[u8]>, usize)> = Vec::new();
    let mut at = base;
    for &(offset, bytes) in pieces {
        if bytes.is_empty() {
            continue;
        }
        let Some(start) = usize::try_from(offset)
            .context("Mach-O linkedit offset exceeds usize")?
            .checked_sub(file_base)
        else {
            return Ok(false);
        };
        if start < at {
            return Ok(false);
        }
        if start > at {
            jobs.push((at - base, None, start - at));
        }
        for (index, chunk) in bytes.chunks(CHUNK).enumerate() {
            jobs.push((start - base + index * CHUNK, Some(chunk), chunk.len()));
        }
        at = start + bytes.len();
    }
    if at > file_end {
        return Ok(false);
    }
    if file_end > at {
        jobs.push((at - base, None, file_end - at));
    }
    let length = file_end - base;
    let spare = image
        .spare_capacity_mut()
        .get_mut(..length)
        .context("Mach-O image reservation is too small")?;
    let shared = bald_parallel_write::SharedMut::new(spare);
    // Four writers: more faulting in these new pages contend in the kernel.
    let group = jobs.len().div_ceil(4).max(1);
    jobs.par_chunks(group)
        .flat_map_iter(|jobs| jobs.iter())
        .for_each(|&(start, source, len)| {
            // SAFETY: the jobs tile `0..length` of the reserved spare capacity
            // exactly: pieces are sorted, do not overlap (checked above), and
            // gaps and the tail are zero-filled, so each byte is written once.
            match source {
                // SAFETY: as above; `bytes` is `len` long and outside `image`.
                Some(bytes) => unsafe {
                    shared.copy_from_nonoverlapping(
                        start,
                        bytes.as_ptr().cast::<MaybeUninit<u8>>(),
                        len,
                    )
                },
                None => unsafe { shared.range(start..start + len) }.fill(MaybeUninit::new(0)),
            }
        });
    // SAFETY: every byte up to `file_end` was initialized above.
    unsafe { image.set_len(file_end) };
    Ok(true)
}

/// Write the UUID derived from `page_hashes` and return its byte range, or
/// `None` when the image has no LC_UUID.
fn write_uuid(
    output: &mut [u8],
    page_hashes: &[[u8; 32]],
) -> Result<Option<std::ops::Range<usize>>> {
    let Some(offset) = find_uuid_field(output) else {
        return Ok(None);
    };
    let digest = bald_sha256::sha256(page_hashes.as_flattened());
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&digest[..16]);
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    let end = offset
        .checked_add(16)
        .context("Mach-O UUID range overflows usize")?;
    output
        .get_mut(offset..end)
        .context("Mach-O UUID field exceeds the image")?
        .copy_from_slice(&uuid);
    Ok(Some(offset..end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload<'a>(bytes: &'a [u8]) -> LinkeditPayload<'a> {
        LinkeditPayload {
            rebase: bytes,
            bind: &[],
            chained: &[],
            export: &[],
            function_starts: &[],
            symtab: &[],
            indirect: &[],
            strtab: &[],
        }
    }

    #[test]
    fn linkedit_layout_rejects_unencodable_offsets() {
        let error = LinkeditLayout::new(u64::from(u32::MAX) + 1, &payload(&[]), Path::new("a.out"))
            .err()
            .expect("oversized __LINKEDIT offset should fail");
        assert!(error.to_string().contains("offset exceeds u32"), "{error}");

        let error = LinkeditLayout::new(u64::from(u32::MAX), &payload(&[0]), Path::new("a.out"))
            .err()
            .expect("overflowing __LINKEDIT payload should fail");
        assert!(
            error.to_string().contains("rebase offset exceeds u32"),
            "{error}"
        );
    }

    #[test]
    fn linkedit_writer_checks_the_output_range() {
        let data = [1, 2, 3, 4];
        let layout = LinkeditLayout::new(0, &payload(&data), Path::new("a.out")).unwrap();
        let error = layout.write(&mut [0; 2], &payload(&data)).unwrap_err();
        assert!(error.to_string().contains("exceeds the image"), "{error}");
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn indirect_symbol_starts_reject_u32_overflow() {
        let mut sections = [OutSec {
            segname: "__TEXT".to_string(),
            sectname: "__stubs".to_string(),
            flags: 0,
            align_pow2: 0,
            size: 0,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        }];
        let error = assign_indirect_starts(
            &mut sections,
            Some(OutputSectionId::from_usize_unchecked(0)),
            None,
            None,
            usize::try_from(u64::from(u32::MAX) + 1).unwrap(),
            0,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("too many Mach-O stubs"),
            "{error}"
        );
    }
}
