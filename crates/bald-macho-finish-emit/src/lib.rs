use anyhow::{Context, Result};
use bald_arithmetic::align_up_pow2 as align_up;
use bald_binary_read::endian::{ByteOrder, Le};
use bald_error::implementation::integer_context as int_context;
use bald_macho_commands::{CommandHeader, CommandInputs, CommandLinkedit, CommandSegments, write_header_and_commands};
use bald_macho_core::{Arch, Def, MachoPlacements, OutSec, OutputMode, SegOut};
use bald_macho_dylib::MachoDylib;
use bald_macho_finish_dyld::DyldBlobs;
use bald_macho_ids::{OutputSectionId, OutputSymbolId, TlvpSlotId};
use bald_macho_input::MachoObject;
use bald_macho_link_synthetics::common::Symbol as CommonSymbol;
use bald_macho_linkedit::{LinkeditLayout, LinkeditPayload};
use bald_macho_map::{MapInputs, render_map};
use bald_macho_names::{NameId, NameTable, ObjectNames};
use bald_macho_read::uuid_field;
use bald_macho_types::{INDIRECT_SYMBOL_LOCAL, N_EXT};
use bald_macho_write::{BuiltSymtab, build_symtab};
use bald_macho_write_inputs::SymtabInputs;
use bald_symbol_pattern::bytes::BytePattern;
use rayon::iter::{IntoParallelIterator, ParallelIterator};
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::Path;
pub struct EmitContext<'a> {
    pub output: &'a Path,
    pub options: EmitOptions<'a>,
    pub objects: &'a [MachoObject<'a>],
    pub dylibs: &'a [MachoDylib],
    pub placements: &'a MachoPlacements,
    pub names: &'a NameTable<'a>,
    pub object_names: &'a ObjectNames,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub hidden_weak: &'a FxHashSet<NameId>,
}
#[derive(Clone, Copy)]
pub struct EmitOptions<'a> {
    pub symbols: EmitSymbolOptions<'a>,
    pub commands: EmitCommandOptions<'a>,
    pub map: bool,
    pub dead_strip: bool,
}
#[derive(Clone, Copy)]
pub struct EmitSymbolOptions<'a> {
    pub folded: Option<&'a bald_macho_atoms::Folds>,
    pub discard_locals: bool,
    pub debug_map: bool,
    pub ast_paths: &'a [String],
    pub exported: Option<&'a [BytePattern]>,
    pub unexported: Option<&'a [BytePattern]>,
    pub aliases: &'a [(String, String)],
    /// `-oso_prefix`: removed from the front of each debug-map object path.
    pub oso_prefix: Option<&'a str>,
}
#[derive(Clone, Copy)]
pub struct EmitCommandOptions<'a> {
    pub header: &'a bald_macho_core::HeaderOptions,
    pub flat_namespace: bool,
    pub compatibility_version: Option<u32>,
    pub current_version: Option<u32>,
    pub platform_version: (u32, u32, u32),
    pub rpaths: &'a [String],
}
pub struct EmitSymbols<'a> {
    pub dyld: DyldBlobs,
    pub export: Vec<u8>,
    /// MH_WEAK_DEFINES: weak exports or strong overrides of dylib weak definitions.
    pub weak_defines: bool,
    /// Weak exports also require MH_BINDS_TO_WEAK; strong overrides do not.
    pub weak_exports: bool,
    pub common: &'a [CommonSymbol],
    pub local_got_names: &'a [NameId],
    pub tlvp_names: &'a [NameId],
    pub tlvp_imports: &'a [(TlvpSlotId, NameId)],
    pub stub_names: &'a [NameId],
    pub got_names: &'a [NameId],
    /// Imports bound weakly; their undefined symbols carry N_WEAK_REF.
    pub weak_def_imports: &'a FxHashSet<NameId>,
    pub objc_stubs: &'a FxHashMap<NameId, u64>,
    pub weak_imports: &'a FxHashSet<NameId>,
    pub tlvp_section: Option<OutputSectionId>,
    pub stubs_section: Option<OutputSectionId>,
    pub got_section: Option<OutputSectionId>,
}
pub struct EmitImage {
    pub output: Vec<u8>,
    pub sections: Vec<OutSec>,
    pub text_sections: Vec<OutputSectionId>,
    pub section_order: Vec<OutputSectionId>,
    pub data_segments: Vec<SegOut>,
    pub entry_addr: u64,
    pub init_routine: Option<u64>,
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
    pub dylib_uses: Vec<bald_macho_core::DylibUse>,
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
    pub weak_exports: bool,
    /// The file up to its link-edit data.
    pub image: Vec<u8>,
    /// Zero padding in `image` a fresh output file leaves unwritten.
    pub holes: Vec<std::ops::Range<u64>>,
    /// The rest of the file, from `linkedit_start`: `image.len()`, or the
    /// code signature when `early` wrote the link-edit data before it.
    pub linkedit: Vec<u8>,
    pub linkedit_start: usize,
    pub map: Option<String>,
    pub signature: PendingSignature,
    /// What `emit` already wrote to the output, if it was given one.
    pub early: Option<EarlyWrite>,
}
/// `image[start..]`, and the link-edit data up to `linkedit_start`, are
/// already in the output file, at the same offsets, and these are their
/// code-signature page hashes.
pub struct EarlyWrite {
    pub start: usize,
    hashes: Vec<[u8; 32]>,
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
    /// Unsigned images retain their page hashes in the incremental cache.
    pub fn unsigned(&self) -> bool {
        self.size == 0
    }

    /// The bytes `complete_signature` writes: whole hashing pages holding the
    /// UUID field, and the signature. Every other byte is final already.
    pub fn deferred(&self, image: &[u8]) -> [std::ops::Range<usize>; 2] {
        let page = 1usize << bald_macho_types::CS_PAGE_SIZE_LOG2;
        let uuid = uuid_field(image).map_or(0..0, |field| {
            let start = field / page * page;
            start..(field + 16).div_ceil(page).saturating_mul(page).min(self.code_signature)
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
    linkedit_start: usize,
    signature: &PendingSignature,
    hashes: &mut [[u8; 32]],
) -> Result<Option<[u8; 16]>> {
    let code_signature = signature.code_signature;
    let uuid_field = write_uuid(image, hashes)?;
    let uuid = uuid_field.as_ref().and_then(|field| image.get(field.clone())?.try_into().ok());
    if signature.size == 0 {
        return Ok(uuid);
    }
    if let Some(field) = uuid_field {
        bald_macho_sign::rehash_pages(image, hashes, field);
    }
    let blob = bald_macho_sign::build_with_hashes(
        &signature.identifier,
        linkedit_start + linkedit.len(),
        code_signature as u64,
        0,
        signature.exec_limit,
        signature.main_binary,
        hashes,
    )?;
    if blob.len() != signature.size {
        anyhow::bail!(
            "Mach-O code-signature plan reserved {} bytes, but the signer produced {}",
            signature.size,
            blob.len()
        );
    }
    let at = code_signature.checked_sub(linkedit_start).context("Mach-O code signature precedes the link-edit data")?;
    linkedit.get_mut(at..at + blob.len()).context("Mach-O code signature exceeds the image")?.copy_from_slice(&blob);
    Ok(uuid)
}
/// The page hashes `complete_signature` takes, of the file's signed prefix,
/// reusing `early`'s where the output was written early.
pub fn signed_page_hashes(
    image: &[u8],
    linkedit: &[u8],
    linkedit_start: usize,
    signature: &PendingSignature,
    early: Option<EarlyWrite>,
) -> Vec<[u8; 32]> {
    let signed_linkedit = &linkedit[..signature.code_signature - linkedit_start];
    let (head, early_hashes) = match early {
        Some(early) => (&image[..early.start], early.hashes),
        None => (image, Vec::new()),
    };
    let (mut hashes, tail) =
        rayon::join(|| bald_macho_sign::page_hashes(head), || bald_macho_sign::page_hashes(signed_linkedit));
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
    let weak_exports = input.symbols.weak_exports;
    let mut image = std::mem::take(&mut input.image.output);
    let page = 1usize << bald_macho_types::CS_PAGE_SIZE_LOG2;
    let split = (32 + input.config.sizeofcmds as usize).next_multiple_of(page).min(image.len());
    // The header is content too; padding that is not zero is written.
    let contents = (input.image.sections.iter())
        .filter(|section| !section.zerofill)
        .map(|section| (u64::from(section.offset), section.size))
        .chain([(0, split as u64)])
        .collect();
    let mut holes = bald_macho_linkedit::padding_holes(contents, image.len() as u64);
    holes.retain(|hole| image[hole.start as usize..hole.end as usize].iter().all(|&b| b == 0));
    let plans = input.context.objects.iter().find_map(|object| object.copy_hashes).filter(|plans| plans.has_deferred());
    let signature_reuse = input.context.objects.iter().find_map(|object| object.signature_reuse.as_deref());
    let (head, tail) = image.split_at_mut(split);
    let (emitted, early) = bald_execution::threads::scope(|scope| {
        let digest = plans.map(|plans| {
            let tail: &[u8] = tail;
            scope.spawn(move || plans.hash_output(tail, split))
        });
        let early = early_output.filter(|_| !tail.is_empty()).map(|file| {
            let (tail, holes): (&[u8], &[_]) = (tail, &holes);
            scope.spawn(move || -> std::io::Result<Vec<[u8; 32]>> {
                #[cfg(unix)]
                {
                    let (written, hashes) = rayon::join(
                        || bald_macho_linkedit::write_around_holes(file, tail, split as u64, holes),
                        || {
                            signature_reuse.map_or_else(
                                || bald_macho_sign::page_hashes(tail),
                                |reuse| reuse.page_hashes(tail, split),
                            )
                        },
                    );
                    written.map(|()| hashes)
                }
                #[cfg(not(unix))]
                {
                    let _ = (file, tail, holes);
                    Err(std::io::Error::other("early output needs unix"))
                }
            })
        });
        let emitted = emit_parts(input, head, split + tail.len(), early_output, phase);
        let early = early.map(|writer| writer.join().expect("early output writer panicked"));
        if let Some(digest) = digest {
            digest.join().expect("input digest worker panicked");
        }
        (emitted, early)
    });
    if signature_reuse.is_some_and(|reuse| reuse.reused() != 0) {
        phase("macho-sign-reuse");
    }
    let Parts { linkedit, linkedit_start, linkedit_hashes, map, signature } = emitted?;
    let mut early =
        early.transpose().context("cannot write the output image")?.map(|hashes| EarlyWrite { start: split, hashes });
    if let Some(linkedit_hashes) = linkedit_hashes {
        (early.get_or_insert(EarlyWrite { start: split, hashes: Vec::new() })).hashes.extend(linkedit_hashes);
    }
    Ok(EmitOutput { weak_exports, image, holes, linkedit, linkedit_start, map, signature, early })
}
/// Everything `emit` does besides the early write, on the image's first
/// `head.len()` bytes; the image is `image_len` long. Returns the link-edit
/// data, the map and the pending signature.
fn emit_parts(
    input: EmitInput<'_>,
    head: &mut [u8],
    image_len: usize,
    early_file: Option<&std::fs::File>,
    phase: &mut dyn FnMut(&str),
) -> Result<Parts> {
    let EmitInput {
        context: EmitContext { output, options, objects, dylibs, placements, names, object_names, globals, hidden_weak },
        symbols:
            EmitSymbols {
                dyld,
                export,
                weak_defines,
                weak_exports,
                common,
                local_got_names,
                tlvp_names,
                tlvp_imports,
                stub_names,
                got_names,
                weak_imports,
                weak_def_imports,
                objc_stubs,
                tlvp_section,
                stubs_section,
                got_section,
            },
        image:
            EmitImage {
                output: _,
                mut sections,
                text_sections,
                section_order,
                data_segments,
                entry_addr,
                init_routine,
                text_filesize,
                text_vmsize,
                data_vmaddr,
                data_vmsize,
                linkedit_fileoff,
            },
        config: EmitConfig { arch, mode, page, chained, install_name, sizeofcmds, dylib_uses },
    } = input;
    let dylib = mode.is_dylib_like();
    let base = options.commands.header.base(mode);
    let DyldBlobs {
        rebase,
        bind,
        weak_bind,
        binds_to_weak,
        chained: chained_fixups,
        function_starts,
        import_symbols,
        import_ordinals,
    } = dyld;
    let function_starts = if options.commands.header.no_function_starts { Vec::new() } else { function_starts };
    // A non-PIE executable is loaded where it was linked: nothing to rebase.
    let rebase = if options.commands.header.no_pie { Vec::new() } else { rebase };
    // An incremental image keeps room for patches' fixups, exports and
    // function starts to grow in place (`incremental_room`).
    let room = |bytes: &Vec<u8>| bald_macho_linkedit::incremental_room(bytes.len(), 0);
    let (rebase, export, chained_fixups, function_starts) = if options.commands.header.incremental {
        let (rebase_room, export_room) = (room(&rebase), room(&export));
        let (chained_room, starts_room) = (room(&chained_fixups), room(&function_starts));
        (
            bald_macho_linkedit::pad_rebase(rebase, rebase_room),
            bald_macho_linkedit::pad_with_zeros(export, export_room),
            bald_macho_linkedit::pad_with_zeros(chained_fixups, chained_room),
            bald_macho_linkedit::pad_with_zeros(function_starts, starts_room),
        )
    } else {
        (rebase, export, chained_fixups, function_starts)
    };
    // Given the output, the link-edit data before the symbol table is
    // written, and its pages hashed, while the table is built: it is final.
    let page_size = 1usize << bald_macho_types::CS_PAGE_SIZE_LOG2;
    let early_file =
        early_file.filter(|_| u64::try_from(image_len) == Ok(linkedit_fileoff) && image_len.is_multiple_of(page_size));
    let data_in_code =
        if options.commands.header.no_data_in_code { Vec::new() } else { data_in_code(objects, placements, &sections) };
    let before_symtab = LinkeditPayload {
        rebase: &rebase,
        bind: &bind,
        weak_bind: &weak_bind,
        chained: &chained_fixups,
        export: &export,
        function_starts: &function_starts,
        data_in_code: &data_in_code,
        symtab: &[],
        indirect: &[],
        strtab: &[],
    };
    let signed = !options.commands.header.no_code_signature;
    let signature_path = if mode == OutputMode::Dylib { Path::new(&install_name) } else { output };
    let before_layout = LinkeditLayout::new(linkedit_fileoff, &before_symtab, signature_path, signed)?;
    let before_pieces = before_layout.pieces(&before_symtab);
    let symtab_at = before_layout.symtab as usize;
    let symtab_page = symtab_at / page_size * page_size;
    bald_execution::threads::scope(|scope| -> Result<Parts> {
        let first = early_file.map(|file| {
            scope.spawn(move || -> Result<Vec<[u8; 32]>> {
                bald_macho_linkedit::write_and_hash(file, &before_pieces, image_len..symtab_at, image_len..symtab_page)
                    .context("cannot write the output's link-edit data")
            })
        });
        let symtab = build_symtab(&SymtabInputs {
            folded: options.symbols.folded,
            out_secs: &sections,
            sec_order: &section_order,
            placements,
            objects,
            names,
            object_names,
            common_syms: common,
            import_syms: &import_symbols,
            import_ordinal: &import_ordinals,
            weak_imports,
            weak_def_imports,
            objc_stubs,
            globals,
            hidden_weak,
            header_symbol: mode.header_symbol(),
            base,
            discard_locals: options.symbols.discard_locals,
            debug_map: options.symbols.debug_map,
            ast_paths: options.symbols.ast_paths,
            exported: options.symbols.exported,
            unexported: options.symbols.unexported,
            aliases: options.symbols.aliases,
            oso_prefix: options.symbols.oso_prefix,
            local_symbols: (options.commands.header.local_symbols.as_ref())
                .map(|(keep, patterns)| (*keep, patterns.as_slice())),
        });
        let BuiltSymtab { nlists, strtab, import_index, nlocal, ndef } = symtab?;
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
                dead_strip: options.dead_strip,
                stub_names,
                got_names,
                local_got_names,
                tlvp_names,
            })
        });
        phase("macho-symtab");
        // An incremental image's stub and GOT tables keep free slots past
        // their used ones, which the indirect table covers as local.
        let slots = |section: Option<OutputSectionId>, width: u64, used: usize| {
            section
                .and_then(|section| sections.get(section.index()))
                .map_or(used, |section| (section.size / width.max(1)) as usize)
                .max(used)
        };
        let stub_slots = slots(
            stubs_section,
            stubs_section.map_or(1, |section| u64::from(sections[section.index()].reserved2)),
            stub_names.len(),
        );
        let got_slots = slots(got_section, 8, got_names.len() + local_got_names.len());
        // Exported weak definitions are bound by name (weakly, so dyld can
        // coalesce them across images): their stub and GOT slots name them
        // in the indirect table, as ld64 and lld do, not INDIRECT_SYMBOL_LOCAL.
        let weak_index: FxHashMap<NameId, OutputSymbolId> = if local_got_names.is_empty() {
            FxHashMap::default()
        } else {
            // Only local slots' names are looked up: match against those
            // alone rather than the whole name table. A large image defines
            // hundreds of thousands of names, so the scan runs in parallel:
            // the link-edit writers wait on it.
            let local: FxHashMap<&[u8], NameId> = local_got_names.iter().map(|&id| (names.get(id), id)).collect();
            (nlocal as usize..(nlocal + ndef) as usize)
                .into_par_iter()
                .filter(|&at| nlists[at].n_type & N_EXT != 0)
                .filter_map(|at| {
                    let start = nlists[at].n_strx as usize;
                    let length = memchr::memchr(0, strtab.get(start..)?)?;
                    let name = *local.get(&strtab[start..start + length])?;
                    Some((name, OutputSymbolId::try_from_index(at)?))
                })
                .collect()
        };
        let indirect = build_indirect_symbols(IndirectInputs {
            weak_index: &weak_index,
            stub_slots,
            got_slots,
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
        assign_indirect_starts(&mut sections, stubs_section, got_section, tlvp_section, stub_slots, got_slots)?;
        let symbol_bytes: &[u8] = bytemuck::cast_slice(&nlists);
        let indirect_bytes: &[u8] = bytemuck::cast_slice(&indirect);
        let payload = LinkeditPayload {
            rebase: &rebase,
            bind: &bind,
            weak_bind: &weak_bind,
            chained: &chained_fixups,
            export: &export,
            function_starts: &function_starts,
            data_in_code: &data_in_code,
            symtab: symbol_bytes,
            indirect: indirect_bytes,
            strtab: &strtab,
        };
        let mut layout = LinkeditLayout::new(linkedit_fileoff, &payload, signature_path, signed)?;
        if options.commands.header.incremental {
            let strings_at = layout.strtab + bald_macho_linkedit::incremental_strings_room(payload.symtab.len());
            layout = LinkeditLayout::with_strings_at(linkedit_fileoff, &payload, signature_path, signed, strings_at)?;
        }
        let file_end =
            usize::try_from(layout.file_end).map_err(|e| int_context(e, "Mach-O output size exceeds usize"))?;
        let code_signature = usize::try_from(layout.code_signature)
            .map_err(|e| int_context(e, "Mach-O code-signature offset exceeds usize"))?;
        let mut linkedit = Vec::new();
        let mut linkedit_start = image_len;
        if early_file.is_none() {
            layout.append(&mut linkedit, image_len, &payload, file_end)?;
        }
        // The rest follows while the load commands are built, the tables moved
        // to the writer, with a copy of what precedes them on their first page.
        let boundary = early_file.map(|_| bald_macho_linkedit::gather(&before_pieces, symtab_page..symtab_at));
        let rebase_size =
            u32::try_from(rebase.len()).map_err(|e| int_context(e, "Mach-O rebase info exceeds 4 GiB"))?;
        let bind_size = u32::try_from(bind.len()).map_err(|e| int_context(e, "Mach-O bind info exceeds 4 GiB"))?;
        let weak_bind_size =
            u32::try_from(weak_bind.len()).map_err(|e| int_context(e, "Mach-O weak-bind info exceeds 4 GiB"))?;
        let export_size = u32::try_from(export.len()).map_err(|e| int_context(e, "Mach-O exports exceed 4 GiB"))?;
        let chained_size =
            u32::try_from(chained_fixups.len()).map_err(|e| int_context(e, "Mach-O chained fixups exceed 4 GiB"))?;
        let function_starts_size = layout.function_starts_size;
        let symbol_count =
            u32::try_from(nlists.len()).map_err(|e| int_context(e, "Mach-O symbol count exceeds u32"))?;
        let undefined_count = u32::try_from(import_symbols.len())
            .map_err(|e| int_context(e, "Mach-O undefined-symbol count exceeds u32"))?;
        let indirect_count =
            u32::try_from(indirect.len()).map_err(|e| int_context(e, "Mach-O indirect-symbol count exceeds u32"))?;
        let string_table_size = layout.strtab_size;
        let (indirect_at, strtab_at) = (layout.indirect as usize, layout.strtab as usize);
        let rest = early_file.zip(boundary).map(|(file, boundary)| {
            linkedit_start = code_signature;
            linkedit = vec![0; file_end - code_signature];
            scope.spawn(move || -> Result<Vec<[u8; 32]>> {
                let pieces = [
                    (symtab_page, &boundary[..]),
                    (symtab_at, bytemuck::cast_slice::<_, u8>(&nlists)),
                    (indirect_at, bytemuck::cast_slice::<_, u8>(&indirect)),
                    (strtab_at, &strtab[..]),
                ];
                bald_macho_linkedit::write_and_hash(
                    file,
                    &pieces,
                    symtab_at..code_signature,
                    symtab_page..code_signature,
                )
                .context("cannot write the output's link-edit data")
            })
        });
        let linkedit_vmaddr = data_vmaddr + data_vmsize;
        let commands = CommandInputs {
            header: CommandHeader {
                flat_namespace: options.commands.flat_namespace,
                compatibility_version: options.commands.compatibility_version,
                current_version: options.commands.current_version,
                platform_version: options.commands.platform_version,
                options: options.commands.header,
                mode,
                install_name: &install_name,
                dylib_uses,
                weak_defines,
                binds_to_weak: binds_to_weak || weak_exports,
                dylib_names: dylibs.iter().map(|dylib| dylib.install_name.clone()).collect(),
                dylib_versions: dylibs
                    .iter()
                    .map(|dylib| (dylib.compatibility_version, dylib.current_version))
                    .collect(),
                rpaths: options.commands.rpaths.to_vec(),
                chained,
                cputype: arch.cputype(),
                cpusubtype: options.commands.header.cpu_subtype.unwrap_or_else(|| {
                    if arch == Arch::Arm64 {
                        objects
                            .iter()
                            .find(|o| o.cpusubtype & 0x00ff_ffff == bald_macho_types::CPU_SUBTYPE_ARM64E)
                            .map_or(arch.cpusubtype(), |_| bald_macho_types::CPU_SUBTYPE_ARM64E_ABI_V1)
                    } else if objects
                        .iter()
                        .any(|object| object.cpusubtype & 0x00ff_ffff == bald_macho_types::CPU_SUBTYPE_X86_64_H)
                    {
                        bald_macho_types::CPU_SUBTYPE_X86_64_H
                    } else {
                        arch.cpusubtype()
                    }
                }),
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
                init_routine,
                base,
                page,
            },
            linkedit: CommandLinkedit {
                rebase_off: layout.rebase,
                rebase_size,
                bind_off: layout.bind,
                bind_size,
                weak_bind_off: layout.weak_bind,
                weak_bind_size,
                export_off: layout.export,
                export_size,
                chained_off: layout.chained,
                chained_size,
                func_starts_off: layout.function_starts,
                func_starts_size: function_starts_size,
                data_in_code_off: layout.data_in_code,
                data_in_code_size: u32::try_from(data_in_code.len())
                    .map_err(|error| int_context(error, "Mach-O data-in-code entries exceed 4 GiB"))?,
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
        write_header_and_commands(head, &commands, &sections, &text_sections)?;
        let signature = PendingSignature {
            identifier: layout.signature_identifier.clone(),
            code_signature,
            size: usize::try_from(layout.code_signature_size)
                .map_err(|e| int_context(e, "Mach-O code-signature size exceeds usize"))?,
            exec_limit: text_filesize,
            main_binary: !dylib,
        };
        anyhow::ensure!(
            code_signature >= image_len && code_signature + signature.size <= linkedit_start + linkedit.len(),
            "Mach-O code signature exceeds the image"
        );
        let linkedit_hashes = match (first, rest) {
            (Some(first), Some(rest)) => {
                let mut hashes = first.join().expect("link-edit writer panicked")?;
                hashes.extend(rest.join().expect("link-edit writer panicked")?);
                Some(hashes)
            }
            _ => None,
        };
        phase("macho-commands");
        Ok(Parts { linkedit, linkedit_start, linkedit_hashes, map, signature })
    })
}
/// What `emit_parts` returns: the file from `linkedit_start`, which is where
/// the link-edit data starts unless `linkedit_hashes`, the page hashes of
/// the link-edit data it already wrote, leaves only the signature.
struct Parts {
    linkedit: Vec<u8>,
    linkedit_start: usize,
    linkedit_hashes: Option<Vec<[u8; 32]>>,
    map: Option<String>,
    signature: PendingSignature,
}
struct IndirectInputs<'a> {
    /// The stub and GOT tables' slots, used and free.
    stub_slots: usize,
    got_slots: usize,
    import_index: &'a FxHashMap<NameId, OutputSymbolId>,
    /// This image's exported weak definitions, which the indirect table names.
    weak_index: &'a FxHashMap<NameId, OutputSymbolId>,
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
        stub_slots,
        got_slots,
        import_index,
        weak_index,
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
        let local_slots: FxHashSet<NameId> = local_got_names.iter().copied().collect();
        for name in stub_names {
            // A stub for a weak definition of this image has no import.
            indirect.push(match import_index.get(name) {
                Some(symbol) => symbol.raw(),
                None if local_slots.contains(name) => {
                    weak_index.get(name).map_or(INDIRECT_SYMBOL_LOCAL, |symbol| symbol.raw())
                }
                None => anyhow::bail!("Mach-O stub has no symbol-table import index"),
            });
        }
        let free = stub_slots.saturating_sub(stub_names.len());
        indirect.extend(std::iter::repeat_n(INDIRECT_SYMBOL_LOCAL, free));
    }
    if got_section.is_some() {
        for name in got_names {
            indirect.push(import_index.get(name).context("Mach-O GOT entry has no symbol-table import index")?.raw());
        }
        // Local slots follow the imported ones, in local_got_names order.
        indirect.extend(
            local_got_names
                .iter()
                .map(|name| weak_index.get(name).map_or(INDIRECT_SYMBOL_LOCAL, |symbol| symbol.raw())),
        );
        indirect.extend(std::iter::repeat_n(
            INDIRECT_SYMBOL_LOCAL,
            got_slots.saturating_sub(got_names.len() + local_got_names.len()),
        ));
    }
    if tlvp_section.is_some() {
        let imported: FxHashMap<TlvpSlotId, NameId> =
            tlvp_imports.iter().map(|(index, name)| (*index, *name)).collect();
        indirect.extend((0..tlvp_names.len()).map(|index| {
            imported
                .get(&TlvpSlotId::from_usize_unchecked(index))
                .and_then(|name| import_index.get(name))
                .map_or(INDIRECT_SYMBOL_LOCAL, |symbol| symbol.raw())
        }));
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
        sections.get_mut(section.index()).context("Mach-O stubs reference a missing output section")?.reserved1 =
            cursor;
        cursor = cursor
            .checked_add(u32::try_from(stub_count).map_err(|e| int_context(e, "too many Mach-O stubs"))?)
            .context("Mach-O indirect-symbol index overflows u32")?;
    }
    if let Some(section) = got {
        sections.get_mut(section.index()).context("Mach-O GOT references a missing output section")?.reserved1 = cursor;
        cursor = cursor
            .checked_add(u32::try_from(got_count).map_err(|e| int_context(e, "too many Mach-O GOT entries"))?)
            .context("Mach-O indirect-symbol index overflows u32")?;
    }
    if let Some(section) = tlvp {
        sections.get_mut(section.index()).context("Mach-O TLVP table references a missing output section")?.reserved1 =
            cursor;
    }
    Ok(())
}
/// The inputs' data-in-code entries, at their output file offsets and in
/// their order there; those in atoms dead stripping dropped go with them.
pub fn data_in_code(objects: &[MachoObject], placements: &MachoPlacements, sections: &[OutSec]) -> Vec<u8> {
    let mut entries: Vec<(u32, u16, u16)> = Vec::new();
    for (object_index, object) in objects.iter().enumerate() {
        for (address, length, kind) in object.data_in_code() {
            let address = u64::from(address);
            let atom = (object.sections.iter().enumerate())
                .find(|(_, section)| (section.addr..section.addr + section.size).contains(&address));
            let Some((index, section)) = atom else {
                continue;
            };
            let atom = bald_macho_ids::AtomId::from_indices_unchecked(object_index, index);
            let Some(placement) = placements.get(atom) else {
                continue;
            };
            let offset =
                u64::from(sections[placement.out_sec.index()].offset) + placement.offset + (address - section.addr);
            if let Ok(offset) = u32::try_from(offset) {
                entries.push((offset, length, kind));
            }
        }
    }
    entries.sort_unstable();
    entries.dedup();
    (entries.iter())
        .flat_map(|&(offset, length, kind)| {
            let mut entry = [0u8; 8];
            Le::put_at::<u32>(&mut entry, 0, offset);
            Le::put_at::<u16>(&mut entry, 4, length);
            entry[6..].copy_from_slice(&kind.to_le_bytes());
            entry
        })
        .collect()
}
/// The UUID of an image whose code-signing page hashes, taken with the
/// UUID field zero, are `page_hashes`: a version-4 UUID from their digest.
pub fn uuid_from_page_hashes(page_hashes: &[[u8; 32]]) -> [u8; 16] {
    let digest = bald_sha256::sha256(page_hashes.as_flattened());
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&digest[..16]);
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    uuid
}
/// Write the UUID derived from `page_hashes` and return its byte range, or
/// `None` when the image has no LC_UUID.
fn write_uuid(output: &mut [u8], page_hashes: &[[u8; 32]]) -> Result<Option<std::ops::Range<usize>>> {
    let Some(offset) = uuid_field(output) else {
        return Ok(None);
    };
    let uuid = uuid_from_page_hashes(page_hashes);
    let end = offset.checked_add(16).context("Mach-O UUID range overflows usize")?;
    output.get_mut(offset..end).context("Mach-O UUID field exceeds the image")?.copy_from_slice(&uuid);
    Ok(Some(offset..end))
}
#[cfg(test)]
mod tests {
    use super::*;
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
        assert!(error.to_string().contains("too many Mach-O stubs"), "{error}");
    }
}
