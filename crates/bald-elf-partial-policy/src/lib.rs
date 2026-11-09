//! ELF output policies for compression, root retention and partial-link validation.
#![forbid(clippy::pub_use)]
mod format;
pub mod object_only;

/// Select compression without adding allocation to ordinary partial links.
pub fn compression(
    debug: bald_args_elf::DebugCompress,
    rules: &[(String, bald_args_elf::DebugCompress)],
) -> impl Fn(&[u8]) -> Option<u32> + Sync {
    let rules: Vec<_> =
        rules.iter().map(|(glob, scheme)| (bald_symbol_pattern::Pattern::parse(glob), *scheme)).collect();
    move |name: &[u8]| {
        let mut scheme = if name.starts_with(b".debug") { debug } else { bald_args_elf::DebugCompress::None };
        for (pattern, rule) in &rules {
            if pattern.matches(name) {
                scheme = *rule;
            }
        }
        match scheme {
            bald_args_elf::DebugCompress::None => None,
            bald_args_elf::DebugCompress::Zlib => Some(bald_elf_types::ELFCOMPRESS_ZLIB),
            bald_args_elf::DebugCompress::Zstd => Some(bald_elf_types::ELFCOMPRESS_ZSTD),
        }
    }
}

/// GNU partial collection requires a root that actually names a definition.
pub fn validate_gc_roots(
    args: &bald_args_elf::LinkArgs<'_, '_>,
    resolution: &bald_resolve_types::Resolution<'_>,
    undefined: &[bald_script_name::Name],
) -> anyhow::Result<()> {
    if args.elf.output_kind.is_relocatable()
        && args.elf.layout.gc_sections
        && !args.elf.linking.ld_lld
        && !args.elf.linking.gc_keep_exported
    {
        let defined = |name: &[u8]| {
            resolution.lookup(name).is_some_and(|global| {
                matches!(
                    global.def,
                    bald_resolve_types::Definition::Section(_)
                        | bald_resolve_types::Definition::Common { .. }
                        | bald_resolve_types::Definition::Absolute { .. }
                        | bald_resolve_types::Definition::LinkerDefined
                )
            })
        };
        let entry_root =
            (args.common.entry_explicit || args.common.entry_from_script) && defined(args.common.entry_name());
        let lifecycle_root = args.common.init.as_deref().is_some_and(|name| defined(name.as_bytes()))
            || args.elf.linking.fini.as_deref().is_some_and(|name| defined(name.as_bytes()));
        if !entry_root && !lifecycle_root && !undefined.iter().any(|name| defined(name.as_bytes())) {
            return Err(bald_error::implementation::literal(
                "--gc-sections requires a defined symbol root specified by -e or -u",
            ));
        }
    }
    Ok(())
}

/// Symbol binding and retention requested by the partial-link command line.
pub fn symbols<'a>(
    args: &'a bald_args_elf::LinkArgs<'_, '_>,
    elf32: bool,
) -> bald_output_rel_metadata::SymbolOptions<'a> {
    bald_output_rel_metadata::SymbolOptions {
        retain: args.elf.linking.retain_symbols.as_deref(),
        gc_sections: args.elf.layout.gc_sections,
        constructor_bounds: args
            .elf
            .linking
            .relocatable_constructors
            .then_some(args.elf.linking.z_flags.symbols.start_stop_visibility.unwrap_or(3)),
        elf32,
        lld: args.elf.linking.ld_lld,
        common_type: (!args.elf.linking.ld_lld && args.elf.linking.z_flags.common_type_explicit)
            .then_some(args.elf.linking.z_flags.common_type),
        unique_locals: args.elf.linking.z_flags.unique_locals,
        discard_locals: args.common.discard_locals
            || (args.common.strip_all && args.common.temporaries == bald_args_common::Temporaries::OutsideMerge),
        discard_temps: args.common.temporaries == bald_args_common::Temporaries::None,
        force_group_allocation: args.elf.script.force_group_allocation,
    }
}

/// Validate the target and GNU root requirements before writing a partial ELF.
#[inline]
pub fn validate(
    args: &bald_args_elf::LinkArgs<'_, '_>,
    resolution: &bald_resolve_types::Resolution<'_>,
    undefined: &[bald_script_name::Name],
    arch: bald_elf_types::Arch,
) -> anyhow::Result<()> {
    if args.elf.output_kind.is_relocatable() {
        format::validate(args, arch)?;
        validate_gc_roots(args, resolution, undefined)?;
    }
    Ok(())
}

/// Lower GNU .exports sections after lazy input selection, before GC/layout.
pub fn version_exports<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    args: &bald_args_elf::ElfArgs,
    files: &mut [bald_input_types::FileRef<'link>],
) -> anyhow::Result<Option<bald_args_elf::ElfArgs>> {
    let Some(version) = args.dynamic.version_exports_section.as_ref() else {
        return Ok(None);
    };
    let mut names = Vec::new();
    for file in files {
        let mut sections = None;
        for (index, section) in file.sections.iter().enumerate() {
            if file.section_name(section) != b".exports" {
                continue;
            }
            let bytes = file.section_bytes(index)?;
            for name in bytes.split(|&byte| byte == 0).filter(|name| !name.is_empty()) {
                names.push(name.to_vec());
            }
            sections.get_or_insert_with(|| file.sections.to_vec())[index].sh_flags |= bald_elf_types::SHF_EXCLUDE;
        }
        if let Some(sections) = sections {
            let mut object = (**file).clone();
            // SAFETY: all borrowed input slices and the replacement headers
            // belong to this storage, which outlives both retained containers.
            object.sections = unsafe { storage.retain_borrowed(sections) }.as_slice();
            *file = unsafe { storage.retain_borrowed(object) };
        }
    }
    let mut output = args.clone();
    let versions = output.dynamic.version_script.get_or_insert_with(Default::default);
    versions.append_export_patterns(version.as_bytes(), names)?;
    Ok(Some(output))
}

/// LLD's extraction roots do not manufacture unused symbol-table imports.
/// Extraction has completed; keep actual references and definitions for GC.
pub fn used_roots(
    args: &bald_args_elf::LinkArgs<'_, '_>,
    files: &[bald_input_types::FileRef<'_>],
    mut roots: Vec<bald_script_name::Name>,
    force: &mut Option<Vec<bald_script_name::Name>>,
) -> Vec<bald_script_name::Name> {
    if args.elf.linking.ld_lld && !args.elf.dynamic.undefined.is_empty() && !args.elf.dynamic.wrap.is_empty() {
        return wrapped_used_roots(
            &args.elf.dynamic.undefined,
            &args.elf.dynamic.wrap,
            files.iter().flat_map(|file| {
                file.symbols[file.first_global..].iter().map(|symbol| (file.sym_name(symbol), !symbol.is_undef()))
            }),
            roots,
            force,
            |name| {
                args.elf
                    .script
                    .script_sections
                    .as_ref()
                    .is_some_and(|script| script.effective_assignments().any(|a| a.provide && a.name == name))
            },
        );
    }
    if args.elf.linking.ld_lld && !args.elf.dynamic.undefined.is_empty() {
        let mut unseen: std::collections::BTreeSet<&[u8]> =
            args.elf.dynamic.undefined.iter().map(|name| name.as_bytes()).collect();
        for file in files {
            for symbol in &file.symbols[file.first_global..] {
                let name = file.sym_name(symbol);
                unseen.remove(name);
                if let Some(at) = name.windows(2).position(|w| w == b"@@") {
                    unseen.remove(&name[..at]);
                }
            }
            if unseen.is_empty() {
                break;
            }
        }
        roots.retain(|name| {
            !unseen.contains(name.as_bytes())
                || args
                    .elf
                    .script
                    .script_sections
                    .as_ref()
                    .is_some_and(|s| s.effective_assignments().any(|a| a.provide && a.name == name.as_bytes()))
        });
    }
    roots
}

// A literal root and a real-alias option can name the same underlying symbol.
type RootUses<'a> = std::collections::BTreeMap<(&'a [u8], bool), u8>;
fn root_key<'a>(name: &'a [u8], wrap: &std::collections::HashSet<&[u8]>) -> (&'a [u8], bool) {
    if !wrap.contains(name)
        && let Some(real) = name.strip_prefix(b"__real_")
        && wrap.contains(real)
    {
        (real, true)
    } else {
        (name, false)
    }
}
fn root_use<'a>(uses: &mut RootUses<'a>, remaining: &mut usize, key: (&'a [u8], bool), bits: u8) {
    if let Some(seen) = uses.get_mut(&key) {
        let before = *seen;
        *seen |= bits;
        if before != 3 && *seen == 3 {
            *remaining -= 1;
        }
    }
}
fn wrapped_used_roots<'a>(
    options: &[bald_script_name::Name],
    wrap: &[String],
    symbols: impl Iterator<Item = (&'a [u8], bool)>,
    mut roots: Vec<bald_script_name::Name>,
    force: &mut Option<Vec<bald_script_name::Name>>,
    provided: impl Fn(&[u8]) -> bool,
) -> Vec<bald_script_name::Name> {
    // One cold borrowed-name index; no allocation or linear wrap search per symbol.
    let wrapped: std::collections::HashSet<_> = wrap.iter().map(String::as_bytes).collect();
    // Replace the existing root set, recording raw GC mentions (1) separately
    // from actual unredirected uses/definitions that justify forcing (2).
    let mut uses: RootUses<'_> = options.iter().map(|name| (root_key(name.as_bytes(), &wrapped), 0)).collect();
    let mut remaining = uses.len();
    for (name, defined) in symbols {
        let key = root_key(name, &wrapped);
        root_use(&mut uses, &mut remaining, key, 1);
        if let Some(at) = name.windows(2).position(|bytes| bytes == b"@@") {
            root_use(&mut uses, &mut remaining, (&name[..at], false), 1);
            if defined {
                root_use(&mut uses, &mut remaining, (&name[..at], false), 2);
                root_use(&mut uses, &mut remaining, (&name[..at], true), 2);
            }
        }
        if defined {
            root_use(&mut uses, &mut remaining, key, 2);
            root_use(&mut uses, &mut remaining, (name, true), 2);
        } else if !wrapped.contains(name) {
            root_use(&mut uses, &mut remaining, key, 2);
            if key.1 {
                root_use(&mut uses, &mut remaining, (key.0, false), 2);
            }
        }
        if remaining == 0 {
            break;
        }
    }
    // GC names are already transformed, but the force snapshot remains literal.
    roots.retain(|name| {
        uses.get(&root_key(name.as_bytes(), &wrapped)).is_none_or(|seen| seen & 1 != 0) || provided(name.as_bytes())
    });
    if let Some(force) = force {
        force.retain(|name| {
            let key = root_key(name.as_bytes(), &wrapped);
            uses.get(&key).is_none_or(|seen| seen & 2 != 0) || provided(name.as_bytes()) || provided(key.0)
        });
    }
    roots
}

#[cfg(test)]
mod root_tests {
    use super::wrapped_used_roots;
    use bald_script_name::Name;
    fn check(options: &[&str], gc: &[&str], native: &[(&[u8], bool)], provides: &[&[u8]], expected: &[&str]) {
        let options: Vec<Name> = options.iter().copied().map(Into::into).collect();
        let mut force = Some(options.clone());
        let result = wrapped_used_roots(
            &options,
            &["foo".into()],
            native.iter().copied(),
            gc.iter().copied().map(Into::into).collect(),
            &mut force,
            |name| provides.contains(&name),
        );
        assert!(!result.is_empty(), "transformed GC roots must remain distinct from forcing");
        assert_eq!(force.unwrap(), expected.iter().copied().map(Name::from).collect::<Vec<_>>());
    }
    #[test]
    fn literal_wrapper_real_and_provide_roots_keep_distinct_force_provenance() {
        check(&["foo"], &["__wrap_foo"], &[], &[], &[]);
        check(&["foo"], &["__wrap_foo"], &[(b"foo", false)], &[], &[]);
        check(&["__real_foo"], &["foo"], &[(b"foo", false)], &[], &[]);
        check(&["__real_foo"], &["foo"], &[(b"__real_foo", false)], &[], &["__real_foo"]);
        check(&["foo", "__real_foo"], &["__wrap_foo", "foo"], &[(b"foo", true)], &[], &["foo", "__real_foo"]);
        check(&["foo", "__real_foo"], &["__wrap_foo", "foo"], &[(b"foo@@VER", true)], &[], &["foo", "__real_foo"]);
        check(&["foo", "__real_foo"], &["__wrap_foo", "foo"], &[(b"__real_foo", false)], &[], &["foo", "__real_foo"]);
        check(&["foo"], &["__wrap_foo"], &[], &[b"foo"], &["foo"]);
        check(&["__real_foo"], &["foo"], &[], &[b"foo"], &["__real_foo"]);
        check(&["__real_foo"], &["foo"], &[], &[b"__real_foo"], &["__real_foo"]);
    }
    #[test]
    fn many_wrap_and_option_names_use_binding_origins_without_cross_product() {
        let names: Vec<_> = (0..10_000).map(|i| format!("symbol_{i}")).collect();
        let real: Vec<_> = names.iter().map(|name| format!("__real_{name}")).collect();
        let wrapped: Vec<_> = names.iter().map(|name| format!("__wrap_{name}")).collect();
        let options: Vec<Name> = names.iter().chain(&real).map(|name| name.as_str().into()).collect();
        let mut force = Some(options.clone());
        let gc = wrapped.iter().chain(&names).map(|name| name.as_str().into()).collect();
        let native = names
            .iter()
            .enumerate()
            .map(|(i, name)| (if i % 3 == 2 { real[i].as_bytes() } else { name.as_bytes() }, i % 3 == 0));
        let result = wrapped_used_roots(&options, &names, native, gc, &mut force, |_| false);
        let expected_force: Vec<Name> = names
            .iter()
            .chain(&real)
            .enumerate()
            .filter(|(i, _)| (i % names.len()) % 3 != 1)
            .map(|(_, name)| name.as_str().into())
            .collect();
        let expected_gc: Vec<Name> = wrapped
            .iter()
            .map(|name| name.as_str().into())
            .chain(names.iter().enumerate().filter(|(i, _)| i % 3 != 2).map(|(_, name)| name.as_str().into()))
            .collect();
        assert_eq!(force.unwrap(), expected_force);
        assert_eq!(result, expected_gc);
    }
}
