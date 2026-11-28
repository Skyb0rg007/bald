//! Emit ordinary .res files and standalone manifests directly as COFF.
//! Unsupported resource headers use the SDK/MSVC converter (LLVM elsewhere),
//! and explicit manifest inputs still use the SDK XML merger.
mod coff;
mod tree;

use anyhow::{Context, Result, ensure};
use bald_args_pe::PeArgs;
use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;
use rayon::iter::{IntoParallelRefIterator as _, ParallelIterator as _};
use std::{path::PathBuf, process::Command};

/// The `.res` `files`, the embedded manifest and, when there is more than
/// one resource input, the trees of resource objects (whose `.rsrc`
/// sections it then discards) as one COFF object.
pub fn build(
    files: &[PathBuf],
    objects: &mut [CoffObject<'_>],
    opts: &PeArgs,
    machine: u16,
    (dll, lld_mingw): (bool, bool),
    cache: bald_input_cache_state::CacheRecorder<'_>,
    warnings: &mut Vec<bald_pe_warning::Warning>,
) -> Result<Option<Vec<u8>>> {
    ensure!(opts.manifest_embed || opts.manifest_inputs.is_empty(), "/MANIFESTINPUT requires /MANIFEST:EMBED");
    let resource_objects = objects.par_iter().filter(|o| tree::has_resources(o)).count();
    // A lone resource object links as it is; several, or one with `.res`
    // inputs or a manifest, merge into one tree as lld's MinGW mode does.
    let merge = resource_objects > 1 || (resource_objects == 1 && (!files.is_empty() || opts.manifest_embed));
    if merge && opts.lld_link && !opts.lld_mingw {
        // lld-link outside MinGW mode refuses the merge.
        let mut names = objects.iter().filter(|o| tree::has_resources(o)).map(|o| o.name.as_str());
        let first = names.next().unwrap_or_default();
        let second = names.next().unwrap_or("internal .obj file created from .res files");
        anyhow::bail!("{second}: more than one resource obj file not allowed, already got {first}");
    }
    if files.is_empty() && !opts.manifest_embed && !merge {
        return Ok(None);
    }
    // The direct manifest path never touches the filesystem. In particular,
    // creating and deleting a temporary directory can cost more than emitting
    // this small COFF object on Windows.
    let temp = (!files.is_empty() || !opts.manifest_inputs.is_empty() || merge)
        .then(tempfile::tempdir)
        .transpose()
        .context("cannot create resource conversion directory")?;
    let mut inputs = files.to_vec();
    if opts.manifest_embed {
        let id = opts.manifest_id.unwrap_or(if dll { 2 } else { 1 });
        let xml = default_manifest(objects, opts)?;
        if files.is_empty() && opts.manifest_inputs.is_empty() && !merge {
            return Ok(Some(manifest_object(xml.as_bytes(), id, machine, opts.timestamp, opts.lld_link)?));
        }
        let temp = temp.as_ref().expect("resource conversion needs a directory");
        let default = temp.path().join("default.manifest");
        let merged = temp.path().join("merged.manifest");
        std::fs::write(&default, &xml)?;
        let mut manifest = xml.into_bytes();
        if !opts.manifest_inputs.is_empty() {
            manifest = merge_manifests(&manifest, &default, &merged, opts, cache)?;
        }
        if files.is_empty() && !merge {
            return Ok(Some(manifest_object(&manifest, id, machine, opts.timestamp, opts.lld_link)?));
        }
        let path = temp.path().join("manifest.res");
        std::fs::write(&path, manifest_resource(&manifest, id)?)?;
        inputs.push(path);
    }
    let resource_inputs = inputs.iter().map(std::fs::read).collect::<std::io::Result<Vec<_>>>()?;
    let mut precompiled = Vec::new();
    if merge {
        for object in objects.iter_mut() {
            if tree::has_resources(object) {
                let resources = tree::take(object)?;
                precompiled.push((object.name.clone(), resources));
            }
        }
    }
    let mut duplicates = Vec::new();
    let object = coff::object(
        &resource_inputs,
        &inputs,
        precompiled,
        machine,
        opts.timestamp,
        (lld_mingw || opts.lld_mingw, !lld_mingw && !opts.lld_mingw && !opts.lld_link),
        &mut duplicates,
    );
    // lld-link's diagnostic; `/FORCE:MULTIPLERES` keeps the first and warns.
    if let Some(duplicate) = duplicates.first()
        && !opts.force_multiple_res
    {
        anyhow::bail!("{duplicate}");
    }
    warnings.extend(duplicates.into_iter().map(bald_pe_warning::Warning::from));
    if let Some(object) = object {
        return Ok(Some(object));
    }
    ensure!(!merge, "cannot merge precompiled COFF resources with .res inputs that need cvtres");
    let output = temp.as_ref().expect("resource files need a conversion directory").path().join("resources.obj");
    let mut command = Command::new(if cfg!(windows) { "cvtres.exe" } else { "llvm-cvtres" });
    command
        .arg(format!(
            "/MACHINE:{}",
            match machine {
                0xaa64 => "ARM64",
                0x14c => "X86",
                _ => "X64",
            }
        ))
        .arg(format!("/OUT:{}", output.display()))
        .args(&inputs);
    bald_input_cache_state::veto_null(cache);
    run(&mut command)?;
    let mut object = std::fs::read(&output)?;
    // MSVC cvtres has no /TIMESTAMP switch. Normalize its COFF timestamp;
    // resource directory timestamps come from the .res records (normally zero).
    ensure!(object.len() >= 20, "resource converter produced a truncated COFF object");
    object[4..8].copy_from_slice(&opts.timestamp.to_le_bytes());
    strip_converter_debug(&mut object)?;
    Ok(Some(object))
}

/// Merge the generated manifest with the `/MANIFESTINPUT` files with the
/// SDK merger. Its result depends only on those bytes, which the relink
/// cache records as inputs, so it is kept beside the cache under a digest of
/// them: a relink with the same manifests neither runs the merger nor loses
/// its null-link and patch proofs.
fn merge_manifests(
    generated: &[u8],
    default: &std::path::Path,
    merged: &std::path::Path,
    opts: &PeArgs,
    cache: bald_input_cache_state::CacheRecorder<'_>,
) -> Result<Vec<u8>> {
    let mut key = Vec::from(b"bald manifest merge 1\0".as_slice());
    key.extend_from_slice(&(generated.len() as u64).to_le_bytes());
    key.extend_from_slice(generated);
    for input in &opts.manifest_inputs {
        let bytes = std::fs::read(input).with_context(|| format!("cannot read manifest {}", input.display()))?;
        key.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        key.extend_from_slice(&bytes);
    }
    let digest = twox_hash::XxHash3_128::oneshot(&key).to_le_bytes();
    let memo = (cache.read().cache_path()).map(|path| bald_input_cache_io::side_file(path, ".manifest"));
    if let Some(saved) = memo.as_ref().and_then(|path| std::fs::read(path).ok())
        && let Some(manifest) = saved.strip_prefix(digest.as_slice())
    {
        return Ok(manifest.to_vec());
    }
    let mut command = Command::new(if cfg!(windows) { "mt.exe" } else { "llvm-mt" });
    command.arg("/nologo").arg("/manifest").arg(default);
    for input in &opts.manifest_inputs {
        command.arg("/manifest").arg(input);
    }
    command.arg(format!("/out:{}", merged.display()));
    run(&mut command)?;
    let manifest = std::fs::read(merged)?;
    match memo {
        Some(path) => {
            let mut saved = digest.to_vec();
            saved.extend_from_slice(&manifest);
            if std::fs::write(&path, saved).is_err() {
                bald_input_cache_state::veto_null(cache);
            }
        }
        None => bald_input_cache_state::veto_null(cache),
    }
    Ok(manifest)
}

/// The manifest the linker generates: UAC settings, then each
/// `/MANIFESTDEPENDENCY` from the command line and the objects' directives.
pub fn default_manifest(objects: &[CoffObject<'_>], opts: &PeArgs) -> Result<String> {
    if opts.lld_link {
        return lld_manifest(objects, opts);
    }
    let header = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">";
    let trust = [
        "<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\"><security><requestedPrivileges><requestedExecutionLevel level=",
        &opts.manifest_level,
        " uiAccess=",
        &opts.manifest_ui_access,
        "/></requestedPrivileges></security></trustInfo>",
    ];
    let trust_len = if opts.manifest_uac { trust.iter().map(|part| part.len()).sum() } else { 0 };
    let mut xml = String::with_capacity(header.len() + trust_len + "</assembly>".len());
    xml.push_str(header);
    if opts.manifest_uac {
        for part in trust {
            xml.push_str(part);
        }
    }
    let directives = objects
        .iter()
        .flat_map(|object| object.directive_values(bald_coff_directive_option::DirectiveOption::ManifestDependency));
    // Each dependency once, as link.exe and lld-link write them: every
    // object of a program can carry the same directive.
    let mut seen = Vec::new();
    for dependency in opts
        .manifest_dependencies
        .iter()
        .map(|value| Ok(value.as_str()))
        .chain(directives.map(|value| std::str::from_utf8(value).context("manifest dependency is not UTF-8")))
    {
        let dependency = dependency?;
        if seen.contains(&dependency) {
            continue;
        }
        seen.push(dependency);
        xml.push_str("<dependency><dependentAssembly><assemblyIdentity ");
        xml.push_str(dependency);
        xml.push_str("/></dependentAssembly></dependency>");
    }
    xml.push_str("</assembly>");
    Ok(xml)
}

fn lld_manifest(objects: &[CoffObject<'_>], opts: &PeArgs) -> Result<String> {
    let mut xml = String::from(
        "<?xml version=\"1.0\" standalone=\"yes\"?>\n<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\"\n          manifestVersion=\"1.0\">\n",
    );
    if opts.manifest_uac {
        xml.push_str(&format!("  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\n    <security>\n      <requestedPrivileges>\n         <requestedExecutionLevel level={} uiAccess={}/>\n      </requestedPrivileges>\n    </security>\n  </trustInfo>\n", opts.manifest_level, opts.manifest_ui_access));
    }
    let mut seen = Vec::new();
    for dependency in opts.manifest_dependencies.iter().map(|value| Ok(value.as_str())).chain(
        objects
            .iter()
            .flat_map(|object| object.directive_values(bald_coff_directive_option::DirectiveOption::ManifestDependency))
            .map(|value| std::str::from_utf8(value).context("manifest dependency is not UTF-8")),
    ) {
        let dependency = dependency?;
        if seen.contains(&dependency) {
            continue;
        }
        seen.push(dependency);
        xml.push_str("  <dependency>\n    <dependentAssembly>\n      <assemblyIdentity ");
        xml.push_str(dependency);
        xml.push_str(" />\n    </dependentAssembly>\n  </dependency>\n");
    }
    xml.push_str("</assembly>\n");
    Ok(xml)
}

/// MSVC cvtres adds CodeView records describing its invocation, including
/// random temporary manifest/output paths. They contain no application types,
/// locals or lines. Omit this converter-only provenance, as an in-process
/// resource conversion would, without touching debug data from input objects.
fn strip_converter_debug(bytes: &mut Vec<u8>) -> Result<()> {
    let parsed = CoffObject::parse("<converted resources>", bytes).map_err(bald_error_core::Error::into_anyhow)?;
    let Some((index, section)) =
        parsed.sections.iter().enumerate().find(|(i, _)| parsed.section_name_at(*i) == b".debug$S")
    else {
        return Ok(());
    };
    ensure!(parsed.relocs(index).next().is_none(), "resource converter debug section has relocations");
    let count = parsed.sections.len();
    let start = section.pointer_to_raw_data as usize;
    let size = section.size_of_raw_data as usize;
    let end = start.checked_add(size).context("resource debug range overflow")?;
    ensure!(start >= 20 + count * 40 && end <= bytes.len(), "invalid converter debug range");
    let read32 = |data: &[u8], at| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let symbols = read32(bytes, 8) as usize;
    let symbol_count = read32(bytes, 12) as usize;
    // Keep section and symbol indices stable. Only payload file offsets move.
    // Clear the section-definition auxiliary size before moving the table.
    let mut symbol = 0;
    while symbol < symbol_count {
        let at = symbols + symbol * 18;
        let section = i16::from_le_bytes(bytes[at + 12..at + 14].try_into().unwrap());
        let auxiliary = bytes[at + 17] as usize;
        if section == index as i16 + 1 && bytes[at + 16] == 3 && auxiliary > 0 {
            bytes[at + 18..at + 22].fill(0);
        }
        symbol += 1 + auxiliary;
    }
    let header = 20 + index * 40;
    bytes[header + 8..header + 12].fill(0);
    bytes[header + 16..header + 36].fill(0);
    for at in std::iter::once(8).chain((0..count).flat_map(|i| [20 + i * 40 + 20, 20 + i * 40 + 24, 20 + i * 40 + 28]))
    {
        let offset = read32(bytes, at) as usize;
        if offset >= end {
            bytes[at..at + 4].copy_from_slice(&u32::try_from(offset - size)?.to_le_bytes());
        } else {
            ensure!(offset == 0 || offset < start, "converter file offset points inside debug data");
        }
    }
    bytes.drain(start..end);
    Ok(())
}
fn run(command: &mut Command) -> Result<()> {
    let output = command
        .output()
        .with_context(|| format!("cannot run resource tool {}", command.get_program().to_string_lossy()))?;
    ensure!(
        output.status.success(),
        "resource tool {} failed: {}{}",
        command.get_program().to_string_lossy(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
fn manifest_resource(manifest: &[u8], id: u16) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for (size, typ, name, flags, language) in [(0, 0, 0, 0, 0), (u32::try_from(manifest.len())?, 24, id, 0x30, 0x409)] {
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&32u32.to_le_bytes());
        for word in [0xffffu16, typ, 0xffff, name] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(flags as u16).to_le_bytes());
        out.extend_from_slice(&(language as u16).to_le_bytes());
        out.extend_from_slice(&[0; 8]);
    }
    out.extend_from_slice(manifest);
    out.resize((out.len() + 3) & !3, 0);
    Ok(out)
}

// A generated manifest has one type/name/language path. Emit its COFF resource
// contribution directly instead of starting cvtres for this fixed tree.
fn manifest_object(manifest: &[u8], id: u16, machine: u16, timestamp: u32, lld: bool) -> Result<Vec<u8>> {
    let payload = if lld { 96usize } else { 88usize };
    let mut resource = vec![0; payload];
    for (level, name) in [24u32, u32::from(id), 0x409].into_iter().enumerate() {
        let at = level * 24;
        Le::put_at::<u16>(&mut resource, at + 14, 1);
        Le::put_at::<u32>(&mut resource, at + 16, name);
        Le::put_at::<u32>(
            &mut resource,
            at + 20,
            if level == 2 { 72 } else { 0x8000_0000 | ((level as u32 + 1) * 24) },
        );
    }
    Le::put_at::<u32>(&mut resource, 72, payload as u32);
    Le::put_at::<u32>(&mut resource, 76, u32::try_from(manifest.len())?);
    resource.extend_from_slice(manifest);
    if lld {
        resource.resize(resource.len().checked_next_multiple_of(8).context("manifest size overflow")?, 0);
    }
    bald_pe_resource_values::object::wrap(&resource, &[72], machine, timestamp).context("manifest COFF size overflow")
}
