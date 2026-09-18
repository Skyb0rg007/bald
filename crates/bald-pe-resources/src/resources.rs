//! Emit ordinary .res files and standalone manifests directly as COFF.
//! Extended resource metadata uses the SDK/MSVC converter (LLVM elsewhere),
//! and explicit manifest inputs still use the SDK XML merger. Any required
//! subprocess remains part of each full link and benchmark wall time.
mod coff;

use anyhow::{Context, Result, ensure};
use bald_args_pe::PeArgs;
use bald_coff::CoffObject;
use std::{path::PathBuf, process::Command};

pub fn build(
    files: &[PathBuf],
    objects: &[CoffObject<'_>],
    opts: &PeArgs,
    machine: u16,
    dll: bool,
    cache: bald_input_cache_state::CacheRecorder<'_>,
) -> Result<Option<Vec<u8>>> {
    ensure!(
        opts.manifest_embed || opts.manifest_inputs.is_empty(),
        "/MANIFESTINPUT requires /MANIFEST:EMBED"
    );
    if files.is_empty() && !opts.manifest_embed {
        return Ok(None);
    }
    // The direct manifest path never touches the filesystem. In particular,
    // creating and deleting a temporary directory can cost more than emitting
    // this small COFF object on Windows.
    let temp = (!files.is_empty() || !opts.manifest_inputs.is_empty())
        .then(tempfile::tempdir)
        .transpose()
        .context("cannot create resource conversion directory")?;
    let mut inputs = files.to_vec();
    if opts.manifest_embed {
        let id = opts.manifest_id.unwrap_or(if dll { 2 } else { 1 });
        let mut xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">",
        );
        if opts.manifest_uac {
            xml.push_str("<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\"><security><requestedPrivileges><requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/></requestedPrivileges></security></trustInfo>");
        }
        for object in objects {
            for dependency in object.directive_values(b"manifestdependency") {
                xml.push_str("<dependency><dependentAssembly><assemblyIdentity ");
                xml.push_str(
                    std::str::from_utf8(dependency).context("manifest dependency is not UTF-8")?,
                );
                xml.push_str("/></dependentAssembly></dependency>");
            }
        }
        xml.push_str("</assembly>");
        if files.is_empty() && opts.manifest_inputs.is_empty() {
            return Ok(Some(manifest_object(
                xml.as_bytes(),
                id,
                machine,
                opts.timestamp,
            )?));
        }
        let temp = temp
            .as_ref()
            .expect("resource conversion needs a directory");
        let default = temp.path().join("default.manifest");
        let merged = temp.path().join("merged.manifest");
        std::fs::write(&default, &xml)?;
        let mut manifest = xml.into_bytes();
        if !opts.manifest_inputs.is_empty() {
            let mut command = Command::new(if cfg!(windows) { "mt.exe" } else { "llvm-mt" });
            command.arg("/nologo").arg("/manifest").arg(&default);
            for input in &opts.manifest_inputs {
                command.arg("/manifest").arg(input);
            }
            command.arg(format!("/out:{}", merged.display()));
            bald_input_cache_state::veto_null(cache);
            run(&mut command)?;
            manifest = std::fs::read(&merged)?;
        }
        if files.is_empty() {
            return Ok(Some(manifest_object(
                &manifest,
                id,
                machine,
                opts.timestamp,
            )?));
        }
        let path = temp.path().join("manifest.res");
        std::fs::write(&path, manifest_resource(&manifest, id)?)?;
        inputs.push(path);
    }
    let resource_inputs = inputs
        .iter()
        .map(std::fs::read)
        .collect::<std::io::Result<Vec<_>>>()?;
    if let Some(object) = coff::object(&resource_inputs, machine, opts.timestamp) {
        return Ok(Some(object));
    }
    let output = temp
        .as_ref()
        .expect("resource files need a conversion directory")
        .path()
        .join("resources.obj");
    let mut command = Command::new(if cfg!(windows) {
        "cvtres.exe"
    } else {
        "llvm-cvtres"
    });
    command
        .arg(format!(
            "/MACHINE:{}",
            if machine == 0xaa64 { "ARM64" } else { "X64" }
        ))
        .arg(format!("/OUT:{}", output.display()))
        .args(&inputs);
    bald_input_cache_state::veto_null(cache);
    run(&mut command)?;
    let mut object = std::fs::read(&output)?;
    // MSVC cvtres has no /TIMESTAMP switch. Normalize its COFF timestamp;
    // resource directory timestamps come from the .res records (normally zero).
    ensure!(
        object.len() >= 20,
        "resource converter produced a truncated COFF object"
    );
    object[4..8].copy_from_slice(&opts.timestamp.to_le_bytes());
    strip_converter_debug(&mut object)?;
    Ok(Some(object))
}

/// MSVC cvtres adds CodeView records describing its invocation, including
/// random temporary manifest/output paths. They contain no application types,
/// locals or lines. Omit this converter-only provenance, as an in-process
/// resource conversion would, without touching debug data from input objects.
fn strip_converter_debug(bytes: &mut Vec<u8>) -> Result<()> {
    let parsed = CoffObject::parse("<converted resources>", bytes)
        .map_err(bald_error::Error::into_anyhow)?;
    let Some((index, section)) = parsed
        .sections
        .iter()
        .enumerate()
        .find(|(i, _)| parsed.section_name_at(*i) == b".debug$S")
    else {
        return Ok(());
    };
    ensure!(
        parsed.relocs(index).next().is_none(),
        "resource converter debug section has relocations"
    );
    let count = parsed.sections.len();
    let start = section.pointer_to_raw_data as usize;
    let size = section.size_of_raw_data as usize;
    let end = start
        .checked_add(size)
        .context("resource debug range overflow")?;
    ensure!(
        start >= 20 + count * 40 && end <= bytes.len(),
        "invalid converter debug range"
    );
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
    for at in std::iter::once(8)
        .chain((0..count).flat_map(|i| [20 + i * 40 + 20, 20 + i * 40 + 24, 20 + i * 40 + 28]))
    {
        let offset = read32(bytes, at) as usize;
        if offset >= end {
            bytes[at..at + 4].copy_from_slice(&u32::try_from(offset - size)?.to_le_bytes());
        } else {
            ensure!(
                offset == 0 || offset < start,
                "converter file offset points inside debug data"
            );
        }
    }
    bytes.drain(start..end);
    Ok(())
}
fn run(command: &mut Command) -> Result<()> {
    let output = command.output().with_context(|| {
        format!(
            "cannot run resource tool {}",
            command.get_program().to_string_lossy()
        )
    })?;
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
    for (size, typ, name, flags, language) in [
        (0, 0, 0, 0, 0),
        (u32::try_from(manifest.len())?, 24, id, 0x30, 0x409),
    ] {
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
// contribution directly instead of starting cvtres for this fixed tree. The
// data RVA uses a normal ADDR32NB relocation against this section's symbol.
fn manifest_object(manifest: &[u8], id: u16, machine: u16, timestamp: u32) -> Result<Vec<u8>> {
    let payload = 88usize;
    let size = u32::try_from(
        payload
            .checked_add(manifest.len())
            .context("manifest size overflow")?,
    )?;
    let reloc = 60usize + size as usize;
    let symbols = reloc
        .checked_add(10)
        .context("manifest COFF size overflow")?;
    let mut out = vec![0; symbols + 18 + 4];
    let put16 = |out: &mut [u8], at: usize, value: u16| {
        out[at..at + 2].copy_from_slice(&value.to_le_bytes())
    };
    let put32 = |out: &mut [u8], at: usize, value: u32| {
        out[at..at + 4].copy_from_slice(&value.to_le_bytes())
    };
    put16(&mut out, 0, machine);
    put16(&mut out, 2, 1);
    put32(&mut out, 4, timestamp);
    put32(&mut out, 8, u32::try_from(symbols)?);
    put32(&mut out, 12, 1);
    out[20..25].copy_from_slice(b".rsrc");
    put32(&mut out, 36, size);
    put32(&mut out, 40, 60);
    put32(&mut out, 44, u32::try_from(reloc)?);
    put16(&mut out, 52, 1);
    put32(&mut out, 56, 0x4030_0040); // read-only initialized data, four-byte alignment
    for (level, name) in [24u32, u32::from(id), 0x409].into_iter().enumerate() {
        let at = 60 + level * 24;
        put16(&mut out, at + 14, 1);
        put32(&mut out, at + 16, name);
        put32(
            &mut out,
            at + 20,
            if level == 2 {
                72
            } else {
                0x8000_0000 | ((level as u32 + 1) * 24)
            },
        );
    }
    put32(&mut out, 60 + 72, payload as u32);
    put32(&mut out, 60 + 76, u32::try_from(manifest.len())?);
    out[60 + payload..reloc].copy_from_slice(manifest);
    put32(&mut out, reloc, 72);
    put16(&mut out, reloc + 8, if machine == 0xaa64 { 2 } else { 3 });
    out[symbols..symbols + 8].copy_from_slice(b"$R000000");
    put16(&mut out, symbols + 12, 1);
    out[symbols + 16] = 3;
    put32(&mut out, symbols + 18, 4);
    Ok(out)
}
