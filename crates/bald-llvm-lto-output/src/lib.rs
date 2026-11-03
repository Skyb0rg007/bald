//! Companion files for full-LTO inputs and skipped distributed ThinLTO inputs.
use anyhow::{Context, Result};
use bald_lto_request::{EMIT_IMPORTS, EMIT_INDEXES, decode::Request};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

pub fn finish(
    request: &Request<'_>,
    indexed: &BTreeSet<Vec<u8>>,
    skip_index: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<()> {
    if request.settings[0] & EMIT_INDEXES == 0 {
        return Ok(());
    }
    let imports = request.settings[0] & EMIT_IMPORTS != 0;
    for module in &request.modules {
        if !indexed.contains(module.identifier) {
            let mapped;
            let name = if request.settings[0] & bald_lto_request::INDEX_ONLY != 0 {
                mapped = module
                    .identifier
                    .strip_prefix(request.strings[4])
                    .map(|suffix| [request.strings[5], suffix].concat());
                mapped.as_deref().unwrap_or(module.identifier)
            } else {
                module.identifier
            };
            companions(name, &[], imports)?;
        }
    }
    let skipped = request.skipped_paths();
    if !skipped.is_empty() {
        let marker = skip_index()?;
        for name in skipped {
            let path = path(&name)?;
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
            }
            companions(&name, &marker, imports)?;
        }
    }
    Ok(())
}
fn companions(name: &[u8], index: &[u8], imports: bool) -> Result<()> {
    let index_path = path(&[name, b".thinlto.bc"].concat())?;
    if let Some(parent) = index_path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    write(&index_path, index)?;
    if imports {
        write(&path(&[name, b".imports"].concat())?, &[])?;
    }
    Ok(())
}
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))
}
fn path(bytes: &[u8]) -> Result<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(std::ffi::OsStr::from_bytes(bytes).into())
    }
    #[cfg(not(unix))]
    {
        Ok(std::str::from_utf8(bytes).context("LTO output path is not UTF-8")?.into())
    }
}

/// Open before invoking LLVM so file errors cannot start compilation.
pub fn linked_file(name: &[u8]) -> Result<Option<fs::File>> {
    if name.is_empty() {
        return Ok(None);
    }
    let path = path(name)?;
    fs::File::create(&path).with_context(|| format!("creating {}", path.display())).map(Some)
}

/// Save generated COFF objects before the final PE link. The stage selector
/// distinguishes lld-link's explicit prelink request from generic save-temps.
pub fn save_prelink(
    request: &Request<'_>,
    tasks: &std::collections::BTreeMap<u32, Vec<u8>>,
    names: &std::collections::BTreeMap<u32, Vec<u8>>,
) -> Result<()> {
    if request.strings[0].is_empty()
        || !request.strings[9].split(|&byte| byte == b',').any(|stage| stage == b"prelink")
        || request.settings[0] & (bald_lto_request::EMIT_LLVM | bald_lto_request::EMIT_ASM) != 0
    {
        return Ok(());
    }
    let output = path(request.strings[0])?;
    for (&task, bytes) in tasks {
        let module = names.get(&task).context("missing prelink task module name")?;
        let file = bald_llvm_lto_types::temporary_path(&output, &path(module)?, task, "obj");
        write(&file, bytes)?;
    }
    Ok(())
}

/// Mach-O saves each native LTO task next to the requested image.
pub fn save_macho_objects(request: &Request<'_>, tasks: &std::collections::BTreeMap<u32, Vec<u8>>) -> Result<()> {
    if request.settings[0] & bald_lto_request::SAVE_MACHO_OBJECTS == 0 {
        return Ok(());
    }
    let output = path(request.strings[0])?;
    for (&task, bytes) in tasks {
        let mut name = output.as_os_str().to_os_string();
        if task != 0 {
            name.push(task.to_string());
        }
        name.push(".lto.o");
        write(Path::new(&name), bytes)?;
    }
    Ok(())
}

/// wasm-ld retains the native tasks as well as the saved bitcode stages.
pub fn save_wasm_objects(
    request: &Request<'_>,
    tasks: &std::collections::BTreeMap<u32, Vec<u8>>,
    names: &std::collections::BTreeMap<u32, Vec<u8>>,
) -> Result<()> {
    if request.strings[0].is_empty() {
        return Ok(());
    }
    let output = path(request.strings[0])?;
    for (&task, bytes) in tasks {
        if bytes.starts_with(b"\0asm") {
            let module = names.get(&task).context("missing saved WebAssembly task module name")?;
            let module = if request.settings[0] & bald_lto_request::STAGE_WASM_TEMPS != 0 {
                request
                    .modules
                    .iter()
                    .position(|input| input.identifier == module)
                    .map(|index| {
                        Ok::<_, anyhow::Error>(
                            output
                                .parent()
                                .unwrap()
                                .join("modules")
                                .join(index.to_string())
                                .join(path(module)?.file_name().context("missing saved Wasm module filename")?),
                        )
                    })
                    .transpose()?
                    .unwrap_or(path(module)?)
            } else {
                path(module)?
            };
            write(&bald_llvm_lto_types::temporary_path(&output, &module, task, "o"), bytes)?;
        }
    }
    Ok(())
}

/// COFF /lto-obj-path retains the regular native task during an index-only stage.
pub fn save_index_object(request: &Request<'_>, tasks: &std::collections::BTreeMap<u32, Vec<u8>>) -> Result<()> {
    if request.settings[0] & bald_lto_request::INDEX_ONLY != 0 && !request.strings[12].is_empty() {
        let object = tasks.get(&0).context("missing regular LTO native object")?;
        write(&path(request.strings[12])?, object)?;
    }
    Ok(())
}
