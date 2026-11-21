//! Keep LLVMgold's process-global shutdown out of the linker host.
use super::{MAGIC, Plan, blob, number, strings};
use anyhow::{Context, Result};
use bald_lto::GeneratedInputs;
use std::{ffi::c_int, io::Write, path::Path};

pub(super) fn request(
    plan: &Plan<'_>,
    resolutions: &[(usize, Vec<c_int>)],
    output: &str,
    file: &mut impl Write,
) -> Result<()> {
    file.write_all(MAGIC)?;
    blob(file, plan.plugin.as_bytes())?;
    blob(file, output.as_bytes())?;
    number(file, plan.kind as u64)?;
    strings(file, &plan.options)?;
    strings(file, &plan.wrap)?;
    number(file, plan.inputs.len() as u64)?;
    for (handle, name, data) in &plan.inputs {
        blob(file, name.as_bytes())?;
        blob(file, data)?;
        let values =
            &resolutions.iter().find(|(index, _)| index == handle).context("missing ThinLTO index resolution")?.1;
        number(file, values.len() as u64)?;
        for &value in values {
            number(file, value as u64)?;
        }
    }
    Ok(())
}

pub(super) fn publish(path: &Path, generated: GeneratedInputs) -> Result<()> {
    let directory = path.parent().context("LTO compilation result has no directory")?;
    let mut objects = Vec::new();
    for (index, object) in generated.objects.iter().enumerate() {
        let target = directory.join(format!("output-{index}.o"));
        std::fs::copy(object, &target)?;
        objects.push(target.to_str().context("LTO output path is not UTF-8")?.to_owned());
    }
    let paths = generated
        .library_paths
        .iter()
        .map(|path| path.to_str().map(str::to_owned).context("LTO library path is not UTF-8"))
        .collect::<Result<Vec<_>>>()?;
    let mut file = std::io::BufWriter::new(std::fs::File::create(path)?);
    strings(&mut file, &objects)?;
    strings(&mut file, &generated.libraries)?;
    strings(&mut file, &paths)?;
    file.flush()?;
    Ok(())
}
