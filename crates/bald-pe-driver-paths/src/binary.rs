//! Convert explicitly binary inputs only after ordinary inputs select a machine.
use crate::inputs::InputMode;
use anyhow::Result;
use bald_input_load::InputContext;
use std::path::PathBuf;

pub fn prepare<'a>(
    paths: &[PathBuf],
    datas: &mut [&'a [u8]],
    modes: &[InputMode],
    machine: Option<u16>,
    context: &InputContext<'a>,
) -> Result<()> {
    if !modes.iter().any(|mode| mode.binary) {
        return Ok(());
    }
    let machine = machine
        .or_else(|| {
            datas.iter().zip(modes).find_map(|(data, mode)| {
                (!mode.binary)
                    .then(|| crate::machine::library_data_machine(data))
                    .flatten()
            })
        })
        .unwrap_or(bald_coff_types::IMAGE_FILE_MACHINE_AMD64);
    for ((path, data), mode) in paths.iter().zip(datas).zip(modes) {
        if mode.binary {
            *data = context
                .storage()
                .retain(bald_pe_binary_input::object(machine, path, data)?)
                .as_slice();
        }
    }
    Ok(())
}
