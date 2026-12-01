use bald_args_types::Args;
use bald_input_format::{Detection, InputFormat, InputRemap, detect_with_remap};

pub(super) fn detect<'a>(
    parsed: &Args<'_>,
    inputs: &'a [bald_args_common::Input<'_>],
    remap: Option<InputRemap<'_>>,
    infer_wasm: bool,
) -> (Detection<'a>, Option<bald_elf_types::Arch>, bool) {
    // /MACHINE is an explicit PE target whose libraries may need /LIBPATH.
    if parsed.pe.machine.is_some() || parsed.pe.lto_cache.is_some() || parsed.pe.vfs_overlay.is_some() {
        (Detection::Recognized(InputFormat::Coff), None, false)
    } else {
        let result = detect_with_remap(
            parsed.common.chroot.as_deref(),
            inputs,
            &parsed.pe.definitions,
            remap,
            parsed.elf.linking.ld_lld,
        );
        if infer_wasm
            && matches!(result.0, Detection::Unknown { path: None })
            && parsed.common.chroot.is_none()
            && remap.is_none()
            && !parsed.pe.lld_link
            && !parsed.macho.ld64_syntax
            && parsed.elf.optimization.emulation.is_none()
            && bald_input_format::wasm_library_inputs(inputs, &parsed.common.lib_dirs)
        {
            return (Detection::Recognized(InputFormat::Wasm), None, false);
        }
        // Both Wasm and PE accept --lto-library on the universal command line.
        if parsed.pe.lto_library.is_some() && !matches!(result.0, Detection::Recognized(InputFormat::Wasm)) {
            (Detection::Recognized(InputFormat::Coff), None, false)
        } else {
            result
        }
    }
}
