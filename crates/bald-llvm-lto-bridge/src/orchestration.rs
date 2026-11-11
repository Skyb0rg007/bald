//! Rust drives COMDAT probes, selection, rewriting, and final compilation.
use super::{Compiler, Probe, Select, native, resolution};
use anyhow::{Context, Result, ensure};
use bald_llvm_lto_types::Module;
use bald_lto_request::{
    self as request_data,
    decode::{DecodedModule, Request, Symbols},
};
use std::collections::BTreeSet;

pub fn compile<'a>(
    compiler: &Compiler,
    request: &Request<'_>,
    modules: &[Module<'_>],
    mut select: Option<&'a mut Select<'a>>,
) -> Result<Vec<Vec<u8>>> {
    let mut inputs =
        compiler.inputs(request.modules.iter().zip(modules).map(|(m, data)| (m.identifier, data.bytes)))?;
    if !request.discarded_comdats.is_empty() {
        inputs.discard(&request.discarded_comdats)?;
    }
    let resolutions = if request.settings[0] & request_data::NATIVE == 0 {
        resolution::ordered(&request.modules, &inputs.files)?
    } else {
        let mut groups = BTreeSet::new();
        let mut rejected = Vec::new();
        native::plan(
            0,
            &inputs.files,
            &request.lists[1],
            &request.lists[2],
            &request.lists[3],
            false,
            |kind, module, bytes| {
                if kind == 0 {
                    groups.insert(bytes.to_vec());
                } else {
                    rejected.push((module, bytes.to_vec()));
                }
            },
        )?;
        if !groups.is_empty() {
            let selector = select.as_mut().context("native COMDAT selection requires the object-format selector")?;
            let weak: BTreeSet<_> = groups.iter().filter_map(|name| name.strip_prefix(b"\0")).collect();
            let mut objects = Vec::new();
            for (i, file) in inputs.files.iter().enumerate() {
                if !file.groups.iter().any(|group| groups.contains(group.name.as_ref()))
                    && !file.symbols.iter().any(|symbol| weak.contains(symbol.name.as_ref()))
                {
                    continue;
                }
                let part = probe_request(request, i);
                let probe = compiler.inputs([(part.modules[0].identifier, modules[i].bytes)])?;
                let plan = native_resolutions(&part, &probe.files, true)?;
                for bytes in probe.compile(&part, &plan)? {
                    objects.push((i, bytes));
                }
            }
            let probes: Vec<_> = objects
                .iter()
                .map(|(module, bytes)| Probe {
                    module: *module,
                    bytes,
                    groups: &inputs.files[*module].groups,
                    choices: Default::default(),
                })
                .collect();
            let chosen = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| selector(&probes)))
                .map_err(|_| anyhow::anyhow!("COMDAT selector panicked"))??;
            // Selectors return only keys from the supplied probes. Check the module
            // coordinate before handing decisions back to LLVM.
            ensure!(chosen.iter().all(|(i, _)| *i < modules.len()), "invalid COMDAT selection module");
            let choices: Vec<_> = probes
                .iter()
                .flat_map(|probe| probe.choices.take().into_iter().map(|(name, visible)| (probe.module, name, visible)))
                .collect();
            drop(probes);
            // The format selector uses extraction order, which can differ
            // from module order. Its kept facts supersede only speculative
            // ANY-group rejections; explicit rejected choices are added next.
            let selected: BTreeSet<_> = choices.iter().map(|(module, name, _)| (*module, name.as_slice())).collect();
            rejected.retain(|(module, name)| !selected.contains(&(*module, name.as_slice())));
            let kept: Vec<_> =
                choices.into_iter().filter_map(|(module, name, visible)| visible.then_some((module, name))).collect();
            inputs.preserve(&kept)?;
            rejected.extend(chosen);
        }
        if !rejected.is_empty() {
            inputs.discard(&rejected)?;
        }
        // Rewriting may change both symbol order and membership. Resolve against
        // fresh LLVM metadata, never against the pre-selection snapshot.
        native_resolutions(request, &inputs.files, false)?
    };
    let mut resolutions = resolutions;
    if request.settings[0] & request_data::LINKER_REDEFINED != 0 {
        let redefined: BTreeSet<_> = request.lists[3].iter().copied().collect();
        for (file, bits) in inputs.files.iter().zip(&mut resolutions) {
            for (symbol, bits) in file.symbols.iter().zip(bits) {
                if redefined.contains(symbol.name.as_ref()) {
                    *bits = if symbol.flags & 16 != 0 { *bits | 8 } else { (*bits & !4) | 8 };
                }
            }
        }
    }
    inputs.compile(request, &resolutions)
}
fn native_resolutions(request: &Request<'_>, files: &[native::File<'_>], probe: bool) -> Result<Vec<Vec<u8>>> {
    let mut result = vec![vec![]; files.len()];
    native::plan(
        if probe {
            2
        } else if request.settings[0] & request_data::NATIVE_PREVAILING != 0 {
            3
        } else {
            1
        },
        files,
        &request.lists[1],
        &request.lists[2],
        &request.lists[3],
        request.settings[0] & request_data::FORCE_MULTIPLE != 0,
        |kind, module, bytes| {
            if kind == 3 {
                eprintln!("bald: warning: duplicate LLVM symbol: {}", String::from_utf8_lossy(bytes));
            } else {
                result[module] = bytes.to_vec();
            }
        },
    )?;
    Ok(result)
}
/// A probe is neither a published compilation nor a distributed ThinLTO job,
/// and is an object to select COMDATs from whatever the link emits.
fn probe_request<'a>(request: &'a Request<'a>, module: usize) -> Request<'a> {
    let mut settings = request.settings;
    settings[0] &= !(request_data::PROCESS_LIFETIME
        | request_data::INDEX_ONLY
        | request_data::EMIT_INDEXES
        | request_data::EMIT_IMPORTS
        | request_data::EMIT_LLVM
        | request_data::EMIT_ASM
        | request_data::SAVE_MACHO_OBJECTS
        | request_data::CS_PROFILE_GENERATE);
    settings[4] = 1;
    let mut strings = request.strings;
    strings[0] = &[];
    strings[1] = &[];
    strings[8] = &[];
    strings[10] = &[];
    strings[11] = &[];
    strings[12] = &[];
    Request {
        discarded_comdats: vec![],
        settings,
        strings,
        lists: [vec![], request.lists[1].clone(), request.lists[2].clone(), request.lists[3].clone()],
        modules: vec![DecodedModule { identifier: request.modules[module].identifier, symbols: Symbols::Ordered(&[]) }],
    }
}
