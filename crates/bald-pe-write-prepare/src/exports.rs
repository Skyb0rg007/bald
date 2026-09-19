use anyhow::{Context, Result, bail};
use rustc_hash::FxHashMap;

use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
use bald_pe_export as export;
use bald_pe_write_plan::{AssignedExport, ExportRequest, Placement, collect_exports};

use crate::ExportOptions;

pub(super) struct ExportPlan {
    pub requests: Vec<AssignedExport>,
    pub edata: Option<export::Edata>,
}

pub(super) fn plan(
    objects: &[CoffObject<'_>],
    placements: &[Vec<Placement>],
    opts: ExportOptions<'_>,
) -> Result<ExportPlan> {
    let mut requests = merge_requests(collect_exports(objects, opts.requests)?)?;
    if opts.all_symbols {
        add_all_symbols(&mut requests, objects, placements, opts.filter);
    }
    let requests = assign_ordinals(requests)?;
    let entries = requests
        .iter()
        .map(|request| export::Entry {
            name: request.name.clone(),
            ordinal: request.ordinal,
            noname: request.noname,
            forwarder: request.forwarder.then(|| request.target.clone()),
        })
        .collect::<Vec<_>>();
    let edata = if entries.is_empty() {
        None
    } else {
        Some(export::plan(&entries, opts.dll_name)?)
    };
    Ok(ExportPlan { requests, edata })
}

fn merge_requests(requests: Vec<ExportRequest>) -> Result<FxHashMap<String, ExportRequest>> {
    let mut merged: FxHashMap<String, ExportRequest> = FxHashMap::default();
    for request in requests {
        if let Some(previous) = merged.get_mut(&request.name) {
            if previous.target != request.target {
                bail!(
                    "conflicting targets for exported name `{}`: `{}` and `{}`",
                    request.name,
                    previous.target,
                    request.target
                );
            }
            if let (Some(old), Some(new)) = (previous.ordinal, request.ordinal)
                && old != new
            {
                bail!(
                    "conflicting ordinals for exported name `{}`: {old} and {new}",
                    request.name
                );
            }
            if previous.ordinal.is_none() {
                previous.ordinal = request.ordinal;
            }
            previous.noname |= request.noname;
            previous.data |= request.data;
            previous.private |= request.private;
        } else {
            merged.insert(request.name.clone(), request);
        }
    }
    Ok(merged)
}

fn add_all_symbols(
    requests: &mut FxHashMap<String, ExportRequest>,
    objects: &[CoffObject<'_>],
    placements: &[Vec<Placement>],
    filter: bald_pe_write_plan::export_filter::AutoExportFilter<'_>,
) {
    for (object_index, object) in objects.iter().enumerate() {
        for symbol in &object.symbols {
            if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL || symbol.section_number <= 0 {
                continue;
            }
            let input = symbol.section_number as usize - 1;
            if input >= placements[object_index].len() || placements[object_index][input].dropped {
                continue;
            }
            if !filter.allows(&object.name, object.symbol_name(symbol)) {
                continue;
            }
            let name = String::from_utf8_lossy(object.symbol_name(symbol)).into_owned();
            requests
                .entry(name.clone())
                .or_insert_with(|| ExportRequest {
                    target: name.clone(),
                    name,
                    forwarder: false,
                    ordinal: None,
                    noname: false,
                    data: false,
                    private: false,
                });
        }
    }
}

fn assign_ordinals(requests: FxHashMap<String, ExportRequest>) -> Result<Vec<AssignedExport>> {
    let mut requests: Vec<_> = requests.into_values().collect();
    requests.sort_by(|left, right| left.name.cmp(&right.name));
    let mut claimed = FxHashMap::default();
    let mut next_ordinal = 0u16;
    for request in &requests {
        let Some(ordinal) = request.ordinal else {
            continue;
        };
        if let Some(previous) = claimed.insert(ordinal, request.name.clone()) {
            bail!(
                "exported names `{previous}` and `{}` both request ordinal {ordinal}",
                request.name
            );
        }
        next_ordinal = next_ordinal.max(ordinal);
    }
    // Explicit ordinals establish the upper bound; implicit exports follow in
    // lexical order, matching link.exe and LLD.
    requests
        .into_iter()
        .map(|request| {
            let ordinal = match request.ordinal {
                Some(ordinal) => ordinal,
                None => {
                    next_ordinal = next_ordinal
                        .checked_add(1)
                        .context("no PE export ordinals remain after explicit assignments")?;
                    next_ordinal
                }
            };
            Ok(AssignedExport {
                name: request.name,
                target: request.target,
                forwarder: request.forwarder,
                ordinal,
                noname: request.noname,
                data: request.data,
                private: request.private,
            })
        })
        .collect()
}
