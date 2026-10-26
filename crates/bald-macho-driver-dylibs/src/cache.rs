//! Reuse fully resolved, self-contained stubs for the same symbol demand.
use super::cache_source::Stamp;
use super::{DylibRequest, ParsedDylibs};
use bald_cache_codec::{write_blob, write_u64, write_usize};
use bald_macho_load_types::DylibKind;
use bald_macho_tbd_cache::resolved::{Rows, Ticket};
use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) fn parse(request: DylibRequest<'_, '_>) -> anyhow::Result<ParsedDylibs> {
    // Bound key construction on large links. Binary dylibs and external
    // re-exports must still perform their live search and dependency probes.
    let eligible = request.input_context.cache_read().cache_path().is_some()
        && request.overrides.is_empty()
        && !request.inputs.is_empty()
        && request.inputs.len() <= 8
        && request.inputs.iter().all(|(_, kind, _, data)| {
            matches!(kind, DylibKind::Tbd)
                && (64 << 10..=4 << 20).contains(&data.len())
                && bald_macho_dylib::is_tbd(data)
        })
        && request
            .objects
            .iter()
            .map(|o| o.symbols.len())
            .sum::<usize>()
            <= 4096;
    if !eligible {
        return super::parse_uncached(request, &AtomicBool::new(false));
    }
    let context = request.input_context;
    let original = request.inputs;
    let stamps: Vec<_> = original
        .iter()
        .map(|(p, _, _, d)| Stamp::capture(context, p, d))
        .collect();
    // Content keys share exactly the immutable bytes later parsed. Precise
    // generation keys avoid copying the SDK on a hit, and are checked again
    // after reading the row and before storing a miss.
    let sources: Vec<Cow<'_, [u8]>> = original
        .iter()
        .zip(&stamps)
        .map(|((_, _, _, d), stamp)| {
            if stamp.is_some() {
                Cow::Borrowed(*d)
            } else {
                Cow::Owned(d.to_vec())
            }
        })
        .collect();
    let intact = || {
        original
            .iter()
            .zip(&stamps)
            .all(|((p, _, _, _), stamp)| stamp.is_none_or(|s| s.matches(context, p)))
    };
    let mut key = Vec::from(*b"BTBDRES2");
    for value in [
        request.target_cputype as u32,
        request.target_subtype.unwrap_or(0) as u32,
        u32::from(request.target_subtype.is_some()),
        request.platform,
        request.min_os,
        u32::from(request.implicit_dylibs),
    ] {
        write_u64(&mut key, u64::from(value));
    }
    write_usize(&mut key, original.len());
    for (((path, _, _, _), data), stamp) in original.iter().zip(&sources).zip(&stamps) {
        write_blob(&mut key, path.as_os_str().as_encoded_bytes());
        write_u64(&mut key, u64::from(stamp.is_some()));
        if let Some(stamp) = stamp {
            stamp.key(&mut key);
        } else {
            key.extend_from_slice(&bald_sha256::sha256(data));
        }
    }
    write_usize(&mut key, request.objects.len());
    for object in request.objects {
        write_usize(&mut key, object.symbols.len());
        for symbol in &object.symbols {
            // The parser uses symbol kind/commonness, names, and indirect
            // alias targets. Addresses and payload bytes do not affect it.
            key.push(symbol.n_type);
            key.push(u8::from(symbol.is_common()));
            write_blob(&mut key, object.sym_name(symbol));
            if object.has_indirect_symbols && symbol.n_type_field() == bald_macho_types::N_INDR {
                write_blob(&mut key, object.indirect_target(symbol));
            }
        }
    }
    write_usize(&mut key, request.roots.len());
    for root in request.roots {
        write_blob(&mut key, root);
    }
    write_usize(&mut key, request.export_patterns.len());
    for pattern in request.export_patterns {
        write_blob(&mut key, pattern.as_bytes());
    }
    let ticket = Ticket::new(request.input_context, &key);
    if let Some(rows) = ticket.as_ref().and_then(|t| t.load(original.len()))
        && intact()
    {
        return Ok(ParsedDylibs {
            dylibs: rows.dylibs,
            implicit_parents: rows.implicit_parents,
            redirected_inputs: rows.redirected_inputs,
            dependency_paths: Vec::new(),
        });
    }
    let stable: Vec<&[u8]> = sources
        .into_iter()
        .map(|s| context.storage().retain(s.into_owned()).as_slice())
        .collect();
    let inputs: Vec<_> = original
        .iter()
        .zip(stable)
        .map(|((p, k, f, _), data)| (p.clone(), *k, *f, data))
        .collect();
    let request = DylibRequest {
        inputs: &inputs,
        ..request
    };
    let closed = AtomicBool::new(true);
    let result = super::parse_uncached(request, &closed)?;
    if closed.load(Ordering::Relaxed)
        && intact()
        && let Some(ticket) = ticket
    {
        let rows = Rows {
            dylibs: result.dylibs,
            implicit_parents: result.implicit_parents,
            redirected_inputs: result.redirected_inputs,
        };
        ticket.store(context, &rows);
        return Ok(ParsedDylibs {
            dylibs: rows.dylibs,
            implicit_parents: rows.implicit_parents,
            redirected_inputs: rows.redirected_inputs,
            dependency_paths: result.dependency_paths,
        });
    }
    Ok(result)
}
