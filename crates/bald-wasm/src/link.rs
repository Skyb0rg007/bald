use crate::{Options, binary::*, object::*};
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

type Ref = (usize, usize);

fn archive(path: &std::path::Path, bytes: &[u8]) -> Result<Vec<Object>> {
    let mut objects = Vec::new();
    let mut offset = 8;
    let mut names = &[][..];
    while offset < bytes.len() {
        let h = bald_ar::Header::at(bytes, offset)
            .map_err(|e| anyhow::anyhow!("invalid archive header: {e:?}"))?;
        let size = bald_ar::decimal_field(h.size_field()).context("invalid archive member size")?;
        let body = bald_ar::member_body(bytes, h.body_start(), size)
            .context("truncated archive member")?;
        let raw = std::str::from_utf8(h.name_field())?.trim_end();
        if raw == "//" {
            names = body;
        } else if !matches!(raw, "/" | "/SYM64/") {
            let (name, body) = if let Some(n) = raw.strip_prefix("#1/") {
                let n: usize = n.parse()?;
                let name =
                    std::str::from_utf8(body.get(..n).context("truncated BSD archive name")?)?
                        .trim_end_matches('\0')
                        .to_owned();
                (name, &body[n..])
            } else if let Some(n) = raw.strip_prefix('/') {
                let n: usize = n.parse()?;
                let entry = names.get(n..).context("invalid archive long name")?;
                let end = bald_ar::long_name_end(entry, b'\n')
                    .context("unterminated archive long name")?;
                (std::str::from_utf8(&entry[..end])?.to_owned(), body)
            } else {
                (raw.trim_end_matches('/').to_owned(), body)
            };
            if !name.starts_with("__.SYMDEF") {
                objects.push(Object::parse(format!("{}({name})", path.display()), body)?);
            }
        }
        offset = bald_ar::next_member(h.body_start(), size).context("archive offset overflow")?;
    }
    Ok(objects)
}

fn definitions(objects: &[Object], active: &[bool]) -> Result<HashMap<String, Ref>> {
    let mut defs: HashMap<String, Ref> = HashMap::new();
    for (oi, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for (si, s) in o
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.undefined() && !s.local() && s.kind != 3)
        {
            if let Some(&(pi, ps)) = defs.get(&s.name) {
                let prev = &objects[pi].symbols[ps];
                ensure!(prev.kind == s.kind, "symbol kind mismatch for {}", s.name);
                ensure!(
                    prev.weak() || s.weak(),
                    "duplicate symbol {} in {} and {}",
                    s.name,
                    objects[pi].name,
                    o.name
                );
                if prev.weak() && !s.weak() {
                    defs.insert(s.name.clone(), (oi, si));
                }
            } else {
                defs.insert(s.name.clone(), (oi, si));
            }
        }
    }
    Ok(defs)
}

fn resolve(objects: &[Object], defs: &HashMap<String, Ref>, r: Ref) -> Ref {
    let s = &objects[r.0].symbols[r.1];
    if s.local() {
        r
    } else {
        defs.get(&s.name).copied().unwrap_or(r)
    }
}
fn add_export(exports: &mut BTreeMap<String, Ref>, name: String, target: Ref) -> Result<()> {
    if let Some(previous) = exports.insert(name.clone(), target) {
        ensure!(previous == target, "conflicting export name: {name}");
    }
    Ok(())
}

fn function_type(objects: &[Object], r: Ref) -> Result<&[u8]> {
    let o = &objects[r.0];
    let s = &o.symbols[r.1];
    ensure!(s.kind == 0, "{} is not a function", s.name);
    let index = s.index as usize;
    let ty = if index < o.imports.len() {
        o.imports[index].ty
    } else {
        *o.functions
            .get(index - o.imports.len())
            .context("invalid function index")?
    };
    Ok(&o.types[ty as usize])
}
fn align(n: u32, power: u32) -> Result<u32> {
    let mask = (1u32.checked_shl(power).context("alignment overflow")?) - 1;
    Ok(n.checked_add(mask).context("linear memory overflow")? & !mask)
}

pub fn link(opts: &Options) -> Result<Vec<u8>> {
    let mut objects = Vec::new();
    let mut active = Vec::new();
    for (path, whole) in &opts.inputs {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        if bytes.starts_with(bald_ar::ARCHIVE_MAGIC) {
            let members = archive(path, &bytes)?;
            active.extend(std::iter::repeat_n(*whole, members.len()));
            objects.extend(members);
        } else {
            objects.push(Object::parse(path.display().to_string(), &bytes)?);
            active.push(true);
        }
    }
    let mut roots = opts.exports.clone();
    if let Some(entry) = &opts.entry {
        roots.push(entry.clone());
    }
    let defs = loop {
        let defs = definitions(&objects, &active)?;
        let mut needed: HashSet<&str> = roots.iter().map(String::as_str).collect();
        for (_, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
            needed.extend(
                o.symbols
                    .iter()
                    .filter(|s| s.undefined() && !s.weak())
                    .map(|s| s.name.as_str()),
            );
        }
        needed.retain(|n| !defs.contains_key(*n));
        let mut changed = false;
        for (i, o) in objects.iter().enumerate().filter(|(i, _)| !active[*i]) {
            if o.symbols
                .iter()
                .any(|s| !s.undefined() && !s.local() && needed.contains(s.name.as_str()))
            {
                // Extract one member then recompute definitions, avoiding pulling
                // multiple archive definitions for the same newly satisfied name.
                active[i] = true;
                changed = true;
                break;
            }
        }
        if !changed {
            break defs;
        }
    };
    let mut features = BTreeMap::new();
    for (i, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for (prefix, name) in &o.features {
            if let Some(prev) = features.insert(name.clone(), *prefix) {
                ensure!(prev == *prefix, "incompatible target feature {name}");
            }
        }
        for (si, s) in o.symbols.iter().enumerate().filter(|(_, s)| !s.local()) {
            let target = resolve(&objects, &defs, (i, si));
            let other = &objects[target.0].symbols[target.1];
            ensure!(s.kind == other.kind, "symbol kind mismatch for {}", s.name);
            if s.kind == 0 {
                ensure!(
                    function_type(&objects, (i, si))? == function_type(&objects, target)?,
                    "function signature mismatch for {}",
                    s.name
                );
            }
        }
    }
    let mut exports: BTreeMap<String, Ref> = BTreeMap::new();
    let mut want_ctors = false;
    for name in roots {
        if name == "__wasm_call_ctors" && !defs.contains_key(&name) {
            want_ctors = true;
            continue;
        }
        exports.insert(
            name.clone(),
            *defs
                .get(&name)
                .with_context(|| format!("exported symbol not defined: {name}"))?,
        );
    }
    let mut queue: Vec<Ref> = exports.values().copied().collect();
    let mut live_code = HashSet::new();
    let mut live_data = HashSet::new();
    let mut constructors = Vec::new();
    for (i, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for (si, s) in o.symbols.iter().enumerate() {
            if s.kind == 3 {
                continue;
            }
            let r = resolve(&objects, &defs, (i, si));
            if !s.undefined() && !s.local() && (s.flags & 0x20 != 0 || opts.export_all) {
                add_export(&mut exports, s.name.clone(), r)?;
                queue.push(r);
            }
            if s.flags & 0x80 != 0 {
                queue.push(r);
            }
        }
        for (name, index) in &o.exports {
            let si = o
                .symbols
                .iter()
                .position(|s| s.kind == 0 && s.index == *index)
                .context("export has no function symbol")?;
            let r = resolve(&objects, &defs, (i, si));
            add_export(&mut exports, name.clone(), r)?;
            queue.push(r);
        }
        for &(priority, si) in &o.constructors {
            let r = resolve(&objects, &defs, (i, si));
            ensure!(
                function_type(&objects, r)? == [0x60, 0, 0],
                "constructor must have type () -> ()"
            );
            constructors.push((priority, r));
            queue.push(r);
        }
        for (ci, c) in o.code.iter().enumerate() {
            if !opts.gc {
                live_code.insert((i, ci));
                queue.extend(
                    c.relocs
                        .iter()
                        .filter(|r| r.kind != 6)
                        .map(|r| (i, r.index)),
                );
            }
        }
        for (di, d) in o.data.iter().enumerate() {
            if !opts.gc || d.retain {
                live_data.insert((i, di));
                queue.extend(
                    d.relocs
                        .iter()
                        .filter(|r| r.kind != 6)
                        .map(|r| (i, r.index)),
                );
            }
        }
    }
    let mut live_symbols = HashSet::new();
    while let Some(r) = queue.pop() {
        let r = resolve(&objects, &defs, r);
        if !live_symbols.insert(r) {
            continue;
        }
        let o = &objects[r.0];
        let s = &o.symbols[r.1];
        if s.undefined() {
            continue;
        }
        let chunk = match s.kind {
            0 => {
                let ci = s.index as usize - o.imports.len();
                if !live_code.insert((r.0, ci)) {
                    continue;
                }
                &o.code[ci]
            }
            1 => {
                let di = s.index as usize;
                if !live_data.insert((r.0, di)) {
                    continue;
                }
                &o.data[di]
            }
            _ => bail!("unsupported live symbol {}", s.name),
        };
        queue.extend(
            chunk
                .relocs
                .iter()
                .filter(|r| r.kind != 6)
                .map(|rel| (r.0, rel.index)),
        );
    }
    let mut type_ids = HashMap::<Vec<u8>, u32>::new();
    let mut types = Vec::new();
    let mut type_maps = vec![Vec::new(); objects.len()];
    for (i, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for ty in &o.types {
            let index = *type_ids.entry(ty.clone()).or_insert_with(|| {
                let n = types.len() as u32;
                types.push(ty.clone());
                n
            });
            type_maps[i].push(index);
        }
    }
    let void_type = *type_ids.entry(vec![0x60, 0, 0]).or_insert_with(|| {
        let n = types.len() as u32;
        types.push(vec![0x60, 0, 0]);
        n
    });
    let mut imports = Vec::<(Import, u32)>::new();
    let mut import_ids = HashMap::new();
    let mut values = HashMap::<Ref, u32>::new();
    let mut symbols: Vec<_> = live_symbols.iter().copied().collect();
    symbols.sort_unstable();
    let mut need_stack = false;
    for r in &symbols {
        let o = &objects[r.0];
        let s = &o.symbols[r.1];
        if !s.undefined() {
            continue;
        }
        match (s.kind, s.name.as_str()) {
            (0, "__wasm_call_ctors") => want_ctors = true,
            (2, "__stack_pointer") => {
                ensure!(
                    o.globals[s.index as usize].ty == 0x17f,
                    "invalid __stack_pointer type"
                );
                need_stack = true;
                values.insert(*r, 0);
            }
            (5, "__indirect_function_table") => {
                values.insert(*r, 0);
            }
            (1, "__heap_base" | "__data_end") => {}
            (0, _) if opts.allow_undefined || o.imports[s.index as usize].module != "env" => {
                ensure!(
                    !s.weak(),
                    "undefined weak function {} is unsupported",
                    s.name
                );
                let import = o.imports[s.index as usize].clone();
                let ty = type_maps[r.0][import.ty as usize];
                let key = (import.module.clone(), import.name.clone());
                let index = if let Some(&(index, old_ty)) = import_ids.get(&key) {
                    ensure!(old_ty == ty, "import signature mismatch for {}", s.name);
                    index
                } else {
                    let index = imports.len() as u32;
                    import_ids.insert(key, (index, ty));
                    imports.push((import, ty));
                    index
                };
                values.insert(*r, index);
            }
            _ => bail!("undefined symbol: {} (in {})", s.name, o.name),
        }
    }
    ensure!(
        constructors.is_empty() || want_ctors,
        "constructors require an explicit __wasm_call_ctors call or --export=__wasm_call_ctors; automatic export wrappers are not yet supported"
    );
    let mut functions: Vec<_> = live_code.into_iter().collect();
    functions.sort_unstable();
    let function_ids: HashMap<_, _> = functions
        .iter()
        .enumerate()
        .map(|(i, r)| (*r, imports.len() as u32 + i as u32))
        .collect();
    let mut data: Vec<_> = live_data.into_iter().collect();
    data.sort_unstable();
    let mut data_addrs = HashMap::new();
    let mut memory_end = 1024u32;
    for &(i, di) in &data {
        let d = &objects[i].data[di];
        memory_end = align(memory_end, d.align)?;
        data_addrs.insert((i, di), memory_end);
        memory_end = memory_end
            .checked_add(d.bytes.len().try_into()?)
            .context("linear memory overflow")?;
    }
    let data_end = memory_end;
    let stack_bottom = align(memory_end, 4)?;
    ensure!(
        opts.stack_size.is_multiple_of(16),
        "stack size must be a multiple of 16"
    );
    let heap_base = stack_bottom
        .checked_add(opts.stack_size)
        .context("stack size overflow")?;
    let ctors_id = imports.len() as u32 + functions.len() as u32;
    for r in &symbols {
        let o = &objects[r.0];
        let s = &o.symbols[r.1];
        let value = if s.undefined() {
            match (s.kind, s.name.as_str()) {
                (0, "__wasm_call_ctors") => Some(ctors_id),
                (1, "__heap_base") => Some(heap_base),
                (1, "__data_end") => Some(data_end),
                _ => None,
            }
        } else {
            match s.kind {
                0 => Some(function_ids[&(r.0, s.index as usize - o.imports.len())]),
                1 => Some(
                    data_addrs[&(r.0, s.index as usize)]
                        .checked_add(s.offset)
                        .context("symbol address overflow")?,
                ),
                _ => None,
            }
        };
        if let Some(v) = value {
            values.insert(*r, v);
        }
    }
    let mut table_functions = BTreeSet::new();
    for &(i, ci) in &functions {
        for r in &objects[i].code[ci].relocs {
            if matches!(r.kind, 1 | 2) {
                table_functions.insert(values[&resolve(&objects, &defs, (i, r.index))]);
            }
        }
    }
    for &(i, di) in &data {
        for r in &objects[i].data[di].relocs {
            if matches!(r.kind, 1 | 2) {
                table_functions.insert(values[&resolve(&objects, &defs, (i, r.index))]);
            }
        }
    }
    let table_ids: HashMap<_, _> = table_functions
        .iter()
        .enumerate()
        .map(|(i, f)| (*f, i as u32 + 1))
        .collect();
    let patch = |oi: usize, c: &Chunk| -> Result<Vec<u8>> {
        let mut bytes = c.bytes.clone();
        for r in &c.relocs {
            let mut value = if r.kind == 6 {
                type_maps[oi][r.index]
            } else {
                *values
                    .get(&resolve(&objects, &defs, (oi, r.index)))
                    .context("missing relocation value")?
            };
            if matches!(r.kind, 1 | 2) {
                value = table_ids[&value];
            }
            if matches!(r.kind, 3..=5) {
                let n = i64::from(value) + i64::from(r.addend);
                ensure!(
                    (0..=i64::from(u32::MAX)).contains(&n),
                    "memory relocation overflow"
                );
                value = n as u32;
            }
            if matches!(r.kind, 2 | 5) {
                bytes[r.offset..r.offset + 4].copy_from_slice(&value.to_le_bytes());
            } else {
                for j in 0..5 {
                    bytes[r.offset + j] =
                        ((value >> (j * 7)) & 127) as u8 | if j < 4 { 128 } else { 0 };
                }
                if matches!(r.kind, 1 | 4) && value & 0x80000000 != 0 {
                    bytes[r.offset + 4] |= 0x70;
                }
            }
        }
        Ok(bytes)
    };
    let mut output = b"\0asm\x01\0\0\0".to_vec();
    let mut p = vec![];
    uint(&mut p, types.len() as u32);
    for ty in types {
        p.extend(ty);
    }
    section(&mut output, 1, &p);
    if !imports.is_empty() {
        p.clear();
        uint(&mut p, imports.len() as u32);
        for (i, ty) in &imports {
            name(&mut p, &i.module);
            name(&mut p, &i.name);
            p.push(0);
            uint(&mut p, *ty);
        }
        section(&mut output, 2, &p);
    }
    // Always offer the constructor dispatcher. Like wasm-ld it is called by
    // startup code, not installed as a start section that could run it twice.
    let emit_ctors = want_ctors || !constructors.is_empty();
    p.clear();
    uint(&mut p, functions.len() as u32 + u32::from(emit_ctors));
    for &(i, ci) in &functions {
        uint(&mut p, type_maps[i][objects[i].functions[ci] as usize]);
    }
    if emit_ctors {
        uint(&mut p, void_type);
    }
    section(&mut output, 3, &p);
    let need_table =
        !table_functions.is_empty() || symbols.iter().any(|r| objects[r.0].symbols[r.1].kind == 5);
    if need_table {
        p.clear();
        uint(&mut p, 1);
        p.push(0x70);
        p.push(1);
        uint(&mut p, table_functions.len() as u32 + 1);
        uint(&mut p, table_functions.len() as u32 + 1);
        section(&mut output, 4, &p);
    }
    let pages = u64::from(heap_base).div_ceil(65536) as u32;
    let initial = opts.initial_memory.map(|n| n / 65536).unwrap_or(pages);
    ensure!(
        opts.initial_memory.is_none_or(|n| n.is_multiple_of(65536)) && initial >= pages,
        "initial memory must be page-aligned and cover data and stack"
    );
    ensure!(
        opts.max_memory
            .is_none_or(|n| n.is_multiple_of(65536) && n / 65536 >= initial),
        "maximum memory must be page-aligned and at least initial memory"
    );
    p.clear();
    uint(&mut p, 1);
    uint(&mut p, u32::from(opts.max_memory.is_some()));
    uint(&mut p, initial);
    if let Some(max) = opts.max_memory {
        uint(&mut p, max / 65536);
    }
    section(&mut output, 5, &p);
    let mut export_rows = Vec::new();
    export_rows.push(("memory".to_owned(), 2, 0));
    let mut globals = Vec::new();
    if need_stack {
        globals.push((true, heap_base));
    }
    for (name, r) in exports {
        let s = &objects[r.0].symbols[r.1];
        let value = *values.get(&r).context("missing export value")?;
        match s.kind {
            0 => export_rows.push((name, 0, value)),
            1 => {
                let id = globals.len() as u32;
                globals.push((false, value));
                export_rows.push((name, 3, id));
            }
            _ => bail!("unsupported export {name}"),
        }
    }
    if want_ctors && !export_rows.iter().any(|(n, _, _)| n == "__wasm_call_ctors") {
        export_rows.push(("__wasm_call_ctors".into(), 0, ctors_id));
    }
    if !globals.is_empty() {
        p.clear();
        uint(&mut p, globals.len() as u32);
        for (mutable, value) in globals {
            p.push(0x7f);
            p.push(u8::from(mutable));
            constant(&mut p, value);
        }
        section(&mut output, 6, &p);
    }
    p.clear();
    uint(&mut p, export_rows.len() as u32);
    for (n, k, i) in export_rows {
        name(&mut p, &n);
        p.push(k);
        uint(&mut p, i);
    }
    section(&mut output, 7, &p);
    if !table_functions.is_empty() {
        p.clear();
        uint(&mut p, 1);
        uint(&mut p, 0);
        constant(&mut p, 1);
        uint(&mut p, table_functions.len() as u32);
        for f in table_functions {
            uint(&mut p, f);
        }
        section(&mut output, 9, &p);
    }
    p.clear();
    uint(&mut p, functions.len() as u32 + u32::from(emit_ctors));
    for &(i, ci) in &functions {
        blob(&mut p, &patch(i, &objects[i].code[ci])?);
    }
    if emit_ctors {
        let mut body = vec![0];
        constructors.sort_by_key(|(priority, _)| *priority);
        for (_, r) in constructors {
            body.push(0x10);
            uint(&mut body, values[&r]);
        }
        body.push(0x0b);
        blob(&mut p, &body);
    }
    section(&mut output, 10, &p);
    if !data.is_empty() {
        p.clear();
        uint(&mut p, data.len() as u32);
        for &(i, di) in &data {
            uint(&mut p, 0);
            constant(&mut p, data_addrs[&(i, di)]);
            blob(&mut p, &patch(i, &objects[i].data[di])?);
        }
        section(&mut output, 11, &p);
    }
    if !features.is_empty() {
        p.clear();
        name(&mut p, "target_features");
        uint(&mut p, features.len() as u32);
        for (feature, prefix) in features {
            p.push(prefix);
            name(&mut p, &feature);
        }
        section(&mut output, 0, &p);
    }
    Ok(output)
}
