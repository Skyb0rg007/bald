//! Applying a linker script's `SECTIONS` command to the image.
//!
//! Ordinary layout ranks output sections by permission and name, packs them
//! into segments, and hands out addresses. A script replaces the middle of
//! that: it says which output sections exist, in what order, where each one
//! starts, and what symbols the walk defines on the way past. What it does
//! not say — orphan sections it never named — still follows the built-in
//! rules, placed among the script's sections by their ordinary rank.
//!
//! Two passes. The first walks the script with a location counter, giving
//! every allocated section an address; the second turns those addresses into
//! file offsets and LOAD segments, keeping each segment's offset congruent to
//! its address modulo the page size, which is what the loader requires.

use anyhow::{Result, bail};
use rustc_hash::FxHashMap;

use bald_elf::*;
pub use bald_layout_script_order::*;
pub use bald_layout_script_output::*;
pub use bald_layout_script_state::*;
use bald_layout_types::{OutputSection, Placement, ScriptSecPlan, Segment, ehdr_size, phdr_size};
use bald_script::{Command, SecCommand, Sections};

/// Lay the image out under the script. `extras` is the number of program
/// headers that are not LOAD segments; the LOAD count depends on the
/// addresses, which depend on how big the header table is, so the two are
/// settled by iterating — twice is enough for every script that does not
/// derive its addresses from SIZEOF_HEADERS, and three times for one that
/// does.
pub fn assign(
    inputs: ScriptLayoutInputs<'_>,
    outsecs: &mut [OutputSection],
    plans: &[ScriptSecPlan],
    // Per output section, the script command an orphan sits after (see
    // `order_keys`); -1 for "before the script's first section".
    anchors: &[i64],
    placements: &mut [&'static mut [Placement]],
    extras: u64,
    // The output's ELF class decides how big the headers a PHDRS command
    // reserves room for are.
    arch: bald_elf::Arch,
) -> Result<Plan> {
    let ScriptLayoutInputs {
        sections: sc,
        order,
        script_dots,
        object_symbols: objsyms_in,
        provided_symbols: provided,
        base,
        page,
    } = inputs;
    // A name in ADDR()/LOADADDR() has to exist before the walk starts: the
    // walk itself answers a not-yet-placed section from the previous pass,
    // so a misspelling would quietly evaluate to zero forever.
    for name in sc.address_refs() {
        let known = outsecs.iter().any(|o| o.name == name.as_bytes())
            || sc.names().any(|n| n == name.as_bytes());
        if !known {
            bail!("linker script: ADDR({name}): no output section of that name");
        }
    }
    let dots: FxHashMap<u32, u64> = script_dots.iter().map(|&(id, _, rel)| (id, rel)).collect();
    // A script that declares PHDRS decides the count outright, so the header
    // size is known before the first pass instead of converging on it.
    let declared = (!sc.phdrs().is_empty()).then(|| sc.phdrs().len() as u64);
    let mut nseg = order
        .iter()
        .filter(|&&i| outsecs[i as usize].flags & SHF_ALLOC != 0)
        .count()
        .clamp(1, 8) as u64;
    // The walk is iterated rather than solved: the header size depends on how
    // many segments fall out, and an expression may name a section the walk
    // has not placed yet. Each pass sees the last one's answers, and the
    // layout is finished when a pass reproduces its predecessor exactly.
    let mut prev: FxHashMap<Vec<u8>, (u64, u64, u64)> = FxHashMap::default();
    let mut last: Option<LayoutPassState> = None;
    let mut prev_relro_len: Option<u64> = None;
    // A symbol an expression names can itself move between passes — the
    // input section holding it is placed by the same walk — so each pass
    // starts by re-reading where they landed.
    let mut objsyms = objsyms_in.clone();
    for _ in 0..8 {
        refresh_objsyms(&mut objsyms, placements);
        let objsyms = &objsyms;
        let phnum = declared.unwrap_or(nseg + extras);
        let headers_size = ehdr_size(arch) + phnum * phdr_size(arch);
        let (segments, file_off, image_end, symbols, relro, replayed, regions, failed) = one_pass(
            outsecs,
            placements,
            &PassInputs {
                layout: ScriptLayoutInputs {
                    sections: sc,
                    order,
                    script_dots,
                    object_symbols: objsyms,
                    provided_symbols: provided,
                    base,
                    page,
                },
                plans,
                anchors,
                dots: &dots,
                previous_sections: &prev,
                previous_relro_len: prev_relro_len,
                headers_size,
                assign_addresses: true,
            },
        )?;
        let shape: Vec<(u64, u64)> = outsecs.iter().map(|o| (o.addr, o.lma)).collect();
        let settled = last.as_ref() == Some(&(segments.len(), shape.clone(), symbols.clone()))
            && (declared.is_some() || segments.len() as u64 == nseg);
        if settled {
            // The addresses are final, so an ASSERT that is false now is
            // false about the image — on an earlier pass it was only false
            // about a guess.
            if let Some(msg) = failed.first() {
                bail!("linker script assertion failed: {msg}");
            }
            // A script that packs sections of different permissions into one
            // page leaves one LOAD segment carrying both — GNU ld warns
            // rather than spreading the sections out, and so does this
            // (the alternative is moving addresses the script chose). The
            // warning itself is the general RWX-segment one, raised where
            // every path's segments are final.
            let phdrs = match declared {
                Some(_) => Some(declared_phdrs(&DeclaredPhdrInputs {
                    sections: sc,
                    output_sections: outsecs,
                    order,
                    symbols: &symbols,
                    object_symbols: objsyms,
                    headers_size,
                    page_size: page,
                    arch,
                })?),
                None => None,
            };
            // A region with no contents is no region: nothing to protect,
            // and ld emits no PT_GNU_RELRO for it either.
            let relro = relro
                .filter(|&(start, raw, _)| raw > start)
                .map(|(start, _, end)| (start, end - start));
            return Ok(Plan {
                segments,
                phnum,
                headers_size,
                file_off,
                image_end,
                symbols,
                phdrs,
                relro,
                replayed,
                regions,
            });
        }
        nseg = segments.len() as u64;
        // The CONTENT length, not the padded one.
        prev_relro_len = relro.map(|(start, raw, _)| raw - start);
        prev = outsecs
            .iter()
            .map(|o| (o.name.to_vec(), (o.addr, o.lma, o.size)))
            .collect();
        last = Some((segments.len(), shape, symbols));
    }
    bail!(
        "the script's layout does not settle: an expression and the addresses \
         it produces keep changing each other"
    )
}

/// The script's symbols, for an INSERT script whose sections the ordinary
/// layout has already addressed. Same walk as `assign`, reading the
/// addresses instead of handing them out.
pub fn symbols(
    inputs: ScriptLayoutInputs<'_>,
    outsecs: &mut [OutputSection],
    placements: &mut [&'static mut [Placement]],
    headers_size: u64,
) -> Result<FxHashMap<Vec<u8>, u64>> {
    let ScriptLayoutInputs {
        sections: sc,
        order,
        script_dots,
        object_symbols: objsyms,
        provided_symbols: provided,
        base,
        page,
    } = inputs;
    let dots: FxHashMap<u32, u64> = script_dots.iter().map(|&(id, _, rel)| (id, rel)).collect();
    // The walk takes `&mut` for the assigning path; in this mode it reads.
    // Addresses are already final here, so nothing is forward-referenced.
    let placed: FxHashMap<Vec<u8>, (u64, u64, u64)> = outsecs
        .iter()
        .map(|o| (o.name.to_vec(), (o.addr, o.lma, o.size)))
        .collect();
    // An INSERT script's sections keep the offsets binning gave them: the
    // ordinary layout placed them, alignment and all.
    let (_, _, _, syms, _, _, _, failed) = one_pass(
        outsecs,
        placements,
        &PassInputs {
            layout: ScriptLayoutInputs {
                sections: sc,
                order,
                script_dots,
                object_symbols: objsyms,
                provided_symbols: provided,
                base,
                page,
            },
            plans: &[],
            anchors: &[],
            dots: &dots,
            previous_sections: &placed,
            previous_relro_len: None,
            headers_size,
            assign_addresses: false,
        },
    )?;
    if let Some(msg) = failed.first() {
        bail!("linker script assertion failed: {msg}");
    }
    Ok(syms)
}

fn one_pass(
    outsecs: &mut [OutputSection],
    placements: &mut [&'static mut [Placement]],
    inputs: &PassInputs<'_>,
) -> Result<PassResult> {
    let &PassInputs {
        layout,
        plans,
        anchors,
        dots,
        previous_sections: prev,
        previous_relro_len: prev_relro_len,
        headers_size,
        assign_addresses,
    } = inputs;
    let ScriptLayoutInputs {
        sections: sc,
        order,
        script_dots: _,
        object_symbols: objsyms,
        provided_symbols: provided,
        base,
        page,
    } = layout;
    let cmds = &sc.commands;
    let output_cmd = |name: &[u8]| {
        cmds.iter()
            .position(|c| matches!(c, Command::Output(os) if os.name_bytes == name))
    };
    // Interleave the script's commands with the sections actually being
    // placed, so an orphan lands exactly where its rank put it in `order`
    // and every assignment still runs in script order.
    let mut events: Vec<Event> = Vec::new();
    let mut cmd_i = 0usize;
    // Whatever precedes the script's first output section — `. = 0x100000;`
    // above all — runs before anything is placed, including an orphan the
    // ranking put at the very front. Otherwise the image would start below
    // the address the script asked for and the first sections would overlap.
    while cmd_i < cmds.len() && !matches!(cmds[cmd_i], Command::Output(_)) {
        events.push(Event::Command(cmd_i));
        cmd_i += 1;
    }
    for &si in order {
        let si = si as usize;
        if outsecs[si].flags & SHF_ALLOC == 0 {
            continue;
        }
        match output_cmd(outsecs[si].name) {
            Some(p) => {
                while cmd_i < p {
                    events.push(Event::Command(cmd_i));
                    cmd_i += 1;
                }
                events.push(Event::Section(si, p));
                cmd_i = p + 1;
            }
            None => {
                // An orphan sits after the script command its rank anchored
                // it to, so everything up to and including that command —
                // `. = ALIGN(4096);` above all — has to have run.
                let target = anchors.get(si).copied().unwrap_or(-1);
                while (cmd_i as i64) <= target && cmd_i < cmds.len() {
                    events.push(Event::Command(cmd_i));
                    cmd_i += 1;
                }
                events.push(Event::Section(si, usize::MAX));
            }
        }
    }
    while cmd_i < cmds.len() {
        events.push(Event::Command(cmd_i));
        cmd_i += 1;
    }

    let mut syms: FxHashMap<Vec<u8>, u64> = FxHashMap::default();
    let mut replay: Vec<bald_layout_types::ReplayOut> = Vec::new();
    let mut local_dots: FxHashMap<u32, u64> = FxHashMap::default();
    let mut commons_base: Option<(u32, u64)> = None;
    let relro_end: std::cell::Cell<Option<(u64, u64)>> = std::cell::Cell::new(None);
    let dataseg: std::cell::Cell<Option<u64>> = std::cell::Cell::new(None);
    let mut placed = vec![false; outsecs.len()];
    // MEMORY regions. Their bounds are constants — a region cannot depend on
    // a layout it is about to decide — so they are evaluated before the walk
    // and stay fixed through it.
    let mut regions: Vec<Region> = Vec::new();
    {
        let cenv = bald_script::ConstEnv {
            max_page_size: page,
            common_page_size: 0x1000,
        };
        for r in sc.regions() {
            let origin = bald_script::eval(&r.origin, &cenv)
                .map_err(|m| anyhow::anyhow!("memory region `{}`: {m}", r.name))?;
            let length = bald_script::eval(&r.length, &cenv)
                .map_err(|m| anyhow::anyhow!("memory region `{}`: {m}", r.name))?;
            regions.push(Region {
                name: r.name.clone(),
                origin,
                length,
                cursor: origin,
            });
        }
    }
    // A free function, not a closure: the walk mutates the cursors it looks
    // up between the lookup and the write.
    fn region_index(sc: &Sections, regions: &[Region], name: &str) -> Result<usize> {
        let resolved = sc.region_of(name);
        regions
            .iter()
            .position(|r| r.name == resolved)
            .ok_or_else(|| anyhow::anyhow!("linker script: no memory region `{name}`"))
    }
    // The counter starts where ld's does — at the image base, with no room
    // reserved for the headers. A script that wants them inside the first
    // segment says so (`. = SIZEOF_HEADERS` is the idiom, and the vDSO's
    // script reads `.` BEFORE that line: `vvar_start = . - 4 * PAGE_SIZE`
    // has to come out page-aligned). Where a section then leaves no room in
    // front of it, the headers sit outside the first LOAD, as they do in
    // ld's output.
    let mut dot = base;
    // The LMA/VMA difference carries from one output section to the next
    // WITHIN a memory region, so a run of sections copied out of one ROM
    // image stays one segment — and a section in another region starts
    // over, which is what stops `.data`'s flash offset from following the
    // code back into flash.
    let mut lma_delta: u64 = 0;
    let mut lma_delta_region: Option<usize> = None;
    // The region the walk is currently allocating from.
    let mut current_region: Option<usize> = None;
    // The OVERLAY group being placed: every member runs at `overlay_vma`,
    // is stored at `overlay_lma` and after, and the counter leaves the group
    // past the longest of them.
    let mut overlay: Option<u32> = None;
    let mut overlay_vma = 0u64;
    let mut overlay_lma = 0u64;
    let mut overlay_end = 0u64;

    // `. = <expr>` assignments inside section bodies, by their id: the
    // replay reports where one is and this says what it moves the counter
    // to.
    // Every assignment inside a section body, by id: `None` for `. =
    // <expr>` (the replay wants its value), the symbol's name otherwise (the
    // statements after it may read it).
    type BodyAssign<'x> = (Option<Vec<u8>>, &'x bald_script::Expr);
    let body_assigns: rustc_hash::FxHashMap<u32, BodyAssign<'_>> = sc
        .commands
        .iter()
        .filter_map(|c| match c {
            Command::Output(os) => Some(&os.body),
            _ => None,
        })
        .flatten()
        .filter_map(|c| match c {
            SecCommand::Assign(a) => Some((
                a.id,
                ((!a.is_dot()).then(|| a.name.clone().into_bytes()), &a.expr),
            )),
            _ => None,
        })
        .collect();

    // ASSERTs that came out false this pass, expression form included.
    let assert_failures: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());

    // Outside a section body there is nothing in flight to consult.
    let no_body_syms: FxHashMap<Vec<u8>, u64> = FxHashMap::default();

    // Every eval builds its environment on the spot: the walk mutates the
    // sections it has placed, and the borrow may not outlive the call.
    macro_rules! ev {
        ($e:expr, $dot:expr) => {{
            let env = LayoutEnv {
                sc,
                dot: $dot,
                syms: &syms,
                body: &no_body_syms,
                asserts: Some(&assert_failures),
                outsecs: &*outsecs,
                placed: &placed,
                regions: &regions,
                prev,
                objsyms,
                relro_end: &relro_end,
                dataseg: &dataseg,
                prev_relro_len,
                headers_size,
                page,
            };
            bald_script::eval($e, &env).map_err(|m| anyhow::anyhow!("linker script: {m}"))?
        }};
    }

    for ev in &events {
        match *ev {
            Event::Command(i) => match &cmds[i] {
                Command::Assign(a) => {
                    // A PROVIDE that nothing needs is never evaluated — ld
                    // does not either, which is what lets the kernel write
                    // `PROVIDE(__ref_stack_chk_guard = __stack_chk_guard)`
                    // in a configuration where neither symbol exists.
                    if a.provide && !provided.contains(a.name.as_bytes()) {
                        continue;
                    }
                    let v = ev!(&a.expr, dot);
                    if a.is_dot() {
                        dot = v;
                    } else {
                        syms.insert(a.name.clone().into_bytes(), v);
                    }
                }
                Command::Assert(e, msg) => {
                    if ev!(e, dot) == 0 {
                        assert_failures.borrow_mut().push(msg.clone());
                    }
                }
                // An output section that collected nothing occupies no
                // address space, but the symbols in its body still take the
                // value the location counter has here.
                Command::Output(os) => {
                    for c in &os.body {
                        if let SecCommand::Assign(a) = c
                            && !a.is_dot()
                            && !(a.provide && !provided.contains(a.name.as_bytes()))
                        {
                            let v = ev!(&a.expr, dot);
                            syms.insert(a.name.clone().into_bytes(), v);
                        }
                    }
                }
                Command::Discard(_) => {}
            },
            // An INSERT script's sections were placed by the ordinary
            // layout: read the address, do not hand one out.
            Event::Section(si, _) if !assign_addresses => {
                if let Some(Command::Output(os)) = cmds.get(match_cmd(cmds, outsecs[si].name))
                    && (os.has_fixed_addr()
                        || os.region.is_some()
                        || os.lma_region.is_some()
                        || os.at.is_some())
                {
                    bail!(
                        "linker script: {} asks for an address of its own, which an \
                         INSERT script cannot give it — the sections around it are \
                         placed by the ordinary layout",
                        os.name
                    );
                }
                let (sec_addr, sec_size) = (outsecs[si].addr, outsecs[si].size);
                dot = sec_addr;
                placed[si] = true;
                if let Some(Command::Output(os)) = cmds.get(match_cmd(cmds, outsecs[si].name)) {
                    for c in &os.body {
                        if let SecCommand::Assign(a) = c
                            && !a.is_dot()
                        {
                            // Where THIS pass's replay put it: `local_dots`
                            // is the answer with the section's real address,
                            // and `dots` only the provisional one binning
                            // recorded before any address existed. They
                            // differ wherever the body moves `.` to an
                            // address — `. = __start_init_stack + THREAD_SIZE`
                            // in the kernel's `.data`.
                            let rel = local_dots
                                .get(&a.id)
                                .or_else(|| dots.get(&a.id))
                                .copied()
                                .unwrap_or(sec_size);
                            let v = ev!(&a.expr, sec_addr + rel);
                            syms.insert(a.name.clone().into_bytes(), v);
                        }
                    }
                }
                if !(outsecs[si].flags & SHF_TLS != 0 && outsecs[si].sh_type == SHT_NOBITS) {
                    dot = sec_addr + sec_size;
                }
            }
            Event::Section(si, cmd) => {
                let mut align = outsecs[si].align.max(1);
                // What the script asked for by hand, as opposed to what the
                // input sections need: only the former aligns a load
                // address taken from an `AT>` region.
                let mut declared_align = 1u64;
                // `> region`: the address comes from that region's next free
                // byte rather than from `.`.
                let mut vma_region = None;
                if let Some(Command::Output(os)) = cmds.get(cmd) {
                    // An address the script wrote out wins over the region's
                    // cursor, and is evaluated against the counter as it
                    // stands — which is what makes `.name ALIGN(n) : ... >
                    // ram` an error rather than a RAM address, in ld as
                    // here. `: ALIGN(n)` after the colon is the spelling
                    // that aligns within a region.
                    if let Some(a) = &os.addr {
                        dot = ev!(a, dot);
                        if let Some(name) = &os.region {
                            vma_region = Some(region_index(sc, &regions, name)?);
                        }
                    } else if os.overlay.is_some() && overlay == os.overlay {
                        // A later member of the same OVERLAY: it runs where
                        // the first one runs.
                        dot = overlay_vma;
                    } else if let Some(name) = &os.region {
                        let ri = region_index(sc, &regions, name)?;
                        dot = regions[ri].cursor;
                        vma_region = Some(ri);
                    } else {
                        // No region of its own: it continues in whichever
                        // region the section before it was allocated from.
                        vma_region = current_region;
                    }
                    // `: ALIGN(n)` and the `.name ALIGN(n) :` spelling both
                    // raise the section's alignment; neither may lower it
                    // below what its own contents need.
                    for e in os.alignments() {
                        declared_align = declared_align.max(ev!(e, dot).max(1));
                    }
                    align = align.max(declared_align);
                    outsecs[si].align = align;
                } else {
                    // An orphan spends the same region as its neighbours —
                    // otherwise the next `> region` section would be handed
                    // an address the orphan is already sitting on.
                    vma_region = current_region;
                }
                dot = align_up(dot, align);
                outsecs[si].addr = dot;
                placed[si] = true;
                // Now that the section has an address, lay its body out
                // against it: `. = ALIGN(n)` inside a body aligns an
                // address, so the offsets — and the section's size — are
                // only final here.
                if let Some(plan) = plans.iter().find(|p| p.out_sec == si as u32) {
                    let sec_addr = outsecs[si].addr;
                    // `. = <expr>` inside the body: evaluated here, where the
                    // symbols in it have addresses. The environment is built
                    // per call for the same reason `ev!` builds one — the
                    // walk is mutating the sections it has already placed.
                    let mut eval_err: Option<String> = None;
                    // The body is walked in order, so a symbol assigned in
                    // it is available to whatever comes after — including a
                    // `. = <expr>` that reads it.
                    let mut body_syms: FxHashMap<Vec<u8>, u64> = FxHashMap::default();
                    let mut set_dot = |id: u32, dot: u64| -> Option<u64> {
                        let (name, e) = body_assigns.get(&id)?;
                        let env = LayoutEnv {
                            sc,
                            dot,
                            syms: &syms,
                            body: &body_syms,
                            asserts: Some(&assert_failures),
                            outsecs,
                            placed: &placed,
                            regions: &regions,
                            prev,
                            objsyms,
                            relro_end: &relro_end,
                            dataseg: &dataseg,
                            prev_relro_len,
                            headers_size,
                            page,
                        };
                        let v = match bald_script::eval(e, &env) {
                            Ok(v) => v,
                            Err(m) => {
                                eval_err = Some(m);
                                return None;
                            }
                        };
                        match name {
                            // `. = <expr>`: the replay wants the value.
                            None => Some(v),
                            // A symbol: remember it for the statements below
                            // it, and let the replay carry on.
                            Some(n) => {
                                body_syms.insert(n.clone(), v);
                                None
                            }
                        }
                    };
                    let out = bald_layout_bin::replay_script_section(
                        plan,
                        sec_addr,
                        placements,
                        Some(&mut set_dot),
                    );
                    if let Some(m) = eval_err {
                        anyhow::bail!("linker script: {m}");
                    }
                    if let Some((_, from, to)) = out.moved_back {
                        anyhow::bail!(
                            "linker script: {}: `.` moved backwards, from {from:#x} to {to:#x}",
                            String::from_utf8_lossy(outsecs[si].name)
                        );
                    }
                    outsecs[si].size = out.size;
                    for &(id, _, rel) in &out.dots {
                        local_dots.insert(id, rel);
                    }
                    if let Some(b) = out.commons_base {
                        commons_base = Some((si as u32, b));
                    }
                    replay.push(out);
                }
                // A TLS NOBITS section (.tbss) has addresses only so that
                // TP-relative offsets inside the template image work out;
                // it occupies no runtime address space, so the counter does
                // not move past it.
                let advances =
                    !(outsecs[si].flags & SHF_TLS != 0 && outsecs[si].sh_type == SHT_NOBITS);
                let sec_addr = outsecs[si].addr;
                let sec_size = outsecs[si].size;
                if let Some(Command::Output(os)) = cmds.get(cmd) {
                    for c in &os.body {
                        if let SecCommand::Assign(a) = c
                            && !a.is_dot()
                        {
                            // Where THIS pass's replay put it: `local_dots`
                            // is the answer with the section's real address,
                            // and `dots` only the provisional one binning
                            // recorded before any address existed. They
                            // differ wherever the body moves `.` to an
                            // address — `. = __start_init_stack + THREAD_SIZE`
                            // in the kernel's `.data`.
                            let rel = local_dots
                                .get(&a.id)
                                .or_else(|| dots.get(&a.id))
                                .copied()
                                .unwrap_or(sec_size);
                            let v = ev!(&a.expr, sec_addr + rel);
                            syms.insert(a.name.clone().into_bytes(), v);
                        }
                    }
                }
                // The load address: an explicit `AT(expr)`, the next free
                // byte of an `AT>region`, or the running VMA-to-LMA
                // difference — which is how the section after an `AT` one
                // stays in the same ROM image without repeating itself.
                let nobits = outsecs[si].sh_type == SHT_NOBITS;
                let this_overlay = cmds.get(cmd).and_then(|c| match c {
                    Command::Output(os) => os.overlay,
                    _ => None,
                });
                if vma_region != lma_delta_region {
                    lma_delta = 0;
                    lma_delta_region = vma_region;
                }
                let mut lma_region = None;
                let lma = match cmds.get(cmd) {
                    // A later member of an OVERLAY is stored after the one
                    // before it, though it runs at the same address.
                    _ if this_overlay.is_some() && this_overlay == overlay => overlay_lma,
                    Some(Command::Output(os)) if os.at.is_some() => {
                        ev!(os.at.as_ref().unwrap(), sec_addr)
                    }
                    Some(Command::Output(os)) if os.lma_region.is_some() => {
                        // The load region is spent by size, aligned only to
                        // what the script asked for by hand: ld packs the
                        // stored copy tight, whatever alignment the input
                        // sections need where the section RUNS.
                        let ri = region_index(sc, &regions, os.lma_region.as_ref().unwrap())?;
                        lma_region = Some(ri);
                        align_up(regions[ri].cursor, declared_align)
                    }
                    _ => sec_addr.wrapping_add(lma_delta),
                };
                outsecs[si].lma = lma;
                lma_delta = lma.wrapping_sub(sec_addr);
                if let Some(ri) = lma_region
                    && !nobits
                {
                    regions[ri].cursor = lma + sec_size;
                    region_fits(&regions[ri], outsecs[si].name)?;
                }
                current_region = vma_region;
                if let Some(ri) = vma_region {
                    let r = &regions[ri];
                    if sec_addr < r.origin || sec_addr > r.origin + r.length {
                        bail!(
                            "linker script: address {sec_addr:#x} of section `{}' is not \
                             within region `{}'",
                            String::from_utf8_lossy(outsecs[si].name),
                            r.name
                        );
                    }
                    regions[ri].cursor = regions[ri].cursor.max(sec_addr + sec_size);
                    region_fits(&regions[ri], outsecs[si].name)?;
                }
                // An OVERLAY leaves the counter past its LONGEST member,
                // and the store cursor past its last.
                match this_overlay {
                    Some(g) => {
                        if overlay != Some(g) {
                            overlay = Some(g);
                            overlay_vma = sec_addr;
                            overlay_end = sec_addr;
                        }
                        overlay_lma = lma + sec_size;
                        overlay_end = overlay_end.max(sec_addr + sec_size);
                        if advances {
                            dot = overlay_end;
                        }
                    }
                    None => {
                        overlay = None;
                        if advances {
                            dot = sec_addr + sec_size;
                        }
                    }
                }
            }
        }
    }

    let replayed = collect_replay(replay, outsecs, commons_base);
    let spent: Vec<(String, u64, u64, u64)> = regions
        .iter()
        .map(|r| (r.name.clone(), r.origin, r.length, r.cursor - r.origin))
        .collect();
    if !assign_addresses {
        return Ok((
            Vec::new(),
            0,
            0,
            syms,
            None,
            replayed,
            spent,
            assert_failures.into_inner(),
        ));
    }

    // --- File offsets and LOAD segments.
    let mut segments: Vec<Segment> = Vec::new();
    let mut off = headers_size;
    let mut prev_end = 0u64;
    let mut prev_delta = 0u64;
    let mut image_end = base;
    for (pos, &i) in order.iter().enumerate() {
        let si = i as usize;
        if outsecs[si].flags & SHF_ALLOC == 0 {
            continue;
        }
        let (addr, size, perm) = (outsecs[si].addr, outsecs[si].size, outsecs[si].perm());
        // Nothing to map: an empty section neither starts a segment nor
        // stretches one, and ld emits no LOAD for it either.
        if size == 0 {
            outsecs[si].offset = segments
                .last()
                .filter(|seg| addr >= seg.vaddr)
                .map(|seg| seg.offset + (addr - seg.vaddr))
                .unwrap_or(off);
            continue;
        }
        let nobits = outsecs[si].is_nobits();
        let tls_nobits = outsecs[si].flags & SHF_TLS != 0 && nobits;
        if tls_nobits && let Some(seg) = segments.last_mut() {
            // Inside the template image, not the address space: it takes the
            // offset it would have had and nothing else.
            seg.last = pos;
            outsecs[si].offset = seg.offset + (addr - seg.vaddr);
            continue;
        }
        // A new LOAD starts where the permissions change — but only if this
        // section begins on a page the previous segment does not already
        // hold. Two mappings of one page contradict each other: the loader
        // applies the second, and a read-only orphan sharing .text's last
        // page would take the execute bit away from the code. Sections the
        // script packed into one page therefore share one segment carrying
        // the union of their permissions, which is what GNU ld does with the
        // same script. Same-permission sections split only where the script
        // left a page or more of empty address space — padding the file
        // across a gap that big is what makes `. = 0x800000;` cost a
        // megabyte.
        // A segment carries ONE p_paddr, so a section whose load address
        // sits at a different distance from its run address starts a new one
        // — that is what makes `.data ... AT> flash` its own LOAD, copied
        // out of ROM by the startup code.
        let delta = outsecs[si].lma.wrapping_sub(addr);
        let new_seg = match segments.last() {
            None => true,
            Some(seg) => {
                let fresh_page = addr & !(page - 1) > prev_end.saturating_sub(1) & !(page - 1);
                // A section BELOW the segment it would join cannot share it:
                // a segment maps one ascending range, and a script that
                // alternates between two memory regions produces exactly
                // this — .data in RAM, then more code back in flash.
                if addr < seg.vaddr || delta != prev_delta {
                    true
                } else if perm != seg.flags {
                    fresh_page
                } else {
                    addr.saturating_sub(prev_end) >= page
                }
            }
        };
        if new_seg {
            let (vaddr, offset) = if segments.is_empty() {
                let page_off = addr & (page - 1);
                if page_off >= headers_size {
                    // The headers fit in front of it in the same page, so the
                    // first LOAD covers them, as in an ordinary link.
                    (addr - page_off, 0)
                } else {
                    // No room in front of it: the headers stay at the start
                    // of the FILE and no segment covers them, which is what
                    // ld does for a script that starts its first section at
                    // 0 — the kernel's boot decompressor. The section's file
                    // offset is the first page boundary past them, plus its
                    // own page offset, so the mapping stays congruent.
                    let off = off.max(headers_size);
                    (addr, congruent(off, addr, page))
                }
            } else {
                (addr, congruent(off, addr, page))
            };
            segments.push(Segment {
                flags: perm,
                first: pos,
                last: pos,
                vaddr,
                paddr: outsecs[si].lma - (addr - vaddr),
                offset,
                filesz: 0,
                memsz: 0,
            });
        }
        let seg = segments.last_mut().expect("just pushed");
        seg.last = pos;
        seg.flags |= perm;
        // Inside a segment the file offset tracks the address exactly, which
        // is what keeps every section's mapping congruent. A NOBITS section
        // has no file content: it takes the offset the data ends at, as the
        // ordinary path and GNU ld both do, rather than a hole's worth of
        // address arithmetic.
        let sec_off = seg.offset + (addr - seg.vaddr);
        outsecs[si].offset = if nobits { off } else { sec_off };
        if !nobits {
            seg.filesz = sec_off + size - seg.offset;
            off = off.max(sec_off + size);
        }
        seg.memsz = addr + size - seg.vaddr;
        prev_end = addr + size;
        prev_delta = delta;
        image_end = image_end.max(prev_end);
    }
    // The region runs from where DATA_SEGMENT_ALIGN opened the data segment
    // to the mark DATA_SEGMENT_RELRO_END set.
    // Both marks, even when they coincide: an empty RELRO region still has
    // a LENGTH, and it is zero. Reporting "no region" for it instead would
    // feed nothing back into DATA_SEGMENT_ALIGN, which would then pick a
    // different base, which would make the region non-empty again — the
    // layout would alternate between the two forever.
    let relro = match (dataseg.get(), relro_end.get()) {
        (Some(start), Some((raw, end))) => Some((start, raw, end)),
        _ => None,
    };
    Ok((
        segments,
        off,
        image_end,
        syms,
        relro,
        replayed,
        spent,
        assert_failures.into_inner(),
    ))
}

/// Fold a pass's per-section replays into one set of marks, dropping the
/// fills of sections that have no file bytes to fill.
fn collect_replay(
    replay: Vec<bald_layout_types::ReplayOut>,
    outsecs: &[OutputSection],
    commons_base: Option<(u32, u64)>,
) -> Replayed {
    let mut out = Replayed {
        commons_base,
        ..Default::default()
    };
    for mut r in replay {
        out.dots.append(&mut r.dots);
        out.data.append(&mut r.data);
        for f in r.fills {
            if !outsecs[f.out_sec as usize].is_nobits() {
                out.fills.push(f);
            }
        }
    }
    out
}
