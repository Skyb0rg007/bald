use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_name::Name;
use bald_script_operators::BinOp;
use bald_script_parse_expr::ExprParser;
use bald_script_parse_state::{Parser, Result};
use bald_script_sections::{Command, OutputSection};
use bald_script_types::NoCrossRefs;

pub fn parse<'a>(
    parser: &mut Parser<'a>,
    out: &mut Vec<Command>,
    mut read_member: impl FnMut(&mut Parser<'a>, Name) -> Result<OutputSection>,
    mut read_trailer: impl FnMut(&mut Parser<'a>, &mut OutputSection) -> Result<()>,
) -> Result<()> {
    let group = parser.st.next_overlay_id;
    parser.st.next_overlay_id += 1;
    parser.skip_ws();
    let addr = if parser.peek() == Some(b':') {
        None
    } else {
        Some(parser.expr()?)
    };
    parser.expect(":")?;
    let (mut at, mut subalign) = (None, None);
    let mut nocrossrefs = false;
    // [NOCROSSREFS] [AT(lma)] [SUBALIGN(n), GNU only], each at most once.
    let mut header = bald_script_clause_policy::Sequence::default();
    loop {
        parser.skip_ws();
        if parser.eat("{") {
            break;
        }
        let w = parser.ident()?;
        let next = match (w.as_str(), parser.st.lld) {
            ("NOCROSSREFS", _) => 1,
            ("AT", _) => 2,
            ("SUBALIGN", false) => 3,
            _ => return Err(format!("OVERLAY: unexpected `{w}`").into()),
        };
        if !header.advance(next, false) {
            return Err(format!("OVERLAY: repeated or misordered `{w}`").into());
        }
        match w.as_str() {
            "AT" => at = Some(parser.paren_expr()?),
            "SUBALIGN" => subalign = Some(parser.paren_expr()?),
            "NOCROSSREFS" => nocrossrefs = true,
            other => return Err(format!("OVERLAY: unexpected `{other}`").into()),
        }
    }
    let mut members: Vec<OutputSection> = Vec::new();
    loop {
        // A skipped GNU NAME prefix can precede the closing group token.
        parser.script_name_is_quoted();
        if parser.eat("}") {
            break;
        }
        if parser.pos >= parser.src.len() {
            return Err("unterminated OVERLAY".into());
        }
        let name = parser.overlay_member_name()?;
        let mut sec = read_member(parser, name)?;
        sec.overlay = Some(group);
        // lang_enter_overlay: SUBALIGN applies to every member.
        sec.subalign.clone_from(&subalign);
        members.push(sec);
    }
    // The trailer, `>region AT>region :phdr... =fill`, applies to every
    // member, as ld's lang_leave_overlay does: the regions to all, the
    // segments and fill to those that name none of their own.
    let mut trailer = OutputSection::default();
    if parser.st.lld {
        // LLD's OVERLAY accepts only one optional run-region trailer.
        if parser.eat(">") {
            trailer.region = Some(parser.script_name_bytes()?);
        }
    } else {
        read_trailer(parser, &mut trailer)?;
    }
    if parser.peek() == Some(b';') {
        return Err("unexpected semicolon after OVERLAY".into());
    }
    if at.is_some() && trailer.lma_region.is_some() {
        return Err("section has both a load address and a load region".into());
    }
    if members.is_empty() {
        // GNU ignores an empty group; LLD applies its explicit run address.
        if parser.st.lld {
            let expr = addr.ok_or("an empty LLD OVERLAY requires an address")?;
            let id = parser.st.next_assign_id;
            parser.st.next_assign_id += 1;
            out.push(Command::Assign(Assign {
                wrapped_name: None,
                id: AssignId::from_u32(id),
                name: ".".into(),
                expr,
                overlay_boundary: false,
                provide: false,
                hidden: false,
            }));
        }
        return Ok(());
    }
    members[0].addr = addr;
    members[0].overlay_lead = true;
    members[0].at = at;
    // GNU OVERLAY defaults its run region to the requested load region.
    let run_region = if !parser.st.lld && trailer.region.is_none() {
        &trailer.lma_region
    } else {
        &trailer.region
    };
    for m in members.iter_mut() {
        m.region.clone_from(run_region);
        m.lma_region.clone_from(&trailer.lma_region);
        if m.phdrs.is_empty() {
            m.phdrs.clone_from(&trailer.phdrs);
        }
        if m.fill.is_none() {
            m.fill.clone_from(&trailer.fill);
        }
    }
    let names: Vec<bald_script_name::Name> = members.iter().map(|m| m.name.clone()).collect();
    // `OVERLAY : NOCROSSREFS` says what an overlay always means: only
    // one member is resident, so none may reference another.
    if nocrossrefs {
        parser.st.no_cross_refs.push(NoCrossRefs {
            to_only: false,
            sections: names.clone(),
        });
    }
    for m in members {
        out.push(Command::Output(Box::new(m)));
    }
    // LLD deliberately does not synthesize GNU overlay copy symbols.
    if parser.st.lld {
        return Ok(());
    }
    for name in names {
        // ld's lang_leave_overlay_section keeps only the name's
        // alphanumerics and underscores: `.ov.a` gives `__load_start_ova`.
        let ident: String = name
            .iter()
            .copied()
            .map(char::from)
            .filter(|&c| c.is_ascii_alphanumeric() || c == '_')
            .collect();
        for (prefix, expr) in [
            ("__load_start_", Expr::LoadAddr(name.clone())),
            (
                "__load_stop_",
                Expr::Bin(
                    BinOp::Add,
                    Box::new(Expr::LoadAddr(name.clone())),
                    Box::new(Expr::SizeOf(name.clone())),
                ),
            ),
        ] {
            let id = parser.st.next_assign_id;
            parser.st.next_assign_id += 1;
            let assignment = Assign {
                wrapped_name: None,
                id: AssignId::from_u32(id),
                name: format!("{prefix}{ident}").into(),
                expr,
                overlay_boundary: true,
                provide: true,
                hidden: false,
            };
            parser.st.overlay_selection.generated(&assignment);
            out.push(Command::Assign(assignment));
        }
    }
    Ok(())
}
