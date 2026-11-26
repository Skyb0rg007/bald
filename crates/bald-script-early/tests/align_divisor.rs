use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_operators::BinOp;
use bald_script_sections::{Command, Sections};

fn check(divisor: Expr, lld: bool) -> Result<(), String> {
    let expr = Expr::Bin(BinOp::Mod, Box::new(Expr::Num(0x1003)), Box::new(divisor));
    let assignment = Assign {
        wrapped_name: None,
        id: AssignId::from_u32(0),
        name: "s".into(),
        expr,
        provide: false,
        overlay_boundary: false,
        hidden: false,
    };
    let mut sections = Sections::from_parsed(vec![Command::Assign(assignment)], vec![], vec![], vec![], vec![], vec![]);
    sections.lld = lld;
    bald_script_early::check(&sections, lld, &|_| true, None).map_err(|error| error.to_string())
}

#[test]
fn gnu_does_not_prove_one_operand_align_zero_before_placement() {
    let align = || Expr::Align(None, Box::new(Expr::Num(4)));
    // GNU ld 2.42 links `s = 0x1003 % ALIGN(4)`; its first pass skips the
    // one-operand form.
    assert!(check(align(), false).is_ok());
    // `.` and `ALIGN(., n)` are still zero there, in GNU as in LLD.
    assert!(check(Expr::Dot, false).unwrap_err().contains("division by zero"));
    let explicit = Expr::Align(Some(Box::new(Expr::Dot)), Box::new(Expr::Num(4)));
    assert!(check(explicit, false).unwrap_err().contains("division by zero"));
    assert!(check(align(), true).unwrap_err().contains("division by zero"));
}
