use bald_script_early::Inputs;
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_operators::BinOp;
use bald_script_sections::{Command, Sections};

struct NoInputs;
impl Inputs for NoInputs {
    fn symbol(&self, _: &[u8], _: bool) -> Option<u64> {
        None
    }
    fn defined(&self, _: &[u8]) -> bool {
        false
    }
    fn max_page_size(&self) -> u64 {
        4096
    }
    fn common_page_size(&self) -> u64 {
        4096
    }
}

#[test]
fn early_guard_sees_later_cli_declaration_but_not_later_script_assignment() {
    for cli in [false, true] {
        let assignment = |id, name: &str, expr| {
            Command::Assign(Assign {
                wrapped_name: None,
                id: AssignId::from_u32(id),
                name: name.into(),
                expr,
                provide: false,
                overlay_boundary: false,
                hidden: false,
            })
        };
        let mut sections = Sections::from_parsed(
            vec![
                assignment(
                    0,
                    "chosen",
                    Expr::Cond(
                        Box::new(Expr::Defined("option".into())),
                        Box::new(Expr::Num(3)),
                        Box::new(Expr::Bin(
                            BinOp::Div,
                            Box::new(Expr::Num(1)),
                            Box::new(Expr::Dot),
                        )),
                    ),
                ),
                assignment(1, "option", Expr::Num(0)),
            ],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        );
        sections.lld = true;
        if cli {
            sections.cli_defined.insert(b"option");
        }
        let result = bald_script_early::check(&sections, true, &|_| true, Some(&NoInputs));
        if cli {
            assert!(result.is_ok());
        } else {
            assert!(result.unwrap_err().to_string().contains("division by zero"));
        }
    }
}
