use bald_args_diagnostics::Diagnostics;
use bald_args_state::ParseState;

#[test]
fn frozen_shared_names_remain_available_to_non_pe_drivers() {
    for name in include_str!("frozen/shared.txt").lines() {
        for spelling in [name.to_owned(), name.to_uppercase()] {
            let arg = format!("-{spelling}");
            assert!(
                !bald_args_pe_options::pe::handle(
                    &arg,
                    &mut ParseState::default(),
                    &Diagnostics::default(),
                    false,
                )
                .unwrap(),
                "{arg}"
            );
        }
    }
}
