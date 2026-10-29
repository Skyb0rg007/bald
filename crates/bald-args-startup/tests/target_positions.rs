use bald_args_startup::prepend;
use bald_args_state::ParseState;

#[test]
fn startup_rebases_target_and_format_positions_without_changing_their_modes() {
    for binary in [false, true] {
        let mut state = ParseState::default();
        state.common.lld = false;
        state.input.push_file("main.o");
        state.script.startup_file = Some("missing-startup-for-position-test.o".into());
        state.script.target_output = Some((1, binary));
        state.script.input_format_events = vec![(0, false), (1, binary)];
        prepend(&mut state);
        assert_eq!(state.input.inputs.len(), 2);
        assert_eq!(state.script.target_output, Some((2, binary)));
        assert_eq!(state.script.input_format_events, [(1, false), (2, binary)]);
        state.finish_output_format().unwrap();
        assert_eq!(state.optimization.oformat.is_some(), binary);
    }
}

#[test]
fn nonterminal_target_and_no_startup_keep_their_relative_positions() {
    let mut state = ParseState::default();
    state.common.lld = false;
    state.input.push_file("main.o");
    state.script.target_output = Some((0, true));
    state.script.input_format_events = vec![(0, true)];
    prepend(&mut state);
    assert_eq!(state.script.target_output, Some((0, true)));
    assert_eq!(state.script.input_format_events, [(0, true)]);
    state.script.startup_file = Some("missing-startup-for-position-test.o".into());
    prepend(&mut state);
    assert_eq!(state.script.target_output, Some((1, true)));
    assert_eq!(state.input.inputs.len(), 2);
    state.finish_output_format().unwrap();
    assert!(state.optimization.oformat.is_none());
}
