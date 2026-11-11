use bald_lto_request::{Config, NATIVE, NATIVE_PREVAILING, decode::decode, encode};

#[test]
fn native_prevailing_policy_round_trips_with_the_native_winner_set() {
    let winners = ["__ZTH11trace_depth".to_owned()];
    let wire =
        encode(&Config { flags: NATIVE_PREVAILING, partitions: 1, native: Some(&winners), ..Default::default() }, &[])
            .unwrap();
    let decoded = decode(&wire).unwrap();
    assert_eq!(decoded.settings[0], NATIVE | NATIVE_PREVAILING);
    assert_eq!(decoded.lists[1], [b"__ZTH11trace_depth".as_slice()]);
}
