use bald_script_env::BaseEnv;
use bald_script_expr::eval;
use bald_script_parse::parse_expression_for;

struct Override(bool);
impl BaseEnv for Override {
    fn dot(&self) -> u64 {
        0x20000
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        None
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        None
    }
    fn headers_size(&self) -> u64 {
        0x100
    }
    fn max_page_size(&self) -> u64 {
        0x1000
    }
    fn common_page_size(&self) -> u64 {
        0x1000
    }
    fn lld(&self) -> bool {
        self.0
    }
    fn segment_start(&self, _: &str) -> Option<u64> {
        Some(0x90000)
    }
}

#[test]
fn segment_override_preserves_each_dialects_default_read_policy() {
    for lld in [false, true] {
        let expression =
            parse_expression_for("SEGMENT_START(\"text-segment\", undefined)", lld).unwrap();
        let result = eval(&expression, &Override(lld));
        if lld {
            assert!(result.unwrap_err().to_string().contains("undefined"));
        } else {
            assert_eq!(result.unwrap(), 0x90000);
        }
        let constant = parse_expression_for("SEGMENT_START(\"text-segment\", 123)", lld).unwrap();
        assert_eq!(
            eval(&constant, &Override(lld)).unwrap(),
            if lld { 123 } else { 0x90000 }
        );
    }
}
