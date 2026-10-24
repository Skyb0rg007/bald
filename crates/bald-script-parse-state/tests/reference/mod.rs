use bald_script_parse_state::Parser;
pub struct Original<'a, 'b>(pub &'a mut Parser<'b>);
impl Original<'_, '_> {
    pub fn skip_ws(&mut self) {
        if self.0.src.get(self.0.pos).is_some_and(|byte| {
            !(byte.is_ascii_whitespace() || *byte == 0x0b) && !matches!(*byte, b'/' | b'#')
        }) {
            return;
        }
        self.skip_ws_and_comments();
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while self.0.pos < self.0.src.len()
                && (self.0.src[self.0.pos].is_ascii_whitespace() || self.0.src[self.0.pos] == 0x0b)
            {
                self.0.pos += 1;
            }
            if self.0.src[self.0.pos..].starts_with(b"/*") {
                match self.0.src[self.0.pos + 2..]
                    .windows(2)
                    .position(|w| w == b"*/")
                {
                    Some(i) => self.0.pos += 2 + i + 2,
                    None => {
                        self.0.st.lex_error.get_or_insert_with(|| {
                            bald_error::Diagnostic::at(
                                bald_error::ErrorKind::MalformedInput,
                                self.0.pos,
                                "unclosed comment (unterminated comment in linker script)",
                            )
                        });
                        self.0.pos = self.0.src.len();
                    }
                }
                continue;
            }
            // Not ld's, but every hand-written script picks it up sooner or
            // later and a `#` line is unambiguous at statement level.
            if self.0.src.get(self.0.pos) == Some(&b'#') {
                while self.0.pos < self.0.src.len() && self.0.src[self.0.pos] != b'\n' {
                    self.0.pos += 1;
                }
                continue;
            }
            return;
        }
    }
}
