//! Section-class declarations use the ordinary selector grammar, including KEEP.
use bald_script_parse_expr::ExprParser;
use bald_script_parse_state::{Parser, Result};
use bald_script_sections::SecCommand;
pub fn parse(parser: &mut Parser<'_, '_>) -> Result<()> {
    parser.expect("(")?;
    let name = parser.symbol_name()?;
    parser.expect(")")?;
    if parser.st.classes.contains_key(&name) {
        return Err(format!("section class '{name}' already defined").into());
    }
    parser.expect("{")?;
    let mut inputs = Vec::new();
    while !parser.eat("}") {
        let position = parser.pos;
        if parser.unquoted_word_is("CLASS") {
            return Err(format!("section class '{name}' references another class").into());
        }
        parser.pos = position;
        let keep = parser.unquoted_word_is("KEEP");
        parser.pos = position;
        let spec = if keep {
            let SecCommand::Input(spec) = parser.section_body_command()? else {
                unreachable!();
            };
            spec
        } else {
            parser.input_item_for(true)?
        };
        inputs.push(spec);
    }
    parser
        .st
        .classes
        .insert(name, bald_script_class_state::Class::new(inputs));
    Ok(())
}
