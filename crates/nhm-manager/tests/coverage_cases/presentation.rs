use super::*;
use std::io::Cursor;

#[test]
fn confirmation_trims_and_reprompts_without_treating_unknown_as_consent() {
    let mut input = Cursor::new(b"   maybe\n YES \n");
    let mut output = Vec::new();
    assert_eq!(
        read_yes_no(&mut input, &mut output, "Proceed?", false),
        Ok(true)
    );
    let rendered = String::from_utf8(output).unwrap();
    assert_eq!(rendered.matches("Proceed?").count(), 2);
}

#[test]
fn blank_defaults_and_cancel_are_distinct() {
    for (input, default_yes, want) in [
        ("\n", true, Ok(true)),
        ("\n", false, Ok(false)),
        ("0\n", true, Ok(false)),
        ("no\n", true, Ok(false)),
        ("exit\n", true, Err("WIZ:EXIT")),
        ("", true, Err("WIZ:EXIT")),
    ] {
        let mut reader = Cursor::new(input);
        assert_eq!(
            read_yes_no(&mut reader, &mut Vec::new(), "Proceed?", default_yes),
            want
        );
    }
}
