use nhm_hooks::writing_voice_check::{get_voice_comment_prose, get_voice_language};

#[test]
fn writing_voice_keeps_indented_exclamation_prose_but_skips_actual_shebangs() {
    let source = "#!/usr/bin/env python\n# ! Important note for readers.";
    let prose = get_voice_comment_prose("guide.py", source);
    assert_eq!(prose, "! Important note for readers.");
    assert_eq!(get_voice_language(&prose), "english");
    assert_eq!(
        get_voice_comment_prose("guide.py", "#!/usr/bin/env python"),
        ""
    );
}
