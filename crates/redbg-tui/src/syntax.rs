//! Colouring decompiled C.
//!
//! The mapping is deliberately the listing's own: a call in the pseudocode is the colour a
//! `bl` is, a `return` is the colour a `ret` is, a string literal is the colour the Strings
//! panel uses. Reading the two panes together is the whole point of having them side by
//! side, and a second, unrelated palette would work against that.
//!
//! A hand-written tokeniser rather than a grammar: this is for looking at, not for
//! compiling. It never has to be right about a program's meaning, only about which run of
//! characters is a comment.

use ratatui::style::{Modifier, Style};
use ratatui::text::Span;

use crate::theme::Theme;

/// Keywords that move control around. Coloured like the branch instructions they came from.
const CONTROL: [&str; 10] = [
    "if", "else", "for", "while", "do", "switch", "case", "default", "break", "continue",
];

/// Types and storage classes, including the ones Ghidra invents for things it could not
/// name. `undefined4` and friends are matched by prefix rather than listed.
const DECLARATION: [&str; 28] = [
    "auto",
    "bool",
    "char",
    "const",
    "double",
    "enum",
    "extern",
    "float",
    "int",
    "long",
    "register",
    "short",
    "signed",
    "sizeof",
    "static",
    "struct",
    "typedef",
    "union",
    "unsigned",
    "void",
    "volatile",
    "byte",
    "uint",
    "ulong",
    "ushort",
    "code",
    "size_t",
    "undefined",
];

/// `undefined`, `undefined4`, `uint3`, and anything else that is a known type with a width
/// stuck on the end.
fn is_generated_type(word: &str) -> bool {
    let stem = word.trim_end_matches(|c: char| c.is_ascii_digit());
    stem.len() < word.len() && (stem == "undefined" || DECLARATION.contains(&stem))
}

/// Split one line of C into coloured spans.
///
/// `in_block` carries `/* … */` across lines, because a comment that opens on one line and
/// closes on another is still a comment on the lines between.
pub fn highlight(line: &str, theme: &Theme, in_block: &mut bool) -> Vec<Span<'static>> {
    let mut out: Vec<Span<'static>> = Vec::new();
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0usize;

    let push = |out: &mut Vec<Span<'static>>, text: String, style: Style| {
        if !text.is_empty() {
            out.push(Span::styled(text, style));
        }
    };
    let comment = Style::default().fg(theme.comment_auto);

    while i < chars.len() {
        // Inside a block comment, everything up to `*/` is comment.
        if *in_block {
            let rest: String = chars.get(i..).into_iter().flatten().collect();
            if let Some(at) = rest.find("*/") {
                push(&mut out, rest.chars().take(at + 2).collect(), comment);
                *in_block = false;
                i += at + 2;
            } else {
                push(&mut out, rest, comment);
                i = chars.len();
            }
            continue;
        }

        let c = chars.get(i).copied().unwrap_or(' ');
        let next = chars.get(i + 1).copied();

        // Comments.
        if c == '/' && next == Some('/') {
            push(
                &mut out,
                chars.get(i..).into_iter().flatten().collect(),
                comment,
            );
            break;
        }
        if c == '/' && next == Some('*') {
            *in_block = true;
            i += 2;
            push(&mut out, "/*".to_string(), comment);
            continue;
        }

        // String and character literals, escapes included so a `\"` does not end one early.
        if c == '"' || c == '\'' {
            let quote = c;
            let mut text = String::from(quote);
            i += 1;
            while let Some(&ch) = chars.get(i) {
                text.push(ch);
                i += 1;
                if ch == '\\' {
                    if let Some(&escaped) = chars.get(i) {
                        text.push(escaped);
                        i += 1;
                    }
                } else if ch == quote {
                    break;
                }
            }
            push(&mut out, text, Style::default().fg(theme.string_text));
            continue;
        }

        // Numbers, hex included.
        if c.is_ascii_digit() {
            let mut text = String::new();
            while let Some(&ch) = chars.get(i) {
                if ch.is_ascii_alphanumeric() || ch == '.' {
                    text.push(ch);
                    i += 1;
                } else {
                    break;
                }
            }
            push(&mut out, text, Style::default().fg(theme.arith));
            continue;
        }

        // Identifiers and keywords.
        if c.is_alphabetic() || c == '_' {
            let mut word = String::new();
            while let Some(&ch) = chars.get(i) {
                if ch.is_alphanumeric() || ch == '_' {
                    word.push(ch);
                    i += 1;
                } else {
                    break;
                }
            }
            // A name followed by `(` is a call, whatever else it might be. That is the
            // single most useful thing to see in decompiled C, so it wins over everything
            // but a keyword.
            let calls = chars
                .get(i..)
                .into_iter()
                .flatten()
                .find(|ch| !ch.is_whitespace())
                == Some(&'(');
            let style = if word == "return" || word == "goto" {
                Style::default().fg(theme.ret)
            } else if CONTROL.contains(&word.as_str()) {
                Style::default().fg(theme.jump)
            } else if DECLARATION.contains(&word.as_str()) || is_generated_type(&word) {
                Style::default().fg(theme.system)
            } else if calls {
                Style::default().fg(theme.call)
            } else {
                Style::default().fg(theme.operand)
            };
            push(&mut out, word, style);
            continue;
        }

        // Everything else: operators, punctuation, whitespace.
        let mut text = String::new();
        while let Some(&ch) = chars.get(i) {
            if ch.is_alphanumeric() || ch == '_' || ch == '"' || ch == '\'' || ch == '/' {
                break;
            }
            text.push(ch);
            i += 1;
        }
        if text.is_empty() {
            // `/` that begins no comment, so it is division; take it and move on rather
            // than looping forever on a character nothing claimed.
            text.push(c);
            i += 1;
        }
        push(&mut out, text, Style::default().fg(theme.operand));
    }

    if out.is_empty() {
        out.push(Span::styled(
            String::new(),
            Style::default()
                .fg(theme.operand)
                .add_modifier(Modifier::empty()),
        ));
    }
    out
}

/// Colour a line of assembly the way the listing colours one.
///
/// The mnemonic in its instruction class's colour, registers and punctuation as operands,
/// numbers and strings as themselves — so text being typed into the edit dialog reads as
/// the instruction it is about to become rather than as a line of prose. The class comes
/// from the mnemonic alone, because at this point there is nothing decoded to ask.
pub fn highlight_asm(line: &str, theme: &Theme) -> Vec<Span<'static>> {
    let trimmed = line.trim_start();
    let lead = line.len() - trimmed.len();
    let Some(mnemonic) = trimmed.split_whitespace().next() else {
        return vec![Span::styled(
            line.to_string(),
            Style::default().fg(theme.operand),
        )];
    };
    let mut out = Vec::new();
    if lead > 0 {
        out.push(Span::raw(" ".repeat(lead)));
    }
    out.push(Span::styled(
        mnemonic.to_string(),
        Style::default().fg(theme.for_mnemonic(mnemonic)),
    ));
    let rest = trimmed.get(mnemonic.len()..).unwrap_or("");
    // The operands go through the C tokeniser: it already tells numbers, strings and
    // punctuation apart, and assembly operands are made of the same things.
    let mut block = false;
    out.extend(highlight(rest, theme, &mut block));
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn spans(line: &str) -> Vec<(String, Style)> {
        let theme = Theme::dark();
        let mut block = false;
        highlight(line, &theme, &mut block)
            .into_iter()
            .map(|s| (s.content.to_string(), s.style))
            .collect()
    }

    /// Whatever else changes, the characters must come back in one piece: this text is the
    /// only copy of the decompiler's output the user sees.
    fn round_trips(line: &str) {
        let joined: String = spans(line).into_iter().map(|(t, _)| t).collect();
        assert_eq!(joined, line, "highlighting must not lose or reorder text");
    }

    #[test]
    fn every_line_survives_being_coloured() {
        for line in [
            "  iVar1 = _strcoll((char *)(param_1 + 0x68),(char *)(param_2 + 0x68));",
            "  if ((lVar2 <= lVar1) && (iVar3 = -1, lVar1 <= lVar2)) {",
            "  char *pcVar12 = \"a string with ( and \\\" inside\";",
            "  return iVar3; // trailing comment",
            "",
            "}",
            "  x = a / b;",
            "  undefined8 local_70;",
        ] {
            round_trips(line);
        }
    }

    #[test]
    fn a_call_is_the_colour_a_call_is() {
        let theme = Theme::dark();
        let got = spans("  iVar1 = _strcoll(x);");
        let call = got.iter().find(|(t, _)| t == "_strcoll").unwrap();
        assert_eq!(call.1.fg, Some(theme.call));
        // The variable being assigned is not a call and must not look like one.
        let var = got.iter().find(|(t, _)| t == "iVar1").unwrap();
        assert_eq!(var.1.fg, Some(theme.operand));
    }

    #[test]
    fn keywords_types_numbers_and_strings_are_told_apart() {
        let theme = Theme::dark();
        let got = spans("  if (x == 0x10) return \"no\";");
        let of = |want: &str| {
            got.iter()
                .find(|(t, _)| t == want)
                .map(|(_, s)| s.fg)
                .unwrap()
        };
        assert_eq!(of("if"), Some(theme.jump));
        assert_eq!(of("return"), Some(theme.ret));
        assert_eq!(of("0x10"), Some(theme.arith));
        assert_eq!(of("\"no\""), Some(theme.string_text));
    }

    #[test]
    fn ghidras_invented_types_are_types() {
        let theme = Theme::dark();
        for word in ["undefined8", "uint", "code", "undefined"] {
            let line = format!("  {word} x;");
            let got = spans(&line);
            let found = got.iter().find(|(t, _)| t == word).unwrap();
            assert_eq!(found.1.fg, Some(theme.system), "{word}");
        }
    }

    #[test]
    fn a_block_comment_carries_across_lines() {
        let theme = Theme::dark();
        let mut block = false;
        let first = highlight("x = 1; /* opens here", &theme, &mut block);
        assert!(block, "the comment is still open at the end of the line");
        assert_eq!(
            first.last().map(|s| s.style.fg),
            Some(Some(theme.comment_auto))
        );

        let middle = highlight("still inside", &theme, &mut block);
        assert!(block);
        assert_eq!(
            middle.first().map(|s| s.style.fg),
            Some(Some(theme.comment_auto))
        );

        let last = highlight("closes */ y = 2;", &theme, &mut block);
        assert!(!block, "and closed by the end of this one");
        assert_eq!(
            last.last().map(|s| s.style.fg),
            Some(Some(theme.operand)),
            "code after the close is code again"
        );
    }
}
