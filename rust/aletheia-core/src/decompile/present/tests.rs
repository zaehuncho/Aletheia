use super::*;

#[test]
fn c_literals_preserve_bytes_and_utf16_code_units() {
    use Encoding::{Ascii, Utf8, Utf16Le};

    assert_eq!(c_string_literal("", Ascii), "\"\"");
    assert_eq!(c_string_literal("", Utf16Le), "u\"\"");
    assert_eq!(
        c_string_literal("quote\" slash\\ tab\t CR\r LF\n ??/", Ascii),
        r#""quote\" slash\\ tab\t CR\r LF\n \?\?/""#
    );
    assert_eq!(c_string_literal("\0f", Ascii), r#""\x00" "f""#);
    assert_eq!(c_string_literal("\0f", Utf16Le), r#"u"\x0000" u"f""#);
    assert_eq!(c_string_literal("éA", Utf8), r#""\xc3\xa9" "A""#);
    assert_eq!(c_string_literal("éA", Utf16Le), r#"u"\x00e9" u"A""#);
    assert_eq!(c_string_literal("😀1", Utf16Le), r#"u"\xd83d\xde00" u"1""#);

    let text = "\0f漢\u{202e}😀1\r\n\\\"\u{200d}\u{feff}??/";
    for encoding in [Ascii, Utf8, Utf16Le] {
        let rendered = c_string_literal(text, encoding);
        let expected: Vec<_> = if encoding == Utf16Le {
            text.encode_utf16().collect()
        } else {
            text.bytes().map(u16::from).collect()
        };
        assert_eq!(read_literal_units(&rendered, encoding), expected);
    }
}

/// Read only the ASCII C forms emitted by this module, with greedy hex escapes.
fn read_literal_units(rendered: &str, encoding: Encoding) -> Vec<u16> {
    let prefix = if encoding == Encoding::Utf16Le {
        "u\""
    } else {
        "\""
    };
    let mut output = Vec::new();
    let mut rest = rendered;
    while let Some(body) = rest.strip_prefix(prefix) {
        rest = body;
        loop {
            let (first, tail) = rest.split_at(1);
            rest = tail;
            if first == "\"" {
                break;
            }
            if first != "\\" {
                output.push(u16::from(first.as_bytes()[0]));
                continue;
            }
            let (escaped, tail) = rest.split_at(1);
            rest = tail;
            let unit = match escaped {
                "n" => b'\n'.into(),
                "r" => b'\r'.into(),
                "t" => b'\t'.into(),
                "\\" | "\"" | "?" => escaped.as_bytes()[0].into(),
                "x" => {
                    let len = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
                    let (digits, tail) = rest.split_at(len);
                    rest = tail;
                    u16::from_str_radix(digits, 16).unwrap()
                }
                _ => panic!("unexpected C escape {escaped}"),
            };
            output.push(unit);
        }
        if let Some(next) = rest.strip_prefix(' ') {
            rest = next;
        } else {
            break;
        }
    }
    assert!(rest.is_empty());
    output
}

#[test]
fn comments_neutralize_delimiters_trigraphs_line_splices_and_invisible_text() {
    let cases = [
        ("one */ body /* two", "one * / body / * two"),
        ("*/*/", "* / * /"),
        ("line\nA\r\t\u{1f}\u{7f}", r"line\nA\r\t\x1f\x7f"),
        (
            "\u{202e}x\u{2069}\u{200b}\u{fe0f}",
            r"\u202ex\u2069\u200b\ufe0f",
        ),
        ("café😀", r"caf\u00e9\U0001f600"),
        ("??/ ??= text\\  ", r"? ?/ ? ?= text\x5c  "),
        ("long\\path", "long\\path"),
        ("", ""),
    ];
    for (text, expected) in cases {
        let rendered = comment_text(text);
        assert_eq!(rendered, expected);
        assert_eq!(comment_text(&rendered), expected);
        assert!(!rendered.contains("*/") && !rendered.contains("/*"));
        assert!(!rendered.contains("??/"));
        assert!(!rendered.trim_end_matches(' ').ends_with('\\'));
    }
}

#[test]
fn identifiers_follow_project_rules_and_are_idempotent() {
    for (input, expected) in [
        ("read32", "read32"),
        ("_field", "_field"),
        ("9abc", "_9abc"),
        ("bad-name.text", "bad_name_text"),
        ("0\u{200d}abc", "_0_abc"),
        ("café", "caf_"),
        ("", "_"),
        ("switch", "switch_"),
        ("_Atomic", "_Atomic_"),
        ("__cdecl", "__cdecl_"),
        ("_int64", "_int64_"),
        ("__vectorcall", "__vectorcall_"),
        ("static_assert", "static_assert_"),
        ("typeof_unqual", "typeof_unqual_"),
        ("switch_", "switch_"),
    ] {
        let rendered = identifier(input);
        assert!(is_identifier(&rendered, usize::MAX));
        assert!(!c_keyword(&rendered));
        assert_eq!(rendered, expected);
        assert_eq!(identifier(&rendered), expected);
    }
}

#[test]
fn constant_formats_follow_context_and_operand_width() {
    use ConstantContext::*;
    use Width::{W8, W16, W32, W64};
    for (bits, width, context, expected) in [
        (9, W64, Scalar, "9"),
        (0x129, W8, Scalar, "0x29"),
        (0x100, W8, Scalar, "0"),
        (1, W64, Mask, "0x1"),
        (0x140001044, W64, Address, "0x140001044"),
        (2048, W16, Count, "2048"),
        (0xff, W8, Signed, "-1"),
        (0x8000, W16, Signed, "-32768"),
        (0x8000_0000, W32, Signed, "-2147483648"),
        (0x8000_0000_0000_0000, W64, Signed, "-9223372036854775808"),
        (0x141, W8, ByteComparison, "'A'"),
        (u64::from(b'\''), W8, ByteComparison, r"'\''"),
        (u64::from(b'?'), W8, ByteComparison, r"'\?'"),
        (u64::from(b'\\'), W8, ByteComparison, r"'\\'"),
        (0, W8, ByteComparison, r"'\0'"),
        (u64::from(b'\n'), W8, ByteComparison, r"'\n'"),
        (0xff, W8, ByteComparison, "0xff"),
        (0x41, W16, ByteComparison, "'A'"),
        (0x141, W16, ByteComparison, "0x141"),
        (0x10, W32, Named("OPEN_EXISTING"), "OPEN_EXISTING"),
        (0x10, W32, Named("case"), "case_"),
    ] {
        let format = Presentation::default_for(bits, width, context);
        assert_eq!(constant_text(bits, width, &format), expected);
    }
    assert_eq!(constant_text(0x141, W32, &Presentation::Character), "0x141");
    assert_eq!(
        constant_text(
            1,
            W32,
            &Presentation::Named {
                text: "bad\u{202e} */".into()
            }
        ),
        "bad____"
    );
    assert_eq!(
        serde_json::from_str::<Presentation>(r#"{"kind":"character"}"#).unwrap(),
        Presentation::Character
    );
}

#[test]
fn every_unicode_scalar_renders_as_visible_ascii() {
    let mut checked = 0;
    for cp in 0..=0x10ffff {
        let Some(ch) = char::from_u32(cp) else {
            continue;
        };
        let mut buffer = [0; 4];
        let input = ch.encode_utf8(&mut buffer);
        for output in [
            c_string_literal(input, Encoding::Utf8),
            c_string_literal(input, Encoding::Utf16Le),
            comment_text(input),
            identifier(input),
        ] {
            assert!(
                output.bytes().all(|byte| (b' '..=b'~').contains(&byte)),
                "U+{cp:04X} yielded invisible or control text {output:?}"
            );
        }
        checked += 1;
    }
    assert_eq!(checked, 1_112_064);
}
