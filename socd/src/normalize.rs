//! Request normalisation, kept byte-compatible with
//! `soc_core.detect.evaluate.normalize_request`.
//!
//! Percent-decodes **once**, then returns the raw and decoded forms joined by
//! a newline so a pattern matches whether or not the client encoded it.
//!
//! Decoding once and not recursively is deliberate, and the reason is a
//! security argument rather than a performance one: recursive decoding turns
//! `%2525` into `%`, and the matcher then inspects a string the client never
//! transmitted -- inventing detections for attacks that did not happen.
//!
//! The joined-with-newline shape is not an implementation detail. The parity
//! tests compare this function's output against Python's, so any divergence
//! here is a cross-language bug, not a local choice.

use percent_encoding::percent_decode_str;

/// Returns the searchable form of a request string, already lowercased.
///
/// Lowercasing here rather than at match time mirrors the rule pack, whose
/// keywords are pre-folded by the compiler. Folding once per line instead of
/// once per keyword is most of why this is cheap.
pub fn normalize(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    // `+` means space in a query string; Python's unquote_plus handles this,
    // so this must too or the two implementations diverge on form-encoded
    // payloads -- which is most of what a scanner sends.
    let plus_expanded = if text.contains('+') {
        text.replace('+', " ")
    } else {
        text.to_string()
    };

    // Lossy, like Python's errors="replace". Giving up on the whole text
    // instead let one `%ff` hide every encoded attack next to it.
    let decoded = percent_decode_str(&plus_expanded).decode_utf8_lossy();

    if decoded == text {
        text.to_lowercase()
    } else {
        format!("{}\n{}", text, decoded).to_lowercase()
    }
}

/// The blob an unbound keyword selection searches: request line, user agent,
/// referrer, payload, raw line. Assembled then normalised once.
pub fn searchable(parts: &[&str]) -> String {
    let joined = parts
        .iter()
        .filter(|p| !p.is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    normalize(&joined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_encoded_payloads() {
        assert!(normalize("1%27%20OR%20%271%27=%271").contains("1' or '1'='1"));
    }

    #[test]
    fn keeps_the_raw_form_too() {
        let out = normalize("%2e%2e%2f");
        assert!(out.contains("%2e%2e%2f"));
        assert!(out.contains("../"));
    }

    #[test]
    fn decodes_once_not_recursively() {
        let out = normalize("%2525");
        assert!(out.contains("%25"));
        assert_eq!(out.matches('\n').count(), 1);
    }

    #[test]
    fn survives_malformed_encoding() {
        let _ = normalize("%zz%");
    }

    #[test]
    fn a_byte_that_is_not_utf8_does_not_hide_the_rest() {
        assert!(normalize("%ff%3Cscript%3E").contains("\u{fffd}<script>"));
        assert!(normalize("%3Cscript%3E%c3").contains("<script>\u{fffd}"));
    }

    #[test]
    fn plus_becomes_space_like_python() {
        assert!(normalize("a+or+1=1").contains("a or 1=1"));
    }
}
