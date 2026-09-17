//! NCSA combined access-log parsing, mirroring `soc_core.mappers.labctl`.
//!
//! Hand-written rather than regex-based: this is the hot path when tailing a
//! busy access log, and a scanning parser avoids both a regex dependency and
//! the backtracking that a quoted-field pattern invites.
//!
//! Attack traffic sends malformed request lines on purpose, so every branch
//! here degrades to "return what we have" rather than failing the line.

#[derive(Debug, Default, PartialEq, Eq)]
pub struct AccessLine<'a> {
    pub ip: &'a str,
    pub timestamp: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub protocol: &'a str,
    pub status: Option<u16>,
    pub size: u64,
    pub referrer: &'a str,
    pub user_agent: &'a str,
    pub raw_request: &'a str,
}

/// Parse one combined-format line, or None if it is not one.
pub fn parse<'a>(line: &'a str) -> Option<AccessLine<'a>> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }

    let mut rest = line;
    let ip = take_field(&mut rest)?;
    let _ident = take_field(&mut rest)?;
    let _user = take_field(&mut rest)?;

    // [10/Jul/2026:12:00:00 +0000]
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('[')?;
    let (timestamp, rest) = rest.split_once(']')?;

    // "GET /path HTTP/1.1"
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('"')?;
    let (raw_request, rest) = split_quoted(rest)?;

    let mut tail = rest.trim_start();
    let status_text = take_field(&mut tail)?;
    let size_text = take_field(&mut tail)?;

    let (referrer, user_agent) = parse_trailing_quotes(tail);
    let (method, path, protocol) = split_request(raw_request);

    Some(AccessLine {
        ip,
        timestamp,
        method,
        path,
        protocol,
        status: status_text.parse().ok(),
        size: size_text.parse().unwrap_or(0),
        referrer,
        user_agent,
        raw_request,
    })
}

fn take_field<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let trimmed = rest.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(' ') {
        Some(index) => {
            let (field, tail) = trimmed.split_at(index);
            *rest = &tail[1..];
            Some(field)
        }
        None => {
            *rest = "";
            Some(trimmed)
        }
    }
}

/// Split at the closing quote, honouring backslash escapes -- attack payloads
/// are full of quotes, and that is often the point.
fn split_quoted(text: &str) -> Option<(&str, &str)> {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'"' => return Some((&text[..index], &text[index + 1..])),
            _ => index += 1,
        }
    }
    None
}

fn parse_trailing_quotes(tail: &str) -> (&str, &str) {
    let tail = tail.trim();
    let Some(rest) = tail.strip_prefix('"') else {
        return ("", "");
    };
    let Some((referrer, rest)) = split_quoted(rest) else {
        return ("", "");
    };
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix('"') else {
        return (referrer, "");
    };
    match split_quoted(rest) {
        Some((user_agent, _)) => (referrer, user_agent),
        None => (referrer, rest),
    }
}

/// Split 'METHOD path HTTP/x.y' defensively. A malformed request line is
/// returned as an unknown method with the whole string as the path rather
/// than discarded -- malformed is frequently the attack.
fn split_request(request: &str) -> (&str, &str, &str) {
    let parts: Vec<&str> = request.split(' ').collect();
    match parts.len() {
        0 => ("-", request, ""),
        1 => ("-", request, ""),
        2 => (parts[0], parts[1], ""),
        _ => {
            let first_space = request.find(' ').unwrap();
            let last_space = request.rfind(' ').unwrap();
            (
                &request[..first_space],
                &request[first_space + 1..last_space],
                &request[last_space + 1..],
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_normal_line() {
        let line = r#"198.51.100.7 - - [10/Jul/2026:12:00:00 +0000] "GET /?id=1 HTTP/1.1" 200 12 "-" "sqlmap/1.7""#;
        let parsed = parse(line).unwrap();
        assert_eq!(parsed.ip, "198.51.100.7");
        assert_eq!(parsed.method, "GET");
        assert_eq!(parsed.path, "/?id=1");
        assert_eq!(parsed.protocol, "HTTP/1.1");
        assert_eq!(parsed.status, Some(200));
        assert_eq!(parsed.size, 12);
        assert_eq!(parsed.user_agent, "sqlmap/1.7");
    }

    #[test]
    fn handles_quotes_inside_a_payload() {
        let line = r#"192.0.2.1 - - [10/Jul/2026:12:00:00 +0000] "GET /s?q=1' OR '1'='1 HTTP/1.1" 500 1 "-" "Mozilla/5.0""#;
        let parsed = parse(line).unwrap();
        assert!(parsed.path.contains("' OR '1'='1"));
        assert_eq!(parsed.status, Some(500));
    }

    #[test]
    fn malformed_request_line_is_kept_not_dropped() {
        let line = r#"192.0.2.1 - - [10/Jul/2026:12:00:00 +0000] "GARBAGE" 400 0 "-" "-""#;
        let parsed = parse(line).unwrap();
        assert_eq!(parsed.method, "-");
        assert_eq!(parsed.path, "GARBAGE");
    }

    #[test]
    fn missing_status_is_none_not_zero() {
        let line = r#"192.0.2.1 - - [10/Jul/2026:12:00:00 +0000] "GET / HTTP/1.1" - - "-" "-""#;
        assert_eq!(parse(line).unwrap().status, None);
    }

    #[test]
    fn non_log_lines_return_none() {
        assert!(parse("").is_none());
        assert!(parse("not a log line").is_none());
    }
}
