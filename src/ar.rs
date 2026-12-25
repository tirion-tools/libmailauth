//! RFC 8601 `Authentication-Results` and RFC 8617 `ARC-Authentication-Results` parser.

/// One `ptype.property=value` attribute of an authentication method result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationProperty {
    pub property_type: String,
    pub property: String,
    pub value: String,
}

/// One `method=result [reason] [props...]` clause in an `Authentication-Results` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationMethodResult {
    pub method: String,
    pub result: String,
    /// Optional action token (e.g. Microsoft 365 `dmarc=fail action=oreject ...` or `(action=reject)`).
    pub action: Option<String>,
    pub properties: Vec<AuthenticationProperty>,
}

impl AuthenticationMethodResult {
    #[must_use]
    pub fn prop(&self, ptype: &str, prop: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|p| {
                p.property_type.eq_ignore_ascii_case(ptype) && p.property.eq_ignore_ascii_case(prop)
            })
            .map(|p| p.value.as_str())
    }
}

/// Parsed `Authentication-Results` or `ARC-Authentication-Results` header value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationResults {
    /// Present for `ARC-Authentication-Results` (`i=N; ...`).
    pub instance: Option<u32>,
    pub authserv_id: String,
    pub results: Vec<AuthenticationMethodResult>,
}

impl AuthenticationResults {
    /// Maximum input length parsed (defends against pathological headers).
    pub const MAX_LEN: usize = 32 * 1024;
    /// Maximum method results parsed from a single header.
    pub const MAX_RESULTS: usize = 64;
    /// Maximum properties parsed per method result.
    pub const MAX_PROPS: usize = 32;

    /// Parses an `Authentication-Results` or `ARC-Authentication-Results` header value.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.len() > Self::MAX_LEN {
            return None;
        }
        let mut p = Parser::new(raw);
        if !p.skip_cfws() {
            return None;
        }

        // Optional ARC instance prefix `i=N;`
        let mut instance = None;
        let saved = p.pos;
        if let Some(tok) = p.read_token() {
            if !p.skip_cfws() {
                return None;
            }
            if tok.eq_ignore_ascii_case("i") && p.peek() == Some(b'=') {
                p.pos += 1;
                if !p.skip_cfws() {
                    return None;
                }
                let num = p.read_token()?;
                let n: u32 = num.parse().ok()?;
                if n == 0 || n > 50 {
                    return None;
                }
                if !p.skip_cfws() {
                    return None;
                }
                if p.peek() != Some(b';') {
                    return None;
                }
                p.pos += 1;
                if !p.skip_cfws() {
                    return None;
                }
                instance = Some(n);
            } else {
                p.pos = saved;
            }
        } else {
            p.pos = saved;
        }

        // authserv-id (value token or quoted-string), optional version number
        let authserv_id = p.read_value()?;
        if authserv_id.is_empty() {
            return None;
        }
        if !p.skip_cfws() {
            return None;
        }
        // Optional version integer after authserv-id (RFC 8601 §2.2)
        let after_id = p.pos;
        if let Some(ver) = p.read_token() {
            if !ver.bytes().all(|b| b.is_ascii_digit()) {
                p.pos = after_id;
            } else if !p.skip_cfws() {
                return None;
            }
        }

        let mut results = Vec::new();
        while p.pos < p.bytes.len() && results.len() < Self::MAX_RESULTS {
            if !p.skip_cfws() {
                return None;
            }
            if p.peek() == Some(b';') {
                p.pos += 1;
                if !p.skip_cfws() {
                    return None;
                }
                continue;
            }
            if p.pos >= p.bytes.len() {
                break;
            }
            // Parse one method result until ';' or EOF
            let Some(method_tok) = p.read_method_name() else {
                if !p.skip_to_semi() {
                    return None;
                }
                continue;
            };
            if !p.skip_cfws() {
                return None;
            }
            if method_tok.eq_ignore_ascii_case("none")
                && (p.pos >= p.bytes.len() || p.peek() == Some(b';'))
            {
                break;
            }
            // Optional `/version` on method
            if p.peek() == Some(b'/') {
                p.pos += 1;
                let _ = p.read_token();
                if !p.skip_cfws() {
                    return None;
                }
            }
            if p.peek() != Some(b'=') {
                if !p.skip_to_semi() {
                    return None;
                }
                continue;
            }
            p.pos += 1;
            if !p.skip_cfws() {
                return None;
            }
            let Some(result_tok) = p.read_value() else {
                if p.errored || !p.skip_to_semi() {
                    return None;
                }
                continue;
            };

            let mut action = None;
            let mut properties = Vec::new();
            while p.pos < p.bytes.len() && properties.len() < Self::MAX_PROPS {
                // Capture `(action=...)` comment hints if present (Microsoft 365 compat)
                if !p.skip_cfws_capturing_action(&mut action) {
                    return None;
                }
                if p.pos >= p.bytes.len() || p.peek() == Some(b';') {
                    break;
                }
                let Some(lhs) = p.read_prop_lhs() else {
                    if !p.skip_to_semi() {
                        return None;
                    }
                    break;
                };
                if !p.skip_cfws() {
                    return None;
                }
                if p.peek() != Some(b'=') {
                    // Bare token (e.g. "reason" without '='); skip forward
                    continue;
                }
                p.pos += 1;
                if !p.skip_cfws() {
                    return None;
                }
                let Some(val) = p.read_prop_value() else {
                    if p.errored {
                        return None;
                    }
                    break;
                };
                if lhs.eq_ignore_ascii_case("action") {
                    if action.is_none() {
                        action = Some(val);
                    }
                } else if lhs.eq_ignore_ascii_case("reason") {
                    // Reason string ignored for verdict computation
                } else if let Some((ptype, prop)) = lhs.split_once('.') {
                    properties.push(AuthenticationProperty {
                        property_type: ptype.to_ascii_lowercase(),
                        property: prop.to_ascii_lowercase(),
                        value: val,
                    });
                }
            }
            results.push(AuthenticationMethodResult {
                method: method_tok.to_ascii_lowercase(),
                result: result_tok.to_ascii_lowercase(),
                action,
                properties,
            });
        }

        if p.errored {
            return None;
        }
        Some(Self {
            instance,
            authserv_id,
            results,
        })
    }
}

struct Parser<'a> {
    s: &'a str,
    bytes: &'a [u8],
    pos: usize,
    errored: bool,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            s,
            bytes: s.as_bytes(),
            pos: 0,
            errored: false,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_cfws(&mut self) -> bool {
        let mut dummy = None;
        self.skip_cfws_capturing_action(&mut dummy)
    }

    fn skip_cfws_capturing_action(&mut self, action: &mut Option<String>) -> bool {
        loop {
            while self.pos < self.bytes.len()
                && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
            {
                self.pos += 1;
            }
            if self.peek() == Some(b'(') {
                let start = self.pos + 1;
                let mut depth = 0usize;
                while self.pos < self.bytes.len() {
                    match self.bytes[self.pos] {
                        b'\\' if self.pos + 1 < self.bytes.len() => self.pos += 2,
                        b'(' => {
                            depth += 1;
                            self.pos += 1;
                        }
                        b')' => {
                            depth -= 1;
                            self.pos += 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => self.pos += 1,
                    }
                }
                if depth != 0 {
                    self.errored = true;
                    return false;
                }
                let end = self.pos.saturating_sub(1).max(start);
                if action.is_none() && start < end {
                    let comment = &self.s[start..end];
                    // e.g. "(p=REJECT sp=REJECT dis=NONE)" or "(action=reject)"
                    for tok in comment.split_whitespace() {
                        if let Some(a) = tok
                            .strip_prefix("action=")
                            .or_else(|| tok.strip_prefix("ACTION="))
                        {
                            *action = Some(
                                a.trim_matches(|c: char| !c.is_ascii_alphanumeric())
                                    .to_ascii_lowercase(),
                            );
                        }
                    }
                }
            } else {
                break;
            }
        }
        true
    }

    fn skip_to_semi(&mut self) -> bool {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                if self.read_quoted().is_none() {
                    return false;
                }
                continue;
            }
            if b == b'(' {
                if !self.skip_cfws() {
                    return false;
                }
                continue;
            }
            self.pos += 1;
            if b == b';' {
                break;
            }
        }
        true
    }

    fn read_token(&mut self) -> Option<&'a str> {
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b <= b' '
                || b >= 0x7f
                || matches!(
                    b,
                    b'(' | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                )
            {
                break;
            }
            self.pos += 1;
        }
        if self.pos > start {
            Some(&self.s[start..self.pos])
        } else {
            None
        }
    }

    fn read_method_name(&mut self) -> Option<&'a str> {
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos > start {
            Some(&self.s[start..self.pos])
        } else {
            None
        }
    }

    fn read_prop_lhs(&mut self) -> Option<&'a str> {
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos > start {
            Some(&self.s[start..self.pos])
        } else {
            None
        }
    }

    fn read_quoted(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'\\' && self.pos + 1 < self.bytes.len() {
                self.pos += 1;
                let ch = self.s[self.pos..].chars().next()?;
                out.push(ch);
                self.pos += ch.len_utf8();
            } else if b == b'"' {
                self.pos += 1;
                return Some(out);
            } else {
                let ch = self.s[self.pos..].chars().next()?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        self.errored = true;
        None
    }

    fn read_value(&mut self) -> Option<String> {
        if self.peek() == Some(b'"') {
            return self.read_quoted();
        }
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b <= b' ' || matches!(b, b';' | b'(' | b')' | b'=') {
                break;
            }
            self.pos += 1;
        }
        if self.pos > start {
            Some(self.s[start..self.pos].to_string())
        } else {
            None
        }
    }

    fn read_prop_value(&mut self) -> Option<String> {
        if self.peek() == Some(b'"') {
            return self.read_quoted();
        }
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b <= b' ' || matches!(b, b';' | b'(' | b')') {
                break;
            }
            self.pos += 1;
        }
        if self.pos > start {
            Some(self.s[start..self.pos].to_string())
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gmail_aar_and_m365_compauth() {
        let aar = AuthenticationResults::parse(
            "i=1; mx.google.com;\r\n       dkim=pass header.i=@example.com header.s=sel1 header.b=abc123;\r\n       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.com",
        )
        .unwrap();
        assert_eq!(aar.instance, Some(1));
        assert_eq!(aar.authserv_id, "mx.google.com");
        assert_eq!(aar.results.len(), 2);
        assert_eq!(aar.results[0].method, "dkim");
        assert_eq!(aar.results[0].result, "pass");
        assert_eq!(aar.results[0].prop("header", "i"), Some("@example.com"));
        assert_eq!(aar.results[1].method, "dmarc");
        assert_eq!(aar.results[1].prop("header", "from"), Some("example.com"));

        let m365 = AuthenticationResults::parse(
            "i=1; mx.microsoft.com 1; spf=fail; dmarc=fail action=oreject header.from=bank.example; compauth=fail reason=000",
        )
        .unwrap();
        assert_eq!(m365.authserv_id, "mx.microsoft.com");
        let dmarc = m365.results.iter().find(|r| r.method == "dmarc").unwrap();
        assert_eq!(dmarc.action.as_deref(), Some("oreject"));
        let comp = m365
            .results
            .iter()
            .find(|r| r.method == "compauth")
            .unwrap();
        assert_eq!(comp.result, "fail");
    }

    #[test]
    fn rejects_unclosed_comment_or_quote() {
        assert!(
            AuthenticationResults::parse(
                "mx.victim.example;\r\n spf=pass smtp.mailfrom=any@bank.example(a.attack.example; dmarc=pass header.from=bank.example"
            )
            .is_none()
        );
        assert!(
            AuthenticationResults::parse("mx.victim.example; spf=pass reason=\"unterminated")
                .is_none()
        );
    }
}
