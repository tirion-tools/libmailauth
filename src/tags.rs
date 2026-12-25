//! RFC 6376 §3.2 tag-value lists (`DKIM-Signature`, `ARC-Seal`, DKIM key and DMARC records).

use std::collections::HashMap;

/// Tags beyond this count are ignored (a real record has fewer than 20).
pub const MAX_TAGS: usize = 64;

/// Parsed tag-value map (lower-cased keys, first occurrence wins, whitespace stripped from values).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tags {
    map: HashMap<String, String>,
}

impl Tags {
    /// Parses a semicolon-separated `k=v` list matching C# `MailAuth.Tags.Parse`.
    #[must_use]
    pub fn parse(value: &str) -> Self {
        let mut map = HashMap::new();
        for part in value.split(';') {
            if map.len() >= MAX_TAGS {
                break;
            }
            let Some(eq) = part.find('=') else {
                continue;
            };
            if eq == 0 {
                continue;
            }
            let k = part[..eq].trim();
            if k.is_empty() {
                continue;
            }
            let key = k.to_ascii_lowercase();
            let v: String = part[eq + 1..]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            map.entry(key).or_insert(v);
        }
        Self { map }
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.map.get(&key.to_ascii_lowercase()).map(String::as_str)
    }

    #[must_use]
    pub fn contains_key(&self, key: &str) -> bool {
        self.map.contains_key(&key.to_ascii_lowercase())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_first_wins_and_strips_ws() {
        let t = Tags::parse("v=1; a=rsa-sha256; d=Example.COM; b=ab cd\r\n\tef; d=other.com");
        assert_eq!(t.get("v"), Some("1"));
        assert_eq!(t.get("a"), Some("rsa-sha256"));
        assert_eq!(t.get("d"), Some("Example.COM"));
        assert_eq!(t.get("b"), Some("abcdef"));
    }

    #[test]
    fn caps_at_max_tags() {
        let raw = (0..100)
            .map(|i| format!("k{i}=v{i}"))
            .collect::<Vec<_>>()
            .join(";");
        assert_eq!(Tags::parse(&raw).len(), MAX_TAGS);
    }
}
