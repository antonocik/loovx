//! Rule files: one `[Name]` block per rule, keys on the following lines.
//!
//! ```text
//! [Demo.Marker]
//! pattern = 4c 4f 4f 56 ?? 47 55 41 52 44
//! ext     = txt, bin
//!
//! [Demo.Hash]
//! sha256 = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
//! ```

use crate::sha256;

#[derive(Debug, Clone)]
pub struct Pattern {
    bytes: Vec<u8>,
    mask: Vec<bool>,
}

#[allow(clippy::len_without_is_empty)]
impl Pattern {
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn find(&self, haystack: &[u8]) -> Option<usize> {
        if self.bytes.is_empty() || haystack.len() < self.bytes.len() {
            return None;
        }
        let Some(first) = self.mask.iter().position(|pinned| *pinned) else {
            return Some(0);
        };
        let needle = self.bytes[first];
        for (offset, window) in haystack.windows(self.bytes.len()).enumerate() {
            if window[first] != needle {
                continue;
            }
            let hit = window
                .iter()
                .zip(self.bytes.iter().zip(self.mask.iter()))
                .all(|(byte, (want, pinned))| !pinned || byte == want);
            if hit {
                return Some(offset);
            }
        }
        None
    }
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub name: String,
    pub pattern: Option<Pattern>,
    pub sha256: Option<[u8; sha256::LEN]>,
    pub extensions: Option<Vec<String>>,
    pub max_size: Option<u64>,
}

#[derive(Debug)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "line {}: {}", self.line, self.message)
    }
}

#[derive(Debug, Default)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
}

impl RuleSet {
    pub fn parse(text: &str) -> Result<RuleSet, ParseError> {
        let mut set = RuleSet::default();
        let mut current: Option<Rule> = None;
        for (index, raw) in text.lines().enumerate() {
            let number = index + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(name) = line
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
            {
                let name = name.trim();
                if name.is_empty() {
                    return Err(ParseError {
                        line: number,
                        message: "empty rule name".into(),
                    });
                }
                if let Some(rule) = current.take() {
                    set.rules.push(rule);
                }
                current = Some(Rule {
                    name: name.to_string(),
                    pattern: None,
                    sha256: None,
                    extensions: None,
                    max_size: None,
                });
                continue;
            }
            let Some(rule) = current.as_mut() else {
                return Err(ParseError {
                    line: number,
                    message: "key outside a [rule] block".into(),
                });
            };
            let Some((key, value)) = line.split_once('=') else {
                return Err(ParseError {
                    line: number,
                    message: "expected key = value".into(),
                });
            };
            let value = value.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "pattern" => rule.pattern = Some(parse_pattern(value, number)?),
                "sha256" => rule.sha256 = Some(parse_hash(value, number)?),
                "ext" | "extensions" => {
                    let list: Vec<String> = value
                        .split(',')
                        .map(|part| part.trim().trim_start_matches('.').to_ascii_lowercase())
                        .filter(|part| !part.is_empty())
                        .collect();
                    rule.extensions = Some(list);
                }
                "max_size" | "maxsize" => {
                    let size: u64 = value.parse().map_err(|_| ParseError {
                        line: number,
                        message: "max_size must be a number".into(),
                    })?;
                    rule.max_size = Some(size);
                }
                other => {
                    return Err(ParseError {
                        line: number,
                        message: format!("unknown key {other:?}"),
                    });
                }
            }
        }
        if let Some(rule) = current.take() {
            set.rules.push(rule);
        }
        for rule in &set.rules {
            if rule.pattern.is_none() && rule.sha256.is_none() {
                return Err(ParseError {
                    line: 0,
                    message: format!("rule {:?} has neither pattern nor sha256", rule.name),
                });
            }
        }
        Ok(set)
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Returns the first rule that claims the file.
    pub fn verdict(
        &self,
        name: &str,
        size: u64,
        sha: &[u8; sha256::LEN],
        data: &[u8],
    ) -> Option<&Rule> {
        let extension = name
            .rsplit('.')
            .next()
            .map(|part| part.to_ascii_lowercase());
        self.rules.iter().find(|rule| {
            if let Some(max) = rule.max_size {
                if size > max {
                    return false;
                }
            }
            if let Some(list) = &rule.extensions {
                match &extension {
                    Some(ext) if list.iter().any(|candidate| candidate == ext) => {}
                    _ => return false,
                }
            }
            if let Some(want) = &rule.sha256 {
                if want == sha {
                    return true;
                }
            }
            match &rule.pattern {
                Some(pattern) => pattern.find(data).is_some(),
                None => false,
            }
        })
    }
}

fn parse_pattern(value: &str, line: usize) -> Result<Pattern, ParseError> {
    let mut bytes = Vec::new();
    let mut mask = Vec::new();
    for token in value.split_whitespace() {
        if token.eq_ignore_ascii_case("??") || token == "?" {
            bytes.push(0);
            mask.push(false);
            continue;
        }
        let cleaned = token.trim_start_matches("0x");
        if cleaned.len() != 2 {
            return Err(ParseError {
                line,
                message: format!("bad byte {token:?}"),
            });
        }
        let byte = u8::from_str_radix(cleaned, 16).map_err(|_| ParseError {
            line,
            message: format!("bad byte {token:?}"),
        })?;
        bytes.push(byte);
        mask.push(true);
    }
    if bytes.is_empty() {
        return Err(ParseError {
            line,
            message: "empty pattern".into(),
        });
    }
    Ok(Pattern { bytes, mask })
}

fn parse_hash(value: &str, line: usize) -> Result<[u8; sha256::LEN], ParseError> {
    let cleaned = value.trim().to_ascii_lowercase();
    if cleaned.len() != sha256::LEN * 2 {
        return Err(ParseError {
            line,
            message: "sha256 must be 64 hex characters".into(),
        });
    }
    let mut out = [0u8; sha256::LEN];
    let bytes = cleaned.as_bytes();
    for (index, pair) in bytes.chunks(2).enumerate() {
        let pair = std::str::from_utf8(pair).unwrap_or("");
        out[index] = u8::from_str_radix(pair, 16).map_err(|_| ParseError {
            line,
            message: "sha256 is not hex".into(),
        })?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX_OF_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn parses_two_rules() {
        let text = format!("[A]\npattern = 41 42 ?? 44\n\n[B]\nsha256 = {HEX_OF_EMPTY}\n");
        let set = RuleSet::parse(&text).expect("parses");
        assert_eq!(set.rules.len(), 2);
        assert_eq!(set.rules[0].pattern.as_ref().map(Pattern::len), Some(4));
        assert!(set.rules[1].sha256.is_some());
    }

    #[test]
    fn wildcard_matches_any_byte() {
        let set = RuleSet::parse("[W]\npattern = 4c 4f 4f ?? 47\n").expect("parses");
        let pattern = set.rules[0].pattern.as_ref().expect("pattern");
        assert_eq!(pattern.find(b"xxLOO\x00Gxx"), Some(2));
        assert_eq!(pattern.find(b"xxLQQxx"), None);
    }

    #[test]
    fn rejects_key_outside_block() {
        assert!(RuleSet::parse("pattern = 41\n").is_err());
    }

    #[test]
    fn rejects_rule_without_criteria() {
        assert!(RuleSet::parse("[Empty]\next = exe\n").is_err());
    }

    #[test]
    fn extension_filter_is_applied() {
        let set = RuleSet::parse("[E]\npattern = 41 42\next = .exe\n").expect("parses");
        let sha = sha256::digest(b"AB");
        assert!(set.verdict("sample.exe", 2, &sha, b"AB").is_some());
        assert!(set.verdict("sample.txt", 2, &sha, b"AB").is_none());
    }

    #[test]
    fn hash_rule_matches_data() {
        let set = RuleSet::parse(&format!("[H]\nsha256 = {HEX_OF_EMPTY}\n")).expect("parses");
        let empty = sha256::digest(b"");
        assert!(set.verdict("anything.bin", 0, &empty, b"").is_some());
        let other = sha256::digest(b"x");
        assert!(set.verdict("anything.bin", 1, &other, b"x").is_none());
    }
}
