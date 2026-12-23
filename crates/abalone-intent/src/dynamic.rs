//! Bounded, linear-time scanning for structured dynamic shell expansions
//! embedded in rendered target text.
//!
//! The rendered text has already lost quote/part structure, so validators have
//! to recognize expansion spellings (`$VAR`, `${...}`, `$((...))`, `$(...)`,
//! backticks, `{{...}}`, and process substitution) without mistaking
//! operators inside them for literal target syntax. Match tables are built
//! once per text so repeated unmatched openers cannot rescan the suffix
//! quadratically.

/// Cursor over one rendered text that skips complete dynamic expansions.
pub(crate) struct DynamicExpansionScanner<'a> {
    text: &'a str,
    paren_matches: Option<Vec<(usize, usize)>>,
    brace_matches: Option<Vec<(usize, usize)>>,
    placeholder_matches: Option<Vec<usize>>,
    backticks: Option<Vec<usize>>,
}

impl<'a> DynamicExpansionScanner<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        Self {
            text,
            paren_matches: None,
            brace_matches: None,
            placeholder_matches: None,
            backticks: None,
        }
    }

    /// Return the end of a structured dynamic expansion rendered at `start`,
    /// or `None` when no complete expansion starts there.
    pub(crate) fn expansion_end(&mut self, start: usize) -> Option<usize> {
        let text = self.text;
        let bytes = text.as_bytes();
        let first = *bytes.get(start)?;
        match first {
            b'$' => {
                let next = *bytes.get(start + 1)?;
                if next == b'(' {
                    self.ensure_paren_matches();
                    return Self::pair_end(self.paren_matches.as_deref()?, start + 1);
                }
                if next == b'{' {
                    self.ensure_brace_matches();
                    return Self::pair_end(self.brace_matches.as_deref()?, start + 1);
                }
                let mut end = start + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end == start + 1 && end < bytes.len() {
                    end += 1;
                }
                Some(end)
            }
            b'`' => {
                self.ensure_backticks();
                let positions = self.backticks.as_deref()?;
                let index = positions.binary_search(&start).ok()?;
                positions.get(index + 1).map(|position| position + 1)
            }
            b'{' if bytes.get(start + 1) == Some(&b'{') => {
                self.ensure_placeholder_matches();
                let end = self
                    .placeholder_matches
                    .as_ref()?
                    .get(start)
                    .copied()
                    .unwrap_or(0);
                (end != 0).then_some(end)
            }
            b'<' | b'>' if bytes.get(start + 1) == Some(&b'(') => {
                self.ensure_paren_matches();
                Self::pair_end(self.paren_matches.as_deref()?, start + 1)
            }
            _ => None,
        }
    }

    fn pair_end(pairs: &[(usize, usize)], opening: usize) -> Option<usize> {
        pairs
            .binary_search_by_key(&opening, |&(start, _)| start)
            .ok()
            .map(|index| pairs[index].1)
    }

    fn ensure_paren_matches(&mut self) {
        if self.paren_matches.is_some() {
            return;
        }
        let pairs = Self::delimiter_matches(self.text, b'(', b')');
        self.paren_matches = Some(pairs);
    }

    fn ensure_brace_matches(&mut self) {
        if self.brace_matches.is_some() {
            return;
        }
        let pairs = Self::delimiter_matches(self.text, b'{', b'}');
        self.brace_matches = Some(pairs);
    }

    fn delimiter_matches(text: &str, open: u8, close: u8) -> Vec<(usize, usize)> {
        let bytes = text.as_bytes();
        let mut pairs: Vec<(usize, usize)> = Vec::new();
        let mut stack: Vec<usize> = Vec::new();
        for (index, &byte) in bytes.iter().enumerate() {
            if byte == open {
                stack.push(pairs.len());
                pairs.push((index, 0));
            } else if byte == close {
                if let Some(open_index) = stack.pop() {
                    pairs[open_index].1 = index + 1;
                }
            }
        }
        pairs.retain(|&(_, end)| end != 0);
        pairs
    }

    // Placeholder tokens pair through a right-to-left dynamic program so any
    // opener alignment is answered in constant time after one linear pass.
    fn ensure_placeholder_matches(&mut self) {
        if self.placeholder_matches.is_some() {
            return;
        }
        let bytes = self.text.as_bytes();
        let len = bytes.len();
        let mut matches = vec![0usize; len];
        if len >= 2 {
            for start in (0..len - 1).rev() {
                if bytes[start] != b'{' || bytes[start + 1] != b'{' {
                    continue;
                }
                let mut cursor = start + 2;
                let mut end = 0usize;
                while cursor < len {
                    if bytes[cursor] == b'{' && bytes.get(cursor + 1) == Some(&b'{') {
                        let nested = matches[cursor];
                        if nested == 0 {
                            break;
                        }
                        cursor = nested;
                        continue;
                    }
                    if bytes[cursor] == b'}' && bytes.get(cursor + 1) == Some(&b'}') {
                        end = cursor + 2;
                        break;
                    }
                    cursor += 1;
                }
                matches[start] = end;
            }
        }
        self.placeholder_matches = Some(matches);
    }

    fn ensure_backticks(&mut self) {
        if self.backticks.is_some() {
            return;
        }
        let positions = self
            .text
            .as_bytes()
            .iter()
            .enumerate()
            .filter_map(|(index, &byte)| (byte == b'`').then_some(index))
            .collect();
        self.backticks = Some(positions);
    }
}

/// Return the first byte index containing one of `delimiters` outside complete
/// dynamic expansions.
pub(crate) fn first_delimiter_outside_expansions(text: &str, delimiters: &[u8]) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(text);
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = scanner.expansion_end(index) {
            index = end;
            continue;
        }
        if delimiters.contains(&bytes[index]) {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// Return the last byte index containing one of `delimiters` outside complete
/// dynamic expansions.
pub(crate) fn last_delimiter_outside_expansions(text: &str, delimiters: &[u8]) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(text);
    let mut last = None;
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = scanner.expansion_end(index) {
            index = end;
            continue;
        }
        if delimiters.contains(&bytes[index]) {
            last = Some(index);
        }
        index += 1;
    }
    last
}

/// Return the end of a URL/authority prefix, stopping before the first literal
/// path, query, or fragment delimiter.
pub(crate) fn authority_end_without_expansions(text: &str) -> usize {
    first_delimiter_outside_expansions(text, b"/?#").unwrap_or(text.len())
}
