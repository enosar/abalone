//! Bounded, linear-time scanning for structured dynamic shell expansions
//! embedded in rendered target text.
//!
//! The rendered text has already lost quote/part structure, so validators have
//! to recognize expansion spellings (`$VAR`, `${...}`, `$((...))`, `$(...)`,
//! backticks, `{{...}}`, and process substitution) without mistaking
//! operators inside them for literal target syntax. Exact end-position tables
//! are built once per text by a single pass, so every complete expansion is
//! answered in constant time and repeated expansions stay linear overall.

/// Cursor over one rendered text that skips complete dynamic expansions.
pub(crate) struct DynamicExpansionScanner<'a> {
    text: &'a str,
    paren_ends: Option<Vec<usize>>,
    brace_ends: Option<Vec<usize>>,
    placeholder_ends: Option<Vec<usize>>,
    backtick_ends: Option<Vec<usize>>,
}

impl<'a> DynamicExpansionScanner<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        Self {
            text,
            paren_ends: None,
            brace_ends: None,
            placeholder_ends: None,
            backtick_ends: None,
        }
    }

    /// Return the end of a structured dynamic expansion rendered at `start`,
    /// or `None` when no complete expansion starts there.
    pub(crate) fn expansion_end(&mut self, start: usize) -> Option<usize> {
        let bytes = self.text.as_bytes();
        let first = *bytes.get(start)?;
        match first {
            b'$' => {
                let next = *bytes.get(start + 1)?;
                match next {
                    b'(' => {
                        self.ensure_paren_matches();
                        let end = *self.paren_ends.as_ref()?.get(start + 1)?;
                        (end != 0).then_some(end)
                    }
                    b'{' => {
                        self.ensure_brace_matches();
                        let end = *self.brace_ends.as_ref()?.get(start + 1)?;
                        (end != 0).then_some(end)
                    }
                    b'?' | b'$' | b'#' | b'@' | b'*' | b'!' | b'-' | b'0'..=b'9' => {
                        // Supported one-byte special parameters (and positional
                        // parameters) only; punctuation such as `$/` is literal.
                        Some(start + 2)
                    }
                    byte if byte.is_ascii_alphabetic() || byte == b'_' => {
                        let mut end = start + 2;
                        while end < bytes.len()
                            && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                        {
                            end += 1;
                        }
                        Some(end)
                    }
                    _ => None,
                }
            }
            b'`' => {
                self.ensure_backticks();
                let end = *self.backtick_ends.as_ref()?.get(start)?;
                (end != 0).then_some(end)
            }
            b'{' if bytes.get(start + 1) == Some(&b'{') => {
                self.ensure_placeholder_matches();
                let end = *self.placeholder_ends.as_ref()?.get(start)?;
                (end != 0).then_some(end)
            }
            b'<' | b'>' if bytes.get(start + 1) == Some(&b'(') => {
                self.ensure_paren_matches();
                let end = *self.paren_ends.as_ref()?.get(start + 1)?;
                (end != 0).then_some(end)
            }
            _ => None,
        }
    }

    /// Return the first byte in `delimiters` outside complete expansions.
    pub(crate) fn first_delimiter(&mut self, delimiters: &[u8]) -> Option<usize> {
        let text = self.text;
        let bytes = text.as_bytes();
        let mut index = 0usize;
        while index < bytes.len() {
            if let Some(end) = self.expansion_end(index) {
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

    /// Return the last byte in `delimiters` outside complete expansions.
    pub(crate) fn last_delimiter(&mut self, delimiters: &[u8]) -> Option<usize> {
        let text = self.text;
        let bytes = text.as_bytes();
        let mut last = None;
        let mut index = 0usize;
        while index < bytes.len() {
            if let Some(end) = self.expansion_end(index) {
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

    fn ensure_paren_matches(&mut self) {
        if self.paren_ends.is_some() {
            return;
        }
        let ends = Self::delimiter_end_map(self.text, b'(', b')');
        self.paren_ends = Some(ends);
    }

    fn ensure_brace_matches(&mut self) {
        if self.brace_ends.is_some() {
            return;
        }
        let ends = Self::delimiter_end_map(self.text, b'{', b'}');
        self.brace_ends = Some(ends);
    }

    fn delimiter_end_map(text: &str, open: u8, close: u8) -> Vec<usize> {
        let bytes = text.as_bytes();
        let mut ends = vec![0usize; bytes.len()];
        let mut stack: Vec<usize> = Vec::new();
        let mut escaped = false;
        for (index, &byte) in bytes.iter().enumerate() {
            if escaped {
                escaped = false;
                continue;
            }
            if byte == b'\\' {
                escaped = true;
                continue;
            }
            if byte == open {
                stack.push(index);
            } else if byte == close {
                if let Some(open_index) = stack.pop() {
                    ends[open_index] = index + 1;
                }
            }
        }
        ends
    }

    // Placeholder tokens pair through a right-to-left dynamic program so any
    // opener alignment is answered in constant time after one linear pass.
    fn ensure_placeholder_matches(&mut self) {
        if self.placeholder_ends.is_some() {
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
        self.placeholder_ends = Some(matches);
    }

    fn ensure_backticks(&mut self) {
        if self.backtick_ends.is_some() {
            return;
        }
        let bytes = self.text.as_bytes();
        let mut ends = vec![0usize; bytes.len()];
        let mut open = None;
        let mut escaped = false;
        for (index, &byte) in bytes.iter().enumerate() {
            if escaped {
                escaped = false;
                continue;
            }
            if byte == b'\\' {
                escaped = true;
                continue;
            }
            if byte != b'`' {
                continue;
            }
            if let Some(open_index) = open.take() {
                ends[open_index] = index + 1;
            } else {
                open = Some(index);
            }
        }
        self.backtick_ends = Some(ends);
    }
}

/// Return the first byte index containing one of `delimiters` outside complete
/// dynamic expansions.
pub(crate) fn first_delimiter_outside_expansions(text: &str, delimiters: &[u8]) -> Option<usize> {
    DynamicExpansionScanner::new(text).first_delimiter(delimiters)
}

/// Return the last byte index containing one of `delimiters` outside complete
/// dynamic expansions.
pub(crate) fn last_delimiter_outside_expansions(text: &str, delimiters: &[u8]) -> Option<usize> {
    DynamicExpansionScanner::new(text).last_delimiter(delimiters)
}

/// Return the end of a URL/authority prefix, stopping before the first literal
/// path, query, or fragment delimiter outside complete dynamic expansions.
pub(crate) fn authority_end_without_expansions(text: &str) -> usize {
    first_delimiter_outside_expansions(text, b"/?#").unwrap_or(text.len())
}

/// Leading authority split with its last literal `@` outside expansions.
pub(crate) struct AuthoritySplit<'a> {
    pub authority: &'a str,
    pub userinfo: Option<&'a str>,
    pub host: &'a str,
    pub rest: &'a str,
}

/// Split `authority[path/query/fragment]` and any `userinfo@` prefix in one
/// expansion-aware pass. `rest` begins at the first literal `/`, `?`, or `#`
/// (or is empty), and `host` excludes a nonempty userinfo prefix.
pub(crate) fn split_authority_without_expansions(text: &str) -> AuthoritySplit<'_> {
    let bytes = text.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(text);
    let mut end = bytes.len();
    let mut last_at = None;
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(expansion_end) = scanner.expansion_end(index) {
            index = expansion_end;
            continue;
        }
        let byte = bytes[index];
        if matches!(byte, b'/' | b'?' | b'#') {
            end = index;
            break;
        }
        if byte == b'@' {
            last_at = Some(index);
        }
        index += 1;
    }
    let authority = &text[..end];
    let rest = &text[end..];
    match last_at {
        Some(at) => {
            let user = &text[..at];
            AuthoritySplit {
                authority,
                userinfo: (!user.is_empty()).then_some(user),
                host: &text[at + 1..end],
                rest,
            }
        }
        None => AuthoritySplit {
            authority,
            userinfo: None,
            host: authority,
            rest,
        },
    }
}
