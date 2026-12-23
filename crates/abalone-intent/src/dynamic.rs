//! Bounded, linear-time scanning for structured dynamic shell expansions
//! embedded in rendered target text.
//!
//! The rendered text has already lost quote/part structure, so validators have
//! to recognize expansion spellings (`$VAR`, `${...}`, `$((...))`, `$(...)`,
//! backticks, `{{...}}`, and process substitution) without mistaking
//! operators inside them for literal target syntax. Exact end-position tables
//! are built once per text by a single pass, so every complete expansion is
//! answered in constant time and repeated expansions stay linear overall.
//!
//! Lowering preserves lexical provenance for network arguments by replacing
//! syntax bytes of literal (quoted/escaped) expansion-looking text with
//! internal marker sequences. Parsers strip those markers before
//! classification and outputs decode them back to the original text.

use std::borrow::Cow;

const INTERNAL_MARKER_PREFIX: u8 = 0x1e;

fn marker_byte(ch: char) -> Option<u8> {
    match ch {
        '$' => Some(b'a'),
        '`' => Some(b'b'),
        '{' => Some(b'c'),
        '}' => Some(b'd'),
        '(' => Some(b'e'),
        ')' => Some(b'f'),
        '<' => Some(b'g'),
        '>' => Some(b'h'),
        _ => None,
    }
}

fn marker_char(code: u8) -> Option<char> {
    match code {
        b'a' => Some('$'),
        b'b' => Some('`'),
        b'c' => Some('{'),
        b'd' => Some('}'),
        b'e' => Some('('),
        b'f' => Some(')'),
        b'g' => Some('<'),
        b'h' => Some('>'),
        _ => None,
    }
}

/// Append literal text to an internal network rendering, escaping any byte
/// that matches the internal marker prefix so decoding is lossless.
pub(crate) fn push_internal_escaped(out: &mut String, text: &str) {
    for ch in text.chars() {
        if ch as u32 == u32::from(INTERNAL_MARKER_PREFIX) {
            out.push(char::from(INTERNAL_MARKER_PREFIX));
            out.push(char::from(INTERNAL_MARKER_PREFIX));
        } else {
            out.push(ch);
        }
    }
}

/// Append a literal (quoted/escaped) word text while marking complete
/// expansion-looking spans that contain URL-sensitive delimiters. Those spans
/// are literal shell text, so their syntax bytes must not be skipped as real
/// expansions. Spans without `@`, `?`, or `#` keep the tolerant structured
/// handling used for placeholder/modifier boundaries in authority syntax.
pub(crate) fn append_internal_literal_text(out: &mut String, text: &str) {
    let bytes = text.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(text);
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = scanner.expansion_end(index) {
            let span = &text[index..end];
            if span.bytes().any(|byte| matches!(byte, b'@' | b'?' | b'#')) {
                for ch in span.chars() {
                    if ch as u32 == u32::from(INTERNAL_MARKER_PREFIX) {
                        out.push(char::from(INTERNAL_MARKER_PREFIX));
                        out.push(char::from(INTERNAL_MARKER_PREFIX));
                    } else if let Some(code) = marker_byte(ch) {
                        out.push(char::from(INTERNAL_MARKER_PREFIX));
                        out.push(char::from(code));
                    } else {
                        out.push(ch);
                    }
                }
            } else {
                push_internal_escaped(out, span);
            }
            index = end;
            continue;
        }
        let ch = text[index..]
            .chars()
            .next()
            .expect("valid utf-8 boundaries");
        if ch as u32 == u32::from(INTERNAL_MARKER_PREFIX) {
            out.push(char::from(INTERNAL_MARKER_PREFIX));
            out.push(char::from(INTERNAL_MARKER_PREFIX));
        } else {
            out.push(ch);
        }
        index += ch.len_utf8();
    }
}

/// Remove internal provenance markers for classification/parsing. Marker
/// syntax bytes disappear so a literal expansion-looking span behaves as plain
/// text; doubled marker prefixes restore a literal prefix byte.
pub(crate) fn strip_internal_markers(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    if !bytes.contains(&INTERNAL_MARKER_PREFIX) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == INTERNAL_MARKER_PREFIX {
            match bytes.get(index + 1).copied() {
                Some(code) if code == INTERNAL_MARKER_PREFIX => {
                    out.push(char::from(INTERNAL_MARKER_PREFIX));
                    index += 2;
                    continue;
                }
                Some(code) if marker_char(code).is_some() => {
                    index += 2;
                    continue;
                }
                _ => {
                    out.push(char::from(INTERNAL_MARKER_PREFIX));
                    index += 1;
                    continue;
                }
            }
        }
        let ch = text[index..]
            .chars()
            .next()
            .expect("valid utf-8 boundaries");
        out.push(ch);
        index += ch.len_utf8();
    }
    Cow::Owned(out)
}

/// Decode internal provenance markers back to the original rendered text for
/// policy-visible target evidence and action descriptions.
pub(crate) fn decode_internal_markers(text: &str) -> String {
    let bytes = text.as_bytes();
    if !bytes.contains(&INTERNAL_MARKER_PREFIX) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == INTERNAL_MARKER_PREFIX {
            match bytes.get(index + 1).copied() {
                Some(code) if code == INTERNAL_MARKER_PREFIX => {
                    out.push(char::from(INTERNAL_MARKER_PREFIX));
                    index += 2;
                    continue;
                }
                Some(code) => {
                    if let Some(ch) = marker_char(code) {
                        out.push(ch);
                        index += 2;
                        continue;
                    }
                }
                None => {}
            }
            out.push(char::from(INTERNAL_MARKER_PREFIX));
            index += 1;
            continue;
        }
        let ch = text[index..]
            .chars()
            .next()
            .expect("valid utf-8 boundaries");
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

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

    /// Return the end of an expansion that may be treated as structured during
    /// sanitization. Literal-looking expansion spans containing URL-sensitive
    /// delimiters are treated as literal text so their internal `@`, `?`, and
    /// `#` bytes remain visible as delimiters. One-byte special parameters are
    /// handled conservatively only when `ambiguous_specials` is set.
    fn sanitized_expansion_end(&mut self, start: usize, ambiguous_specials: bool) -> Option<usize> {
        let end = self.expansion_end(start)?;
        let bytes = self.text.as_bytes();
        if end == start + 2 && bytes[start] == b'$' {
            return if ambiguous_specials { None } else { Some(end) };
        }
        if bytes[start..end]
            .iter()
            .any(|byte| matches!(byte, b'@' | b'?' | b'#'))
        {
            return None;
        }
        Some(end)
    }

    /// Return the first byte in `delimiters` outside structured expansions,
    /// treating literal expansion-looking spans with sensitive delimiters as
    /// literal text.
    pub(crate) fn first_sanitized_delimiter(
        &mut self,
        delimiters: &[u8],
        ambiguous_specials: bool,
    ) -> Option<usize> {
        let bytes = self.text.as_bytes();
        let mut index = 0usize;
        while index < bytes.len() {
            if let Some(end) = self.sanitized_expansion_end(index, ambiguous_specials) {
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

    /// Split `authority[rest]` for action redaction, treating literal
    /// expansion-looking spans with sensitive delimiters as literal text.
    pub(crate) fn authority_bounds_sanitized(
        &mut self,
        start: usize,
        ambiguous_specials: bool,
    ) -> (usize, Option<usize>) {
        let bytes = self.text.as_bytes();
        let mut end = bytes.len();
        let mut last_at = None;
        let mut index = start;
        while index < bytes.len() {
            if let Some(expansion_end) = self.sanitized_expansion_end(index, ambiguous_specials) {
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
        (end, last_at)
    }

    /// Split `authority[rest]` starting at `start`, returning the absolute
    /// authority end offset and the last `@` offset. Expansions are skipped
    /// using this scanner's shared end-position tables. When
    /// `conservative_specials` is set, `/`, `?`, and `#` inside one-byte
    /// special parameter spellings are treated as potential literal
    /// delimiters for sanitization; `@` inside `$@` is always treated as a
    /// userinfo delimiter candidate.
    pub(crate) fn authority_bounds_from(
        &mut self,
        start: usize,
        conservative_specials: bool,
    ) -> (usize, Option<usize>) {
        let text = self.text;
        let bytes = text.as_bytes();
        let mut end = bytes.len();
        let mut last_at = None;
        let mut index = start;
        while index < bytes.len() {
            if let Some(expansion_end) = self.expansion_end(index) {
                if expansion_end == index + 2 && bytes[index] == b'$' {
                    let special = bytes[index + 1];
                    if special == b'@' {
                        last_at = Some(index + 1);
                        index = expansion_end;
                        continue;
                    }
                    if conservative_specials && matches!(special, b'/' | b'?' | b'#') {
                        end = index + 1;
                        break;
                    }
                }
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
        (end, last_at)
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

/// Like [`first_delimiter_outside_expansions`], but treats literal
/// expansion-looking spans containing `@`/`?`/`#` as literal text and
/// optionally treats one-byte special parameters as delimiters.
pub(crate) fn first_sanitized_delimiter_outside_expansions(
    text: &str,
    delimiters: &[u8],
    ambiguous_specials: bool,
) -> Option<usize> {
    DynamicExpansionScanner::new(text).first_sanitized_delimiter(delimiters, ambiguous_specials)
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
    let mut scanner = DynamicExpansionScanner::new(text);
    let (end, last_at) = scanner.authority_bounds_from(0, false);
    authority_split_from_bounds(text, end, last_at)
}

/// Split an authority for action redaction. Literal expansion-looking spans
/// containing sensitive delimiters are scanned as literal text; one-byte
/// special parameters are treated as delimiters only when
/// `ambiguous_specials` is set.
pub(crate) fn split_authority_for_redaction(
    text: &str,
    ambiguous_specials: bool,
) -> AuthoritySplit<'_> {
    let mut scanner = DynamicExpansionScanner::new(text);
    let (end, last_at) = scanner.authority_bounds_sanitized(0, ambiguous_specials);
    authority_split_from_bounds(text, end, last_at)
}

pub(crate) fn authority_split_from_bounds(
    text: &str,
    end: usize,
    last_at: Option<usize>,
) -> AuthoritySplit<'_> {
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
