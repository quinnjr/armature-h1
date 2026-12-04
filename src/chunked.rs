//! Chunked transfer-coding decoder (RFC 9112 section 7.1).
//!
//! The decoder consumes from the front of a [`Bytes`] and emits [`Data`] events
//! that are slices of that same buffer, so decoding copies nothing.
//!
//! Line endings are strict CRLF here for the same reason they are in
//! [`crate::parse`]: a chunk-size line a peer reads differently from us is a
//! request-smuggling vector.
//!
//! [`Data`]: ChunkEvent::Data

use crate::header::{HeaderId, HeaderVec};
use crate::{ByteStr, Limits};
use bytes::{Buf, Bytes};

/// The maximum hex digits allowed in a chunk size.
///
/// A `u64` tops out at 16 hex digits; more than that cannot be represented and
/// is treated as an attack rather than rounded down.
const MAX_SIZE_DIGITS: usize = 16;

/// Something the decoder produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChunkEvent {
    /// Body bytes. May be a partial chunk when the whole chunk has not arrived.
    Data(Bytes),
    /// A non-empty trailer section, after the terminating zero-length chunk.
    ///
    /// **Only emitted when trailers are actually present.** An empty trailer
    /// section — the overwhelmingly common case — goes straight to [`End`], because
    /// boxing an empty `HeaderVec` to announce that there is nothing in it would
    /// put an allocation on the steady-state path for no information.
    ///
    /// Boxed because an inline [`HeaderVec`] is about a kilobyte, and paying that
    /// on every `Data` event would be backwards. Trailers are off the hot path;
    /// `Data` is not.
    ///
    /// [`End`]: ChunkEvent::End
    Trailers(Box<HeaderVec>),
    /// The body is complete. Terminal.
    End,
}

/// A malformed or oversized chunked body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ChunkedError {
    /// A chunk size that was empty or not hexadecimal.
    #[error("malformed chunk size")]
    BadSize,
    /// A chunk size too large to represent.
    #[error("chunk size overflow")]
    SizeOverflow,
    /// A line not terminated by CRLF.
    #[error("missing CRLF")]
    MissingCrlf,
    /// The decoded body exceeded `Limits::max_body_bytes`.
    #[error("body too large")]
    BodyTooLarge,
    /// A malformed trailer field.
    #[error("malformed trailer field")]
    BadTrailer,
    /// A trailer field RFC 9110 section 6.5.1 forbids.
    #[error("forbidden trailer field")]
    ForbiddenTrailer,
    /// A chunk extension containing invalid bytes.
    #[error("malformed chunk extension")]
    BadExtension,
    /// The trailer section exceeded `Limits::max_head_bytes`.
    #[error("trailer section too large")]
    TrailerTooLarge,
}

impl ChunkedError {
    /// The status code to answer with before closing the connection.
    #[inline]
    pub fn status(&self) -> u16 {
        match self {
            ChunkedError::BodyTooLarge => 413,
            _ => 400,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Awaiting a chunk-size line.
    Size,
    /// Awaiting `remaining` more body bytes.
    Data,
    /// Awaiting the CRLF that follows chunk data.
    DataCrlf,
    /// Awaiting trailer lines.
    Trailers,
    /// Trailers emitted; only `End` remains.
    Ending,
    /// Terminal.
    Done,
}

/// An incremental chunked-body decoder.
///
/// Feed it bytes with [`poll`](Self::poll); it consumes what it can and returns
/// `Ok(None)` when it needs more.
#[derive(Debug)]
pub struct ChunkedDecoder {
    state: State,
    /// Body bytes still expected in the current chunk.
    remaining: u64,
    /// Total body bytes decoded so far.
    decoded: u64,
    max_body: u64,
    max_trailer: usize,
    /// Trailer fields allowed, as `Limits::max_headers` bounds head fields.
    max_trailers: usize,
    trailer_bytes: usize,
    /// Allocated on the first trailer field, which almost no body has: held
    /// inline, the array made every decoder — and every request body, which
    /// carries one — over a kilobyte to move.
    trailers: Option<Box<HeaderVec>>,
}

impl ChunkedDecoder {
    /// Create a decoder bounded by `limits`.
    pub fn new(limits: &Limits) -> Self {
        Self {
            state: State::Size,
            remaining: 0,
            decoded: 0,
            max_body: limits.max_body_bytes,
            max_trailer: limits.max_head_bytes,
            max_trailers: limits.max_headers,
            trailer_bytes: 0,
            trailers: None,
        }
    }

    /// Total body bytes decoded so far.
    ///
    /// Checked against `Limits::max_body_bytes` as data arrives, not merely as
    /// declared, so a body that lies about its chunk sizes is still bounded.
    #[inline]
    pub fn decoded_len(&self) -> u64 {
        self.decoded
    }

    /// Whether the body is complete.
    #[inline]
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// Consume from the front of `buf` and produce the next event.
    ///
    /// Returns `Ok(None)` when more input is needed. `Data` payloads are slices
    /// of `buf`, so no body byte is copied.
    pub fn poll(&mut self, buf: &mut Bytes) -> Result<Option<ChunkEvent>, ChunkedError> {
        loop {
            match self.state {
                State::Done => return Ok(Some(ChunkEvent::End)),

                State::Ending => {
                    self.state = State::Done;
                    return Ok(Some(ChunkEvent::End));
                }

                State::Size => {
                    let Some((content_len, consumed)) =
                        find_line(buf, MAX_SIZE_DIGITS + 256, ChunkedError::MissingCrlf)?
                    else {
                        return Ok(None);
                    };
                    let size = parse_chunk_size(&buf[..content_len])?;
                    buf.advance(consumed);

                    // The declared size is checked before any of it is read, so
                    // an oversized chunk is rejected without buffering it.
                    if self
                        .decoded
                        .checked_add(size)
                        .is_none_or(|total| total > self.max_body)
                    {
                        return Err(ChunkedError::BodyTooLarge);
                    }

                    if size == 0 {
                        self.state = State::Trailers;
                    } else {
                        self.remaining = size;
                        self.state = State::Data;
                    }
                }

                State::Data => {
                    if buf.is_empty() {
                        return Ok(None);
                    }
                    // Emit whatever has arrived, up to the rest of this chunk.
                    let take = std::cmp::min(buf.len() as u64, self.remaining) as usize;
                    let data = buf.slice(..take);
                    buf.advance(take);
                    self.remaining -= take as u64;
                    self.decoded += take as u64;
                    if self.remaining == 0 {
                        self.state = State::DataCrlf;
                    }
                    return Ok(Some(ChunkEvent::Data(data)));
                }

                State::DataCrlf => {
                    if buf.len() < 2 {
                        return Ok(None);
                    }
                    if &buf[..2] != b"\r\n" {
                        return Err(ChunkedError::MissingCrlf);
                    }
                    buf.advance(2);
                    self.state = State::Size;
                }

                State::Trailers => {
                    let Some((content_len, consumed)) =
                        find_line(buf, self.max_trailer, ChunkedError::TrailerTooLarge)?
                    else {
                        return Ok(None);
                    };

                    self.trailer_bytes += consumed;
                    if self.trailer_bytes > self.max_trailer {
                        return Err(ChunkedError::TrailerTooLarge);
                    }

                    if content_len == 0 {
                        // Empty line ends the trailer section.
                        buf.advance(consumed);
                        self.state = State::Ending;
                        let Some(trailers) = self.trailers.take() else {
                            // Nothing to report: skip the event.
                            continue;
                        };
                        return Ok(Some(ChunkEvent::Trailers(trailers)));
                    }

                    let line = buf.slice(..content_len);
                    buf.advance(consumed);
                    self.push_trailer(&line)?;
                }
            }
        }
    }

    /// Parse and record one trailer field.
    fn push_trailer(&mut self, line: &Bytes) -> Result<(), ChunkedError> {
        // obs-fold: a continuation line has no field name of its own.
        if matches!(line.first(), Some(b' ') | Some(b'\t')) {
            return Err(ChunkedError::BadTrailer);
        }

        // A trailer section is a field section like the head's, and is held to
        // the same rules: a bounded count, token names, and no control bytes
        // in values. Fields that would fail the head parser must not reach a
        // handler just because they arrived after the body.
        if self.trailers.as_ref().map_or(0, |t| t.len()) >= self.max_trailers {
            return Err(ChunkedError::BadTrailer);
        }

        let colon = memchr::memchr(b':', line).ok_or(ChunkedError::BadTrailer)?;
        let name = &line[..colon];
        if name.is_empty() {
            return Err(ChunkedError::BadTrailer);
        }
        // Whitespace between the field name and the colon is rejected in a
        // trailer for the same reason as in a header (RFC 9112 section 5.1).
        if name.last().is_some_and(|b| b.is_ascii_whitespace()) {
            return Err(ChunkedError::BadTrailer);
        }

        if !std::str::from_utf8(name).is_ok_and(crate::write::valid_field_name) {
            return Err(ChunkedError::BadTrailer);
        }

        let id = match HeaderId::from_bytes(name) {
            Some(id) => id,
            None => {
                let lowered = if name.iter().any(|b| b.is_ascii_uppercase()) {
                    Bytes::from(name.to_ascii_lowercase())
                } else {
                    line.slice_ref(name)
                };
                HeaderId::Other(ByteStr::from_utf8(lowered).map_err(|_| ChunkedError::BadTrailer)?)
            }
        };

        // Framing was decided before this trailer was read, so honoring a
        // framing field from here would be a smuggling vector.
        if id.forbidden_in_trailers() {
            return Err(ChunkedError::ForbiddenTrailer);
        }

        // Trim optional whitespace around the value without copying.
        let mut start = colon + 1;
        let mut end = line.len();
        while start < end && (line[start] == b' ' || line[start] == b'\t') {
            start += 1;
        }
        while end > start && (line[end - 1] == b' ' || line[end - 1] == b'\t') {
            end -= 1;
        }

        // RFC 9110 section 5.5: CTLs other than HTAB are not field content.
        if line[start..end]
            .iter()
            .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(ChunkedError::BadTrailer);
        }

        self.trailers
            .get_or_insert_with(|| Box::new(HeaderVec::new()))
            .push((id, line.slice(start..end)));
        Ok(())
    }
}

/// Locate a CRLF-terminated line at the front of `buf`.
///
/// Returns `(content_len, consumed)` where `content_len` excludes the CRLF and
/// `consumed` includes it. `Ok(None)` means the line is incomplete.
///
/// Strict CRLF: a bare LF is [`ChunkedError::MissingCrlf`], matching the policy
/// [`crate::parse::prescan`] applies to the message head.
///
/// `max` bounds the line's content and `too_long` is the verdict when it is
/// exceeded. The bound is enforced whether or not the terminator has arrived,
/// and both paths raise the same error, so the outcome cannot depend on how the
/// peer packetized its writes. Checking only the "no LF yet" path would invert
/// the protection: a line dribbled a byte at a time trips the limit while the
/// buffer grows, but the identical line delivered in one segment arrives with
/// its LF already present and skips the check entirely — and one segment is the
/// easy case for a sender, so the limit would constrain only the slow ones.
///
/// The caller names the error because the two line kinds answer differently: an
/// over-long size line is malformed framing, while an over-long trailer line is
/// the head-size budget running out.
fn find_line(
    buf: &Bytes,
    max: usize,
    too_long: ChunkedError,
) -> Result<Option<(usize, usize)>, ChunkedError> {
    match memchr::memchr(b'\n', buf) {
        None => {
            // A trailing CR is the terminator half-arrived, not content: the
            // complete line below is measured without it, so this must be too.
            let content = buf.len() - usize::from(buf.last() == Some(&b'\r'));
            if content > max {
                return Err(too_long);
            }
            Ok(None)
        }
        Some(i) => {
            if i == 0 || buf[i - 1] != b'\r' {
                return Err(ChunkedError::MissingCrlf);
            }
            if i - 1 > max {
                return Err(too_long);
            }
            Ok(Some((i - 1, i + 1)))
        }
    }
}

/// Parse a chunk-size line: hex digits, optionally followed by extensions.
///
/// `chunk-size [ chunk-ext ]` (RFC 9112 section 7.1.1). Extensions are not
/// interpreted, but they are held to their grammar — a byte that fits no part
/// of it means the framing is not what we think it is.
fn parse_chunk_size(line: &[u8]) -> Result<u64, ChunkedError> {
    let digits_end = line
        .iter()
        .position(|b| !b.is_ascii_hexdigit())
        .unwrap_or(line.len());
    let (digits, ext) = line.split_at(digits_end);
    // Anything but an extension's start right after the digits is a bad size,
    // not a bad extension: `5x` is a size that is not hex.
    if digits.is_empty()
        || ext
            .first()
            .is_some_and(|b| !matches!(b, b';' | b' ' | b'\t'))
    {
        return Err(ChunkedError::BadSize);
    }
    if !ext.is_empty() {
        check_chunk_ext(ext)?;
    }
    // Leading zeros carry no value, so they do not count against the digit
    // limit: `00000000000000000005` is five, not an overflow. The size line as
    // a whole is still bounded, so this cannot be stretched indefinitely.
    //
    // Accepting them does not open a parser differential with a conforming
    // peer: RFC 9112 section 7.1 gives `chunk-size = 1*HEXDIG` with no length
    // limit, and hyper — the other backend, and a common front end — reads the
    // same value. The only peer that disagrees is one that truncates a size
    // to a fixed number of digits, which already misreads every RFC-conforming
    // sender; refusing here would not make it safe.
    let significant = &digits[digits.iter().take_while(|&&b| b == b'0').count()..];
    if significant.len() > MAX_SIZE_DIGITS {
        return Err(ChunkedError::SizeOverflow);
    }

    let mut size: u64 = 0;
    for &b in significant {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err(ChunkedError::BadSize),
        };
        size = size
            .checked_mul(16)
            .and_then(|s| s.checked_add(d as u64))
            .ok_or(ChunkedError::SizeOverflow)?;
    }
    Ok(size)
}

/// Validate `chunk-ext`:
///
/// ```text
/// chunk-ext      = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
/// chunk-ext-name = token
/// chunk-ext-val  = token / quoted-string
/// ```
///
/// Anything after the size digits must parse as this, plus optional trailing
/// whitespace; a byte at or above `0x80` is accepted only inside a quoted
/// string, where `obs-text` allows it.
fn check_chunk_ext(mut ext: &[u8]) -> Result<(), ChunkedError> {
    fn bws(s: &[u8]) -> &[u8] {
        let n = s.iter().take_while(|&&b| b == b' ' || b == b'\t').count();
        &s[n..]
    }
    fn token(s: &[u8]) -> Result<&[u8], ChunkedError> {
        let n = s
            .iter()
            .take_while(|&&b| crate::header::is_tchar(b))
            .count();
        if n == 0 {
            return Err(ChunkedError::BadExtension);
        }
        Ok(&s[n..])
    }
    fn quoted(s: &[u8]) -> Result<&[u8], ChunkedError> {
        let mut i = 1; // past the opening DQUOTE
        loop {
            match s.get(i) {
                None => return Err(ChunkedError::BadExtension),
                Some(b'"') => return Ok(&s[i + 1..]),
                Some(b'\\') => match s.get(i + 1) {
                    Some(&b)
                        if b == b'\t' || b == b' ' || (0x21..=0x7e).contains(&b) || b >= 0x80 =>
                    {
                        i += 2
                    }
                    _ => return Err(ChunkedError::BadExtension),
                },
                Some(&b) if b == b'\t' || b == b' ' || (0x21..=0x7e).contains(&b) || b >= 0x80 => {
                    i += 1
                }
                Some(_) => return Err(ChunkedError::BadExtension),
            }
        }
    }

    loop {
        // Trailing whitespace before the CRLF is tolerated, as hyper — the
        // other backend — tolerates it: it cannot change where the line ends,
        // so refusing it would only split the backends for nothing.
        ext = bws(ext);
        if ext.is_empty() {
            break;
        }
        ext = ext.strip_prefix(b";").ok_or(ChunkedError::BadExtension)?;
        ext = token(bws(ext))?;
        let rest = bws(ext);
        if let Some(after_eq) = rest.strip_prefix(b"=") {
            let v = bws(after_eq);
            ext = if v.first() == Some(&b'"') {
                quoted(v)?
            } else {
                token(v)?
            };
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec() -> ChunkedDecoder {
        ChunkedDecoder::new(&Limits::default())
    }

    /// Drain every event the decoder can produce from `raw` in one pass.
    fn drain(d: &mut ChunkedDecoder, raw: &'static [u8]) -> Result<Vec<ChunkEvent>, ChunkedError> {
        let mut buf = Bytes::from_static(raw);
        let mut out = Vec::new();
        while let Some(ev) = d.poll(&mut buf)? {
            let end = ev == ChunkEvent::End;
            out.push(ev);
            if end {
                break;
            }
        }
        Ok(out)
    }

    fn data(s: &'static str) -> ChunkEvent {
        ChunkEvent::Data(Bytes::from_static(s.as_bytes()))
    }

    #[test]
    fn decodes_a_single_chunk() {
        let events = drain(&mut dec(), b"5\r\nhello\r\n0\r\n\r\n").unwrap();
        assert_eq!(events, vec![data("hello"), ChunkEvent::End]);
    }

    #[test]
    fn decodes_multiple_chunks() {
        let events = drain(&mut dec(), b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap();
        assert_eq!(events, vec![data("abc"), data("de"), ChunkEvent::End]);
    }

    /// Data events must be slices of the input, not copies.
    #[test]
    fn data_events_share_the_input_buffer() {
        let raw = Bytes::from_static(b"5\r\nhello\r\n0\r\n\r\n");
        let base = raw.as_ptr() as usize;
        let mut buf = raw.clone();
        let mut d = dec();
        let ChunkEvent::Data(payload) = d.poll(&mut buf).unwrap().unwrap() else {
            panic!("expected Data");
        };
        let addr = payload.as_ptr() as usize;
        assert!(
            addr >= base && addr < base + raw.len(),
            "chunk data must point into the input buffer, not a copy"
        );
    }

    #[test]
    fn handles_split_across_reads() {
        let raw = b"5\r\nhello\r\n0\r\n\r\n";
        let mut d = dec();
        let mut buf = Bytes::new();
        let mut collected = Vec::new();
        let mut payload = Vec::new();

        for &byte in raw {
            // Append one byte at a time, mimicking a socket dribbling input.
            let mut next = Vec::from(&buf[..]);
            next.push(byte);
            buf = Bytes::from(next);
            while let Some(ev) = d.poll(&mut buf).unwrap() {
                if let ChunkEvent::Data(b) = &ev {
                    payload.extend_from_slice(b);
                }
                let end = ev == ChunkEvent::End;
                collected.push(ev);
                if end {
                    break;
                }
            }
        }

        assert_eq!(payload, b"hello");
        assert!(collected.contains(&ChunkEvent::End));
    }

    #[test]
    fn hex_size_is_case_insensitive() {
        let upper = drain(
            &mut dec(),
            b"1F\r\n0123456789012345678901234567890\r\n0\r\n\r\n",
        );
        let lower = drain(
            &mut dec(),
            b"1f\r\n0123456789012345678901234567890\r\n0\r\n\r\n",
        );
        assert_eq!(upper.unwrap(), lower.unwrap());
    }

    #[test]
    fn leading_zeros_do_not_count_against_the_size_digit_limit() {
        let events = drain(&mut dec(), b"00000000000000000005\r\nhello\r\n0\r\n\r\n").unwrap();
        assert_eq!(events[0], data("hello"));
        assert_eq!(
            drain(&mut dec(), b"00011111111111111111\r\n"),
            Err(ChunkedError::SizeOverflow)
        );
    }

    /// RFC 9112 section 7.1.1: extensions follow their grammar, with BWS
    /// around the separators and obs-text only inside a quoted value.
    #[test]
    fn accepts_extensions_that_follow_the_grammar() {
        for raw in [
            &b"5;a\r\nhello\r\n0\r\n\r\n"[..],
            b"5 ; a = b ;c\r\nhello\r\n0\r\n\r\n",
            b"5;a=\"q \\\" \xe9\"\r\nhello\r\n0\r\n\r\n",
            b"5\t;a=b\r\nhello\r\n0\r\n\r\n",
            b"5 \r\nhello\r\n0\r\n\r\n",
            b"5;a=b \t\r\nhello\r\n0\r\n\r\n",
        ] {
            let events = drain(&mut dec(), raw).unwrap_or_else(|e| panic!("{raw:?}: {e:?}"));
            assert_eq!(events[0], data("hello"), "{raw:?}");
        }
    }

    #[test]
    fn rejects_extensions_outside_the_grammar() {
        for raw in [
            &b"5;\xe9\r\nhello\r\n0\r\n\r\n"[..],
            b"5;a=\xe9\r\nhello\r\n0\r\n\r\n",
            b"5;\r\nhello\r\n0\r\n\r\n",
            b"5;a=\r\nhello\r\n0\r\n\r\n",
            b"5;a=\"open\r\nhello\r\n0\r\n\r\n",
            b"5;a b\r\nhello\r\n0\r\n\r\n",
            b"5;a=\"\x01\"\r\nhello\r\n0\r\n\r\n",
            b"5 x\r\nhello\r\n0\r\n\r\n",
        ] {
            assert_eq!(
                drain(&mut dec(), raw),
                Err(ChunkedError::BadExtension),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn skips_chunk_extensions() {
        let events = drain(&mut dec(), b"5;name=value\r\nhello\r\n0\r\n\r\n").unwrap();
        assert_eq!(events[0], data("hello"));
    }

    /// Decode `raw` delivered in one segment; `Ok` on `End` or on running out.
    ///
    /// `poll` reports `End` for as long as it is asked once the body is
    /// complete, so this and [`verdict_dribbled`] stop there rather than
    /// spinning on it.
    fn verdict_whole(raw: &[u8]) -> Result<(), ChunkedError> {
        let mut d = dec();
        let mut buf = Bytes::from(raw.to_vec());
        loop {
            match d.poll(&mut buf) {
                Err(e) => return Err(e),
                Ok(Some(ChunkEvent::End)) | Ok(None) => return Ok(()),
                Ok(Some(_)) => {}
            }
        }
    }

    /// Decode `raw` delivered one byte per read.
    fn verdict_dribbled(raw: &[u8]) -> Result<(), ChunkedError> {
        let mut d = dec();
        let mut buf = Bytes::new();
        let mut fed = 0;
        loop {
            match d.poll(&mut buf) {
                Err(e) => return Err(e),
                Ok(Some(ChunkEvent::End)) => return Ok(()),
                Ok(Some(_)) => continue,
                Ok(None) => {}
            }
            if fed == raw.len() {
                return Ok(());
            }
            let mut next = Vec::with_capacity(buf.len() + 1);
            next.extend_from_slice(&buf);
            next.push(raw[fed]);
            buf = Bytes::from(next);
            fed += 1;
        }
    }

    /// A size line of exactly the bound is accepted however it arrives. Read a
    /// byte at a time, its CR lands before its LF; that CR is the terminator in
    /// flight, not line content, and counting it rejected a line one segment
    /// would have accepted (found by the `chunked` fuzz target).
    #[test]
    fn size_line_at_the_bound_is_accepted_however_it_is_split() {
        let mut raw = Vec::from(*b"0;");
        raw.resize(MAX_SIZE_DIGITS + 256, b'x');
        raw.extend_from_slice(b"\r\n\r\n");

        assert_eq!(verdict_whole(&raw), Ok(()));
        assert_eq!(verdict_dribbled(&raw), Ok(()));
    }

    /// The size-line bound must not depend on how the peer packetized its
    /// writes. Feeding an over-long chunk extension one byte at a time trips the
    /// limit while the buffer grows; delivering the identical bytes in a single
    /// segment must reach the same verdict, not sail past because the LF is
    /// already present when the line is first examined.
    #[test]
    fn over_long_chunk_extension_is_rejected_however_it_is_split() {
        let mut raw = Vec::from(*b"0;");
        raw.resize(2 + MAX_SIZE_DIGITS + 256 + 1, b'x');
        raw.extend_from_slice(b"\r\n\r\n");

        let whole = verdict_whole(&raw);
        let dribbled = verdict_dribbled(&raw);

        assert_eq!(
            dribbled,
            Err(ChunkedError::MissingCrlf),
            "a size line longer than the bound must be rejected"
        );
        assert_eq!(
            whole, dribbled,
            "the same bytes in one segment must reach the same verdict"
        );
    }

    #[test]
    fn parses_trailers() {
        let events = drain(&mut dec(), b"0\r\nEtag: x\r\n\r\n").unwrap();
        let ChunkEvent::Trailers(t) = &events[0] else {
            panic!("expected Trailers, got {:?}", events[0]);
        };
        assert_eq!(crate::header::get_str(t, &HeaderId::Etag), Some("x"));
    }

    #[test]
    fn rejects_non_hex_size() {
        assert_eq!(
            drain(&mut dec(), b"zz\r\nhello\r\n"),
            Err(ChunkedError::BadSize)
        );
    }

    #[test]
    fn rejects_empty_size() {
        assert_eq!(
            drain(&mut dec(), b"\r\nhello\r\n"),
            Err(ChunkedError::BadSize)
        );
    }

    #[test]
    fn rejects_size_overflow() {
        assert_eq!(
            drain(&mut dec(), b"11111111111111111\r\n"),
            Err(ChunkedError::SizeOverflow)
        );
    }

    #[test]
    fn rejects_missing_crlf_after_data() {
        assert_eq!(
            drain(&mut dec(), b"5\r\nhelloXX\r\n0\r\n\r\n"),
            Err(ChunkedError::MissingCrlf)
        );
    }

    /// Strict CRLF, matching the message-head policy: a bare LF in framing is a
    /// smuggling vector, not a leniency to extend.
    #[test]
    fn rejects_bare_lf_in_framing() {
        assert_eq!(
            drain(&mut dec(), b"5\nhello\r\n0\r\n\r\n"),
            Err(ChunkedError::MissingCrlf)
        );
    }

    #[test]
    fn enforces_running_body_limit() {
        let limits = Limits {
            max_body_bytes: 4,
            ..Default::default()
        };
        let mut d = ChunkedDecoder::new(&limits);
        assert_eq!(
            drain(&mut d, b"5\r\nhello\r\n0\r\n\r\n"),
            Err(ChunkedError::BodyTooLarge)
        );
    }

    #[test]
    fn enforces_body_limit_across_chunks() {
        let limits = Limits {
            max_body_bytes: 4,
            ..Default::default()
        };
        let mut d = ChunkedDecoder::new(&limits);
        assert_eq!(
            drain(&mut d, b"2\r\nab\r\n2\r\ncd\r\n2\r\nef\r\n0\r\n\r\n"),
            Err(ChunkedError::BodyTooLarge)
        );
    }

    /// RFC 9110 section 6.5.1. Framing was already decided before the trailer
    /// section was read, so honoring one from here is a smuggling vector.
    #[test]
    fn rejects_forbidden_trailer_fields() {
        assert_eq!(
            drain(&mut dec(), b"0\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Err(ChunkedError::ForbiddenTrailer)
        );
        assert_eq!(
            drain(&mut dec(), b"0\r\nContent-Length: 5\r\n\r\n"),
            Err(ChunkedError::ForbiddenTrailer)
        );
        assert_eq!(
            drain(&mut dec(), b"0\r\nHost: evil\r\n\r\n"),
            Err(ChunkedError::ForbiddenTrailer)
        );
    }

    #[test]
    fn rejects_obs_fold_in_trailers() {
        assert_eq!(
            drain(&mut dec(), b"0\r\nEtag: a\r\n b\r\n\r\n"),
            Err(ChunkedError::BadTrailer)
        );
    }

    #[test]
    fn rejects_whitespace_before_colon_in_trailers() {
        assert_eq!(
            drain(&mut dec(), b"0\r\nEtag : a\r\n\r\n"),
            Err(ChunkedError::BadTrailer)
        );
    }

    #[test]
    fn rejects_trailer_without_colon() {
        assert_eq!(
            drain(&mut dec(), b"0\r\nnonsense\r\n\r\n"),
            Err(ChunkedError::BadTrailer)
        );
    }

    /// Trailer names are tokens, as head field names are.
    #[test]
    fn rejects_a_non_token_trailer_name() {
        for raw in [
            &b"0\r\nx y: a\r\n\r\n"[..],
            b"0\r\nx\x0b: a\r\n\r\n",
            b"0\r\nx\"q: a\r\n\r\n",
        ] {
            assert_eq!(
                drain(&mut dec(), raw),
                Err(ChunkedError::BadTrailer),
                "{raw:?}"
            );
        }
    }

    /// No control bytes but HTAB in a trailer value.
    #[test]
    fn rejects_control_bytes_in_a_trailer_value() {
        for raw in [
            &b"0\r\nEtag: a\rb\r\n\r\n"[..],
            b"0\r\nEtag: a\0b\r\n\r\n",
            b"0\r\nEtag: a\x7fb\r\n\r\n",
        ] {
            assert_eq!(
                drain(&mut dec(), raw),
                Err(ChunkedError::BadTrailer),
                "{raw:?}"
            );
        }
        assert!(drain(&mut dec(), b"0\r\nEtag: a\tb\r\n\r\n").is_ok());
    }

    /// The trailer count is bounded by `max_headers`, not only by bytes.
    #[test]
    fn enforces_the_trailer_count_limit() {
        let limits = Limits {
            max_headers: 2,
            ..Default::default()
        };
        assert!(
            drain(
                &mut ChunkedDecoder::new(&limits),
                b"0\r\na: 1\r\nb: 2\r\n\r\n"
            )
            .is_ok()
        );
        assert_eq!(
            drain(
                &mut ChunkedDecoder::new(&limits),
                b"0\r\na: 1\r\nb: 2\r\nc: 3\r\n\r\n"
            ),
            Err(ChunkedError::BadTrailer)
        );
    }

    #[test]
    fn enforces_trailer_size_limit() {
        let limits = Limits {
            max_head_bytes: 8,
            ..Default::default()
        };
        let mut d = ChunkedDecoder::new(&limits);
        assert_eq!(
            drain(&mut d, b"0\r\nEtag: aaaaaaaaaaaaaaaaaaaa\r\n\r\n"),
            Err(ChunkedError::TrailerTooLarge)
        );
    }

    /// The trailer bound must not depend on how the peer packetized its
    /// writes, mirroring `over_long_chunk_extension_is_rejected_however_it_is_split`
    /// for the size line. Feeding an over-long trailer line one byte at a
    /// time trips the limit while the buffer grows; delivering the identical
    /// bytes whole, or split at a couple of other points, must reach the
    /// same verdict.
    #[test]
    fn over_long_trailer_is_rejected_however_it_is_split() {
        let limits = Limits {
            max_head_bytes: 8,
            ..Default::default()
        };

        let mut raw = Vec::from(*b"0\r\nEtag: ");
        raw.resize(raw.len() + limits.max_head_bytes + 256, b'a');
        raw.extend_from_slice(b"\r\n\r\n");

        let run_whole = |raw: &[u8]| -> Result<(), ChunkedError> {
            let mut d = ChunkedDecoder::new(&limits);
            let mut buf = Bytes::from(raw.to_vec());
            loop {
                match d.poll(&mut buf) {
                    Err(e) => break Err(e),
                    Ok(Some(ChunkEvent::End)) | Ok(None) => break Ok(()),
                    Ok(Some(_)) => {}
                }
            }
        };

        let run_dribbled = |raw: &[u8]| -> Result<(), ChunkedError> {
            let mut d = ChunkedDecoder::new(&limits);
            let mut buf = Bytes::new();
            let mut fed = 0;
            loop {
                match d.poll(&mut buf) {
                    Err(e) => break Err(e),
                    Ok(Some(ChunkEvent::End)) => break Ok(()),
                    Ok(Some(_)) => continue,
                    Ok(None) => {}
                }
                if fed == raw.len() {
                    break Ok(());
                }
                let mut next = Vec::with_capacity(buf.len() + 1);
                next.extend_from_slice(&buf);
                next.push(raw[fed]);
                buf = Bytes::from(next);
                fed += 1;
            }
        };

        let run_split_at = |raw: &[u8], at: usize| -> Result<(), ChunkedError> {
            let mut d = ChunkedDecoder::new(&limits);
            let mut buf = Bytes::from(raw[..at].to_vec());
            loop {
                match d.poll(&mut buf) {
                    Err(e) => return Err(e),
                    Ok(Some(ChunkEvent::End)) => return Ok(()),
                    Ok(None) => break,
                    Ok(Some(_)) => {}
                }
            }
            let mut next = Vec::with_capacity(raw.len());
            next.extend_from_slice(&buf);
            next.extend_from_slice(&raw[at..]);
            buf = Bytes::from(next);
            loop {
                match d.poll(&mut buf) {
                    Err(e) => break Err(e),
                    Ok(Some(ChunkEvent::End)) | Ok(None) => break Ok(()),
                    Ok(Some(_)) => {}
                }
            }
        };

        let whole = run_whole(&raw);
        let dribbled = run_dribbled(&raw);
        let split_early = run_split_at(&raw, 4);
        let split_mid = run_split_at(&raw, raw.len() / 2);

        assert_eq!(
            dribbled,
            Err(ChunkedError::TrailerTooLarge),
            "a trailer line longer than the bound must be rejected"
        );
        assert_eq!(
            whole, dribbled,
            "the same bytes in one segment must reach the same verdict"
        );
        assert_eq!(
            split_early, dribbled,
            "splitting before the bound is reached must reach the same verdict"
        );
        assert_eq!(
            split_mid, dribbled,
            "splitting after the bound is reached must reach the same verdict"
        );
    }

    #[test]
    fn end_is_terminal() {
        let mut d = dec();
        let mut buf = Bytes::from_static(b"0\r\n\r\n");
        assert_eq!(d.poll(&mut buf).unwrap(), Some(ChunkEvent::End));
        assert!(d.is_done());
        // Further polls stay at End and consume nothing.
        let mut extra = Bytes::from_static(b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(d.poll(&mut extra).unwrap(), Some(ChunkEvent::End));
        assert_eq!(extra.len(), 18, "must not consume the next request");
    }

    #[test]
    fn zero_length_body_decodes() {
        let events = drain(&mut dec(), b"0\r\n\r\n").unwrap();
        assert_eq!(
            events,
            vec![ChunkEvent::End],
            "an empty trailer section produces no event"
        );
        assert_eq!(dec().decoded_len(), 0);
    }

    #[test]
    fn decoded_len_tracks_body_bytes() {
        let mut d = dec();
        drain(&mut d, b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap();
        assert_eq!(d.decoded_len(), 5);
    }
}
