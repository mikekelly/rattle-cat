//! Text encodings of the wire (docs/WIRE.md "Encodings"): base64url without padding (nonces,
//! challenge tokens, the finalize CSR), standard base64 in 64-character lines for the **interim**
//! F-local PEM encoder (to be replaced by C's strict PEM at F-M5), decimal indices, RFC 3339 UTC
//! timestamps and IMF-fixdates. Tested only.

const B64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64STD: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_with(out: &mut Vec<u8>, bytes: &[u8], table: &[u8], pad: bool) {
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(table[((n >> 18) & 63) as usize]);
        out.push(table[((n >> 12) & 63) as usize]);
        out.push(table[((n >> 6) & 63) as usize]);
        out.push(table[(n & 63) as usize]);
        i += 3;
    }
    let rest = bytes.len() - i;
    if rest == 1 {
        let n = (bytes[i] as u32) << 16;
        out.push(table[((n >> 18) & 63) as usize]);
        out.push(table[((n >> 12) & 63) as usize]);
        if pad {
            out.push(b'=');
            out.push(b'=');
        }
    } else if rest == 2 {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
        out.push(table[((n >> 18) & 63) as usize]);
        out.push(table[((n >> 12) & 63) as usize]);
        out.push(table[((n >> 6) & 63) as usize]);
        if pad {
            out.push(b'=');
        }
    }
}

/// base64url without padding (RFC 4648 §5).
pub fn b64url(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_with(&mut out, bytes, B64URL, false);
    out
}

fn b64url_value(c: u8) -> Option<u32> {
    if c >= b'A' && c <= b'Z' {
        Some((c - b'A') as u32)
    } else if c >= b'a' && c <= b'z' {
        Some((c - b'a') as u32 + 26)
    } else if c >= b'0' && c <= b'9' {
        Some((c - b'0') as u32 + 52)
    } else if c == b'-' {
        Some(62)
    } else if c == b'_' {
        Some(63)
    } else {
        None
    }
}

/// Canonical base64url without padding: `None` for another alphabet, a length of 1 mod 4, or
/// non-zero trailing bits (so that each byte string has exactly one text).
pub fn b64url_decode(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < text.len() {
        let take = if text.len() - i >= 4 { 4 } else { text.len() - i };
        let mut n: u32 = 0;
        let mut j = 0;
        while j < 4 {
            let v = if j < take {
                match b64url_value(text[i + j]) {
                    Some(v) => v,
                    None => return None,
                }
            } else {
                0
            };
            n = (n << 6) | v;
            j += 1;
        }
        out.push(((n >> 16) & 255) as u8);
        if take >= 3 {
            out.push(((n >> 8) & 255) as u8);
        } else if (n >> 8) & 255 != 0 || (n & 255) != 0 {
            return None;
        }
        if take == 4 {
            out.push((n & 255) as u8);
        } else if take == 3 && (n & 255) != 0 {
            return None;
        }
        i += take;
    }
    Some(out)
}

/// The **interim** F-local PEM encoder of one certificate (RFC 7468 §5 strict form: 64-character
/// lines, LF line ends). Replaced by C's PEM encoder when it lands (F-M5).
pub fn pem_certificate(out: &mut Vec<u8>, der: &[u8]) {
    out.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
    let mut text = Vec::new();
    encode_with(&mut text, der, B64STD, true);
    let mut i = 0;
    while i < text.len() {
        let end = if i + 64 < text.len() { i + 64 } else { text.len() };
        out.extend_from_slice(&text[i..end]);
        out.push(b'\n');
        i = end;
    }
    out.extend_from_slice(b"-----END CERTIFICATE-----\n");
}

/// The decimal digits of `n`, without leading zeros.
pub fn push_decimal(out: &mut Vec<u8>, n: u64) {
    let mut digits: Vec<u8> = Vec::new();
    let mut v = n;
    loop {
        digits.push(b'0' + (v % 10) as u8);
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while let Some(d) = digits.pop() {
        out.push(d);
    }
}

fn push2(out: &mut Vec<u8>, n: u64) {
    out.push(b'0' + (n / 10 % 10) as u8);
    out.push(b'0' + (n % 10) as u8);
}

/// Days since 1970-01-01 to (year, month, day) (the proleptic Gregorian calendar).
fn civil(days: u64) -> (u64, u64, u64) {
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// RFC 3339 UTC, `YYYY-MM-DDTHH:MM:SSZ` (years 1970–9999).
pub fn push_rfc3339(out: &mut Vec<u8>, t: u64) {
    let (y, m, d) = civil(t / 86400);
    let s = t % 86400;
    push2(out, y / 100);
    push2(out, y % 100);
    out.push(b'-');
    push2(out, m);
    out.push(b'-');
    push2(out, d);
    out.push(b'T');
    push2(out, s / 3600);
    out.push(b':');
    push2(out, s / 60 % 60);
    out.push(b':');
    push2(out, s % 60);
    out.push(b'Z');
}

const DAYS: &[u8] = b"ThuFriSatSunMonTueWed";
const MONTHS: &[u8] = b"JanFebMarAprMayJunJulAugSepOctNovDec";

/// An IMF-fixdate (RFC 9110 §5.6.7), `Sun, 06 Nov 1994 08:49:37 GMT`.
pub fn imf_fixdate(t: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let days = t / 86400;
    let (y, m, d) = civil(days);
    let w = (days % 7) as usize;
    out.extend_from_slice(&DAYS[3 * w..3 * w + 3]);
    out.extend_from_slice(b", ");
    push2(&mut out, d);
    out.push(b' ');
    let mi = (m - 1) as usize;
    out.extend_from_slice(&MONTHS[3 * mi..3 * mi + 3]);
    out.push(b' ');
    push2(&mut out, y / 100);
    push2(&mut out, y % 100);
    out.push(b' ');
    let s = t % 86400;
    push2(&mut out, s / 3600);
    out.push(b':');
    push2(&mut out, s / 60 % 60);
    out.push(b':');
    push2(&mut out, s % 60);
    out.extend_from_slice(b" GMT");
    out
}
