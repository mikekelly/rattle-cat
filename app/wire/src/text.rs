//! Text encodings of the wire (docs/WIRE.md "Encodings"): base64url without padding (nonces,
//! challenge tokens, the finalize CSR) and strict PEM, both C's (F-M5); decimal indices, RFC 3339
//! UTC timestamps and IMF-fixdates (Tested only).

/// base64url without padding (RFC 4648 §5): C's `jose_b64::encode_url`.
pub fn b64url(bytes: &[u8]) -> Vec<u8> {
    jose_b64::encode_url(bytes)
}

/// Canonical base64url without padding, or `None`: C's `jose_b64::decode_url`.
pub fn b64url_decode(text: &[u8]) -> Option<Vec<u8>> {
    jose_b64::decode_url(text)
}

/// One certificate as a strict-LF PEM `CERTIFICATE` message (RFC 7468): C's
/// `jose_pem::encode_cert`.
pub fn pem_certificate(out: &mut Vec<u8>, der: &[u8]) {
    out.extend_from_slice(jose_pem::encode_cert(der).as_slice());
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
