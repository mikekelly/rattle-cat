//! The typed decoding of a CA reply for the client (CR-9 finding 4): the body is read with C's
//! bounded JSON parser (rattle-jose `jose_json::parse`, proved to compute the RFC 8259 subset of
//! PROFILE.md "JOSE profile", refusing malformed JSON, duplicate names and oversize input), and
//! the order, authorization, challenge and problem objects are read from its events by member
//! name: member order and whitespace do not matter, escapes are undone, unknown members are
//! ignored (RFC 8555 §7.1), and a known member of the wrong type, a missing required member or an
//! unknown status refuses the whole reply. Tested (src/tests.rt); the client's clauses do not
//! rest on it: `None` is "no usable reply", which the driver reports with `Client::on_lost`.

use crate::{Kind, Object, Problem, Reply, Status};
use jose_json::Event;

const JSON: &[u8] = b"application/json";
const PROBLEM_JSON: &[u8] = b"application/problem+json";
const PEM_CHAIN: &[u8] = b"application/pem-certificate-chain";
const ACME_ERROR: &[u8] = b"urn:ietf:params:acme:error:";

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a == b
}

/// The index after the value that starts at `i`, or None if no value starts there.
fn skip(evs: &[Event], i: usize) -> Option<usize> {
    let mut depth: usize = 0;
    let mut k = i;
    loop {
        match evs.get(k)? {
            Event::BeginObj | Event::BeginArr => depth += 1,
            Event::Close => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            Event::Name(_) => {
                if depth == 0 {
                    return None;
                }
            }
            _ => {}
        }
        k += 1;
        if depth == 0 {
            return Some(k);
        }
    }
}

/// The members of the object that starts at `i`: each name with the index of its value.
fn members(evs: &[Event], i: usize) -> Option<Vec<(Vec<u8>, usize)>> {
    match evs.get(i)? {
        Event::BeginObj => {}
        _ => return None,
    }
    let mut out: Vec<(Vec<u8>, usize)> = Vec::new();
    let mut k = i + 1;
    loop {
        match evs.get(k)? {
            Event::Close => return Some(out),
            Event::Name(n) => {
                let v = k + 1;
                let next = skip(evs, v)?;
                out.push((n.to_vec(), v));
                k = next;
            }
            _ => return None,
        }
    }
}

/// The value index of member `name`, if present.
fn member(ms: &[(Vec<u8>, usize)], name: &[u8]) -> Option<usize> {
    for (n, v) in ms {
        if same(n, name) {
            return Some(*v);
        }
    }
    None
}

/// The string at `v`.
fn text(evs: &[Event], v: usize) -> Option<&[u8]> {
    match evs.get(v)? {
        Event::Text(s) => Some(s.as_slice()),
        _ => None,
    }
}

/// The string member `name`: absent is `Ok(None)`, present but not a string is `Err`.
fn opt_text<'a>(evs: &'a [Event], ms: &[(Vec<u8>, usize)], name: &[u8]) -> Result<Option<&'a [u8]>, ()> {
    match member(ms, name) {
        None => Ok(None),
        Some(v) => match text(evs, v) {
            Some(s) => Ok(Some(s)),
            None => Err(()),
        },
    }
}

/// The required string member `name`.
fn req_text<'a>(evs: &'a [Event], ms: &[(Vec<u8>, usize)], name: &[u8]) -> Option<&'a [u8]> {
    text(evs, member(ms, name)?)
}

/// The strings of the array that starts at `v`.
fn texts(evs: &[Event], v: usize) -> Option<Vec<Vec<u8>>> {
    match evs.get(v)? {
        Event::BeginArr => {}
        _ => return None,
    }
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut k = v + 1;
    loop {
        match evs.get(k)? {
            Event::Close => return Some(out),
            Event::Text(s) => out.push(s.to_vec()),
            _ => return None,
        }
        k += 1;
    }
}

/// The start indices of the items of the array that starts at `v`.
fn items(evs: &[Event], v: usize) -> Option<Vec<usize>> {
    match evs.get(v)? {
        Event::BeginArr => {}
        _ => return None,
    }
    let mut out: Vec<usize> = Vec::new();
    let mut k = v + 1;
    loop {
        match evs.get(k)? {
            Event::Close => return Some(out),
            _ => {
                out.push(k);
                k = skip(evs, k)?;
            }
        }
    }
}

fn status_of(t: &[u8]) -> Option<Status> {
    if same(t, b"pending") {
        Some(Status::Pending)
    } else if same(t, b"ready") {
        Some(Status::Ready)
    } else if same(t, b"processing") {
        Some(Status::Processing)
    } else if same(t, b"valid") {
        Some(Status::Valid)
    } else if same(t, b"invalid") {
        Some(Status::Invalid)
    } else {
        None
    }
}

/// The events of a JSON object body, and its members.
fn parse_object(body: &[u8]) -> Option<(Vec<Event>, Vec<(Vec<u8>, usize)>)> {
    let evs = jose_json::parse(body)?;
    let ms = members(&evs, 0)?;
    Some((evs, ms))
}

/// An order (RFC 8555 §7.1.3; PROFILE.md: exactly one authorization in phase 1).
fn order(body: &[u8]) -> Option<Object> {
    let (evs, ms) = parse_object(body)?;
    let st = status_of(req_text(&evs, &ms, b"status")?)?;
    let authz = texts(&evs, member(&ms, b"authorizations")?)?;
    if authz.len() != 1 {
        return None;
    }
    let finalize = req_text(&evs, &ms, b"finalize")?.to_vec();
    let cert = opt_text(&evs, &ms, b"certificate").ok()?.map(|c| c.to_vec());
    let mut authz = authz;
    let a = authz.pop()?;
    Some(Object::OrderObject(st, a, finalize, cert))
}

/// An authorization (RFC 8555 §7.1.4): its status and its http-01 challenge's URL.
fn authz(body: &[u8]) -> Option<Object> {
    let (evs, ms) = parse_object(body)?;
    let st = status_of(req_text(&evs, &ms, b"status")?)?;
    let mut url: Option<Vec<u8>> = None;
    for c in items(&evs, member(&ms, b"challenges")?)? {
        let cm = members(&evs, c)?;
        let ty = req_text(&evs, &cm, b"type")?;
        let u = req_text(&evs, &cm, b"url")?;
        if same(ty, b"http-01") {
            if url.is_some() {
                return None;
            }
            url = Some(u.to_vec());
        }
    }
    Some(Object::AuthzObject(st, url))
}

/// A challenge (RFC 8555 §7.1.5): its status.
fn challenge(body: &[u8]) -> Option<Object> {
    let (evs, ms) = parse_object(body)?;
    req_text(&evs, &ms, b"type")?;
    req_text(&evs, &ms, b"url")?;
    let st = status_of(req_text(&evs, &ms, b"status")?)?;
    Some(Object::ChallengeObject(st))
}

/// A problem document's ACME error type (RFC 8555 §6.7, RFC 9457).
fn problem(body: &[u8]) -> Option<Problem> {
    let (evs, ms) = parse_object(body)?;
    let ty = req_text(&evs, &ms, b"type")?;
    if ty.len() < ACME_ERROR.len() || !same(&ty[..ACME_ERROR.len()], ACME_ERROR) {
        return Some(Problem::OtherProblem);
    }
    let name = &ty[ACME_ERROR.len()..];
    if same(name, b"badNonce") {
        Some(Problem::BadNonce)
    } else if same(name, b"unauthorized") {
        Some(Problem::Unauthorized)
    } else {
        Some(Problem::OtherProblem)
    }
}

fn is(ct: Option<&[u8]>, want: &[u8]) -> bool {
    match ct {
        Some(c) => same(c, want),
        None => false,
    }
}

/// The client's `Reply` to a request of kind `kind`, from the response's status, its
/// `Content-Type`, `Replay-Nonce` and `Location` values (the first of each) and its body; `None`
/// when the response is not one the client can read (malformed or mistyped JSON, the wrong media
/// type, a missing required member, an unknown status, a 1xx or 3xx status). The driver then calls
/// `Client::on_lost`.
pub fn decode_reply(kind: Kind, status: u16, content_type: Option<&[u8]>, replay_nonce: Option<&[u8]>,
                    location: Option<&[u8]>, body: &[u8]) -> Option<Reply> {
    let nonce = replay_nonce.map(|n| n.to_vec());
    let location = location.map(|l| l.to_vec());
    if status >= 400 && status < 600 {
        if !is(content_type, PROBLEM_JSON) {
            return None;
        }
        let p = problem(body)?;
        return Some(Reply { status, problem: p, nonce, location, object: Object::Nothing });
    }
    if status < 200 || status >= 300 {
        return None;
    }
    let object = match kind {
        Kind::NewNonce => {
            if body.len() != 0 {
                return None;
            }
            Object::Nothing
        }
        Kind::NewAccount => {
            if !is(content_type, JSON) {
                return None;
            }
            parse_object(body)?;
            Object::Nothing
        }
        Kind::NewOrder | Kind::GetOrder | Kind::Finalize => {
            if !is(content_type, JSON) {
                return None;
            }
            order(body)?
        }
        Kind::GetAuthz => {
            if !is(content_type, JSON) {
                return None;
            }
            authz(body)?
        }
        Kind::Respond => {
            if !is(content_type, JSON) {
                return None;
            }
            challenge(body)?
        }
        Kind::GetCert => {
            if !is(content_type, PEM_CHAIN) {
                return None;
            }
            Object::ChainBody(body.to_vec())
        }
    };
    Some(Reply { status, problem: Problem::NoProblem, nonce, location, object })
}
