//! Routing (docs/WIRE.md "Routes"): the origin-form request target of PROFILE.md's paths, and
//! the orders list's `cursor` query (PLAN.md §R "Orders list pagination"). Tested (stage 3,
//! `tests/memrun.py`); the dispatcher's proofs do not rest on it: the URL that `authenticate`
//! compares with the JWS `url` is the base followed by the target's exact bytes.

use cat_auth::Target;

/// What a request target names.
pub enum Endpoint {
    /// `/directory`
    Directory,
    /// `/acme/new-nonce`
    NewNonce,
    /// an authenticated ACME resource; for the orders list, the page's cursor (`None` for the
    /// first page)
    Acme(Target, Option<usize>),
    /// the orders list with a query that is not `cursor=N` (N decimal, no leading zero, N > 0)
    BadQuery,
    /// no such path
    Unknown,
}

fn starts(t: &[u8], p: &[u8]) -> bool {
    t.len() >= p.len() && &t[..p.len()] == p
}

/// A decimal index without leading zeros, below 2^32.
pub fn index(t: &[u8]) -> Option<usize> {
    if t.is_empty() || t.len() > 9 {
        return None;
    }
    if t[0] == b'0' && t.len() > 1 {
        return None;
    }
    let mut v: usize = 0;
    for &c in t {
        if c < b'0' || c > b'9' {
            return None;
        }
        v = v * 10 + (c - b'0') as usize;
    }
    Some(v)
}

fn split_query(t: &[u8]) -> (&[u8], Option<&[u8]>) {
    let mut i = 0;
    while i < t.len() {
        if t[i] == b'?' {
            return (&t[..i], Some(&t[i + 1..]));
        }
        i += 1;
    }
    (t, None)
}

/// `/acme/{kind}/{n}` or `/acme/{kind}/{n}/{tail}`: (n, tail).
fn numbered<'a>(path: &'a [u8], kind: &[u8]) -> Option<(usize, &'a [u8])> {
    if !starts(path, kind) {
        return None;
    }
    let rest = &path[kind.len()..];
    let mut i = 0;
    while i < rest.len() && rest[i] != b'/' {
        i += 1;
    }
    match index(&rest[..i]) {
        Some(n) => Some((n, &rest[i..])),
        None => None,
    }
}

/// The endpoint that a request target names.
pub fn route(target: &[u8]) -> Endpoint {
    let (path, query) = split_query(target);
    if path == b"/directory" {
        return if query.is_none() { Endpoint::Directory } else { Endpoint::Unknown };
    }
    if path == b"/acme/new-nonce" {
        return if query.is_none() { Endpoint::NewNonce } else { Endpoint::Unknown };
    }
    let fixed = if path == b"/acme/new-account" {
        Some(Target::NewAccount)
    } else if path == b"/acme/new-order" {
        Some(Target::NewOrder)
    } else {
        None
    };
    if let Some(t) = fixed {
        return if query.is_none() { Endpoint::Acme(t, None) } else { Endpoint::Unknown };
    }
    if let Some((a, tail)) = numbered(path, b"/acme/acct/") {
        if tail.is_empty() {
            return if query.is_none() { Endpoint::Acme(Target::Account(a), None) } else { Endpoint::Unknown };
        }
        if tail == b"/orders" {
            return match query {
                None => Endpoint::Acme(Target::Orders(a), None),
                Some(q) => {
                    if starts(q, b"cursor=") {
                        match index(&q[7..]) {
                            Some(n) => {
                                if n == 0 { Endpoint::BadQuery } else { Endpoint::Acme(Target::Orders(a), Some(n)) }
                            }
                            None => Endpoint::BadQuery,
                        }
                    } else {
                        Endpoint::BadQuery
                    }
                }
            };
        }
        return Endpoint::Unknown;
    }
    if query.is_some() {
        return Endpoint::Unknown;
    }
    if let Some((o, tail)) = numbered(path, b"/acme/order/") {
        if tail.is_empty() {
            return Endpoint::Acme(Target::Order(o), None);
        }
        if tail == b"/finalize" {
            return Endpoint::Acme(Target::Finalize(o), None);
        }
        return Endpoint::Unknown;
    }
    if let Some((z, tail)) = numbered(path, b"/acme/authz/") {
        return if tail.is_empty() { Endpoint::Acme(Target::Authz(z), None) } else { Endpoint::Unknown };
    }
    if let Some((c, tail)) = numbered(path, b"/acme/chall/") {
        return if tail.is_empty() { Endpoint::Acme(Target::Challenge(c), None) } else { Endpoint::Unknown };
    }
    if let Some((k, tail)) = numbered(path, b"/acme/cert/") {
        return if tail.is_empty() { Endpoint::Acme(Target::Cert(k), None) } else { Endpoint::Unknown };
    }
    Endpoint::Unknown
}
