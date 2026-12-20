//! Rendering (rattle-cat docs/PLAN.md §R; docs/WIRE.md "Responses"): A's reply, which names a
//! resource by reference, rendered from the state at the end of the dispatch; F's own refusals;
//! the directory and newNonce. Bodies and the typed head only: the dispatcher's one finalization
//! path (`cat_dispatch::finish`) adds `Link: index`, `Replay-Nonce`, `Content-Length`, `Date` and
//! `Connection: close`. Byte format: Tested (`tests/memrun.py`, WIRE.md's canonical examples).

use cat_acme::{
    AuthzStatus, ChallengeStatus, CsrError, CsrFault, HttpReply, OrderStatus, Problem, Resource, State,
};
use cat_acme::{AccountId, AuthzId, CertId, ChallengeId, OrderId};
use cat_auth::Refusal;
use crate::text::{b64url, pem_certificate, push_decimal, push_rfc3339};
use crate::{Allow, CType, Head, Rendered};

/// The orders list's page size (PROFILE.md's array limit).
pub const PAGE: usize = 16;

/// The reason phrase of a status code.
pub fn reason(status: u16) -> &'static [u8] {
    match status {
        200 => b"OK",
        201 => b"Created",
        204 => b"No Content",
        400 => b"Bad Request",
        401 => b"Unauthorized",
        403 => b"Forbidden",
        404 => b"Not Found",
        405 => b"Method Not Allowed",
        413 => b"Content Too Large",
        415 => b"Unsupported Media Type",
        _ => b"Internal Server Error",
    }
}

fn head(status: u16, ctype: CType) -> Head {
    Head { status, ctype, location: None, up: None, next: None, allow: None, www_auth: false, no_store: false }
}

fn url(base: &[u8], path: &[u8], n: Option<usize>, tail: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(base);
    out.extend_from_slice(path);
    if let Some(n) = n {
        push_decimal(&mut out, n as u64);
    }
    out.extend_from_slice(tail);
    out
}

/// `BASE/acme/acct/{a}` (an account's URL, its `kid`).
pub fn account_url(base: &[u8], a: usize) -> Vec<u8> {
    url(base, b"/acme/acct/", Some(a), b"")
}

pub fn order_url(base: &[u8], o: usize) -> Vec<u8> {
    url(base, b"/acme/order/", Some(o), b"")
}

pub fn finalize_url(base: &[u8], o: usize) -> Vec<u8> {
    url(base, b"/acme/order/", Some(o), b"/finalize")
}

pub fn authz_url(base: &[u8], z: usize) -> Vec<u8> {
    url(base, b"/acme/authz/", Some(z), b"")
}

pub fn challenge_url(base: &[u8], c: usize) -> Vec<u8> {
    url(base, b"/acme/chall/", Some(c), b"")
}

pub fn cert_url(base: &[u8], k: usize) -> Vec<u8> {
    url(base, b"/acme/cert/", Some(k), b"")
}

pub fn orders_url(base: &[u8], a: usize, cursor: Option<usize>) -> Vec<u8> {
    let mut u = url(base, b"/acme/acct/", Some(a), b"/orders");
    if let Some(n) = cursor {
        u.extend_from_slice(b"?cursor=");
        push_decimal(&mut u, n as u64);
    }
    u
}

/// A JSON string of bytes that need no escape (URLs, names, base64url, fixed details).
fn jstr(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    out.extend_from_slice(s);
    out.push(b'"');
}

fn member(out: &mut Vec<u8>, first: bool, name: &[u8]) {
    if !first {
        out.push(b',');
    }
    jstr(out, name);
    out.push(b':');
}

fn problem_body(out: &mut Vec<u8>, name: &[u8], detail: &[u8], algorithms: bool) {
    out.extend_from_slice(b"{\"type\":\"urn:ietf:params:acme:error:");
    out.extend_from_slice(name);
    out.extend_from_slice(b"\",\"detail\":");
    jstr(out, detail);
    if algorithms {
        out.extend_from_slice(b",\"algorithms\":[\"ML-DSA-65\"]");
    }
    out.push(b'}');
}

/// A problem response (`application/problem+json`).
pub fn problem(status: u16, name: &[u8], detail: &[u8]) -> Rendered {
    let mut body = Vec::new();
    problem_body(&mut body, name, detail, false);
    Rendered { head: head(status, CType::Problem), body }
}

fn csr_kind(k: CsrError) -> &'static [u8] {
    match k {
        CsrError::Malformed => b"malformed",
        CsrError::UnsupportedProfile => b"unsupported_profile",
        CsrError::NameMismatch => b"name_mismatch",
        CsrError::KeyProhibited => b"key_prohibited",
        CsrError::BadSignature => b"bad_signature",
        CsrError::LogFull => b"log_full",
    }
}

/// A's problem, with the fixed detail of its family (PLAN.md §R). `denied`: the reply comes
/// from the policy's denial (P2), not from an ownership refusal.
fn a_problem(out: &mut Vec<u8>, status: u64, p: Problem, denied: bool) {
    match p {
        Problem::Malformed => {
            if status == 404 {
                problem_body(out, b"malformed", b"no such resource", false)
            } else {
                problem_body(out, b"malformed", b"malformed request", false)
            }
        }
        Problem::BadPublicKey => problem_body(out, b"badPublicKey", b"this key is in use for another purpose", false),
        Problem::ServerInternal => problem_body(out, b"serverInternal", b"internal error", false),
        Problem::AccountDoesNotExist => problem_body(out, b"accountDoesNotExist", b"no such account", false),
        Problem::RejectedIdentifier => {
            problem_body(out, b"rejectedIdentifier", b"this server issues only for example.test", false)
        }
        Problem::Unauthorized => {
            if denied {
                problem_body(out, b"unauthorized", b"issuance policy denied", false)
            } else {
                problem_body(out, b"unauthorized", b"the account does not own this resource", false)
            }
        }
        Problem::OrderNotReady => problem_body(out, b"orderNotReady", b"the order is not ready", false),
        Problem::BadCsr(f) => {
            let mut d = Vec::new();
            d.extend_from_slice(b"CSR refused: ");
            match f {
                CsrFault::Kind(k) => d.extend_from_slice(csr_kind(k)),
                CsrFault::DerMismatch => d.extend_from_slice(b"der_mismatch"),
            }
            problem_body(out, b"badCSR", d.as_slice(), false)
        }
    }
}

/// F's refusals (`authenticate`, ACME.md rows 1–12), with PLAN.md §R's details.
pub fn refusal(r: Refusal) -> Rendered {
    match r {
        Refusal::MethodNotAllowed => {
            let mut x = problem(405, b"malformed", b"method not allowed");
            x.head.allow = Some(Allow::Post);
            x
        }
        Refusal::UnsupportedMediaType => problem(415, b"malformed", b"expected application/jose+json"),
        Refusal::TooLarge => problem(413, b"malformed", b"request too large"),
        Refusal::Malformed => problem(400, b"malformed", b"malformed request"),
        Refusal::BadNonce => problem(400, b"badNonce", b"bad or missing nonce"),
        Refusal::BadSignatureAlgorithm => {
            let mut body = Vec::new();
            problem_body(&mut body, b"badSignatureAlgorithm", b"only ML-DSA-65 is supported", true);
            Rendered { head: head(400, CType::Problem), body }
        }
        Refusal::BadPublicKey => problem(400, b"badPublicKey", b"invalid account key"),
        Refusal::Unauthorized => {
            let mut x = problem(401, b"unauthorized", b"signature does not verify");
            x.head.www_auth = true;
            x
        }
        Refusal::WrongUrl => {
            let mut x = problem(401, b"unauthorized", b"URL mismatch");
            x.head.www_auth = true;
            x
        }
        Refusal::AccountDoesNotExist => problem(400, b"accountDoesNotExist", b"no such account"),
        Refusal::ServerInternal => problem(500, b"serverInternal", b"internal error"),
    }
}

/// `405` for the directory and newNonce (D-A2: no POST-as-GET there).
pub fn get_only() -> Rendered {
    let mut x = problem(405, b"malformed", b"method not allowed");
    x.head.allow = Some(Allow::GetHead);
    x
}

/// An unknown path or resource.
pub fn not_found() -> Rendered {
    problem(404, b"malformed", b"no such resource")
}

/// A malformed request that F refuses before `authenticate` (an orders query).
pub fn malformed() -> Rendered {
    problem(400, b"malformed", b"malformed request")
}

/// `500 serverInternal` that F decides (no transition was run).
pub fn internal() -> Rendered {
    problem(500, b"serverInternal", b"internal error")
}

/// The directory (no nonce: the dispatcher's finalization skips it).
pub fn directory(base: &[u8]) -> Rendered {
    let mut body = Vec::new();
    body.push(b'{');
    member(&mut body, true, b"newNonce");
    jstr(&mut body, url(base, b"/acme/new-nonce", None, b"").as_slice());
    member(&mut body, false, b"newAccount");
    jstr(&mut body, url(base, b"/acme/new-account", None, b"").as_slice());
    member(&mut body, false, b"newOrder");
    jstr(&mut body, url(base, b"/acme/new-order", None, b"").as_slice());
    body.push(b'}');
    Rendered { head: head(200, CType::Json), body }
}

/// newNonce: `200` for HEAD, `204` for GET, empty, `Cache-Control: no-store`.
pub fn new_nonce(is_head: bool) -> Rendered {
    let mut h = head(if is_head { 200 } else { 204 }, CType::Empty);
    h.no_store = true;
    Rendered { head: h, body: Vec::new() }
}

fn order_status(s: OrderStatus) -> &'static [u8] {
    match s {
        OrderStatus::Pending => b"pending",
        OrderStatus::Ready => b"ready",
        OrderStatus::Processing => b"processing",
        OrderStatus::Valid => b"valid",
        OrderStatus::Invalid => b"invalid",
    }
}

fn authz_status(s: AuthzStatus) -> &'static [u8] {
    match s {
        AuthzStatus::Pending => b"pending",
        AuthzStatus::Valid => b"valid",
        AuthzStatus::Invalid => b"invalid",
    }
}

fn challenge_status(s: ChallengeStatus) -> &'static [u8] {
    match s {
        ChallengeStatus::Pending => b"pending",
        ChallengeStatus::Processing => b"processing",
        ChallengeStatus::Valid => b"valid",
        ChallengeStatus::Invalid => b"invalid",
    }
}

fn identifier(out: &mut Vec<u8>, name: &[u8]) {
    out.extend_from_slice(b"{\"type\":\"dns\",\"value\":");
    jstr(out, name);
    out.push(b'}');
}

/// The order object (PLAN.md §R, R5).
fn order_body(out: &mut Vec<u8>, s: &State, base: &[u8], o: usize) -> bool {
    let x = match cat_acme::view::order(s, OrderId { ix: o }) {
        Some(x) => x,
        None => return false,
    };
    out.push(b'{');
    member(out, true, b"status");
    jstr(out, order_status(x.status));
    member(out, false, b"expires");
    out.push(b'"');
    push_rfc3339(out, x.expires);
    out.push(b'"');
    member(out, false, b"identifiers");
    out.push(b'[');
    let mut first = true;
    for n in x.names.as_slice() {
        if !first {
            out.push(b',');
        }
        identifier(out, n.as_slice());
        first = false;
    }
    out.push(b']');
    member(out, false, b"authorizations");
    out.push(b'[');
    let mut first = true;
    for z in x.authzs.as_slice() {
        if !first {
            out.push(b',');
        }
        jstr(out, authz_url(base, z.ix).as_slice());
        first = false;
    }
    out.push(b']');
    member(out, false, b"finalize");
    jstr(out, finalize_url(base, o).as_slice());
    if let OrderStatus::Valid = x.status {
        if let Some(k) = x.cert {
            member(out, false, b"certificate");
            jstr(out, cert_url(base, k.ix).as_slice());
        }
    }
    if let OrderStatus::Invalid = x.status {
        if let Some(p) = x.error {
            member(out, false, b"error");
            match p {
                Problem::Unauthorized => problem_body(out, b"unauthorized", b"issuance policy denied", false),
                other => a_problem(out, 500, other, false),
            }
        }
    }
    out.push(b'}');
    true
}

/// The challenge object (PLAN.md §R, R7/R8).
fn challenge_body(out: &mut Vec<u8>, s: &State, base: &[u8], c: usize) -> bool {
    let x = match cat_acme::view::challenge(s, ChallengeId { ix: c }) {
        Some(x) => x,
        None => return false,
    };
    out.push(b'{');
    member(out, true, b"type");
    jstr(out, b"http-01");
    member(out, false, b"url");
    jstr(out, challenge_url(base, c).as_slice());
    member(out, false, b"status");
    jstr(out, challenge_status(x.status));
    member(out, false, b"token");
    jstr(out, b64url(x.token.as_slice()).as_slice());
    if let ChallengeStatus::Valid = x.status {
        if let Some(t) = x.validated {
            member(out, false, b"validated");
            out.push(b'"');
            push_rfc3339(out, t);
            out.push(b'"');
        }
    }
    if let Some(p) = x.error {
        member(out, false, b"error");
        match p {
            Problem::Unauthorized => problem_body(out, b"unauthorized", b"challenge validation failed", false),
            other => a_problem(out, 500, other, false),
        }
    }
    out.push(b'}');
    true
}

/// The authorization object (PLAN.md §R, R6).
fn authz_body(out: &mut Vec<u8>, s: &State, base: &[u8], z: usize) -> bool {
    let x = match cat_acme::view::authz(s, AuthzId { ix: z }) {
        Some(x) => x,
        None => return false,
    };
    out.push(b'{');
    member(out, true, b"identifier");
    identifier(out, x.name.as_slice());
    member(out, false, b"status");
    jstr(out, authz_status(x.status));
    member(out, false, b"expires");
    out.push(b'"');
    push_rfc3339(out, x.expires);
    out.push(b'"');
    member(out, false, b"challenges");
    out.push(b'[');
    let ok = challenge_body(out, s, base, x.challenge.ix);
    out.push(b']');
    out.push(b'}');
    ok
}

/// The account's orders that are not `invalid`, in creation order.
fn visible_orders(s: &State, a: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let n = cat_acme::view::order_count(s);
    let mut o = 0;
    while o < n {
        if let Some(x) = cat_acme::view::order(s, OrderId { ix: o }) {
            let live = match x.status {
                OrderStatus::Invalid => false,
                _ => true,
            };
            if x.account.ix == a && live {
                out.push(o);
            }
        }
        o += 1;
    }
    out
}

/// A's reply, rendered from the dispatch-end state `s`. `location`: the route is newAccount or
/// newOrder (the reply names the created or existing resource); `cursor`: the orders page;
/// `denied`: the reply resolves a denied finalize; `cert`: for a `CertR` reply, the committed DER
/// that the dispatcher's DER store holds for it (I-5: the only source of certificate bytes).
pub fn reply(s: &State, base: &[u8], r: HttpReply, location: bool, cursor: Option<usize>, denied: bool, cert: Option<&[u8]>) -> Rendered {
    let (status, res) = match r {
        HttpReply::Fail(n, p) => {
            let mut body = Vec::new();
            a_problem(&mut body, n, p, denied);
            let st = if n < 600 { n as u16 } else { 500 };
            let mut h = head(st, CType::Problem);
            if st == 401 {
                h.www_auth = true;
            }
            return Rendered { head: h, body };
        }
        HttpReply::Ok200(res) => (200, res),
        HttpReply::Created201(res) => (201, res),
    };
    let mut body = Vec::new();
    let mut h = head(status, CType::Json);
    let ok = match res {
        Resource::AccountR(AccountId { ix }) => {
            body.extend_from_slice(b"{\"status\":\"valid\",\"orders\":");
            jstr(&mut body, orders_url(base, ix, None).as_slice());
            body.push(b'}');
            if location {
                h.location = Some(account_url(base, ix));
            }
            true
        }
        Resource::OrderR(OrderId { ix }) => {
            if location {
                h.location = Some(order_url(base, ix));
            }
            order_body(&mut body, s, base, ix)
        }
        Resource::AuthzR(AuthzId { ix }) => authz_body(&mut body, s, base, ix),
        Resource::ChallengeR(ChallengeId { ix }) => {
            if let Some(x) = cat_acme::view::challenge(s, ChallengeId { ix }) {
                h.up = Some(authz_url(base, x.authz.ix));
            }
            challenge_body(&mut body, s, base, ix)
        }
        Resource::CertR(CertId { ix: _ }) => match cert {
            Some(der) => {
                h.ctype = CType::Pem;
                pem_certificate(&mut body, der);
                pem_certificate(&mut body, cat_acme::view::intermediate_der(s));
                true
            }
            None => false,
        },
        Resource::OrderListR(AccountId { ix }) => {
            let all = visible_orders(s, ix);
            let start = match cursor {
                None => 0,
                Some(n) => n,
            };
            if start > 0 && start >= all.len() {
                return malformed();
            }
            let end = if start + PAGE < all.len() { start + PAGE } else { all.len() };
            body.extend_from_slice(b"{\"orders\":[");
            let mut i = start;
            while i < end {
                if i > start {
                    body.push(b',');
                }
                jstr(&mut body, order_url(base, all[i]).as_slice());
                i += 1;
            }
            body.extend_from_slice(b"]}");
            if end < all.len() {
                h.next = Some(orders_url(base, ix, Some(end)));
            }
            true
        }
    };
    if ok { Rendered { head: h, body } } else { internal() }
}
