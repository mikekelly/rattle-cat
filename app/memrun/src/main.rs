//! Stage 3 in memory (rattle-cat docs/PLAN-F.md F-M3): one CA and a scripted ACME client in one
//! process, exchanging bytes through E's HTTP/1.1 `Client` and `Server` engines, one connection
//! per request. The CA is `cat_dispatch::Ca` over F's bootstrap (fixture entropy, run-id
//! `0123456789abcdef`); JWS are made and checked by the test-only `cat_jose_fixture` (until C
//! lands, F-M5); payloads are JSON, decoded by `cat_wire`'s proved JSON reader (`JsonPayloads`).
//! Tested by tests/memrun.py.
//!
//! The first line is `config POLICY VALIDATION INJECT T0 [c|fixture]`: JWS through C
//! (`cat_jose_c::CJose`, the default) or the test-only fixture; POLICY `approve` or `deny`,
//! VALIDATION `valid` or `invalid`, INJECT `none` or an ACME.md point (`before_authenticate`,
//! `after_nonce_invalidate`, `before_reservation`, `after_reservation`, `after_signing`,
//! `response_delivery`, `challenge_validation`), T0 decimal seconds. It answers `ok` and the
//! bootstrap's sizes. Then one command per line, each answered by one line:
//!
//! - `as N`: the client uses account key N (0 or 1); answers `as N`.
//! - `directory`, `nonce` (HEAD newNonce), `nonce-get`, `new-account`, `new-order NAME`,
//!   `authz Z`, `challenge C`, `respond C`, `order O`, `orders A [CURSOR]`, `account A`,
//!   `finalize O NAME` (a CSR for NAME with this client's TLS key), `finalize-der O HEX`,
//!   `cert K`, `replay` (the last request's exact bytes again): answer
//!   `STATUS [PROBLEM] SUMMARY` for a delivered response (`nonce=yes|no` among the summary), or
//!   `faulted` (dropped by the injected fault), `lost` (the response was produced and not
//!   delivered), `dropped` (no response nonce).
//! - `client`: F's ACME client (`cat_client`) drives the whole enrollment (see `run_client`).
//! - `prev-nonce`: the next POST uses the nonce of the last one (is it still usable?).
//! - `dup-payload PATH`, `extra-header PATH`, `bad-alg PATH`: C-CR4's integration cases (C mode).
//! - `post PATH TEXT`: a POST with that exact payload (`_` for the empty one).
//! - `counters O`: `counters O E/A/S/G/C/K` (emitted/actions/successes/signatures/commits/acks of
//!   operation O, the twin's `counters`), the number of `transition` calls, A's next
//!   intermediate serial and the number of issued serials.
//! - `validate run|other`: the last downloaded chain through B's `validate_server` for
//!   `example.test`, under this run's root or another bootstrap's: `valid` or `refused KIND`.
//! - `der K`: `der K FINGERPRINT` of the CA's committed DER (SHA-256, hex).
//! - `committed K`: `committed K FINGERPRINT` of C's committed DER for the order whose certificate
//!   is K (`Ca::committed`, I-6), or `committed K none`.
//! - `served`: the certificate the last dispatch served (`Ca::served`, I-5), `served K` or
//!   `served none`.
//! - `policy`: the CA's launched policy (`Ca::policy`), `policy approve` or `policy deny`.
//! - `trace`: the last dispatch's authentication refusal (`Ca::refusal`, `none` if there was
//!   none) and its trace of `transition` calls (`Ca::calls`), as `trace refusal=NAME calls=C,C,…`
//!   with each call's input class (cat_dispatch `Call::code`; `calls=` empty for none).
//! - `keyauth`: whether the CA's validation received this client's key authorization.
//! - `show`: the last delivered response on one line (`STATUS REASON | NAME: VALUE | … | BODY`,
//!   the body's newlines as `\\n`, the `Date` value as `DATE`), for docs/WIRE.md's examples.

use cat_dispatch::{Ca, Clock, Dispatched, Inject, Validation};
use cat_jose_api::{Jose, SignKey};
use cat_jose_fixture::FixtureJose;
use cat_jose_c::CJose;
use cat_wire::payloads::JsonPayloads;
use cat_wire::encode::JsonEncoder;
use cat_wire::pem::PemDecoder;
use cat_client::{Action as CAction, Client as AcmeClient, Directory, Halt, Kind, Object, Problem as CProblem, Reply, Status};
use cat_nonce::FixtureNonces;
use http1_engine::{Action, Client, Server};
use http1_types::{Field, Method, Request, Response};
use pki_x509::issue::IssuerIds;
use rattle_http_shared::keys::{AccountKey, Entropy, FixtureEntropy, TlsLeafKey};
use rattle_http_shared::sig::{self, CryptoLog, LogIds};
use std::io::{self, Read, Write};

const BASE: &[u8] = b"https://cat.test:41000";
const AUTH: &[u8] = b"cat.test:41000";
const RUN: [u8; 16] = *b"0123456789abcdef";

struct Tick {
    t: u64,
}

impl Clock for Tick {
    fn now(&mut self) -> u64 {
        self.t
    }
}

struct Party {
    account: AccountKey,
    tls: TlsLeafKey,
    kid: Option<Vec<u8>>,
}

struct World<J: Jose> {
    ca: Ca,
    ids: LogIds,
    jose: J,
    /// The fixture's JWS carries the nonce's 16 raw bytes; C's, the `Replay-Nonce` text.
    raw_nonce: bool,
    /// The nonce of the last POST (for `prev-nonce`).
    used: Option<Vec<u8>>,
    /// The last challenge token a response showed (base64url).
    token: Option<Vec<u8>>,
    dec: JsonPayloads,
    nonces: FixtureNonces,
    entropy: FixtureEntropy,
    clock: Tick,
    parties: Vec<Party>,
    current: usize,
    plog: CryptoLog,
    pe: FixtureEntropy,
    nonce: Option<Vec<u8>>,
    last: Option<Request>,
    shown: Vec<u8>,
    chain: Vec<Vec<u8>>,
    root_der: Vec<u8>,
    other_root: Vec<u8>,
    boot_leaf: Vec<u8>,
    boot_inter: Vec<u8>,
}

fn copy(b: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b);
    v
}

fn hex(out: &mut Vec<u8>, b: &[u8]) {
    let d = b"0123456789abcdef";
    for &x in b {
        out.push(d[(x >> 4) as usize]);
        out.push(d[(x & 15) as usize]);
    }
}

fn unhex(t: &[u8]) -> Option<Vec<u8>> {
    if t.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        let hi = nibble(t[i])?;
        let lo = nibble(t[i + 1])?;
        out.push(hi * 16 + lo);
        i += 2;
    }
    Some(out)
}

fn nibble(c: u8) -> Option<u8> {
    if c >= b'0' && c <= b'9' {
        Some(c - b'0')
    } else if c >= b'a' && c <= b'f' {
        Some(c - b'a' + 10)
    } else {
        None
    }
}

fn decimal(t: &[u8]) -> Option<u64> {
    if t.is_empty() || t.len() > 18 {
        return None;
    }
    let mut v: u64 = 0;
    for &c in t {
        if c < b'0' || c > b'9' {
            return None;
        }
        v = v * 10 + (c - b'0') as u64;
    }
    Some(v)
}

fn field(name: &[u8], value: &[u8]) -> Field {
    Field { name: copy(name), value: copy(value) }
}

/// The application view of a response's field (`end_to_end` is the engine's business: memrun
/// reads only fields that the CA writes once).
fn header<'a>(r: &'a Response, name: &[u8]) -> Option<&'a [u8]> {
    for f in r.fields.as_slice() {
        if f.name.len() == name.len() {
            let mut same = true;
            let mut i = 0;
            while i < name.len() {
                let a = f.name[i].to_ascii_lowercase();
                let b = name[i].to_ascii_lowercase();
                if a != b {
                    same = false;
                }
                i += 1;
            }
            if same {
                return Some(f.value.as_slice());
            }
        }
    }
    None
}

fn count_header(r: &Response, name: &[u8]) -> usize {
    let mut n = 0;
    for f in r.fields.as_slice() {
        if f.name.len() == name.len() && f.name.eq_ignore_ascii_case(name) {
            n += 1;
        }
    }
    n
}

/// The JSON string value of `"key":"…"` in a body (the CA's own rendering: no escapes).
fn json_str<'a>(body: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut pat = Vec::new();
    pat.push(b'"');
    pat.extend_from_slice(key);
    pat.extend_from_slice(b"\":\"");
    let n = pat.len();
    if body.len() < n {
        return None;
    }
    let mut i = 0;
    while i + n <= body.len() {
        if &body[i..i + n] == pat.as_slice() {
            let start = i + n;
            let mut j = start;
            while j < body.len() && body[j] != b'"' {
                j += 1;
            }
            return Some(&body[start..j]);
        }
        i += 1;
    }
    None
}

fn count(body: &[u8], pat: &[u8]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i + pat.len() <= body.len() {
        if &body[i..i + pat.len()] == pat {
            n += 1;
        }
        i += 1;
    }
    n
}

fn b64std_value(c: u8) -> Option<u32> {
    if c >= b'A' && c <= b'Z' {
        Some((c - b'A') as u32)
    } else if c >= b'a' && c <= b'z' {
        Some((c - b'a') as u32 + 26)
    } else if c >= b'0' && c <= b'9' {
        Some((c - b'0') as u32 + 52)
    } else if c == b'+' {
        Some(62)
    } else if c == b'/' {
        Some(63)
    } else {
        None
    }
}

/// The certificates of a PEM chain (the client's interim reader).
fn pem_chain(text: &[u8]) -> Vec<Vec<u8>> {
    let begin: &[u8] = b"-----BEGIN CERTIFICATE-----\n";
    let end: &[u8] = b"-----END CERTIFICATE-----\n";
    let mut out = Vec::new();
    let mut i = 0;
    while i + begin.len() <= text.len() {
        if &text[i..i + begin.len()] != begin {
            break;
        }
        i += begin.len();
        let mut der = Vec::new();
        let mut acc: u32 = 0;
        let mut bits = 0;
        while i < text.len() && text[i] != b'-' {
            let c = text[i];
            i += 1;
            if c == b'\n' || c == b'=' {
                continue;
            }
            match b64std_value(c) {
                Some(v) => {
                    acc = (acc << 6) | v;
                    bits += 6;
                    if bits >= 8 {
                        bits -= 8;
                        der.push(((acc >> bits) & 255) as u8);
                    }
                }
                None => return out,
            }
        }
        if i + end.len() > text.len() || &text[i..i + end.len()] != end {
            return out;
        }
        i += end.len();
        out.push(der);
    }
    out
}

/// SHA-256 (C's `sha2::sha256`), hex.
fn fingerprint(out: &mut Vec<u8>, der: &[u8]) {
    match cat_wire::sha256(der) {
        Some(h) => hex(out, &h),
        None => out.extend_from_slice(b"too-long"),
    }
}

/// The last delivered response, on one line: `STATUS REASON | NAME: VALUE | … | BODY`, with
/// newlines in the body as `\n` and the Date field's value as `DATE`.
fn show(r: &Response) -> Vec<u8> {
    let mut out = Vec::new();
    cat_wire::text::push_decimal(&mut out, r.status as u64);
    out.push(b' ');
    out.extend_from_slice(r.reason.as_slice());
    for f in r.fields.as_slice() {
        out.extend_from_slice(b" | ");
        out.extend_from_slice(f.name.as_slice());
        out.extend_from_slice(b": ");
        if f.name.eq_ignore_ascii_case(b"date") {
            out.extend_from_slice(b"DATE");
        } else {
            out.extend_from_slice(f.value.as_slice());
        }
    }
    out.extend_from_slice(b" | ");
    for &c in r.body.as_slice() {
        if c == b'\n' {
            out.extend_from_slice(b"\\n");
        } else {
            out.push(c);
        }
    }
    out
}

fn status_word(out: &mut Vec<u8>, n: u16) {
    cat_wire::text::push_decimal(out, n as u64);
}

impl<J: Jose> World<J> {
    fn st(&self) -> &cat_acme::State {
        match self.ca.state() {
            Some(s) => s,
            None => panic!("no core between dispatches"),
        }
    }

    fn post_request(&mut self, path: &[u8], payload: &[u8]) -> Option<Request> {
        let nonce = match &self.nonce {
            Some(n) => copy(n.as_slice()),
            None => if self.raw_nonce { copy(&[0u8; 16]) } else { copy(b"AAAAAAAAAAAAAAAAAAAAAA") },
        };
        self.used = Some(copy(nonce.as_slice()));
        let mut url = copy(BASE);
        url.extend_from_slice(path);
        let p = &self.parties[self.current];
        let key = match &p.kid {
            Some(k) if path != b"/acme/new-account" => SignKey::Kid(copy(k.as_slice())),
            _ => SignKey::Jwk,
        };
        let rnd = self.pe.draw()?;
        // A fresh client log per JWS (the client's own I1 log; never full).
        self.plog = sig::new_log(&mut self.ids);
        let body = match self.jose.sign_jws(&mut self.plog, &p.account, nonce.as_slice(), url.as_slice(), &key, payload, rnd) {
            Ok(b) => b,
            Err(_) => return None,
        };
        let mut fs = Vec::new();
        fs.push(field(b"Host", AUTH));
        fs.push(field(b"User-Agent", b"cat-memrun/1"));
        fs.push(field(b"Content-Type", b"application/jose+json"));
        let mut len = Vec::new();
        cat_wire::text::push_decimal(&mut len, body.len() as u64);
        fs.push(field(b"Content-Length", len.as_slice()));
        fs.push(field(b"Connection", b"close"));
        Some(Request { method: Method::Post, target: copy(path), fields: fs, body })
    }

    fn get_request(&self, m: Method, path: &[u8]) -> Request {
        let mut fs = Vec::new();
        fs.push(field(b"Host", AUTH));
        fs.push(field(b"User-Agent", b"cat-memrun/1"));
        fs.push(field(b"Connection", b"close"));
        Request { method: m, target: copy(path), fields: fs, body: Vec::new() }
    }

    /// One connection: the client engine's bytes into the server engine, `dispatch`, and the
    /// server engine's bytes back into the client engine.
    fn exchange(&mut self, req: &Request) -> Result<Response, &'static [u8]> {
        let date = cat_wire::text::imf_fixdate(self.clock.t);
        let mut client = match Client::open(AUTH) {
            Some(c) => c,
            None => return Err(b"client-open"),
        };
        let _ = client.submit(req);
        let bytes = copy(client.output());
        let _ = client.written(bytes.len());
        let mut server = match Server::open(AUTH, date.as_slice()) {
            Some(s) => s,
            None => return Err(b"server-open"),
        };
        let step = server.input(bytes.as_slice());
        let mut dispatched = None;
        for a in step.actions {
            if let Action::Dispatch(r) = a {
                dispatched = Some(r);
            }
        }
        let r = match dispatched {
            Some(r) => r,
            None => return Err(b"not-dispatched"),
        };
        let resp = match cat_dispatch::dispatch(
            &mut self.ca, &mut self.ids, &r, date.as_slice(), &self.jose, &self.dec, &mut self.nonces,
            &mut self.entropy, &mut self.clock,
        ) {
            Dispatched::Response(resp, _) => resp,
            Dispatched::Undelivered(_, _) => return Err(b"lost"),
            Dispatched::Faulted => return Err(b"faulted"),
            Dispatched::Dropped => return Err(b"dropped"),
        };
        let _ = server.respond(&resp);
        let out = copy(server.output());
        let _ = server.written(out.len());
        let step = client.input(out.as_slice());
        for a in step.actions {
            if let Action::Deliver(d) = a {
                return Ok(d);
            }
        }
        let step = client.eof();
        for a in step.actions {
            if let Action::Deliver(d) = a {
                return Ok(d);
            }
        }
        Err(b"not-delivered")
    }

    /// Sends `req`, keeps the latest nonce, and describes the response.
    fn send(&mut self, req: Request, out: &mut Vec<u8>) -> Option<Response> {
        self.clock.t += 1;
        let result = self.exchange(&req);
        self.last = Some(req);
        match result {
            Err(why) => {
                out.extend_from_slice(why);
                None
            }
            Ok(r) => {
                self.shown = show(&r);
                status_word(out, r.status);
                if let Some(t) = json_str(r.body.as_slice(), b"type") {
                    if let Some(name) = t.strip_prefix(b"urn:ietf:params:acme:error:") {
                        out.push(b' ');
                        out.extend_from_slice(name);
                    }
                }
                if let Some(t) = json_str(r.body.as_slice(), b"token") {
                    self.token = Some(copy(t));
                }
                let n = count_header(&r, b"Replay-Nonce");
                out.extend_from_slice(if n == 1 { b" nonce=yes" } else if n == 0 { b" nonce=no" } else { b" nonce=many" });
                if let Some(v) = header(&r, b"Replay-Nonce") {
                    if self.raw_nonce {
                        if let Some(raw) = cat_wire::text::b64url_decode(v) {
                            self.nonce = Some(raw);
                        }
                    } else {
                        self.nonce = Some(copy(v));
                    }
                }
                Some(r)
            }
        }
    }

    /// `client`: F's ACME client (`cat_client`, S6) drives the exchange to its end: its own
    /// account key and K, the bootstrap chain validated for `cat.test` under the run root as the
    /// pinned peer (memory stands in for the TLS handshake), JSON payloads (`JsonEncoder`), the
    /// interim PEM decoder (`PemDecoder`). Answers `client` and each request as `KIND:STATUS`
    /// (`KIND:lost` when no reply came), then `=> installed leaf=FP der-match=yes|no
    /// recovered=yes|no` or `=> stop HALT`.
    fn run_client(&mut self, out: &mut Vec<u8>) -> bool {
        let now = self.clock.t;
        let anchor = match pki_validate::anchor_from_root(self.root_der.as_slice()) {
            Some(a) => a,
            None => return false,
        };
        let mut vlog = sig::new_log(&mut self.ids);
        let mut bchain = Vec::new();
        bchain.push(copy(self.boot_leaf.as_slice()));
        bchain.push(copy(self.boot_inter.as_slice()));
        let peer = match pki_validate::validate_server(&mut vlog, &anchor, bchain.as_slice(), b"cat.test", now) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let mut clog = sig::new_log(&mut self.ids);
        let account = match sig::generate_account(&mut clog, &mut self.pe) { Some(k) => k, None => return false };
        let k = match sig::generate_tls_leaf(&mut clog, &mut self.pe) { Some(k) => k, None => return false };
        let rnd = match self.pe.draw() { Some(r) => r, None => return false };
        let mut dir_nonce = copy(BASE);
        dir_nonce.extend_from_slice(b"/acme/new-nonce");
        let mut dir_account = copy(BASE);
        dir_account.extend_from_slice(b"/acme/new-account");
        let mut dir_order = copy(BASE);
        dir_order.extend_from_slice(b"/acme/new-order");
        let dir = Directory { new_nonce: dir_nonce, new_account: dir_account, new_order: dir_order };
        let mut c = match AcmeClient::new(dir, self.root_der.as_slice(), self.boot_leaf.as_slice(), account, k, &mut clog, rnd) {
            Ok(c) => c,
            Err(_) => return false,
        };
        let enc = JsonEncoder::new();
        let pem = PemDecoder::new();
        out.extend_from_slice(b"client");
        let mut steps = 0;
        while steps < 400 {
            steps += 1;
            match c.next() {
                CAction::Send(req) => {
                    let kind = req.kind();
                    let path = match url_path(req.url()) {
                        Some(p) => copy(p),
                        None => return false,
                    };
                    let http = match kind {
                        Kind::NewNonce => self.get_request(Method::Head, path.as_slice()),
                        _ => {
                            let rnd = match self.pe.draw() { Some(r) => r, None => return false };
                            let mut slog = sig::new_log(&mut self.ids);
                            let body = match c.sign(&self.jose, &enc, &peer, &mut slog, req, rnd) {
                                Ok(b) => b,
                                Err(_) => return false,
                            };
                            let mut fs = Vec::new();
                            fs.push(field(b"Host", AUTH));
                            fs.push(field(b"User-Agent", b"cat-memrun/1"));
                            fs.push(field(b"Content-Type", b"application/jose+json"));
                            let mut len = Vec::new();
                            cat_wire::text::push_decimal(&mut len, body.len() as u64);
                            fs.push(field(b"Content-Length", len.as_slice()));
                            fs.push(field(b"Connection", b"close"));
                            Request { method: Method::Post, target: path, fields: fs, body }
                        }
                    };
                    out.push(b' ');
                    out.extend_from_slice(kind_name(kind));
                    out.push(b':');
                    self.clock.t += 1;
                    match self.exchange(&http) {
                        Ok(r) => {
                            status_word(out, r.status);
                            let reply = decode_reply(&r, self.raw_nonce);
                            let mut rlog = sig::new_log(&mut self.ids);
                            let t = self.clock.t;
                            let _ = c.on_reply(&peer, reply, &pem, &mut rlog, t);
                        }
                        Err(why) => {
                            out.extend_from_slice(if why == b"lost" { b"lost" } else { why });
                            c.on_lost();
                        }
                    }
                }
                CAction::Install(i) => {
                    out.extend_from_slice(b" => installed leaf=");
                    let leaf = copy(i.leaf());
                    fingerprint(out, leaf.as_slice());
                    let same = match self.ca.der(0) {
                        Some(d) => d == leaf.as_slice(),
                        None => false,
                    };
                    out.extend_from_slice(if same { b" der-match=yes" } else { b" der-match=no" });
                    return true;
                }
                CAction::Wait => {
                    out.extend_from_slice(b" => wait");
                    return true;
                }
                CAction::Stop(h) => {
                    out.extend_from_slice(b" => stop ");
                    out.extend_from_slice(match h {
                        Halt::Done => b"done",
                        Halt::Denied => b"denied",
                        Halt::Rejected => b"rejected",
                        Halt::Failed => b"failed",
                        Halt::Exhausted => b"exhausted",
                    });
                    return true;
                }
            }
        }
        out.extend_from_slice(b" => runaway");
        true
    }

    fn summary(&self, out: &mut Vec<u8>, r: &Response, keys: &[&[u8]]) {
        for k in keys {
            if let Some(v) = json_str(r.body.as_slice(), k) {
                out.push(b' ');
                out.extend_from_slice(k);
                out.push(b'=');
                out.extend_from_slice(v);
            }
        }
    }

    fn command(&mut self, words: &[&[u8]], out: &mut Vec<u8>) -> bool {
        if words.is_empty() {
            return true;
        }
        let cmd = words[0];
        let arg = |i: usize| -> Option<&[u8]> { if i < words.len() { Some(words[i]) } else { None } };
        if cmd == b"as" {
            let n = match arg(1).and_then(decimal) { Some(n) => n as usize, None => return false };
            if n >= self.parties.len() {
                return false;
            }
            self.current = n;
            out.extend_from_slice(b"as ");
            cat_wire::text::push_decimal(out, n as u64);
            return true;
        }
        if cmd == b"directory" {
            let req = self.get_request(Method::Get, b"/directory");
            if let Some(r) = self.send(req, out) {
                self.summary(out, &r, &[b"newNonce"]);
            }
            return true;
        }
        if cmd == b"nonce" || cmd == b"nonce-get" {
            let m = if cmd == b"nonce" { Method::Head } else { Method::Get };
            let req = self.get_request(m, b"/acme/new-nonce");
            let _ = self.send(req, out);
            return true;
        }
        if cmd == b"client" {
            return self.run_client(out);
        }
        if cmd == b"keyauth" {
            // The key authorization the CA's validation received, against the client's own:
            // the last token, ".", the thumbprint of this client's account key (C's).
            let tok = match &self.token { Some(t) => copy(t.as_slice()), None => return false };
            let raw = match cat_wire::text::b64url_decode(tok.as_slice()) { Some(r) => r, None => return false };
            let pk = self.parties[self.current].account.public_key().to_bytes();
            let mine = cat_wire::key_authorization(raw.as_slice(), &pk);
            out.extend_from_slice(b"keyauth ");
            match (self.ca.key_authorization(), mine) {
                (Some(theirs), Some(m)) => {
                    out.extend_from_slice(if theirs == m.as_slice() { b"match=yes len=" } else { b"match=no len=" });
                    cat_wire::text::push_decimal(out, theirs.len() as u64);
                }
                _ => out.extend_from_slice(b"none"),
            }
            return true;
        }
        if cmd == b"prev-nonce" {
            self.nonce = match &self.used {
                Some(n) => Some(copy(n.as_slice())),
                None => return false,
            };
            out.extend_from_slice(b"prev-nonce");
            return true;
        }
        if cmd == b"dup-payload" || cmd == b"extra-header" || cmd == b"bad-alg" {
            // C-CR4's integration cases (rattle-http WORKSTREAMS.md): a POST-as-GET of PATH, then
            // a duplicate `payload`, an extra `header` member, or `alg` ES256.
            let path = match arg(1) { Some(p) => copy(p), None => return false };
            let mut req = match self.post_request(path.as_slice(), b"") {
                Some(r) => r,
                None => return false,
            };
            let body = copy(req.body.as_slice());
            let n = body.len();
            let mut nb = Vec::new();
            if cmd == b"bad-alg" {
                // Re-encode the protected header with another alg (the signature is unchanged).
                let p = match json_str(body.as_slice(), b"protected") { Some(p) => copy(p), None => return false };
                let h = match cat_wire::text::b64url_decode(p.as_slice()) { Some(h) => h, None => return false };
                let alg: &[u8] = b"\"alg\":\"ML-DSA-65\"";
                if h.len() < alg.len() + 1 || &h[1..1 + alg.len()] != alg {
                    return false;
                }
                let mut h2 = copy(b"{\"alg\":\"ES256\"");
                h2.extend_from_slice(&h[1 + alg.len()..]);
                let p2 = cat_wire::text::b64url(h2.as_slice());
                let start = 14; // `{"protected":"`
                nb.extend_from_slice(&body[..start]);
                nb.extend_from_slice(p2.as_slice());
                nb.extend_from_slice(&body[start + p.len()..]);
            } else {
                nb.extend_from_slice(&body[..n - 1]);
                nb.extend_from_slice(if cmd == b"dup-payload" { b",\"payload\":\"\"" } else { b",\"header\":{}" });
                nb.push(b'}');
            }
            let mut fs = Vec::new();
            fs.push(field(b"Host", AUTH));
            fs.push(field(b"User-Agent", b"cat-memrun/1"));
            fs.push(field(b"Content-Type", b"application/jose+json"));
            let mut len = Vec::new();
            cat_wire::text::push_decimal(&mut len, nb.len() as u64);
            fs.push(field(b"Content-Length", len.as_slice()));
            fs.push(field(b"Connection", b"close"));
            req.fields = fs;
            req.body = nb;
            if let Some(r) = self.send(req, out) {
                self.summary(out, &r, &[b"detail"]);
            }
            return true;
        }
        if cmd == b"show" {
            out.extend_from_slice(self.shown.as_slice());
            return true;
        }
        if cmd == b"replay" {
            let req = match self.last.take() {
                Some(r) => r,
                None => return false,
            };
            let _ = self.send(req, out);
            return true;
        }
        if cmd == b"crossed" {
            // What the last dispatch crossed (cat_dispatch::Crossed, CR-9 #3).
            let c = self.ca.crossed();
            out.extend_from_slice(b"crossed auth=");
            out.push(if c.authenticated { b'1' } else { b'0' });
            out.extend_from_slice(b" csr=");
            out.push(if c.csr_verified { b'1' } else { b'0' });
            out.extend_from_slice(b" transitions=");
            cat_wire::text::push_decimal(out, c.transitions);
            out.extend_from_slice(b" signer=");
            cat_wire::text::push_decimal(out, c.signer_runs);
            out.extend_from_slice(b" leaves=");
            cat_wire::text::push_decimal(out, c.leaves);
            return true;
        }
        if cmd == b"committed" {
            let k = match arg(1).and_then(decimal) { Some(n) => n as usize, None => return false };
            out.extend_from_slice(b"committed ");
            cat_wire::text::push_decimal(out, k as u64);
            out.push(b' ');
            match self.ca.committed(k) {
                Some(d) => {
                    let d = copy(d);
                    fingerprint(out, d.as_slice());
                }
                None => out.extend_from_slice(b"none"),
            }
            return true;
        }
        if cmd == b"served" {
            out.extend_from_slice(b"served ");
            match self.ca.served() {
                Some(k) => cat_wire::text::push_decimal(out, k as u64),
                None => out.extend_from_slice(b"none"),
            }
            return true;
        }
        if cmd == b"policy" {
            // R-POLICY: the policy the launch selected, which the core's configuration has.
            out.extend_from_slice(match self.ca.policy() {
                cat_acme::Policy::ApproveAll => b"policy approve" as &[u8],
                cat_acme::Policy::DenyAll => b"policy deny",
            });
            return true;
        }
        if cmd == b"trace" {
            // The run invariant's first clause (cat_dispatch `dispatch`'s `isolated`, `refusal`,
            // `traced`): a refusal leaves an empty trace.
            out.extend_from_slice(b"trace refusal=");
            out.extend_from_slice(match self.ca.refusal() {
                None => b"none" as &[u8],
                Some(cat_auth::Refusal::MethodNotAllowed) => b"method",
                Some(cat_auth::Refusal::UnsupportedMediaType) => b"media_type",
                Some(cat_auth::Refusal::TooLarge) => b"too_large",
                Some(cat_auth::Refusal::Malformed) => b"malformed",
                Some(cat_auth::Refusal::BadNonce) => b"bad_nonce",
                Some(cat_auth::Refusal::BadSignatureAlgorithm) => b"bad_alg",
                Some(cat_auth::Refusal::BadPublicKey) => b"bad_key",
                Some(cat_auth::Refusal::Unauthorized) => b"unauthorized",
                Some(cat_auth::Refusal::WrongUrl) => b"wrong_url",
                Some(cat_auth::Refusal::AccountDoesNotExist) => b"no_account",
                Some(cat_auth::Refusal::ServerInternal) => b"internal",
            });
            out.extend_from_slice(b" calls=");
            for (i, c) in self.ca.calls().iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                cat_wire::text::push_decimal(out, c.code as u64);
            }
            return true;
        }
        if cmd == b"variant" {
            // A signed POST-as-GET of PATH sent as GET (`get`, ACME.md row 1) or with another
            // media type (`ctype`, row 2).
            let kind = match arg(1) { Some(k) => k, None => return false };
            let path = match arg(2) { Some(p) => p, None => return false };
            let mut req = match self.post_request(path, b"") { Some(r) => r, None => return false };
            if kind == b"get" {
                req.method = Method::Get;
                req.body = Vec::new();
                req.fields.retain(|f| f.name.as_slice() != b"Content-Length" && f.name.as_slice() != b"Content-Type");
            } else if kind == b"ctype" {
                for f in req.fields.iter_mut() {
                    if f.name.as_slice() == b"Content-Type" {
                        f.value = copy(b"application/json");
                    }
                }
            } else {
                return false;
            }
            let _ = self.send(req, out);
            return true;
        }
        if cmd == b"counters" {
            let o = match arg(1).and_then(decimal) { Some(n) => n as usize, None => return false };
            let c = cat_acme::view::counters(self.st(), cat_acme::OpId { ix: o });
            out.extend_from_slice(b"counters ");
            cat_wire::text::push_decimal(out, o as u64);
            out.push(b' ');
            for (i, v) in [c.emitted, c.actions, c.successes, c.signatures, c.commits, c.acks].iter().enumerate() {
                if i > 0 {
                    out.push(b'/');
                }
                cat_wire::text::push_decimal(out, *v);
            }
            out.extend_from_slice(b" transitions=");
            cat_wire::text::push_decimal(out, self.ca.transitions());
            out.extend_from_slice(b" next_serial=");
            cat_wire::text::push_decimal(out, cat_acme::view::next_intermediate(self.st()));
            out.extend_from_slice(b" issued=");
            cat_wire::text::push_decimal(out, cat_acme::view::issued_count(self.st()) as u64);
            out.extend_from_slice(b" stored=");
            cat_wire::text::push_decimal(out, cat_acme::view::store_count(self.st()) as u64);
            return true;
        }
        if cmd == b"der" {
            let k = match arg(1).and_then(decimal) { Some(n) => n as usize, None => return false };
            out.extend_from_slice(b"der ");
            cat_wire::text::push_decimal(out, k as u64);
            out.push(b' ');
            match self.ca.der(k) {
                Some(d) => {
                    let d = copy(d);
                    fingerprint(out, d.as_slice());
                }
                None => out.extend_from_slice(b"none"),
            }
            return true;
        }
        if cmd == b"validate" {
            let which = match arg(1) { Some(w) => w, None => return false };
            let root = if which == b"run" { copy(self.root_der.as_slice()) } else { copy(self.other_root.as_slice()) };
            let anchor = match pki_validate::anchor_from_root(root.as_slice()) {
                Some(a) => a,
                None => {
                    out.extend_from_slice(b"refused anchor");
                    return true;
                }
            };
            let mut log = sig::new_log(&mut self.ids);
            match pki_validate::validate_server(&mut log, &anchor, self.chain.as_slice(), b"example.test", self.clock.t) {
                Ok(_) => out.extend_from_slice(b"valid"),
                Err(e) => {
                    out.extend_from_slice(b"refused ");
                    out.extend_from_slice(match e {
                        pki_validate::ValidationError::Malformed => b"malformed",
                        pki_validate::ValidationError::ChainShape => b"chain_shape",
                        pki_validate::ValidationError::Algorithm => b"algorithm",
                        pki_validate::ValidationError::Extensions => b"extensions",
                        pki_validate::ValidationError::CaConstraints => b"ca_constraints",
                        pki_validate::ValidationError::WrongAnchor => b"wrong_anchor",
                        pki_validate::ValidationError::Linkage => b"linkage",
                        pki_validate::ValidationError::Expired => b"expired",
                        pki_validate::ValidationError::WrongName => b"wrong_name",
                        pki_validate::ValidationError::BadSignature => b"bad_signature",
                        pki_validate::ValidationError::LogFull => b"log_full",
                    });
                }
            }
            return true;
        }
        // POSTs.
        let (path, payload): (Vec<u8>, Vec<u8>) = if cmd == b"new-account" {
            (copy(b"/acme/new-account"), copy(b"{}"))
        } else if cmd == b"new-order" {
            let name = match arg(1) { Some(n) => n, None => return false };
            let mut p = copy(b"{\"identifiers\":[{\"type\":\"dns\",\"value\":\"");
            p.extend_from_slice(name);
            p.extend_from_slice(b"\"}]}");
            (copy(b"/acme/new-order"), p)
        } else if cmd == b"post" {
            // A raw payload on a path, for the payload refusals: `post PATH TEXT` (TEXT verbatim,
            // `_` for the empty payload).
            let path = match arg(1) { Some(p) => p, None => return false };
            let text = match arg(2) { Some(t) => t, None => return false };
            (copy(path), if text == b"_" { Vec::new() } else { copy(text) })
        } else if cmd == b"finalize" || cmd == b"finalize-der" {
            let o = match arg(1).and_then(decimal) { Some(n) => n, None => return false };
            let der = if cmd == b"finalize" {
                let name = match arg(2) { Some(n) => n, None => return false };
                let rnd = match self.pe.draw() { Some(r) => r, None => return false };
                self.plog = sig::new_log(&mut self.ids);
                match pki_api::build_csr(&mut self.plog, &self.parties[self.current].tls, name, rnd) {
                    Ok(d) => d,
                    Err(_) => return false,
                }
            } else {
                match arg(2).and_then(unhex) { Some(d) => d, None => return false }
            };
            let mut p = copy(b"{\"csr\":\"");
            p.extend_from_slice(cat_wire::text::b64url(der.as_slice()).as_slice());
            p.extend_from_slice(b"\"}");
            let mut path = copy(b"/acme/order/");
            cat_wire::text::push_decimal(&mut path, o);
            path.extend_from_slice(b"/finalize");
            (path, p)
        } else {
            let (prefix, payload): (&[u8], &[u8]) = if cmd == b"respond" {
                (b"/acme/chall/", b"{}")
            } else if cmd == b"challenge" {
                (b"/acme/chall/", b"")
            } else if cmd == b"authz" {
                (b"/acme/authz/", b"")
            } else if cmd == b"order" {
                (b"/acme/order/", b"")
            } else if cmd == b"cert" {
                (b"/acme/cert/", b"")
            } else if cmd == b"account" || cmd == b"orders" {
                (b"/acme/acct/", b"")
            } else {
                return false;
            };
            let n = match arg(1).and_then(decimal) { Some(n) => n, None => return false };
            let mut path = copy(prefix);
            cat_wire::text::push_decimal(&mut path, n);
            if cmd == b"orders" {
                path.extend_from_slice(b"/orders");
                if let Some(c) = arg(2) {
                    path.extend_from_slice(b"?cursor=");
                    path.extend_from_slice(c);
                }
            }
            (path, copy(payload))
        };
        let req = match self.post_request(path.as_slice(), payload.as_slice()) {
            Some(r) => r,
            None => return false,
        };
        let r = match self.send(req, out) {
            Some(r) => r,
            None => return true,
        };
        if cmd == b"new-account" && (r.status == 201 || r.status == 200) {
            if let Some(loc) = header(&r, b"Location") {
                self.parties[self.current].kid = Some(copy(loc));
                out.extend_from_slice(b" location=");
                out.extend_from_slice(loc);
            }
            return true;
        }
        if cmd == b"new-order" {
            if let Some(loc) = header(&r, b"Location") {
                out.extend_from_slice(b" location=");
                out.extend_from_slice(loc);
            }
        }
        if cmd == b"cert" && r.status == 200 {
            self.chain = pem_chain(r.body.as_slice());
            out.extend_from_slice(b" chain=");
            cat_wire::text::push_decimal(out, self.chain.len() as u64);
            if !self.chain.is_empty() {
                out.extend_from_slice(b" leaf=");
                let leaf = copy(self.chain[0].as_slice());
                fingerprint(out, leaf.as_slice());
            }
            return true;
        }
        if cmd == b"orders" && r.status == 200 {
            out.extend_from_slice(b" count=");
            cat_wire::text::push_decimal(out, count(r.body.as_slice(), b"/acme/order/") as u64);
            out.extend_from_slice(if header(&r, b"Link").is_some() && count_header(&r, b"Link") > 1 { b" next=yes" } else { b" next=no" });
            return true;
        }
        self.summary(out, &r, &[b"status", b"certificate", b"detail"]);
        if r.status == 401 && header(&r, b"WWW-Authenticate").is_none() {
            out.extend_from_slice(b" www-authenticate=missing");
        }
        true
    }
}

fn url_path<'a>(url: &'a [u8]) -> Option<&'a [u8]> {
    if url.len() >= BASE.len() && &url[..BASE.len()] == BASE { Some(&url[BASE.len()..]) } else { None }
}

fn kind_name(k: Kind) -> &'static [u8] {
    match k {
        Kind::NewNonce => b"nonce",
        Kind::NewAccount => b"new-account",
        Kind::NewOrder => b"new-order",
        Kind::GetAuthz => b"authz",
        Kind::Respond => b"respond",
        Kind::Finalize => b"finalize",
        Kind::GetOrder => b"order",
        Kind::GetCert => b"cert",
    }
}

fn status_of(t: Option<&[u8]>) -> Option<Status> {
    match t {
        Some(b"pending") => Some(Status::Pending),
        Some(b"ready") => Some(Status::Ready),
        Some(b"processing") => Some(Status::Processing),
        Some(b"valid") => Some(Status::Valid),
        Some(b"invalid") => Some(Status::Invalid),
        _ => None,
    }
}

/// The first string of the JSON array member `key`.
fn json_first<'a>(body: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut pat = Vec::new();
    pat.push(b'"');
    pat.extend_from_slice(key);
    pat.extend_from_slice(b"\":[\"");
    let n = pat.len();
    let mut i = 0;
    while i + n <= body.len() {
        if &body[i..i + n] == pat.as_slice() {
            let start = i + n;
            let mut j = start;
            while j < body.len() && body[j] != b'"' {
                j += 1;
            }
            return Some(&body[start..j]);
        }
        i += 1;
    }
    None
}

/// The client's view of a response (the wire decoding of a reply, Tested): status, problem type,
/// the `Replay-Nonce`'s 16 bytes, `Location`, and the object the body holds.
fn decode_reply(r: &Response, raw_nonce: bool) -> Reply {
    let body = r.body.as_slice();
    let problem = match json_str(body, b"type") {
        Some(b"urn:ietf:params:acme:error:badNonce") => CProblem::BadNonce,
        Some(b"urn:ietf:params:acme:error:unauthorized") => CProblem::Unauthorized,
        Some(t) if t.starts_with(b"urn:ietf:params:acme:error:") => CProblem::OtherProblem,
        _ => CProblem::NoProblem,
    };
    let nonce = match header(r, b"Replay-Nonce") {
        Some(v) => if raw_nonce { cat_wire::text::b64url_decode(v) } else { Some(copy(v)) },
        None => None,
    };
    let location = header(r, b"Location").map(copy);
    let pem = match header(r, b"Content-Type") {
        Some(ct) => ct == b"application/pem-certificate-chain",
        None => false,
    };
    let object = if pem {
        Object::ChainBody(copy(body))
    } else if count(body, b"\"identifiers\":") > 0 && count(body, b"\"finalize\":") > 0 {
        match (status_of(json_str(body, b"status")), json_first(body, b"authorizations"), json_str(body, b"finalize")) {
            (Some(st), Some(a), Some(f)) => Object::OrderObject(st, copy(a), copy(f), json_str(body, b"certificate").map(copy)),
            _ => Object::Nothing,
        }
    } else if count(body, b"\"challenges\":") > 0 {
        match status_of(json_str(body, b"status")) {
            Some(st) => Object::AuthzObject(st, json_str(body, b"url").map(copy)),
            None => Object::Nothing,
        }
    } else if body.starts_with(b"{\"type\":\"http-01\"") {
        match status_of(json_str(body, b"status")) {
            Some(st) => Object::ChallengeObject(st),
            None => Object::Nothing,
        }
    } else {
        Object::Nothing
    };
    Reply { status: r.status, problem, nonce, location, object }
}

fn split(line: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i <= line.len() {
        if i == line.len() || line[i] == b' ' {
            if i > start {
                out.push(&line[start..i]);
            }
            start = i + 1;
        }
        i += 1;
    }
    out
}

fn inject_of(w: &[u8]) -> Option<Inject> {
    Some(match w {
        b"none" => Inject::None,
        b"before_authenticate" => Inject::BeforeAuthenticate,
        b"after_nonce_invalidate" => Inject::AfterNonceInvalidate,
        b"before_reservation" => Inject::BeforeReservation,
        b"after_reservation" => Inject::AfterReservation,
        b"after_signing" => Inject::AfterSigning,
        b"response_delivery" => Inject::ResponseDelivery,
        b"challenge_validation" => Inject::ChallengeValidation,
        _ => return None,
    })
}

fn party(log: &mut CryptoLog, e: &mut FixtureEntropy) -> Option<Party> {
    let account = sig::generate_account(log, e)?;
    let tls = sig::generate_tls_leaf(log, e)?;
    Some(Party { account, tls, kid: None })
}

fn start<J: Jose>(words: &[&[u8]], out: &mut Vec<u8>, jose: J, raw_nonce: bool) -> Option<World<J>> {
    if words.len() < 5 || words[0] != b"config" {
        return None;
    }
    let policy = match words[1] {
        b"approve" => cat_acme::Policy::ApproveAll,
        b"deny" => cat_acme::Policy::DenyAll,
        _ => return None,
    };
    let validation = match words[2] {
        b"valid" => Validation::AlwaysValid,
        b"invalid" => Validation::AlwaysInvalid,
        _ => return None,
    };
    let inject = inject_of(words[3])?;
    let t0 = decimal(words[4])?;
    let mut ids = LogIds::take()?;
    let mut issuers = IssuerIds::take()?;
    let mut e = FixtureEntropy::new(b"memrun CA");
    let (ca, boot) = Ca::bootstrap(&mut issuers, &mut ids, &RUN, t0, &mut e, policy, validation, inject, BASE)?;
    let mut oe = FixtureEntropy::new(b"memrun other CA");
    let (_other, other_boot) = Ca::bootstrap(&mut issuers, &mut ids, &RUN, t0, &mut oe, policy, validation, Inject::None, BASE)?;
    let mut plog = sig::new_log(&mut ids);
    let mut pe = FixtureEntropy::new(b"memrun P");
    let p0 = party(&mut plog, &mut pe)?;
    let p1 = party(&mut plog, &mut pe)?;
    let mut parties = Vec::new();
    parties.push(p0);
    parties.push(p1);
    out.extend_from_slice(b"ok root=");
    cat_wire::text::push_decimal(out, boot.root_der.len() as u64);
    out.extend_from_slice(b" inter=");
    cat_wire::text::push_decimal(out, boot.inter_der.len() as u64);
    out.extend_from_slice(b" leaf=");
    cat_wire::text::push_decimal(out, boot.leaf_der.len() as u64);
    Some(World {
        ca,
        ids,
        jose,
        raw_nonce,
        used: None,
        token: None,
        dec: JsonPayloads::new(),
        nonces: FixtureNonces::new(b"memrun nonces"),
        entropy: e,
        clock: Tick { t: t0 + 10 },
        parties,
        current: 0,
        plog,
        pe,
        nonce: None,
        last: None,
        shown: Vec::new(),
        chain: Vec::new(),
        root_der: boot.root_der,
        other_root: other_boot.root_der,
        boot_leaf: boot.leaf_der,
        boot_inter: boot.inter_der,
    })
}

fn run(input: &[u8], out: &mut Vec<u8>) -> u8 {
    let mut lines = Vec::new();
    for l in input.split(|&c| c == b'\n') {
        if !l.is_empty() {
            lines.push(l);
        }
    }
    if lines.is_empty() {
        out.extend_from_slice(b"invalid\n");
        return 2;
    }
    let first = split(lines[0]);
    let fixture = first.len() == 6 && first[5] == b"fixture";
    if first.len() > 6 || (first.len() == 6 && !fixture && first[5] != b"c") {
        out.extend_from_slice(b"invalid\n");
        return 2;
    }
    if fixture {
        match start(first.as_slice(), out, FixtureJose::new(), true) {
            Some(w) => drive(w, &lines[1..], out),
            None => {
                out.extend_from_slice(b"invalid\n");
                2
            }
        }
    } else {
        match start(first.as_slice(), out, CJose::new(), false) {
            Some(w) => drive(w, &lines[1..], out),
            None => {
                out.extend_from_slice(b"invalid\n");
                2
            }
        }
    }
}

fn drive<J: Jose>(mut world: World<J>, lines: &[&[u8]], out: &mut Vec<u8>) -> u8 {
    out.push(b'\n');
    let mut i = 0;
    while i < lines.len() {
        let words = split(lines[i]);
        if !world.command(words.as_slice(), out) {
            out.extend_from_slice(b"invalid\n");
            return 2;
        }
        out.push(b'\n');
        i += 1;
    }
    0
}

fn main() -> u8 {
    let mut input = Vec::new();
    if io::stdin().read_to_end(&mut input).is_err() {
        return 1;
    }
    let mut out = Vec::new();
    let code = run(input.as_slice(), &mut out);
    let mut o = io::stdout();
    if o.write_all(out.as_slice()).is_err() || o.flush().is_err() {
        return 1;
    }
    code
}
