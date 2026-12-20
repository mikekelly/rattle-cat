// The `enroll` driver (rattle-cat README "Driver protocol"; PLAN-F F-M6 and revision 2's B2, S5):
// the enrolling party P of a launcher run. Unconfined (A-TRANS, A-RUN); its decisions are made by
// proved crates: TLS (D2) and HTTP (E) through the HTTPS adapter (`cat_https`), B's
// `anchor_from_root`, `validate_server` (inside D2's client) and `check_enrolled`.
//
//   enroll --run-dir D --token T --case C --bind 127.0.0.1 --ca-port P1
//
// 1. Read D/root.der (the run's only anchor) and D/bootstrap-leaf.der; every CA connection
//    validates `cat.test` under that anchor (D2) and is pinned to that exact leaf and key with B's
//    `check_enrolled` **before any request byte is sent** (B2); a peer that fails is abandoned.
// 2. The ACME client (S6's `cat_client`) runs over those connections, one request per
//    connection, and writes D/enrolled-chain.pem when it downloads one.
// 3. For `success`, once `Installed(D)`: the origin on 127.0.0.1:P2 (`example.test`, the downloaded
//    chain and K), D/origin.ready = {"port": P2}; after D/external.done, the health client, pinned
//    to D and K, in the same cooperative loop as the origin (`origin_with_health`).
// 4. Write D/enroll.observations.json (B5: the client side of every connection, both sides of
//    the origin's) and exit 0.
//
// The ACME client is `cat_client` (S6), signing with C's JOSE (`cat_jose_c`) and `cat_wire`'s JSON
// payload encoder and PEM decoder; its account key and K come from getrandom (A-ENT). One
// request per connection; each CA connection is pinned (`Client::pinned`, B's `check_enrolled`
// against the bootstrap leaf, validated for `cat.test` under the run root) before the request
// is signed or sent; an unpinned or failed exchange is `on_lost`.
//
// Evidence (B5): the client side of every connection (with the validated peer), both sides of
// the origin's, every `http_deliveries` record, the origin's `http_responses`, `enrollment`,
// `health`, `outcome`, and the fingerprints `acme_download`, `origin_config`,
// `health_client_validated`.
//
// F-CR7 (D2): the CA and the origin each serve one connection until it is ruled.

use cat_client::{Action as CAction, Client as AcmeClient, Directory, Halt, Kind, Object, Problem as CProblem, Reply, Status};
use cat_https::conn::ServerCredential;
use cat_https_net::{
    classify, client_link, fingerprint_record, header, hex, http_record, now_secs, origin_with_health, parse_args, path,
    path_of, problem_of, sha256_hex, sleep_ms, spki_der, write_atomic, write_list, Fetch, HttpsServer, Json, Link,
    TlsRecords,
};
use cat_jose_c::CJose;
use cat_wire::encode::JsonEncoder;
use cat_wire::pem::PemDecoder;
use http1_types::{Field, Method, Request, Response};
use pki_validate::{anchor_from_root, check_enrolled};
use rattle_http_shared::keys::{Entropy, OsEntropy, Public65, TlsLeafKey};
use rattle_http_shared::sig::{self, LogIds};
use tls_engine::{ClientConfig, HandshakeFacts, ServerConfig};

const CONN_TIMEOUT_S: u64 = 60;

struct Seen {
    acme_client: bool,
    build_csr: bool,
    downloaded: bool,
    health_pinned: bool,
    health_ok: bool,
    ca_handshake: bool,
    ca_http: bool,
    socket: bool,
    origin_server: bool,
    origin_client: bool,
    origin_http: bool,
}

fn field(name: &[u8], value: &[u8]) -> Field {
    Field { name: name.to_vec(), value: value.to_vec() }
}

fn get(auth: &[u8], target: &[u8]) -> Request {
    Request {
        method: Method::Get,
        target: target.to_vec(),
        fields: vec![field(b"Host", auth), field(b"Connection", b"close")],
        body: Vec::new(),
    }
}

/// The ML-DSA-65 key of a profile leaf certificate (B's decoder).
fn leaf_public(der: &[u8]) -> Option<Public65> {
    let (tbs, _alg, _sig) = pki_decode::decode_cert(der)?;
    if tbs.key_alg() != 65 || tbs.key().len() != 1952 {
        return None;
    }
    let mut k = [0u8; 1952];
    k.copy_from_slice(tbs.key());
    Some(Public65::from_bytes(k))
}

/// B2: the peer is the exact expected leaf, with the expected key, on this connection.
fn pinned(f: &HandshakeFacts, leaf: &[u8], key: &Public65) -> bool {
    match f.peer() {
        Some(p) => check_enrolled(p, leaf, key),
        None => false,
    }
}

/// Everything enroll reports.
struct Evidence {
    records: TlsRecords,
    deliveries: Vec<String>,
    responses: Vec<String>,
    fingerprints: Vec<String>,
    health: Option<String>,
    seq: u32,
    anchor_spki: String,
}

fn json_str<'a>(body: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut pat = Vec::new();
    pat.push(b'"');
    pat.extend_from_slice(key);
    pat.extend_from_slice(b"\":\"");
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

/// The client's view of a response (the wire decoding, as memrun's; Tested): status, problem,
/// the `Replay-Nonce`'s bytes, `Location`, and the object the body holds.
fn decode_reply(r: &Response) -> Reply {
    let body = r.body.as_slice();
    let problem = match json_str(body, b"type") {
        Some(b"urn:ietf:params:acme:error:badNonce") => CProblem::BadNonce,
        Some(b"urn:ietf:params:acme:error:unauthorized") => CProblem::Unauthorized,
        Some(t) if t.starts_with(b"urn:ietf:params:acme:error:") => CProblem::OtherProblem,
        _ => CProblem::NoProblem,
    };
    // C's JWS carries the `Replay-Nonce` text itself (WIRE.md, F-M5).
    let nonce = header(r, b"Replay-Nonce").map(|v| v.to_vec());
    let location = header(r, b"Location").map(|v| v.to_vec());
    let pem = match header(r, b"Content-Type") {
        Some(ct) => ct == b"application/pem-certificate-chain",
        None => false,
    };
    let object = if pem {
        Object::ChainBody(body.to_vec())
    } else if count(body, b"\"identifiers\":") > 0 && count(body, b"\"finalize\":") > 0 {
        match (status_of(json_str(body, b"status")), json_first(body, b"authorizations"), json_str(body, b"finalize")) {
            (Some(st), Some(a), Some(f)) => Object::OrderObject(st, a.to_vec(), f.to_vec(), json_str(body, b"certificate").map(|v| v.to_vec())),
            _ => Object::Nothing,
        }
    } else if count(body, b"\"challenges\":") > 0 {
        match status_of(json_str(body, b"status")) {
            Some(st) => Object::AuthzObject(st, json_str(body, b"url").map(|v| v.to_vec())),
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

/// What one CA exchange gave: the response (if delivered), and the connection.
struct Exchanged {
    response: Option<Response>,
    link: Link,
    sent: bool,
}

/// One ACME request over one new, pinned CA connection: once TLS completes, `client.pinned`
/// decides; only then is the request built (`build`, which may sign with the peer) and sent.
fn ca_exchange<B: FnMut(&pki_validate::ValidatedPeer) -> Option<Request>>(
    ids: &mut LogIds,
    port: u16,
    root: &[u8],
    pinned: &dyn Fn(&pki_validate::ValidatedPeer) -> bool,
    build: &mut B,
) -> Option<Exchanged> {
    let anchor = anchor_from_root(root)?;
    let cfg = ClientConfig::new(anchor, b"cat.test")?;
    let auth = format!("cat.test:{}", port).into_bytes();
    let now = now_secs();
    let mut link = client_link(port, cfg, ids, auth.as_slice(), now).ok()?;
    let mut decided = false;
    let mut sent = false;
    let mut response = None;
    loop {
        let now = now_secs();
        let mut moved = link.poll(now);
        if !decided && link.conn.ready_to_submit() {
            decided = true;
            moved = true;
            let req = match link.conn.facts().and_then(|f| f.peer().as_ref()) {
                Some(p) if pinned(p) => build(p),
                _ => None,
            };
            match req {
                Some(r) => {
                    sent = link.conn.submit(&r, now);
                }
                None => link.conn.abandon(now),
            }
        }
        if let Some(r) = link.conn.take_response() {
            response = Some(r);
            moved = true;
        }
        if link.done() || now > link.started + CONN_TIMEOUT_S {
            break;
        }
        if !moved {
            sleep_ms(1);
        }
    }
    Some(Exchanged { response, link, sent })
}

fn http_request(method: Method, auth: &[u8], target: &[u8], body: Vec<u8>) -> Request {
    let mut fs = vec![field(b"Host", auth), field(b"User-Agent", b"cat-enroll/1")];
    if matches!(method, Method::Post) {
        fs.push(field(b"Content-Type", b"application/jose+json"));
        fs.push(field(b"Content-Length", format!("{}", body.len()).as_bytes()));
    }
    fs.push(field(b"Connection", b"close"));
    Request { method, target: target.to_vec(), fields: fs, body }
}

/// The ACME client's run: what it installed (D's leaf, intermediate, K and the downloaded PEM),
/// how it ended, and whether it recovered from a lost reply.
struct Enrolled {
    installed: Option<(Vec<u8>, Vec<u8>, TlsLeafKey, Vec<u8>)>,
    halt: Option<Halt>,
    recovered: bool,
    enrollment: Option<String>,
}

fn acme(ids: &mut LogIds, port: u16, root: &[u8], boot: &[u8], ev: &mut Evidence, seen: &mut Seen) -> Enrolled {
    let mut out = Enrolled { installed: None, halt: None, recovered: false, enrollment: None };
    let mut e = OsEntropy::new();
    let mut klog = sig::new_log(ids);
    let account = match sig::generate_account(&mut klog, &mut e) {
        Some(k) => k,
        None => return out,
    };
    let k = match sig::generate_tls_leaf(&mut klog, &mut e) {
        Some(k) => k,
        None => return out,
    };
    let acct_spki = spki_der(65, &account.public_key().to_bytes()).map(|d| sha256_hex(d.as_slice()));
    let k_spki = spki_der(65, &k.public_key().to_bytes()).map(|d| sha256_hex(d.as_slice()));
    if let (Some(a), Some(g)) = (acct_spki, k_spki) {
        out.enrollment = Some(format!("{{\"account_spki_sha256\":\"{}\",\"generated_leaf_spki_sha256\":\"{}\"}}", a, g));
    }
    let rnd = match e.draw() {
        Some(r) => r,
        None => return out,
    };
    let base = format!("https://cat.test:{}", port);
    let dir = Directory {
        new_nonce: format!("{}/acme/new-nonce", base).into_bytes(),
        new_account: format!("{}/acme/new-account", base).into_bytes(),
        new_order: format!("{}/acme/new-order", base).into_bytes(),
    };
    let mut c = match AcmeClient::new(dir, root, boot, account, k, &mut klog, rnd) {
        Ok(c) => c,
        Err(_) => return out,
    };
    seen.acme_client = true;
    seen.build_csr = true;
    let jose = CJose::new();
    let enc = JsonEncoder::new();
    let pem = PemDecoder::new();
    let auth = format!("cat.test:{}", port).into_bytes();
    let mut last_cert_body: Option<Vec<u8>> = None;
    let mut steps = 0;
    while steps < 200 {
        steps += 1;
        match c.next() {
            CAction::Send(req) => {
                let kind = req.kind();
                let target = path_of(req.url()).to_vec();
                let pag = matches!(kind, Kind::GetOrder | Kind::GetAuthz | Kind::GetCert);
                let method = if matches!(kind, Kind::NewNonce) { Method::Head } else { Method::Post };
                let mut slot = Some(req);
                let mut slog = sig::new_log(ids);
                let ex = {
                    let pinned = |p: &pki_validate::ValidatedPeer| c.pinned(p);
                    let mut build = |p: &pki_validate::ValidatedPeer| -> Option<Request> {
                        let r = slot.take()?;
                        if matches!(kind, Kind::NewNonce) {
                            return Some(http_request(Method::Head, auth.as_slice(), target.as_slice(), Vec::new()));
                        }
                        let rnd = OsEntropy::new().draw()?;
                        let body = match c.sign(&jose, &enc, p, &mut slog, r, rnd) {
                            Ok(b) => b,
                            Err(e) => {
                                eprintln!("enroll: signing refused ({})", match e {
                                    cat_client::SignError::Unpinned => "unpinned",
                                    cat_client::SignError::NotPost => "not a POST",
                                    cat_client::SignError::Jws(cat_jose_api::SignJwsError::Refused) => "JWS refused",
                                    cat_client::SignError::Jws(cat_jose_api::SignJwsError::Sign(_)) => "JWS signing failed",
                                });
                                return None;
                            }
                        };
                        Some(http_request(Method::Post, auth.as_slice(), target.as_slice(), body))
                    };
                    ca_exchange(ids, port, root, &pinned, &mut build)
                };
                let ex = match ex {
                    Some(x) => x,
                    None => {
                        c.on_lost();
                        continue;
                    }
                };
                seen.socket = true;
                if ex.link.conn.facts().is_some() {
                    seen.ca_handshake = true;
                }
                ev.records.record_peer(&ex.link, "ca", "client", "cat.test", Some(ev.anchor_spki.as_str()));
                let loc = ex.response.as_ref().and_then(|r| header(r, b"Location").map(|v| v.to_vec()));
                if ex.sent {
                    if let Some(cl) = classify(method, target.as_slice(), pag, loc.as_deref()) {
                        ev.seq += 1;
                        let (st, pr) = match ex.response.as_ref() {
                            Some(r) => (Some(r.status), problem_of(r.body.as_slice())),
                            None => (None, None),
                        };
                        ev.deliveries.push(http_record(ev.seq, ex.link.id, "ca", &cl, st, pr, None));
                    }
                }
                let peer = ex.link.conn.facts().and_then(|f| f.peer().as_ref());
                match (ex.response, peer) {
                    (Some(r), Some(p)) if ex.sent => {
                        seen.ca_http = true;
                        if matches!(kind, Kind::GetCert) && r.status == 200 {
                            last_cert_body = Some(r.body.clone());
                        }
                        let reply = decode_reply(&r);
                        let mut rlog = sig::new_log(ids);
                        let took = c.on_reply(p, reply, &pem, &mut rlog, now_secs());
                        if c.recovered() {
                            out.recovered = true;
                        }
                        eprintln!("enroll: {} -> {} (acted on: {})", String::from_utf8_lossy(target.as_slice()), r.status, took);
                    }
                    _ => {
                        eprintln!("enroll: {} -> lost (sent {}, handshake {}, alert {:?}, broken {:?})", String::from_utf8_lossy(target.as_slice()),
                            ex.sent, ex.link.conn.facts().is_some(), ex.link.conn.alert(), ex.link.conn.broken());
                        c.on_lost();
                    }
                }
            }
            CAction::Install(i) => {
                seen.downloaded = true;
                if let Some(f) = fingerprint_record("acme_download", i.leaf()) {
                    ev.fingerprints.push(f);
                }
                let (leaf, inter, k) = i.into_parts();
                out.installed = Some((leaf, inter, k, last_cert_body.take().unwrap_or_default()));
                return out;
            }
            CAction::Wait => {
                eprintln!("enroll: the client waits with nothing in flight");
                return out;
            }
            CAction::Stop(h) => {
                eprintln!("enroll: the client stopped ({})", match h {
                    Halt::Done => "done",
                    Halt::Denied => "denied",
                    Halt::Rejected => "rejected",
                    Halt::Failed => "failed",
                    Halt::Exhausted => "exhausted",
                });
                out.halt = Some(h);
                return out;
            }
        }
    }
    out
}

/// The origin and the health client (README step 3), for `Installed(D)` = (leaf, intermediate, K).
fn origin_and_health(ids: &mut LogIds, dir: &str, root: &[u8], leaf: Vec<u8>, inter: Vec<u8>, k: TlsLeafKey, ev: &mut Evidence, seen: &mut Seen) -> bool {
    let k_public = match leaf_public(leaf.as_slice()) {
        Some(p) => p,
        None => return false,
    };
    let cfg = match ServerConfig::new(leaf.as_slice(), inter.as_slice(), k, b"example.test") {
        Some(c) => c,
        None => return false,
    };
    if let Some(f) = fingerprint_record("origin_config", leaf.as_slice()) {
        ev.fingerprints.push(f);
    }
    let mut srv = match HttpsServer::new(ServerCredential::new(cfg), "example.test", 1000) {
        Ok(s) => s,
        Err(_) => return false,
    };
    if !write_atomic(dir, "origin.ready", format!("{{\"port\": {}}}", srv.port).as_bytes()) {
        return false;
    }
    let done_file = path(dir, "external.done");
    let start = || std::fs::exists(done_file.as_str()).unwrap_or(false);
    let body = b"rattle-cat ok\n".to_vec();
    let mut served: Vec<(u32, u16)> = Vec::new();
    let mut answer = |req: &Request, date: &[u8]| -> Option<Response> {
        let status: u16 = if req.target.as_slice() == b"/health" { 200 } else { 404 };
        Some(Response {
            status,
            reason: if status == 200 { b"OK".to_vec() } else { b"Not Found".to_vec() },
            fields: vec![
                field(b"Date", date),
                field(b"Content-Type", b"text/plain"),
                field(b"Content-Length", format!("{}", body.len()).as_bytes()),
                field(b"Connection", b"close"),
            ],
            body: body.clone(),
        })
    };
    let root_v = root.to_vec();
    let mut make = |ids: &mut LogIds, port: u16, now: u64| -> Option<Fetch> {
        let anchor = anchor_from_root(root_v.as_slice())?;
        let cfg = ClientConfig::new(anchor, b"example.test")?;
        let auth = format!("example.test:{}", port).into_bytes();
        let link = client_link(port, cfg, ids, auth.as_slice(), now).ok()?;
        Some(Fetch::new(link, get(auth.as_slice(), b"/health")))
    };
    let leaf_v = leaf.clone();
    let check = |f: &HandshakeFacts| pinned(f, leaf_v.as_slice(), &k_public);
    let deadline = now_secs() + 300;
    let (ended, fetch) = origin_with_health(&mut srv, ids, &mut answer, &start, &mut make, &check, deadline, CONN_TIMEOUT_S);
    let _ = &mut served;
    let health_conn = fetch.as_ref().map(|f| f.link.id);
    ev.seq += 1;
    let hseq = ev.seq;
    for l in ended.iter() {
        if l.conn.facts().is_some() {
            seen.origin_server = true;
        }
        ev.records.record(l, "origin", "server", "example.test");
        if Some(l.id) == health_conn && !l.conn.sent().is_empty() {
            if let Some(c) = classify(Method::Get, b"/health", false, None) {
                ev.responses.push(http_record(hseq, l.id, "origin", &c, Some(200), None, Some(("sent", None))));
            }
        }
    }
    let mut healthy = false;
    if let Some(f) = fetch {
        if f.link.conn.facts().is_some() {
            seen.origin_client = true;
        }
        if f.accepted == Some(true) {
            seen.health_pinned = true;
            if let Some(p) = f.link.conn.facts().and_then(|x| x.peer().as_ref()) {
                if let Some(fp) = fingerprint_record("health_client_validated", p.leaf_der()) {
                    ev.fingerprints.push(fp);
                }
            }
        }
        if let Some(c) = classify(Method::Get, b"/health", false, None) {
            let (st, _) = match f.response.as_ref() {
                Some(r) => (Some(r.status), ()),
                None => (None, ()),
            };
            ev.deliveries.push(http_record(hseq, f.link.id, "origin", &c, st, None, None));
        }
        if let Some(r) = f.response.as_ref() {
            seen.origin_http = true;
            healthy = r.status == 200 && r.body.as_slice() == b"rattle-cat ok\n";
            ev.health = Some(format!(
                "{{\"conn_id\":\"c{}\",\"status\":{},\"body_sha256\":\"{}\",\"accepted\":{}}}",
                f.link.id % 100000,
                if r.status == 200 || r.status == 404 { r.status } else { 500 },
                sha256_hex(r.body.as_slice()),
                if healthy { "true" } else { "false" }
            ));
        }
        ev.records.record_peer(&f.link, "origin", "client", "example.test", Some(ev.anchor_spki.as_str()));
    }
    seen.health_ok = healthy;
    healthy
}

fn main() -> u8 {
    let args = match parse_args() {
        Some(a) => a,
        None => {
            eprintln!("enroll: usage: enroll --run-dir D --token T --case C --bind 127.0.0.1 --ca-port P1");
            return 2;
        }
    };
    let port = match args.ca_port {
        Some(p) => p,
        None => return 2,
    };
    let dir = args.run_dir.as_str();
    let root = match std::fs::read(path(dir, "root.der").as_str()) {
        Ok(b) => b,
        Err(_) => return 1,
    };
    let boot = match std::fs::read(path(dir, "bootstrap-leaf.der").as_str()) {
        Ok(b) => b,
        Err(_) => return 1,
    };
    let anchor_spki = match anchor_from_root(root.as_slice()) {
        Some(a) => sha256_hex(a.spki()),
        None => return 1,
    };
    let mut ids = match LogIds::take() {
        Some(i) => i,
        None => return 1,
    };
    let mut ev = Evidence {
        records: TlsRecords::new(),
        deliveries: Vec::new(),
        responses: Vec::new(),
        fingerprints: Vec::new(),
        health: None,
        seq: 0,
        anchor_spki,
    };
    let mut seen = Seen { acme_client: false, build_csr: false, downloaded: false, health_pinned: false, health_ok: false, ca_handshake: false, ca_http: false, socket: false, origin_server: false, origin_client: false, origin_http: false };

    let run = acme(&mut ids, port, root.as_slice(), boot.as_slice(), &mut ev, &mut seen);
    let mut healthy = false;
    let installed = run.installed.is_some();
    if let Some((leaf, inter, k, pem)) = run.installed {
        if !pem.is_empty() {
            let _ = write_atomic(dir, "enrolled-chain.pem", pem.as_slice());
        }
        if args.case.as_str() == "success" {
            healthy = origin_and_health(&mut ids, dir, root.as_slice(), leaf, inter, k, &mut ev, &mut seen);
        }
    }
    let denied = matches!(run.halt, Some(Halt::Denied));
    let (pass, codes): (bool, Vec<&str>) = match args.case.as_str() {
        "success" => (installed && healthy, if installed && healthy { vec!["completed", "health_accepted"] } else { vec!["aborted"] }),
        "deny" => (denied, if denied { vec!["denied_by_policy"] } else { vec!["aborted"] }),
        _ => (installed && run.recovered, if installed && run.recovered { vec!["finalize_reply_lost", "recovered_by_polling", "completed"] } else { vec!["aborted"] }),
    };

    let mut j = Json::new();
    j.raw("{");
    j.key("role"); j.str("enroll"); j.raw(",");
    j.key("token"); j.str(args.token.as_str()); j.raw(",");
    j.key("items");
    j.raw("[");
    let mut items: Vec<&str> = Vec::new();
    if seen.socket {
        items.push("enroll:socket");
    }
    if seen.ca_handshake {
        items.push("enroll:tls_client_ca");
        items.push("enroll:kem_client");
        items.push("enroll:mldsa");
        items.push("enroll:record");
        items.push("enroll:path_ca");
    }
    if seen.ca_http {
        items.push("enroll:http_client");
    }
    if seen.acme_client {
        items.push("enroll:acme_client");
    }
    if seen.build_csr {
        items.push("enroll:build_csr");
    }
    if seen.downloaded {
        items.push("enroll:check_enrolled_download");
    }
    if seen.origin_server {
        items.push("enroll:tls_server_origin");
    }
    if seen.origin_client {
        items.push("enroll:tls_client_origin");
        items.push("enroll:kem_origin");
    }
    if seen.origin_http {
        items.push("enroll:http_server_origin");
    }
    if seen.health_pinned {
        items.push("enroll:check_enrolled_health");
    }
    if seen.health_ok {
        items.push("enroll:health");
    }
    for (i, it) in items.iter().enumerate() {
        if i > 0 {
            j.raw(",");
        }
        j.str(it);
    }
    j.raw("],");
    j.key("fixture"); j.raw("{\"entropy\":false,\"clock\":false},");
    ev.records.write(&mut j);
    j.raw(",");
    write_list(&mut j, "http_deliveries", ev.deliveries.as_slice());
    j.raw(",");
    write_list(&mut j, "http_responses", ev.responses.as_slice());
    j.raw(",");
    write_list(&mut j, "fingerprint_observations", ev.fingerprints.as_slice());
    j.raw(",");
    if let Some(en) = run.enrollment.as_ref() {
        j.key("enrollment"); j.raw(en.as_str()); j.raw(",");
    }
    j.key("health");
    match ev.health.as_ref() {
        Some(h) => j.raw(h.as_str()),
        None => j.raw("null"),
    }
    j.raw(",");
    j.key("outcome");
    j.raw("{");
    j.key("case"); j.str(args.case.as_str()); j.raw(",");
    j.key("result"); j.str(if pass { "pass" } else { "fail" }); j.raw(",");
    j.key("codes"); j.raw("[");
    for (i, c) in codes.iter().enumerate() {
        if i > 0 {
            j.raw(",");
        }
        j.str(c);
    }
    j.raw("]}");
    j.raw("}");
    if !write_atomic(dir, "enroll.observations.json", j.out.as_bytes()) {
        return 1;
    }
    let _ = hex(&[]);
    0
}
