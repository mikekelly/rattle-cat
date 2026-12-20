// The `ca` driver (rattle-cat README "Driver protocol"; PLAN-F F-M6): the CA process of a launcher
// run. Unconfined (A-TRANS, A-RUN); its decisions are made by proved crates: the bootstrap and
// the dispatcher (`cat_dispatch`: authenticate, A's transition, B, the signer), TLS (D2) and
// HTTP (E) through the HTTPS adapter (`cat_https`).
//
//   ca --run-dir D --token T --case C --bind 127.0.0.1
//
// 1. Bootstrap (live entropy), write D/root.der and D/bootstrap-leaf.der (A-BOOT).
// 2. Listen on 127.0.0.1:P1 (ephemeral), write D/ca.ready = {"port": P1}.
// 3. Serve until D/stop exists, one connection at a time (phase 1). `deny` uses DenyAll (with
//    AlwaysValid, so that the policy is reached); `lost_reply` injects `response_delivery` on
//    finalize; `success` approves.
// 4. Write D/ca.observations.json (schema-v2 fragments this process owns, B5) and exit 0.
//
// SEAMS, each marked below:
// - F-M5 (C): `cat_dispatch` needs a `Jose` and a `Payloads` instance; the only one today is
//   `cat_jose_fixture`, which must never be linked into `ca` (its visibility admits only tests
//   and memrun). Until C's crate is integrated, the bootstrap is `cat_signer::bootstrap` (the one
//   `Ca::bootstrap` wraps) and every request is answered by `dispatch_seam`: E's 503 shape, no
//   ACME state change. F-M5 replaces both with `Ca::bootstrap` and `cat_dispatch::dispatch`.
// - F-CR7 (D2): one `ServerConfig` serves one connection (`ServerCredential::for_connection`);
//   later connections are closed without TLS and counted (`refused_no_config`).
// - Observation emitters for `http_responses`, `credentials`, `acme` and `ca_commit`: not yet
//   written (they belong with the dispatcher's records); only the TLS records and items are.

use cat_https::conn::ServerCredential;
use cat_https_net::{
    accept_one, listen_loopback, now_secs, parse_args, path, server_link, sleep_ms, write_atomic, Json,
    Link, TlsRecords,
};
use http1_types::{Field, Request, Response};
use pki_x509::issue::IssuerIds;
use rattle_http_shared::keys::OsEntropy;
use rattle_http_shared::sig::LogIds;
use tls_engine::ServerConfig;

/// A connection that has not finished in this many seconds is dropped.
const CONN_TIMEOUT_S: u64 = 60;

/// What the case asks of the CA (README "Driver protocol" step 3): the policy and the injection
/// point, for `Ca::bootstrap` at F-M5.
#[allow(dead_code)]
enum Policy {
    Approve,
    Deny,
}

#[allow(dead_code)]
enum Injection {
    None,
    ResponseDelivery,
}

fn field(name: &[u8], value: &[u8]) -> Field {
    Field { name: name.to_vec(), value: value.to_vec() }
}

/// **F-M5 SEAM.** One request's response. Until C's JOSE is integrated this answers 503 with E's
/// response shape (one Date, Content-Length, `Connection: close`) and changes no ACME state; at
/// F-M5 it becomes `cat_dispatch::dispatch(&mut ca, &mut ids, req, date, &jose, &dec, &mut nonces,
/// &mut e, &mut clock)`, whose `Undelivered`, `Faulted` and `Dropped` close the connection
/// unwritten (None here).
fn dispatch_seam(_req: &Request, date: &[u8]) -> Option<Response> {
    let body = b"ACME dispatch awaits C (F-M5)\n".to_vec();
    Some(Response {
        status: 503,
        reason: b"Service Unavailable".to_vec(),
        fields: vec![
            field(b"Date", date),
            field(b"Content-Type", b"text/plain"),
            field(b"Content-Length", format!("{}", body.len()).as_bytes()),
            field(b"Connection", b"close"),
        ],
        body,
    })
}

struct Seen {
    socket: bool,
    handshake: bool,
    http: bool,
    dispatched: bool,
    refused_no_config: u32,
}

fn main() -> u8 {
    let args = match parse_args() {
        Some(a) => a,
        None => {
            eprintln!("ca: usage: ca --run-dir D --token T --case C --bind 127.0.0.1");
            return 2;
        }
    };
    let (_policy, _inject) = match args.case.as_str() {
        "success" => (Policy::Approve, Injection::None),
        "deny" => (Policy::Deny, Injection::None),
        "lost_reply" => (Policy::Approve, Injection::ResponseDelivery),
        _ => {
            eprintln!("ca: unknown case");
            return 2;
        }
    };
    let dir = args.run_dir.as_str();
    let mut ids = match LogIds::take() {
        Some(i) => i,
        None => return 1,
    };
    let mut issuers = match IssuerIds::take() {
        Some(i) => i,
        None => return 1,
    };
    // The run-id: the token's first 16 characters (the launcher's `run.run_id`), which B's
    // names need as 16 lower-case hex characters.
    let mut run = [0u8; 16];
    let tb = args.token.as_bytes();
    if tb.len() < 16 || !tb[..16].iter().all(|c| (*c >= b'0' && *c <= b'9') || (*c >= b'a' && *c <= b'f')) {
        eprintln!("ca: the token must start with 16 lower-case hex characters");
        return 2;
    }
    run.copy_from_slice(&tb[..16]);
    let (listener, port) = match listen_loopback() {
        Ok(l) => l,
        Err(_) => {
            eprintln!("ca: cannot listen on 127.0.0.1");
            return 1;
        }
    };
    let auth = format!("cat.test:{}", port);
    let t0 = now_secs();
    let mut e = OsEntropy::new();
    // F-M5 SEAM: `Ca::bootstrap(&mut issuers, &mut ids, &run, t0, &mut e, policy,
    // Validation::AlwaysValid, inject, base)`, which runs this same bootstrap.
    let (_signer, boot) = match cat_signer::bootstrap(&mut issuers, &mut ids, &run, t0, &mut e) {
        Some(b) => b,
        None => {
            eprintln!("ca: bootstrap refused");
            return 1;
        }
    };
    let (_state, leaf_key, root_der, inter_der, leaf_der, _boot_log) = boot.into_parts();
    if !write_atomic(dir, "root.der", root_der.as_slice()) || !write_atomic(dir, "bootstrap-leaf.der", leaf_der.as_slice()) {
        eprintln!("ca: cannot write the bootstrap certificates");
        return 1;
    }
    let cfg = match ServerConfig::new(leaf_der.as_slice(), inter_der.as_slice(), leaf_key, b"cat.test") {
        Some(c) => c,
        None => {
            eprintln!("ca: ServerConfig refused the bootstrap leaf");
            return 1;
        }
    };
    let mut cred = ServerCredential::new(cfg);
    if !write_atomic(dir, "ca.ready", format!("{{\"port\": {}}}", port).as_bytes()) {
        return 1;
    }

    let mut records = TlsRecords::new();
    let mut seen = Seen { socket: false, handshake: false, http: false, dispatched: false, refused_no_config: 0 };
    let mut link: Option<Link> = None;
    let mut next_id: u32 = 0;
    let stop = path(dir, "stop");
    loop {
        let now = now_secs();
        let mut moved = false;
        if link.is_none() {
            if let Some(sock) = accept_one(&listener) {
                seen.socket = true;
                moved = true;
                next_id += 1;
                match server_link(sock, &mut cred, &mut ids, auth.as_bytes(), next_id, now) {
                    Ok(l) => link = Some(l),
                    Err(_) => seen.refused_no_config += 1, // F-CR7 SEAM: closed without TLS
                }
            }
        }
        let mut finished = false;
        if let Some(l) = link.as_mut() {
            if l.poll(now) {
                moved = true;
            }
            if l.conn.facts().is_some() {
                seen.handshake = true;
            }
            if let Some(req) = l.conn.take_request() {
                seen.http = true;
                seen.dispatched = true;
                moved = true;
                match dispatch_seam(&req, l.date.as_slice()) {
                    Some(resp) => l.conn.respond(&resp, now),
                    None => finished = true,
                }
            }
            if l.done() || now > l.started + CONN_TIMEOUT_S {
                finished = true;
            }
        }
        if finished {
            if let Some(l) = link.take() {
                records.record(&l, "ca", "server", "cat.test");
            }
        }
        if link.is_none() && std::fs::exists(stop.as_str()).unwrap_or(false) {
            break;
        }
        if !moved {
            sleep_ms(2);
        }
    }

    let mut j = Json::new();
    j.raw("{");
    j.key("role"); j.str("ca"); j.raw(",");
    j.key("token"); j.str(args.token.as_str()); j.raw(",");
    j.key("items");
    j.raw("[");
    let mut items: Vec<&str> = vec!["ca:bootstrap"];
    if seen.socket {
        items.push("ca:socket");
    }
    if seen.handshake {
        items.push("ca:tls_server");
        items.push("ca:kem_server");
        items.push("ca:mldsa");
        items.push("ca:record");
    }
    if seen.http {
        items.push("ca:http_server");
    }
    // F-M5 SEAM: `ca:dispatch`, `ca:authenticate`, `ca:transition`, `ca:verify_jws`,
    // `ca:verify_csr`, `ca:issue_leaf` and `ca:signer` come from the dispatcher's records.
    let _ = seen.dispatched;
    for (i, it) in items.iter().enumerate() {
        if i > 0 {
            j.raw(",");
        }
        j.str(it);
    }
    j.raw("],");
    j.key("fixture"); j.raw("{\"entropy\":false,\"clock\":false},");
    records.write(&mut j);
    j.raw("}");
    if !write_atomic(dir, "ca.observations.json", j.out.as_bytes()) {
        return 1;
    }
    eprintln!("ca: done; connections refused for want of a ServerConfig (F-CR7): {}", seen.refused_no_config);
    0
}
