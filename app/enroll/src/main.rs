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
// SEAMS, each marked below:
// - S6 + F-M5: `cat_client` signs its JWS through a `Jose` instance, and the only one today is
//   `cat_jose_fixture`, which must never be linked into `enroll`. Until C is integrated, step 2
//   is `acme_seam`: one pinned GET /directory, nothing downloaded, so no `Installed(D)`, no
//   enrolled chain and no origin (`origin_and_health` is wired and tested in
//   //app/https/check, `loopback`, but not reached here).
// - F-CR7 (D2): the origin, like the CA, can serve one connection (the launcher's OpenSSL check
//   takes it), so the health connection would be refused until F-CR7 is ruled.

use cat_https::conn::ServerCredential;
use cat_https_net::{
    client_link, now_secs, origin_with_health, parse_args, path, sleep_ms, write_atomic, Fetch, HttpsServer, Json,
    TlsRecords,
};
use http1_types::{Field, Method, Request, Response};
use pki_validate::{anchor_from_root, check_enrolled};
use rattle_http_shared::keys::{Public65, TlsLeafKey};
use rattle_http_shared::sig::LogIds;
use tls_engine::{ClientConfig, HandshakeFacts, ServerConfig};

const CONN_TIMEOUT_S: u64 = 60;

struct Seen {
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

/// One request to the CA over one pinned connection: the response, if one was delivered.
fn ca_exchange(
    ids: &mut LogIds,
    port: u16,
    root: &[u8],
    boot: &[u8],
    boot_key: &Public65,
    target: &[u8],
    id: u32,
    records: &mut TlsRecords,
    seen: &mut Seen,
) -> Option<Response> {
    let anchor = anchor_from_root(root)?;
    let cfg = ClientConfig::new(anchor, b"cat.test")?;
    let auth = format!("cat.test:{}", port).into_bytes();
    let now = now_secs();
    let link = client_link(port, cfg, ids, auth.as_slice(), id, now).ok()?;
    seen.socket = true;
    let mut f = Fetch::new(link, get(auth.as_slice(), target));
    let check = |facts: &HandshakeFacts| pinned(facts, boot, boot_key);
    loop {
        let now = now_secs();
        let moved = f.step(now, &check);
        if f.done(now, CONN_TIMEOUT_S) {
            break;
        }
        if !moved {
            sleep_ms(1);
        }
    }
    if f.link.conn.facts().is_some() {
        seen.ca_handshake = true;
    }
    if f.response.is_some() {
        seen.ca_http = true;
    }
    records.record(&f.link, "ca", "client", "cat.test");
    f.response
}

/// **S6 + F-M5 SEAM.** The ACME client. Until C's JOSE is integrated: one pinned GET /directory,
/// and no enrollment (None). At F-M5: `cat_client::Client::new(...)` and its `next` /
/// `on_reply` / `on_lost` loop over `ca_exchange`, returning `Installed(D)`'s chain and K.
fn acme_seam(
    ids: &mut LogIds,
    port: u16,
    root: &[u8],
    boot: &[u8],
    boot_key: &Public65,
    records: &mut TlsRecords,
    seen: &mut Seen,
) -> Option<(Vec<u8>, Vec<u8>, TlsLeafKey)> {
    let _ = ca_exchange(ids, port, root, boot, boot_key, b"/directory", 1, records, seen);
    None
}

/// The origin and the health client (README step 3), for `Installed(D)` = (leaf, intermediate, K).
#[allow(dead_code)]
fn origin_and_health(
    ids: &mut LogIds,
    dir: &str,
    root: &[u8],
    leaf: Vec<u8>,
    inter: Vec<u8>,
    k: TlsLeafKey,
    records: &mut TlsRecords,
    seen: &mut Seen,
) -> bool {
    let k_public = match leaf_public(leaf.as_slice()) {
        Some(p) => p,
        None => return false,
    };
    let cfg = match ServerConfig::new(leaf.as_slice(), inter.as_slice(), k, b"example.test") {
        Some(c) => c,
        None => return false,
    };
    let mut srv = match HttpsServer::new(ServerCredential::new(cfg), "example.test", 1000) {
        Ok(s) => s,
        Err(_) => return false,
    };
    if !write_atomic(dir, "origin.ready", format!("{{\"port\": {}}}", srv.port).as_bytes()) {
        return false;
    }
    let done_file = path(dir, "external.done");
    let start = || std::fs::exists(done_file.as_str()).unwrap_or(false);
    let mut answer = |req: &Request, date: &[u8]| -> Option<Response> {
        let body = b"ok\n".to_vec();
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
            body,
        })
    };
    let root_v = root.to_vec();
    let mut make = |ids: &mut LogIds, port: u16, now: u64| -> Option<Fetch> {
        let anchor = anchor_from_root(root_v.as_slice())?;
        let cfg = ClientConfig::new(anchor, b"example.test")?;
        let auth = format!("example.test:{}", port).into_bytes();
        let link = client_link(port, cfg, ids, auth.as_slice(), 2000, now).ok()?;
        Some(Fetch::new(link, get(auth.as_slice(), b"/health")))
    };
    let leaf_v = leaf.clone();
    let check = |f: &HandshakeFacts| pinned(f, leaf_v.as_slice(), &k_public);
    let deadline = now_secs() + 300;
    let (ended, fetch) = origin_with_health(&mut srv, ids, &mut answer, &start, &mut make, &check, deadline, CONN_TIMEOUT_S);
    for l in ended.iter() {
        if l.conn.facts().is_some() {
            seen.origin_server = true;
        }
        records.record(l, "origin", "server", "example.test");
    }
    let mut healthy = false;
    if let Some(f) = fetch {
        if f.link.conn.facts().is_some() {
            seen.origin_client = true;
        }
        if let Some(r) = f.response.as_ref() {
            seen.origin_http = true;
            healthy = r.status == 200;
        }
        records.record(&f.link, "origin", "client", "example.test");
    }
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
    let boot_key = match leaf_public(boot.as_slice()) {
        Some(k) => k,
        None => return 1,
    };
    let mut ids = match LogIds::take() {
        Some(i) => i,
        None => return 1,
    };
    let mut records = TlsRecords::new();
    let mut seen = Seen { ca_handshake: false, ca_http: false, socket: false, origin_server: false, origin_client: false, origin_http: false };

    let installed = acme_seam(&mut ids, port, root.as_slice(), boot.as_slice(), &boot_key, &mut records, &mut seen);
    if let Some((leaf, inter, k)) = installed {
        // enrolled-chain.pem is written by the client's download step (S6 + F-M5 SEAM).
        if args.case.as_str() == "success" {
            let _ = origin_and_health(&mut ids, dir, root.as_slice(), leaf, inter, k, &mut records, &mut seen);
        }
    }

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
    for (i, it) in items.iter().enumerate() {
        if i > 0 {
            j.raw(",");
        }
        j.str(it);
    }
    j.raw("],");
    j.key("fixture"); j.raw("{\"entropy\":false,\"clock\":false},");
    records.write(&mut j);
    // `health` is null until the origin runs; the skeleton's outcome is an honest `fail` /
    // `aborted`. `enrollment` (the account and generated leaf SPKI fingerprints) comes with the
    // ACME client (S6 + F-M5 SEAM): until then the merged evidence lacks it and is invalid.
    j.raw(",");
    j.key("health"); j.raw("null,");
    j.key("outcome");
    j.raw("{");
    j.key("case"); j.str(args.case.as_str()); j.raw(",");
    j.key("result"); j.str("fail"); j.raw(",");
    j.key("codes"); j.raw("[\"aborted\"]");
    j.raw("}");
    j.raw("}");
    if !write_atomic(dir, "enroll.observations.json", j.out.as_bytes()) {
        return 1;
    }
    0
}
