// F-M6's in-memory checks of the HTTPS adapter (`cat_https::conn`): a D2 client and server, each
// joined to E through the adapter, exchanging one request and response with bytes passed in
// memory. FIXTURE ENTROPY ONLY (public seeds): this is a test, never a live endpoint.
//
// Each line printed is `ok NAME` or `FAIL NAME: why`; the exit status is 0 only if every check
// passed. Checks:
// - `exchange-wholes`, `exchange-bytes-7`, `exchange-bytes-1`: one GET and its 200, with the
//   transport writing everything it is offered, at most 7 bytes per write, and 1 byte per write
//   (partial writes, NetWriteCompleted(k) < n). Both sides complete the handshake; the server's
//   admitted stream equals the client's `sent` witness and the client's admitted stream equals
//   the server's (I3's equations at the byte level); the request and response arrive intact;
//   both connections end with close_notify and TLS Close.
// - `truncated`: the transport reports EOF to the client in the middle of the response: the
//   client's E fails as truncated (AppEof without close_notify), and no response is delivered.
// One check per process (LogIds and IssuerIds are taken once per process), named by argv[1].
// - `two-connections` (F-CR7): one `ServerCredential` for two consecutive connections; the
//   first completes; the second gets a configuration only once F-CR7 is ruled. Today it reports
//   `FAIL two-connections: second connection: no ServerConfig (F-CR7)`.

use cat_https::conn::{imf_date, Conn, ServerCredential};
use cat_https_net::{client_link, now_secs, origin_with_health, Fetch, HttpsServer};
use http1_types::{Field, Method, Request, Response};
use pki_x509::issue::IssuerIds;
use rattle_http_shared::keys::{Entropy, FixtureEntropy};
use rattle_http_shared::sig::{new_log, LogIds};
use tls_engine::{ClientConfig, ClientEntropy, ServerConfig, ServerEntropy};

const T0: u64 = 1797771600; // 2026-12-20T13:00:00Z
const NOW: u64 = T0 + 10;

struct World {
    ids: LogIds,
    root: Vec<u8>,
    leaf: Vec<u8>,
    cred: ServerCredential,
    fe: FixtureEntropy,
    count: u8,
}

fn field(name: &[u8], value: &[u8]) -> Field {
    Field { name: name.to_vec(), value: value.to_vec() }
}

fn request(path: &[u8]) -> Request {
    Request {
        method: Method::Get,
        target: path.to_vec(),
        fields: vec![field(b"Host", b"cat.test:443"), field(b"Connection", b"close")],
        body: Vec::new(),
    }
}

fn response(body: &[u8]) -> Response {
    let mut len: Vec<u8> = Vec::new();
    let s = format!("{}", body.len());
    len.extend_from_slice(s.as_bytes());
    Response {
        status: 200,
        reason: b"OK".to_vec(),
        fields: vec![
            field(b"Date", imf_date(NOW).as_slice()),
            field(b"Content-Type", b"text/plain"),
            field(b"Content-Length", len.as_slice()),
            field(b"Connection", b"close"),
        ],
        body: body.to_vec(),
    }
}

fn setup() -> Option<World> {
    setup_at(T0)
}

fn setup_at(t0: u64) -> Option<World> {
    let mut ids = LogIds::take()?;
    let mut issuers = IssuerIds::take()?;
    let mut e = FixtureEntropy::new(b"cat-https check CA");
    let run: [u8; 16] = *b"0123456789abcdef";
    let (_signer, boot) = cat_signer::bootstrap(&mut issuers, &mut ids, &run, t0, &mut e)?;
    let (_state, key, root, inter, leaf, _log) = boot.into_parts();
    let cfg = ServerConfig::new(leaf.as_slice(), inter.as_slice(), key, b"cat.test")?;
    let leaf = leaf.clone();
    Some(World { ids, root, leaf, cred: ServerCredential::new(cfg), fe: FixtureEntropy::new(b"cat-https check conn"), count: 0 })
}

fn client_entropy(n: u8) -> ClientEntropy {
    ClientEntropy { random: [n; 32], mlkem_seed: [n ^ 0x55; 64], x25519: [n ^ 0xaa; 32] }
}

fn server_entropy(w: &mut World) -> Option<ServerEntropy> {
    let n = w.count;
    let cv_rnd = w.fe.draw()?;
    Some(ServerEntropy { random: [n ^ 0x11; 32], mlkem_m: [n ^ 0x22; 32], x25519: [n ^ 0x33; 32], cv_rnd })
}

/// Moves at most `max` bytes from `a`'s exposed output to `b` (bounded by `b`'s room). True if
/// any moved.
fn carry(a: &mut Conn, b: &mut Conn, max: usize) -> bool {
    let out = a.net_output();
    let mut k = out.len();
    if k > max {
        k = max;
    }
    if k > b.net_room() {
        k = b.net_room();
    }
    if k == 0 {
        return false;
    }
    let chunk = out[..k].to_vec();
    b.net_input(chunk.as_slice(), NOW);
    a.net_written(k, NOW);
    true
}

struct Outcome {
    client: Conn,
    server: Conn,
    request: Option<Request>,
    response: Option<Response>,
}

/// One connection: client and server joined in memory, the transport writing at most `max`
/// bytes per write. With `cut = Some(c)`, once the server has responded only c more of its bytes
/// reach the client, and then the client's transport reports EOF.
fn run(w: &mut World, max: usize, cut: Option<usize>) -> Result<Outcome, String> {
    w.count += 1;
    let cfg = match w.cred.for_connection() {
        Some(c) => c,
        None => return Err(String::from("no ServerConfig (F-CR7)")),
    };
    let se = server_entropy(w).ok_or("server entropy")?;
    let slog = new_log(&mut w.ids);
    let mut server = Conn::server(cfg, slog, se, b"cat.test:443", imf_date(NOW).as_slice(), NOW).ok_or("server open")?;
    let anchor = pki_validate::anchor_from_root(w.root.as_slice()).ok_or("anchor")?;
    let ccfg = ClientConfig::new(anchor, b"cat.test").ok_or("client config")?;
    let clog = new_log(&mut w.ids);
    let mut client = Conn::client(ccfg, clog, client_entropy(w.count), b"cat.test:443", NOW);
    let mut got_request: Option<Request> = None;
    let mut got_response: Option<Response> = None;
    let mut left: Option<usize> = None;
    let mut idle = 0;
    while idle < 3 {
        let mut moved = carry(&mut client, &mut server, max);
        let lim = match (cut, left) {
            (Some(_), Some(l)) => if l < max { l } else { max },
            _ => max,
        };
        if lim > 0 {
            let before = server.net_output().len();
            if carry(&mut server, &mut client, lim) {
                moved = true;
                let after = server.net_output().len();
                let n = if before > after { before - after } else { lim };
                if let Some(l) = left {
                    left = Some(if l > n { l - n } else { 0 });
                }
            }
        } else if !client.read_closed() {
            client.net_eof(NOW);
            moved = true;
        }
        if client.ready_to_submit() {
            client.submit(&request(b"/check"), NOW);
            moved = true;
        }
        if let Some(r) = server.take_request() {
            server.respond(&response(b"hello over cat_https\n"), NOW);
            got_request = Some(r);
            if let Some(c) = cut {
                left = Some(c);
            }
            moved = true;
        }
        if let Some(r) = client.take_response() {
            got_response = Some(r);
        }
        if client.finished() && server.finished() {
            break;
        }
        idle = if moved { 0 } else { idle + 1 };
    }
    Ok(Outcome { client, server, request: got_request, response: got_response })
}

fn check_exchange(o: &Outcome) -> Result<(), String> {
    if o.client.facts().is_none() || o.server.facts().is_none() {
        return Err(format!("handshake incomplete: client alert {:?} server alert {:?}", o.client.alert(), o.server.alert()));
    }
    let req = o.request.as_ref().ok_or("no request dispatched")?;
    if req.target.as_slice() != b"/check" {
        return Err(String::from("request target changed"));
    }
    let resp = o.response.as_ref().ok_or("no response delivered")?;
    if resp.status != 200 || resp.body.as_slice() != b"hello over cat_https\n" {
        return Err(String::from("response changed"));
    }
    if o.client.broken().is_some() || o.server.broken().is_some() {
        return Err(format!("broken: client {:?} server {:?}", o.client.broken(), o.server.broken()));
    }
    if !o.client.tls_closed() || !o.server.tls_closed() {
        return Err(format!(
            "not closed: client closed {} eof {:?} alert {:?}; server closed {} eof {:?} alert {:?}",
            o.client.tls_closed(), o.client.app_eof(), o.client.alert(), o.server.tls_closed(), o.server.app_eof(), o.server.alert()
        ));
    }
    if o.client.alert().is_some() || o.server.alert().is_some() {
        return Err(format!("alerts: client {:?} server {:?}", o.client.alert(), o.server.alert()));
    }
    if o.server.app_eof() != Some(true) || o.client.app_eof() != Some(true) {
        return Err(format!("closure: client {:?} server {:?}", o.client.app_eof(), o.server.app_eof()));
    }
    if o.client.sent().is_empty() || o.server.sent().is_empty() {
        return Err(String::from("nothing sent"));
    }
    // I3 at the byte level: what each E read is exactly what the other side's TLS accepted
    // from its E (no byte added, lost or reordered by either adapter).
    if o.server.admitted() != o.client.sent() {
        return Err(format!("server admitted {} bytes, client sent {}", o.server.admitted().len(), o.client.sent().len()));
    }
    if o.client.admitted() != o.server.sent() {
        return Err(format!("client admitted {} bytes, server sent {}", o.client.admitted().len(), o.server.sent().len()));
    }
    Ok(())
}

/// The byte-level equations, checked while E still reads (the admitted streams are dropped when
/// E's read phase ends): see `exchange_equations`.
fn report(name: &str, r: Result<(), String>, failures: &mut u32) {
    match r {
        Ok(()) => println!("ok {}", name),
        Err(why) => {
            println!("FAIL {}: {}", name, why);
            *failures += 1;
        }
    }
}

fn main() -> u8 {
    let mut failures: u32 = 0;
    let args: Vec<String> = std::env::args().collect();
    let name: String = if args.len() > 1 { args[1].clone() } else { String::from("exchange-wholes") };
    let at = if name.starts_with("loopback") { now_secs() } else { T0 };
    let mut w = match setup_at(at) {
        Some(w) => w,
        None => {
            println!("FAIL setup: bootstrap or ServerConfig refused");
            return 1;
        }
    };
    let n = name.as_str();
    if n == "exchange-wholes" || n == "exchange-bytes-7" || n == "exchange-bytes-1" {
        let max = if n == "exchange-bytes-7" { 7 } else if n == "exchange-bytes-1" { 1 } else { usize::MAX };
        match run(&mut w, max, None) {
            Ok(o) => report(n, check_exchange(&o), &mut failures),
            Err(e) => report(n, Err(e), &mut failures),
        }
    } else if n == "two-connections" {
        let first = run(&mut w, usize::MAX, None).and_then(|o| check_exchange(&o));
        match first {
            Err(e) => report(n, Err(format!("first connection: {}", e)), &mut failures),
            Ok(()) => match run(&mut w, usize::MAX, None) {
                Ok(o) => report(n, check_exchange(&o).map_err(|e| format!("second connection: {}", e)), &mut failures),
                Err(e) => report(n, Err(format!("second connection: {}", e)), &mut failures),
            },
        }
    } else if n == "loopback" || n == "loopback-pin-refused" || n == "loopback-two" {
        report(n, loopback(&mut w, n), &mut failures);
    } else if n == "truncated" {
        match run(&mut w, usize::MAX, Some(40)) {
            Ok(o) => {
                let mut v: Result<(), String> = Ok(());
                if o.response.is_some() {
                    v = Err(String::from("a truncated response was delivered"));
                } else if o.client.facts().is_none() || o.request.is_none() {
                    v = Err(String::from("handshake or request incomplete"));
                } else if o.client.app_eof() != Some(false) {
                    v = Err(format!("client eof {:?}", o.client.app_eof()));
                } else if o.client.http_failure().is_none() {
                    v = Err(String::from("E did not fail"));
                }
                report(n, v, &mut failures);
            }
            Err(e) => report(n, Err(e), &mut failures),
        }
    } else {
        println!("FAIL {}: unknown check", n);
        failures += 1;
    }
    if failures == 0 { 0 } else { 1 }
}

/// Over real loopback sockets, with the live clock (the bootstrap is at T0, so the `cat.test`
/// chain is valid now only near T0: these checks bootstrap at the current time instead).
///
/// - `loopback`: `origin_with_health`, enroll's cooperative loop: the server and one pinned
///   client in one loop; the client gets 200 and both sides close with close_notify.
/// - `loopback-pin-refused`: the client's check refuses the peer: it abandons the connection
///   before submitting, and the server dispatches nothing.
/// - `loopback-two` (F-CR7): two consecutive clients; the second is closed without TLS.
fn loopback(w: &mut World, name: &str) -> Result<(), String> {
    let cfg = w.cred.for_connection().ok_or("no ServerConfig")?;
    let mut srv = HttpsServer::new(ServerCredential::new(cfg), "cat.test", 100).map_err(|_| String::from("listen"))?;
    let root = w.root.clone();
    let leaf = w.leaf.clone();
    let mut answer = |req: &Request, date: &[u8]| -> Option<Response> {
        let _ = date;
        if req.target.as_slice() == b"/health" { Some(response(b"healthy\n")) } else { None }
    };
    let start = || true;
    let mut make = |ids: &mut LogIds, port: u16, now: u64| -> Option<Fetch> {
        let anchor = pki_validate::anchor_from_root(root.as_slice())?;
        let cfg = ClientConfig::new(anchor, b"cat.test")?;
        let auth = format!("cat.test:{}", port).into_bytes();
        let link = client_link(port, cfg, ids, auth.as_slice(), 200, now).ok()?;
        let req = Request { method: Method::Get, target: b"/health".to_vec(), fields: vec![field(b"Host", auth.as_slice()), field(b"Connection", b"close")], body: Vec::new() };
        Some(Fetch::new(link, req))
    };
    let refuse = name == "loopback-pin-refused";
    let check = |f: &tls_engine::HandshakeFacts| match f.peer() {
        Some(p) => !refuse && p.leaf_der() == leaf.as_slice(),
        None => false,
    };
    let deadline = now_secs() + 120;
    let (ended, fetch) = origin_with_health(&mut srv, &mut w.ids, &mut answer, &start, &mut make, &check, deadline, 60);
    let f = fetch.ok_or("no fetch")?;
    if refuse {
        if f.accepted != Some(false) || f.response.is_some() || srv.dispatched != 0 {
            return Err(format!("accepted {:?} response {} dispatched {}", f.accepted, f.response.is_some(), srv.dispatched));
        }
        return Ok(());
    }
    let r = f.response.as_ref().ok_or_else(|| format!("no response: client alert {:?} eof {:?} broken {:?}; server ended {}", f.link.conn.alert(), f.link.conn.app_eof(), f.link.conn.broken(), ended.len()))?;
    if r.status != 200 || r.body.as_slice() != b"healthy\n" {
        return Err(String::from("response changed"));
    }
    let s = ended.first().ok_or("no server connection")?;
    if !s.conn.close_notify_sent() || !f.link.conn.close_notify_sent() || s.conn.app_eof() != Some(true) || f.link.conn.app_eof() != Some(true) {
        return Err(String::from("closure"));
    }
    if s.conn.admitted() != f.link.conn.sent() || f.link.conn.admitted() != s.conn.sent() {
        return Err(String::from("byte equations"));
    }
    if name == "loopback-two" {
        let mut make2 = |ids: &mut LogIds, port: u16, now: u64| -> Option<Fetch> {
            let anchor = pki_validate::anchor_from_root(w.root.as_slice())?;
            let cfg = ClientConfig::new(anchor, b"cat.test")?;
            let auth = format!("cat.test:{}", port).into_bytes();
            let link = client_link(port, cfg, ids, auth.as_slice(), 201, now).ok()?;
            let req = Request { method: Method::Get, target: b"/health".to_vec(), fields: vec![field(b"Host", auth.as_slice()), field(b"Connection", b"close")], body: Vec::new() };
            Some(Fetch::new(link, req))
        };
        let deadline = now_secs() + 120;
        let (_ended2, fetch2) = origin_with_health(&mut srv, &mut w.ids, &mut answer, &start, &mut make2, &check, deadline, 60);
        let f2 = fetch2.ok_or("no second fetch")?;
        if f2.response.is_none() {
            return Err(format!(
                "second connection: no response (client alert {:?}, handshake {}); server refused {} for want of a ServerConfig (F-CR7)",
                f2.link.conn.alert(), f2.link.conn.facts().is_some(), srv.refused
            ));
        }
    }
    Ok(())
}
