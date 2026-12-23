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
// - `request-truncated`: the server's transport reports EOF after the first record of a
//   two-record request: E's server fails Truncated, dispatches nothing, and what it admitted is a
//   proper prefix of what the client's TLS accepted.
// - `request-tail`, `response-tail`: a real TLS peer sends a complete message and a byte
//   in one record, then two bytes in another. Only the first chunk reaches HTTP.
//   The three unconsumed bytes include the last byte of that chunk.
// - `pre-submit`: the TLS server delivers a complete response before the
//   client submits its request. That response stays outside the HTTP interval.
// - `garbage-to-server`: a whole record of a content type TLS 1.3 never uses: TLS fails with an
//   alert, nothing reaches E, and the connection finishes once the alert is written.
// - `exchange-large`: a 60,000-byte response over 4,096-byte writes: the server's offers meet
//   back pressure (TLS takes nothing while its queue is full) and resume after `net_written`.
// One check per process (LogIds and IssuerIds are taken once per process), named by argv[1].
// - `two-connections`, `three-connections` (F-CR7): one `ServerCredential` for two consecutive connections; the
//   first completes; the second gets a configuration only once F-CR7 is ruled. Today it reports
//   `FAIL two-connections: second connection: no ServerConfig (F-CR7)`.

use cat_https::conn::{imf_date, Conn, ServerCredential};
use cat_https_net::{client_link, now_secs, origin_with_health, Fetch, HttpsServer};
use http1_types::{Field, Method, Request, Response};
use pki_x509::issue::IssuerIds;
use rattle_http_shared::keys::{Entropy, FixtureEntropy};
use rattle_http_shared::sig::{new_log, LogIds};
use tls_engine::{ClientConfig, ClientEntropy, ServerConfig, ServerEntropy, TlsEvent};

const T0: u64 = 1797771600; // 2026-12-20T13:00:00Z
const NOW: u64 = T0 + 10;

struct World {
    ids: LogIds,
    root: Vec<u8>,
    leaf: Vec<u8>,
    cred: ServerCredential,
    fe: FixtureEntropy,
    count: u8,
    body: Vec<u8>,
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

fn truncated(r: Option<http1_engine::Reason>) -> bool {
    match r {
        Some(http1_engine::Reason::Broken(http1_types::Failure::Truncated)) => true,
        _ => false,
    }
}

fn reason_name(r: Option<http1_engine::Reason>) -> &'static str {
    match r {
        None => "none",
        Some(http1_engine::Reason::Refusal(_)) => "refusal",
        Some(http1_engine::Reason::Broken(http1_types::Failure::Truncated)) => "truncated",
        Some(http1_engine::Reason::Broken(_)) => "broken",
        Some(http1_engine::Reason::Misuse) => "misuse",
        Some(http1_engine::Reason::Unencodable) => "unencodable",
    }
}

fn big_post() -> Request {
    Request {
        method: Method::Post,
        target: b"/upload".to_vec(),
        fields: vec![
            field(b"Host", b"cat.test:443"),
            field(b"Content-Type", b"application/octet-stream"),
            field(b"Content-Length", b"20000"),
            field(b"Connection", b"close"),
        ],
        body: vec![7u8; 20000],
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
    Some(World { ids, root, leaf, cred: ServerCredential::new(cfg), fe: FixtureEntropy::new(b"cat-https check conn"), count: 0, body: b"hello over cat_https\n".to_vec() })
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
    body: Vec<u8>,
    client: Conn,
    server: Conn,
    request: Option<Request>,
    response: Option<Response>,
}

/// One connection: client and server joined in memory, the transport writing at most `max`
/// bytes per write. With `cut = Some(c)`, once the server has responded only c more of its bytes
/// reach the client, and then the client's transport reports EOF.
fn run(w: &mut World, max: usize, cut: Option<usize>) -> Result<Outcome, String> {
    run_with(w, max, cut, None)
}

/// As `run`; with `req_cut = Some(c)`, a POST with a 20,000-byte body (two TLS records) is sent
/// instead of the GET, and once the client has submitted it only c more client bytes reach the
/// server, whose transport then reports EOF.
fn run_with(w: &mut World, max: usize, cut: Option<usize>, req_cut: Option<usize>) -> Result<Outcome, String> {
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
    let mut req_left: Option<usize> = None;
    let mut idle = 0;
    while idle < 3 {
        let mut moved = false;
        match (req_cut, req_left) {
            (Some(_), Some(0)) => {
                if !server.read_closed() {
                    server.net_eof(NOW);
                    moved = true;
                }
            }
            (Some(_), Some(l)) => {
                let before = client.net_output().len();
                if carry(&mut client, &mut server, if l < max { l } else { max }) {
                    moved = true;
                    let after = client.net_output().len();
                    let n = if before > after { before - after } else { l };
                    req_left = Some(if l > n { l - n } else { 0 });
                }
            }
            _ => moved = carry(&mut client, &mut server, max),
        }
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
            match req_cut {
                None => {
                    client.submit(&request(b"/check"), NOW);
                }
                Some(c) => {
                    // The client's Finished may still be queued ahead of the request.
                    let pre = client.net_output().len();
                    client.submit(&big_post(), NOW);
                    req_left = Some(c + pre);
                }
            }
            moved = true;
        }
        if let Some(r) = server.take_request() {
            server.respond(response(w.body.as_slice()), NOW);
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
    // Check both complete and truncated streams before retiring the server. TLS
    // counts all deliveries, including any bytes HTTP deliberately ignored.
    check_counts("client", &client)?;
    check_counts("server", &server)?;
    // F-CR7: the configuration back from `Server::retire`, for the next connection.
    let cfg = server.retire_config();
    w.cred.give_back(cfg);
    Ok(Outcome { client, server, request: got_request, response: got_response, body: w.body.clone() })
}

fn check_counts(role: &str, conn: &Conn) -> Result<(), String> {
    let counts = conn.tls_counts().ok_or("TLS engine retired before count check")?;
    let observed = (conn.appdata_bytes() as u64, conn.sent().len() as u64);
    if counts != observed {
        return Err(format!("{} TLS received/sent {:?}, adapter observed {:?}", role, counts, observed));
    }
    Ok(())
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
    if resp.status != 200 || resp.body != o.body {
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
    if !o.server.http_dispatched() || !o.server.http_responded() || !o.client.http_delivered() || o.client.answer().is_none() {
        return Err(String::from("success observations missing on a completed exchange"));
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

/// Exercise a read that ends inside one AppData action, followed by another
/// AppData action in the same NetInput. Use the actual peer TLS engine so the
/// two payloads have distinct records and the same authenticated connection.
fn request_tail(w: &mut World) -> Result<(), String> {
    let se = server_entropy(w).ok_or("server entropy")?;
    let cfg = w.cred.for_connection().ok_or("server config")?;
    let mut srv = Conn::server(cfg, new_log(&mut w.ids), se, b"cat.test:443", &imf_date(NOW), NOW).ok_or("server open")?;
    let anchor = pki_validate::anchor_from_root(&w.root).ok_or("anchor")?;
    let ccfg = ClientConfig::new(anchor, b"cat.test").ok_or("client config")?;
    let mut peer = tls_engine::Client::new(ccfg, new_log(&mut w.ids), client_entropy(1));
    let _ = peer.step(TlsEvent::NetInput(&[]), NOW);
    let hello = peer.output().to_vec();
    srv.net_input(&hello, NOW);
    let _ = peer.step(TlsEvent::NetWriteCompleted(hello.len()), NOW);
    let flight = srv.net_output().to_vec();
    let step = peer.step(TlsEvent::NetInput(&flight), NOW);
    if step.consumed != flight.len() {
        return Err(String::from("partial server flight"));
    }
    srv.net_written(flight.len(), NOW);

    // Keep Finished in front of the request to exercise the re-step.
    let first = b"GET /check HTTP/1.1\r\nHost: cat.test:443\r\nConnection: close\r\n\r\nx";
    let tail = b"yz";
    if peer.step(TlsEvent::AppSend(first), NOW).consumed != first.len()
        || peer.step(TlsEvent::AppSend(tail), NOW).consumed != tail.len() {
        return Err(String::from("TLS did not accept both fragments"));
    }
    let _ = peer.step(TlsEvent::AppClose, NOW);
    srv.net_input(peer.output(), NOW);
    let req = srv.take_request().ok_or("no dispatch")?;
    if req.target.as_slice() != b"/check" || srv.admitted() != first || srv.ignored() != 3
        || srv.app_eof() != Some(true) || srv.take_request().is_some() || srv.broken().is_some() {
        return Err(format!("request split: admitted {}, ignored {}", srv.admitted().len(), srv.ignored()));
    }
    // A peer half-close after dispatch must still permit the response.
    srv.respond(response(&w.body), NOW);
    if !srv.http_responded() {
        return Err(String::from("response not sent after half-close"));
    }
    check_counts("server", &srv)
}

fn response_tail(w: &mut World, early: bool) -> Result<(), String> {
    let se = server_entropy(w).ok_or("server entropy")?;
    let cfg = w.cred.for_connection().ok_or("server config")?;
    let mut peer = tls_engine::Server::new(cfg, new_log(&mut w.ids), se);
    let _ = peer.step(TlsEvent::NetInput(&[]), NOW);
    let anchor = pki_validate::anchor_from_root(&w.root).ok_or("anchor")?;
    let ccfg = ClientConfig::new(anchor, b"cat.test").ok_or("client config")?;
    let mut client = Conn::client(ccfg, new_log(&mut w.ids), client_entropy(1), b"cat.test:443", NOW);
    let hello = client.net_output().to_vec();
    let _ = peer.step(TlsEvent::NetInput(&hello), NOW);
    client.net_written(hello.len(), NOW);
    let flight = peer.output().to_vec();
    client.net_input(&flight, NOW);
    let _ = peer.step(TlsEvent::NetWriteCompleted(flight.len()), NOW);
    let mut skipped = 0;
    if early {
        // Finish the handshake before opening the HTTP reader. Deliver the
        // earlier message on this same connection and advance its read epoch.
        let finished = client.net_output().to_vec();
        if finished.is_empty() || peer.step(TlsEvent::NetInput(&finished), NOW).consumed != finished.len() {
            return Err(String::from("incomplete Finished"));
        }
        client.net_written(finished.len(), NOW);
        let prior = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nold";
        if peer.step(TlsEvent::AppSend(prior), NOW).consumed != prior.len() {
            return Err(String::from("earlier send failed"));
        }
        let wire = peer.output().to_vec();
        // One byte short of the end of the record must not produce plaintext.
        if wire.len() < 2 {
            return Err(String::from("missing earlier record"));
        }
        client.net_input(&wire[..wire.len() - 1], NOW);
        if client.appdata_bytes() != 0 {
            return Err(String::from("incomplete record released plaintext"));
        }
        client.net_input(&wire[wire.len() - 1..], NOW);
        let _ = peer.step(TlsEvent::NetWriteCompleted(wire.len()), NOW);
        skipped = prior.len();
        if !client.ready_to_submit() || client.appdata_bytes() != skipped || client.ignored() != skipped
            || !client.admitted().is_empty() || client.take_response().is_some() {
            return Err(String::from("earlier response reached HTTP"));
        }
        check_counts("pre-submit", &client)?;
    }
    if !client.submit(&request(b"/check"), NOW) {
        return Err(String::from("client not ready"));
    }
    let request_bytes = client.net_output().to_vec();
    let k = peer.step(TlsEvent::NetInput(&request_bytes), NOW).consumed;
    if k > request_bytes.len() || peer.step(TlsEvent::NetInput(&request_bytes[k..]), NOW).consumed != request_bytes.len() - k {
        return Err(String::from("incomplete request"));
    }
    client.net_written(request_bytes.len(), NOW);
    let first = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nokx";
    let tail = b"yz";
    if peer.step(TlsEvent::AppSend(first), NOW).consumed != first.len()
        || peer.step(TlsEvent::AppSend(tail), NOW).consumed != tail.len() {
        return Err(String::from("TLS did not accept both fragments"));
    }
    let _ = peer.step(TlsEvent::AppClose, NOW);
    client.net_input(peer.output(), NOW);
    let reply = client.take_response().ok_or("no delivery")?;
    if reply.body.as_slice() != b"ok" || client.admitted() != first || client.ignored() != skipped + 3
        || client.app_eof() != Some(true) || client.take_response().is_some() || client.broken().is_some() {
        return Err(format!("response split: admitted {}, ignored {}", client.admitted().len(), client.ignored()));
    }
    check_counts("client", &client)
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
    if n == "exchange-wholes" || n == "exchange-bytes-7" || n == "exchange-bytes-1" || n == "exchange-large" {
        let max = if n == "exchange-bytes-7" { 7 } else if n == "exchange-bytes-1" { 1 } else if n == "exchange-large" { 4096 } else { usize::MAX };
        if n == "exchange-large" {
            // 60,000 bytes: more than D2's 49,920-byte queue holds, so some AppSend offers are
            // refused (zero consumption) until the transport drains; 4,096-byte writes.
            w.body = (0..60000u32).map(|i| (i % 251) as u8).collect();
        }
        match run(&mut w, max, None) {
            Ok(o) => {
                let mut v = check_exchange(&o);
                if v.is_ok() && n == "exchange-large" && o.server.blocked() == 0 {
                    v = Err(String::from("no back pressure met"));
                }
                report(n, v, &mut failures)
            }
            Err(e) => report(n, Err(e), &mut failures),
        }
    } else if n == "two-connections" || n == "three-connections" {
        // F-CR7: consecutive connections on one ServerCredential, each with fresh entropy and a
        // fresh log, the one configuration retired from each and given to the next.
        let count = if n == "two-connections" { 2 } else { 3 };
        let mut v: Result<(), String> = Ok(());
        for i in 0..count {
            let r = run(&mut w, usize::MAX, None).and_then(|o| check_exchange(&o));
            if let Err(e) = r {
                v = Err(format!("connection {}: {}", i + 1, e));
                break;
            }
        }
        report(n, v, &mut failures);
    } else if n == "request-tail" {
        report(n, request_tail(&mut w), &mut failures);
    } else if n == "response-tail" || n == "pre-submit" {
        report(n, response_tail(&mut w, n == "pre-submit"), &mut failures);
    } else if n == "request-truncated" {
        // The first record of the request (16,384 bytes of E's encoding, plus TLS's overhead)
        // reaches the server, then EOF: E's server fails Truncated, dispatches nothing, and the
        // EOF is a truncation (no close_notify).
        match run_with(&mut w, usize::MAX, None, Some(16384 + 22)) {
            Ok(o) => {
                let mut v: Result<(), String> = Ok(());
                if o.request.is_some() {
                    v = Err(String::from("a truncated request was dispatched"));
                } else if o.server.facts().is_none() {
                    v = Err(String::from("handshake incomplete"));
                } else if o.server.app_eof() != Some(false) {
                    v = Err(format!("server eof {:?}", o.server.app_eof()));
                } else if !truncated(o.server.http_failure()) {
                    v = Err(format!("E did not fail as truncated: {}; admitted {} sent {}; server alert {:?} eof {:?} broken {:?}",
                        reason_name(o.server.http_failure()), o.server.admitted().len(), o.client.sent().len(), o.server.alert(), o.server.app_eof(), o.server.broken()));
                } else if o.server.admitted().is_empty() || o.server.admitted().len() >= o.client.sent().len() {
                    v = Err(format!("admitted {} of {} sent", o.server.admitted().len(), o.client.sent().len()));
                } else if o.server.admitted() != &o.client.sent()[..o.server.admitted().len()] {
                    v = Err(String::from("admitted is not a prefix of what the client sent"));
                } else if o.server.http_dispatched() || o.server.http_responded() {
                    // CR-9 #3, negative: a truncated request earns no http_server success.
                    v = Err(String::from("a truncated request counted as served"));
                }
                report(n, v, &mut failures);
            }
            Err(e) => report(n, Err(e), &mut failures),
        }
    } else if n == "garbage-to-server" {
        // A record that is not TLS where a ClientHello is expected: TLS fails, and nothing
        // reaches E.
        let r = (|| -> Result<(), String> {
            let cfg = w.cred.for_connection().ok_or("no ServerConfig")?;
            let se = server_entropy(&mut w).ok_or("server entropy")?;
            let slog = new_log(&mut w.ids);
            let mut server = Conn::server(cfg, slog, se, b"cat.test:443", imf_date(NOW).as_slice(), NOW).ok_or("server open")?;
            // One whole record of content type 0x47 ('G'), which no TLS 1.3 record has.
            server.net_input(&[0x47, 0x03, 0x03, 0x00, 0x02, 0x00, 0x00], NOW);
            let k = server.net_output().len();
            if k > 0 {
                server.net_written(k, NOW);
            }
            if server.alert().is_none() || server.facts().is_some() || !server.admitted().is_empty() || server.take_request().is_some()
                || server.http_dispatched() || server.http_responded() {
                return Err(format!("alert {:?} facts {} admitted {}", server.alert(), server.facts().is_some(), server.admitted().len()));
            }
            if !server.finished() {
                return Err(String::from("not finished after the alert was written"));
            }
            // HANDOFF item 9: D2's proved failure origin, read by `failure_view`: this server refused
            // a record (stage 1), deciding alert unexpected_message (10); as the evidence names it.
            match server.failure_view() {
                Some((cat_https::Decider::This, cat_https::Category::Record, 10)) => {}
                _ => return Err(String::from("failure origin: not this server's record refusal")),
            }
            if cat_https_net::decider_name(cat_https::Decider::This, "server") != "server"
                || cat_https_net::decider_name(cat_https::Decider::Peer, "server") != "client"
                || cat_https_net::category_name(cat_https::Category::Record) != "record" {
                return Err(String::from("failure origin: evidence names"));
            }
            Ok(())
        })();
        report(n, r, &mut failures);
    } else if n == "trail-overflow" {
        // CR-9 #14: the ca emitter's decision: an overflowed transition record aborts the run;
        // a bounded one is emitted unchanged.
        let a = cat_https_net::transitions_or_abort(true, vec![String::from("{}")]);
        let b = cat_https_net::transitions_or_abort(false, vec![String::from("{}")]);
        let v = if a.is_ok() {
            Err(String::from("an overflowed record was emitted"))
        } else if a != Err("aborted: acme trail overflow (256)") {
            Err(String::from("the abort line is not `aborted: acme trail overflow (256)`"))
        } else if b.map(|t| t.len()) != Ok(1) {
            Err(String::from("a bounded record was not emitted unchanged"))
        } else {
            Ok(())
        };
        report(n, v, &mut failures);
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
                } else if o.client.http_delivered() {
                    // CR-9 #3, negative: a truncated response earns no http_client success.
                    v = Err(String::from("a truncated response counted as delivered"));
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
        if req.target.as_slice() == b"/health" { Some(response(cat_https::health_body().as_slice())) } else { None }
    };
    let start = || true;
    let mut make = |ids: &mut LogIds, port: u16, now: u64| -> Option<Fetch> {
        let anchor = pki_validate::anchor_from_root(root.as_slice())?;
        let cfg = ClientConfig::new(anchor, b"cat.test")?;
        let auth = format!("cat.test:{}", port).into_bytes();
        let link = client_link(port, cfg, ids, auth.as_slice(), now).ok()?;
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
        if f.accepted != Some(false) || f.response.is_some() || srv.dispatched != 0 || f.link.conn.http_delivered()
            || f.link.conn.answer().is_some() || f.link.conn.health()
            || ended.iter().any(|l| l.conn.http_dispatched() || l.conn.http_responded()) {
            return Err(format!("accepted {:?} response {} dispatched {}", f.accepted, f.response.is_some(), srv.dispatched));
        }
        return Ok(());
    }
    let r = f.response.as_ref().ok_or_else(|| format!("no response: client alert {:?} eof {:?} broken {:?}; server ended {}", f.link.conn.alert(), f.link.conn.app_eof(), f.link.conn.broken(), ended.len()))?;
    if r.status != 200 || r.body != cat_https::health_body() {
        return Err(String::from("response changed"));
    }
    // HANDOFF item 8: the proved observations on a live exchange (the health client's answer and
    // health, the origin's `responded`).
    if !f.link.conn.health() || f.link.conn.answer().map(|a| a.status) != Some(200) {
        return Err(String::from("proved observations: no health answer"));
    }
    let s = ended.first().ok_or("no server connection")?;
    if !s.conn.http_responded() {
        return Err(String::from("proved observations: the origin did not respond"));
    }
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
            let link = client_link(port, cfg, ids, auth.as_slice(), now).ok()?;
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
