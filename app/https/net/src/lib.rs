// F-M6's socket loop for the HTTPS adapter (A-TRANS: outside every verdict's functional claims;
// the Rust dialect, so proved safe only). Loopback only: every listener binds 127.0.0.1 with an
// ephemeral port, every client connects to 127.0.0.1. Sockets are non-blocking so that one
// cooperative loop can run several connections (`enroll` runs its origin server and its health
// client together). Also: the clock, live entropy (getrandom, A-ENT), the driver's files and a
// small JSON writer for the observation files.

use cat_https::conn::{Conn, ServerCredential};
use rattle_http_shared::keys::{Entropy, OsEntropy};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use tls_engine::{ClientEntropy, ServerEntropy};

/// Seconds since the epoch (A-CLK).
pub fn now_secs() -> u64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs(),
        Err(_) => 0,
    }
}

pub fn sleep_ms(ms: u64) {
    std::thread::sleep(std::time::Duration::from_millis(ms));
}

/// `n` bytes from getrandom (A-ENT); None if the call does not fill them.
pub fn random_bytes(out: &mut [u8]) -> bool {
    if out.is_empty() {
        return true;
    }
    let n = std::os::linux::getrandom(out, 0);
    n >= 0 && n as usize == out.len()
}

pub fn random32() -> Option<[u8; 32]> {
    let mut b = [0u8; 32];
    if random_bytes(&mut b) { Some(b) } else { None }
}

pub fn client_entropy() -> Option<ClientEntropy> {
    let random = random32()?;
    let mut mlkem_seed = [0u8; 64];
    if !random_bytes(&mut mlkem_seed) {
        return None;
    }
    let x25519 = random32()?;
    Some(ClientEntropy { random, mlkem_seed, x25519 })
}

pub fn server_entropy() -> Option<ServerEntropy> {
    let random = random32()?;
    let mlkem_m = random32()?;
    let x25519 = random32()?;
    let cv_rnd = OsEntropy::new().draw()?;
    Some(ServerEntropy { random, mlkem_m, x25519, cv_rnd })
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), port))
}

/// A non-blocking listener on 127.0.0.1 and an ephemeral port, and that port.
pub fn listen_loopback() -> std::io::Result<(TcpListener, u16)> {
    let l = TcpListener::bind(loopback(0))?;
    l.set_nonblocking(true)?;
    let port = l.local_addr()?.port();
    Ok((l, port))
}

/// A non-blocking connection to 127.0.0.1:port.
pub fn connect_loopback(port: u16) -> std::io::Result<TcpStream> {
    let s = TcpStream::connect(loopback(port))?;
    s.set_nonblocking(true)?;
    Ok(s)
}

/// A connection that is waiting to be accepted, or None.
pub fn accept_one(l: &TcpListener) -> Option<TcpStream> {
    match l.accept() {
        Ok((s, _)) => {
            if s.set_nonblocking(true).is_err() {
                return None;
            }
            Some(s)
        }
        Err(_) => None,
    }
}

/// One HTTPS connection over one socket.
pub struct Link {
    pub sock: TcpStream,
    pub conn: Conn,
    pub id: u32,
    pub net_eof: bool,
    pub started: u64,
    /// The connection's IMF-fixdate (E's `Server::open` date), for the server's responses.
    pub date: Vec<u8>,
}

impl Link {
    pub fn new(sock: TcpStream, conn: Conn, id: u32, now: u64) -> Link {
        Link { sock, conn, id, net_eof: false, started: now, date: cat_https::conn::imf_date(now) }
    }

    /// One round of the transport: write what TLS exposes (a short write is
    /// `NetWriteCompleted(k)` with k < n), then read at most what the adapter has room for. True
    /// if anything moved.
    pub fn poll(&mut self, now: u64) -> bool {
        let mut moved = false;
        let n = self.conn.net_output().len();
        if n > 0 {
            let r = self.sock.write(self.conn.net_output());
            match r {
                Ok(k) if k > 0 => {
                    self.conn.net_written(k, now);
                    moved = true;
                }
                Ok(_) => {}
                Err(e) => {
                    if e.kind() != ErrorKind::WouldBlock && e.kind() != ErrorKind::Interrupted {
                        self.fail_transport(now);
                        moved = true;
                    }
                }
            }
        }
        if !self.net_eof && !self.conn.finished() {
            let room = self.conn.net_room();
            let want = if room < 16384 { room } else { 16384 };
            if want > 0 {
                let mut buf = vec![0u8; want];
                match self.sock.read(&mut buf) {
                    Ok(0) => {
                        self.net_eof = true;
                        self.conn.net_eof(now);
                        moved = true;
                    }
                    Ok(k) => {
                        self.conn.net_input(&buf[..k], now);
                        moved = true;
                    }
                    Err(e) => {
                        if e.kind() != ErrorKind::WouldBlock && e.kind() != ErrorKind::Interrupted {
                            self.fail_transport(now);
                            moved = true;
                        }
                    }
                }
            }
        }
        moved
    }

    fn fail_transport(&mut self, now: u64) {
        if !self.net_eof {
            self.net_eof = true;
            self.conn.net_eof(now);
        }
    }

    /// Over: TLS closed (its closure output written) or the adapter broke off; or the peer
    /// went away and nothing is left to write.
    pub fn done(&self) -> bool {
        self.conn.finished() || (self.net_eof && self.conn.net_output().is_empty() && self.conn.read_closed())
    }
}

/// A server connection on a freshly accepted socket, if the credential still has a
/// configuration for it (F-CR7) and entropy is available. `auth` is E's `host ":" port`.
/// The connection's id in the observation records (`c` + this number): the client's ephemeral
/// port, which both ends see (the server as its peer's port, the client as its own), so that
/// the CA's server-side records and enroll's client-side records of one connection correlate
/// (B5). 0 if the port cannot be read.
fn conn_number(sock: &TcpStream, server: bool) -> u32 {
    let a = if server { sock.peer_addr() } else { sock.local_addr() };
    match a {
        Ok(addr) => addr.port() as u32,
        Err(_) => 0,
    }
}

pub fn server_link(sock: TcpStream, cred: &mut ServerCredential, ids: &mut rattle_http_shared::sig::LogIds, auth: &[u8], now: u64) -> Result<Link, &'static str> {
    let id = conn_number(&sock, true);
    let cfg = match cred.for_connection() {
        Some(c) => c,
        None => return Err("no_server_config"),
    };
    let e = match server_entropy() {
        Some(e) => e,
        None => return Err("entropy"),
    };
    let log = rattle_http_shared::sig::new_log(ids);
    let link_date = cat_https::conn::imf_date(now);
    match Conn::server(cfg, log, e, auth, link_date.as_slice(), now) {
        Some(c) => Ok(Link::new(sock, c, id, now)),
        None => Err("http_open"),
    }
}

/// A client connection to 127.0.0.1:port for one request, if entropy is available.
pub fn client_link(port: u16, cfg: tls_engine::ClientConfig, ids: &mut rattle_http_shared::sig::LogIds, auth: &[u8], now: u64) -> Result<Link, &'static str> {
    let sock = match connect_loopback(port) {
        Ok(s) => s,
        Err(_) => return Err("connect"),
    };
    let id = conn_number(&sock, false);
    let e = match client_entropy() {
        Some(e) => e,
        None => return Err("entropy"),
    };
    let log = rattle_http_shared::sig::new_log(ids);
    Ok(Link::new(sock, Conn::client(cfg, log, e, auth, now), id, now))
}

// ---- Files

pub fn path(dir: &str, name: &str) -> String {
    let mut p = String::from(dir);
    p.push('/');
    p.push_str(name);
    p
}

pub fn exists(p: &str) -> bool {
    match std::fs::exists(p) {
        Ok(b) => b,
        Err(_) => false,
    }
}

/// Writes `bytes` to `dir/name` through a temporary name and a rename, so that a reader never
/// sees a partial file.
pub fn write_atomic(dir: &str, name: &str, bytes: &[u8]) -> bool {
    let tmp = path(dir, &format!(".{}.tmp", name));
    if std::fs::write(tmp.as_str(), bytes.to_vec()).is_err() {
        return false;
    }
    std::fs::rename(tmp.as_str(), path(dir, name).as_str()).is_ok()
}

// ---- JSON (the observation files: closed records, no free text)

pub struct Json {
    pub out: String,
}

impl Json {
    pub fn new() -> Json {
        Json { out: String::new() }
    }
    pub fn raw(&mut self, s: &str) {
        self.out.push_str(s);
    }
    /// A string of the observation alphabet (letters, digits, `:._-/`); anything else is
    /// replaced by `_` (no free text reaches the evidence).
    pub fn str(&mut self, s: &str) {
        self.out.push('"');
        for c in s.chars() {
            let ok = c.is_ascii_alphanumeric() || c == ':' || c == '.' || c == '_' || c == '-' || c == '/';
            self.out.push(if ok { c } else { '_' });
        }
        self.out.push('"');
    }
    pub fn key(&mut self, k: &str) {
        self.str(k);
        self.out.push(':');
    }
    pub fn num(&mut self, n: u64) {
        self.out.push_str(&format!("{}", n));
    }
    pub fn bool(&mut self, b: bool) {
        self.out.push_str(if b { "true" } else { "false" });
    }
}

pub fn hex4(v: u16) -> String {
    format!("0x{:04x}", v)
}

/// RFC 9846 §6's alert names, as schema v2 enumerates them.
pub fn alert_name(a: u8) -> &'static str {
    match a {
        10 => "unexpected_message",
        20 => "bad_record_mac",
        22 => "record_overflow",
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        45 => "certificate_expired",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        80 => "internal_error",
        109 => "missing_extension",
        110 => "unsupported_extension",
        112 => "unrecognized_name",
        120 => "no_application_protocol",
        _ => "unlisted_alert",
    }
}

/// The schema-v2 TLS records of one finished connection, as seen by `observer`: a `handshakes`
/// record if the handshake completed, a `failures` record if TLS failed, a `closures` record
/// otherwise. `server_role` is `ca` or `origin`; `sni` the expected name.
pub struct TlsRecords {
    pub handshakes: Vec<String>,
    pub failures: Vec<String>,
    pub closures: Vec<String>,
}

impl TlsRecords {
    pub fn new() -> TlsRecords {
        TlsRecords { handshakes: Vec::new(), failures: Vec::new(), closures: Vec::new() }
    }

    pub fn record(&mut self, link: &Link, server_role: &str, observer: &str, sni: &str) {
        let c = &link.conn;
        let conn_id = format!("c{}", link.id % 100000);
        let after = c.facts().is_some();
        if let Some(f) = c.facts() {
            let mut j = Json::new();
            j.raw("{");
            j.key("conn_id"); j.str(&conn_id); j.raw(",");
            j.key("server_role"); j.str(server_role); j.raw(",");
            j.key("observer"); j.str(observer); j.raw(",");
            j.key("source"); j.str("handshake"); j.raw(",");
            j.key("sni"); j.str(sni); j.raw(",");
            j.key("version"); j.str(&hex4(f.version())); j.raw(",");
            j.key("cipher_suite"); j.str(&hex4(f.suite())); j.raw(",");
            j.key("group"); j.str(&hex4(f.group())); j.raw(",");
            j.key("cv_scheme"); j.str(&hex4(f.cv_scheme())); j.raw(",");
            j.key("cert_sig_scheme"); j.str(&hex4(f.cert_scheme())); j.raw(",");
            j.key("alpn"); j.str("http/1.1");
            j.raw("}");
            self.handshakes.push(j.out);
        }
        if let Some(a) = c.alert() {
            // D2 does not yet export who decided a failure or its category (F-CR9): the alert
            // value and the transport are all this records. 0 is EOF before the handshake.
            let (decided_by, category, alert) = if a == 0 {
                (if observer == "client" { "server" } else { "client" }, "transport_eof", "no_alert_sent")
            } else if c.alert_sent() {
                (observer, "local", alert_name(a))
            } else {
                (if observer == "client" { "server" } else { "client" }, "peer_alert", alert_name(a))
            };
            let mut j = Json::new();
            j.raw("{");
            j.key("conn_id"); j.str(&conn_id); j.raw(",");
            j.key("server_role"); j.str(server_role); j.raw(",");
            j.key("observer"); j.str(observer); j.raw(",");
            j.key("source"); j.str("handshake"); j.raw(",");
            j.key("decided_by"); j.str(decided_by); j.raw(",");
            j.key("category"); j.str(category); j.raw(",");
            j.key("alert"); j.str(alert); j.raw(",");
            j.key("after_handshake"); j.bool(after);
            j.raw("}");
            self.failures.push(j.out);
        } else {
            let mut j = Json::new();
            j.raw("{");
            j.key("conn_id"); j.str(&conn_id); j.raw(",");
            j.key("server_role"); j.str(server_role); j.raw(",");
            j.key("observer"); j.str(observer); j.raw(",");
            j.key("source"); j.str("handshake"); j.raw(",");
            j.key("close_notify_sent"); j.bool(c.close_notify_sent()); j.raw(",");
            j.key("close_notify_received"); j.bool(c.app_eof() == Some(true)); j.raw(",");
            j.key("after_handshake"); j.bool(after);
            j.raw("}");
            self.closures.push(j.out);
        }
    }

    /// `"handshakes":[...],"failures":[...],"closures":[...]`
    pub fn write(&self, j: &mut Json) {
        for (name, list) in [("handshakes", &self.handshakes), ("failures", &self.failures), ("closures", &self.closures)] {
            j.key(name);
            j.raw("[");
            let mut first = true;
            for r in list.iter() {
                if !first {
                    j.raw(",");
                }
                first = false;
                j.raw(r.as_str());
            }
            j.raw("]");
            if name != "closures" {
                j.raw(",");
            }
        }
    }
}

/// The driver protocol's arguments (README "Driver protocol").
pub struct Args {
    pub run_dir: String,
    pub token: String,
    pub case: String,
    pub ca_port: Option<u16>,
}

/// `--run-dir D --token T --case C --bind 127.0.0.1 [--ca-port P1]`; None if anything is
/// missing or `--bind` is not 127.0.0.1.
pub fn parse_args() -> Option<Args> {
    let a: Vec<String> = std::env::args().collect();
    let mut run_dir = None;
    let mut token = None;
    let mut case = None;
    let mut bind = None;
    let mut ca_port = None;
    let mut i = 1;
    while i + 1 < a.len() {
        let v = a[i + 1].clone();
        match a[i].as_str() {
            "--run-dir" => run_dir = Some(v),
            "--token" => token = Some(v),
            "--case" => case = Some(v),
            "--bind" => bind = Some(v),
            "--ca-port" => ca_port = v.parse::<u16>().ok(),
            _ => return None,
        }
        i += 2;
    }
    if i != a.len() || bind.as_deref() != Some("127.0.0.1") {
        return None;
    }
    let token = token?;
    if token.is_empty() || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(Args { run_dir: run_dir?, token, case: case?, ca_port })
}

// ---- The cooperative pieces: a one-connection-at-a-time server and a one-request client, each
// advanced by `step`, so that one loop can drive several of them (enroll's origin and health
// client).

/// An HTTPS server on a loopback listener, one connection at a time (phase 1).
pub struct HttpsServer {
    pub listener: TcpListener,
    pub port: u16,
    pub cred: ServerCredential,
    pub auth: Vec<u8>,
    pub link: Option<Link>,
    pub next_id: u32,
    pub accepted: u32,
    /// Connections closed without TLS: no `ServerConfig` for them (F-CR7).
    pub refused: u32,
    pub dispatched: u32,
}

impl HttpsServer {
    /// Listens on 127.0.0.1 (ephemeral port); E's authority is `host:port`.
    pub fn new(cred: ServerCredential, host: &str, first_id: u32) -> std::io::Result<HttpsServer> {
        let (listener, port) = listen_loopback()?;
        let auth = format!("{}:{}", host, port).into_bytes();
        Ok(HttpsServer { listener, port, cred, auth, link: None, next_id: first_id, accepted: 0, refused: 0, dispatched: 0 })
    }

    /// One round: accept if idle, move bytes, answer a dispatched request with `answer` (None:
    /// close unwritten). Returns whether anything moved and the connection that ended, if one did.
    pub fn step<F: FnMut(&http1_types::Request, &[u8]) -> Option<http1_types::Response>>(
        &mut self,
        ids: &mut rattle_http_shared::sig::LogIds,
        now: u64,
        timeout_s: u64,
        answer: &mut F,
    ) -> (bool, Option<Link>) {
        let mut moved = false;
        if self.link.is_none() {
            if let Some(sock) = accept_one(&self.listener) {
                moved = true;
                self.accepted += 1;
                self.next_id += 1;
                let auth = self.auth.clone();
                match server_link(sock, &mut self.cred, ids, auth.as_slice(), now) {
                    Ok(l) => self.link = Some(l),
                    Err(_) => self.refused += 1,
                }
            }
        }
        let mut finished = false;
        if let Some(l) = self.link.as_mut() {
            if l.poll(now) {
                moved = true;
            }
            if let Some(req) = l.conn.take_request() {
                moved = true;
                self.dispatched += 1;
                match answer(&req, l.date.as_slice()) {
                    Some(resp) => l.conn.respond(&resp, now),
                    None => finished = true,
                }
            }
            if l.done() || now > l.started + timeout_s {
                finished = true;
            }
        }
        if finished {
            return (true, self.link.take());
        }
        (moved, None)
    }
}

/// One request over one client connection: the driver's `check` of the handshake facts (B2's
/// pinning) runs before the request is submitted; a refused peer is abandoned unsent.
pub struct Fetch {
    pub link: Link,
    pub req: Option<http1_types::Request>,
    pub response: Option<http1_types::Response>,
    /// None until the handshake completes; then whether `check` accepted the peer.
    pub accepted: Option<bool>,
}

impl Fetch {
    pub fn new(link: Link, req: http1_types::Request) -> Fetch {
        Fetch { link, req: Some(req), response: None, accepted: None }
    }

    pub fn step<C: Fn(&tls_engine::HandshakeFacts) -> bool>(&mut self, now: u64, check: &C) -> bool {
        let mut moved = self.link.poll(now);
        if self.accepted.is_none() && self.link.conn.ready_to_submit() {
            let ok = match self.link.conn.facts() {
                Some(f) => check(f),
                None => false,
            };
            self.accepted = Some(ok);
            moved = true;
            if ok {
                if let Some(r) = self.req.take() {
                    self.link.conn.submit(&r, now);
                }
            } else {
                self.link.conn.abandon(now);
            }
        }
        if let Some(r) = self.link.conn.take_response() {
            self.response = Some(r);
            moved = true;
        }
        moved
    }

    pub fn done(&self, now: u64, timeout_s: u64) -> bool {
        self.link.done() || now > self.link.started + timeout_s
    }
}

/// enroll's one cooperative loop (PLAN-F revision 2, S5): the origin `srv` serves every
/// connection (answering with `answer`) while, once `start()` holds (the launcher's
/// `external.done`), one health request `make` builds runs against it in the same loop. Ends when
/// that request is done and the origin is idle again, or at `deadline`. Returns the origin's
/// finished connections, in order, and the health request.
pub fn origin_with_health<A, S, M, C>(
    srv: &mut HttpsServer,
    ids: &mut rattle_http_shared::sig::LogIds,
    answer: &mut A,
    start: &S,
    make: &mut M,
    check: &C,
    deadline: u64,
    timeout_s: u64,
) -> (Vec<Link>, Option<Fetch>)
where
    A: FnMut(&http1_types::Request, &[u8]) -> Option<http1_types::Response>,
    S: Fn() -> bool,
    M: FnMut(&mut rattle_http_shared::sig::LogIds, u16, u64) -> Option<Fetch>,
    C: Fn(&tls_engine::HandshakeFacts) -> bool,
{
    let mut ended: Vec<Link> = Vec::new();
    let mut fetch: Option<Fetch> = None;
    let mut started = false;
    loop {
        let now = now_secs();
        if now > deadline {
            break;
        }
        let (mut moved, done) = srv.step(ids, now, timeout_s, answer);
        if let Some(l) = done {
            ended.push(l);
        }
        if !started && start() {
            started = true;
            fetch = make(ids, srv.port, now);
            moved = true;
            if fetch.is_none() {
                break;
            }
        }
        let mut fetched = false;
        if let Some(f) = fetch.as_mut() {
            if f.step(now, check) {
                moved = true;
            }
            fetched = f.done(now, timeout_s);
        }
        if started && fetched && srv.link.is_none() {
            break;
        }
        if !moved {
            sleep_ms(1);
        }
    }
    if let Some(l) = srv.link.take() {
        ended.push(l);
    }
    (ended, fetch)
}
