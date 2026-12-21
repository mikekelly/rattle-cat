// F-M6's socket loop for the HTTPS adapter (A-TRANS: outside every verdict's functional claims;
// the Rust dialect, so proved safe only). Loopback only: every listener binds 127.0.0.1 with an
// ephemeral port, every client connects to 127.0.0.1. Sockets are non-blocking so that one
// cooperative loop can run several connections (`enroll` runs its origin server and its health
// client together). Also: the clock, live entropy (getrandom, A-ENT), the driver's files and a
// small JSON writer for the observation files.

use cat_https::conn::{Conn, ServerCredential};
use cat_https::{Category, Decider};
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
    /// The socket's endpoints: (client port, server port), both on 127.0.0.1.
    pub tuple: (u16, u16),
    /// The driver's per-connection timeout ended it.
    pub timed_out: bool,
    /// The server closed it unwritten under the `response_delivery` injection.
    pub injected_loss: bool,
    /// What the server's application actually served on it: the dispatched request's
    /// method, target and Host, and the produced response's status and body SHA-256.
    pub served: Option<Served>,
}

/// One served exchange, as the server's application saw it.
#[derive(Clone)]
pub struct Served {
    pub method: http1_types::Method,
    pub target: Vec<u8>,
    pub host: Vec<u8>,
    pub status: u16,
    pub body_sha256: String,
}

impl Link {
    pub fn new(sock: TcpStream, conn: Conn, tuple: (u16, u16), now: u64) -> Link {
        Link {
            sock,
            conn,
            id: tuple.0 as u32,
            net_eof: false,
            started: now,
            date: cat_https::conn::imf_date(now),
            tuple,
            timed_out: false,
            injected_loss: false,
            served: None,
        }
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
/// The socket's endpoints, (client port, server port), read from the socket itself: None (fail
/// closed, no record) unless both addresses are 127.0.0.1 and both ports are non-zero. The
/// client port also names the connection in the records (`c<port>`), as both ends see it.
fn endpoints(sock: &TcpStream, server: bool) -> Option<(u16, u16)> {
    let local = sock.local_addr().ok()?;
    let peer = sock.peer_addr().ok()?;
    let lo = Ipv4Addr::new(127, 0, 0, 1);
    let ok = |a: &SocketAddr| match a {
        SocketAddr::V4(v) => *v.ip() == lo && v.port() != 0,
        _ => false,
    };
    if !ok(&local) || !ok(&peer) {
        return None;
    }
    if server { Some((peer.port(), local.port())) } else { Some((local.port(), peer.port())) }
}

pub fn server_link(sock: TcpStream, cred: &mut ServerCredential, ids: &mut rattle_http_shared::sig::LogIds, auth: &[u8], now: u64) -> Result<Link, &'static str> {
    let tuple = match endpoints(&sock, true) {
        Some(t) => t,
        None => return Err("endpoints"),
    };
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
        Some(c) => Ok(Link::new(sock, c, tuple, now)),
        None => Err("http_open"),
    }
}

/// A client connection to 127.0.0.1:port for one request, if entropy is available.
pub fn client_link(port: u16, cfg: tls_engine::ClientConfig, ids: &mut rattle_http_shared::sig::LogIds, auth: &[u8], now: u64) -> Result<Link, &'static str> {
    let sock = match connect_loopback(port) {
        Ok(s) => s,
        Err(_) => return Err("connect"),
    };
    let tuple = match endpoints(&sock, false) {
        Some(t) => t,
        None => return Err("endpoints"),
    };
    let e = match client_entropy() {
        Some(e) => e,
        None => return Err("entropy"),
    };
    let log = rattle_http_shared::sig::new_log(ids);
    Ok(Link::new(sock, Conn::client(cfg, log, e, auth, now), tuple, now))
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
    /// A string of the observation alphabet (letters, digits, `:._-/{}`); anything else is
    /// replaced by `_` (no free text reaches the evidence).
    pub fn str(&mut self, s: &str) {
        self.out.push('"');
        for c in s.chars() {
            let ok = c.is_ascii_alphanumeric() || c == ':' || c == '.' || c == '_' || c == '-' || c == '/' || c == '{' || c == '}';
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

/// Schema v3's `decided_by` for a failure decided by `d`, seen by `observer` (`client` | `server`).
pub fn decider_name(d: Decider, observer: &str) -> &'static str {
    match d {
        Decider::This => if observer == "client" { "client" } else { "server" },
        Decider::Peer => if observer == "client" { "server" } else { "client" },
        Decider::Unknown => "unknown",
    }
}

/// Schema v3's `category` for `k`.
pub fn category_name(k: Category) -> &'static str {
    match k {
        Category::Record => "record",
        Category::HandshakeMessage => "handshake_message",
        Category::Certificate => "certificate",
        Category::Unknown => "unknown",
    }
}

/// The schema-v3 TLS records of one finished connection, as seen by `observer`: a `handshakes`
/// record if the handshake completed (its SNI and ALPN are D's facts), a `failures` record if TLS
/// failed (or the adapter broke it off), a `closures` record otherwise (its `ending` from D's
/// write/read sides and the driver's own timeout / injected-loss marks). Every record carries
/// the socket's `tuple`.
/// D-T9 (b)'s closure ending for a connection the adapter stopped (S4's schema spelling).
pub const BROKEN_ADAPTER: &str = "broken_adapter";

pub struct TlsRecords {
    pub handshakes: Vec<String>,
    pub failures: Vec<String>,
    pub closures: Vec<String>,
}

fn tuple_json(j: &mut Json, t: (u16, u16)) {
    j.key("tuple");
    j.raw(&format!(
        "{{\"client_ip\":\"127.0.0.1\",\"client_port\":{},\"server_ip\":\"127.0.0.1\",\"server_port\":{}}}",
        t.0, t.1
    ));
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

impl TlsRecords {
    pub fn new() -> TlsRecords {
        TlsRecords { handshakes: Vec::new(), failures: Vec::new(), closures: Vec::new() }
    }

    /// A server's records (no validated peer).
    pub fn record(&mut self, link: &Link, server_role: &str, observer: &str) {
        self.record_peer(link, server_role, observer, None)
    }

    /// A client passes its configured anchor: the validated peer is reported only if the
    /// peer's anchor identity (SHA-384 of the anchor's SPKI, B's `ValidatedPeer::anchor`) is that
    /// anchor's, with the anchor SPKI's SHA-256.
    pub fn record_peer(&mut self, link: &Link, server_role: &str, observer: &str, anchor: Option<&pki_validate::TrustAnchor>) {
        let c = &link.conn;
        let conn_id = format!("c{}", link.tuple.0);
        let after = c.facts().is_some();
        if let Some(f) = c.facts() {
            let mut j = Json::new();
            j.raw("{");
            j.key("conn_id"); j.str(&conn_id); j.raw(",");
            j.key("server_role"); j.str(server_role); j.raw(",");
            j.key("observer"); j.str(observer); j.raw(",");
            j.key("source"); j.str("handshake"); j.raw(",");
            j.key("sni"); j.str(&text(f.sni())); j.raw(",");
            j.key("version"); j.str(&hex4(f.version())); j.raw(",");
            j.key("cipher_suite"); j.str(&hex4(f.suite())); j.raw(",");
            j.key("group"); j.str(&hex4(f.group())); j.raw(",");
            j.key("cv_scheme"); j.str(&hex4(f.cv_scheme())); j.raw(",");
            j.key("cert_sig_scheme"); j.str(&hex4(f.cert_scheme())); j.raw(",");
            j.key("alpn"); j.str(&text(f.alpn())); j.raw(",");
            tuple_json(&mut j, link.tuple);
            if let (Some(a), Some(p)) = (anchor, f.peer().as_ref()) {
                let mut id = [0u8; 48];
                sha2::sha384(a.spki(), &mut id);
                if p.anchor() == &id {
                    j.raw(",");
                    j.key("peer");
                    j.raw("{");
                    j.key("expected"); j.str(&text(p.identity())); j.raw(",");
                    j.key("leaf_sha256"); j.str(&sha256_hex(p.leaf_der())); j.raw(",");
                    j.key("anchor_spki_sha256"); j.str(&sha256_hex(a.spki()));
                    j.raw("}");
                }
            }
            j.raw("}");
            self.handshakes.push(j.out);
        }
        // HANDOFF item 9, CR-13 (b): the deciding side and the category come from D2's proved
        // failure origin (rattle-tls M6 `failure()`), read by cat_https's proved `failure_view`:
        // this endpoint's refusal of a record (`record`) or of handshake content
        // (`handshake_message`), of a message (its stage is not exported: `unknown`, except the
        // client's certificate validation refusal, `certificate`), or a local failure; the peer's
        // fatal alert (the other side decided); the transport's EOF before completion (`unknown`).
        // The alert is the one of the `Fail` that reported the failure (0: no alert).
        let failure: Option<(&str, &str, &str)> = if let Some(a) = c.alert() {
            let (decided_by, category, a) = match c.failure_view() {
                Some((d, k, fa)) => (decider_name(d, observer), category_name(k), fa),
                None => ("unknown", "unknown", a),
            };
            let alert = if a == 0 { "no_alert_sent" } else { alert_name(a) };
            Some((decided_by, category, alert))
        } else {
            None
        };
        if let Some((decided_by, category, alert)) = failure {
            let mut j = Json::new();
            j.raw("{");
            j.key("conn_id"); j.str(&conn_id); j.raw(",");
            j.key("server_role"); j.str(server_role); j.raw(",");
            j.key("observer"); j.str(observer); j.raw(",");
            j.key("source"); j.str("handshake"); j.raw(",");
            j.key("decided_by"); j.str(decided_by); j.raw(",");
            j.key("category"); j.str(category); j.raw(",");
            j.key("alert"); j.str(alert); j.raw(",");
            j.key("after_handshake"); j.bool(after); j.raw(",");
            tuple_json(&mut j, link.tuple);
            if let Some(v) = c.validation_error() {
                j.raw(",");
                j.key("validation_error"); j.str(v);
            }
            j.raw("}");
            self.failures.push(j.out);
        } else {
            let sent = c.close_notify_sent();
            let received = c.close_notify_received();
            // PROFILE rev 6 D-T9: (a) injected loss, (b) timeout and broken adapter.
            let ending = if link.injected_loss {
                "injected_loss"
            } else if link.timed_out {
                "timeout"
            } else if c.broken().is_some() {
                BROKEN_ADAPTER
            } else if sent && received {
                "orderly"
            } else if !received {
                "truncated"
            } else {
                // The peer's close_notify arrived but ours was not sent before the transport
                // ended: not orderly, and not a truncation of what we read.
                BROKEN_ADAPTER
            };
            let mut j = Json::new();
            j.raw("{");
            j.key("conn_id"); j.str(&conn_id); j.raw(",");
            j.key("server_role"); j.str(server_role); j.raw(",");
            j.key("observer"); j.str(observer); j.raw(",");
            j.key("source"); j.str("handshake"); j.raw(",");
            j.key("close_notify_sent"); j.bool(sent); j.raw(",");
            j.key("close_notify_received"); j.bool(received); j.raw(",");
            j.key("after_handshake"); j.bool(after); j.raw(",");
            j.key("ending"); j.str(ending); j.raw(",");
            tuple_json(&mut j, link.tuple);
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
                    Some(resp) => {
                        l.served = Some(Served {
                            method: req.method,
                            target: req.target.clone(),
                            host: request_host(&req).unwrap_or_default(),
                            status: resp.status,
                            body_sha256: sha256_hex(resp.body.as_slice()),
                        });
                        l.conn.respond(resp, now);
                    }
                    None => finished = true,
                }
            }
            if l.done() {
                finished = true;
            } else if now > l.started + timeout_s {
                l.timed_out = true;
                finished = true;
            }
        }
        if finished {
            let mut l = self.link.take();
            if let Some(x) = l.as_mut() {
                self.cred.give_back(x.conn.retire_config());
            }
            return (true, l);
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

    pub fn done(&mut self, now: u64, timeout_s: u64) -> bool {
        if self.link.done() {
            return true;
        }
        if now > self.link.started + timeout_s {
            self.link.timed_out = true;
            return true;
        }
        false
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

// ---- Evidence helpers: fingerprints, SPKI, request classification (B6), HTTP records (B5)

/// Lower-case hex.
pub fn hex(b: &[u8]) -> String {
    let d = b"0123456789abcdef";
    let mut s = String::new();
    for &x in b {
        s.push(d[(x >> 4) as usize] as char);
        s.push(d[(x & 15) as usize] as char);
    }
    s
}

/// SHA-256 of `b` (the core's proved wrapper over rattle-sha2), in hex.
pub fn sha256_hex(b: &[u8]) -> String {
    match cat_https::sha256(b) {
        Some(d) => hex(&d),
        None => String::new(),
    }
}

/// The DER SubjectPublicKeyInfo of an ML-DSA-65 (1,952-byte) or ML-DSA-87 (2,592-byte) public
/// key (RFC 9881: id-ml-dsa-65 2.16.840.1.101.3.4.3.18, id-ml-dsa-87 …3.19, no parameters).
pub fn spki_der(alg: u64, key: &[u8]) -> Option<Vec<u8>> {
    let (oid_last, len) = match alg {
        65 => (0x12u8, 1952usize),
        87 => (0x13u8, 2592usize),
        _ => return None,
    };
    if key.len() != len {
        return None;
    }
    let bits = len + 1; // the unused-bits octet
    let inner = 13 + 4 + bits; // AlgorithmIdentifier (2 + 11) + BIT STRING header (4) + content
    let mut v: Vec<u8> = Vec::new();
    v.push(0x30);
    v.push(0x82);
    v.push((inner >> 8) as u8);
    v.push((inner & 0xff) as u8);
    v.extend_from_slice(&[0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oid_last]);
    v.push(0x03);
    v.push(0x82);
    v.push((bits >> 8) as u8);
    v.push((bits & 0xff) as u8);
    v.push(0x00);
    v.extend_from_slice(key);
    Some(v)
}

/// A certificate's facts for the evidence: its SPKI's SHA-256, its key algorithm (65/87), its
/// outer signature algorithm and its serial (hex), by B's decoder.
pub struct CertFacts {
    pub der_sha256: String,
    pub spki_sha256: String,
    pub key_alg: u64,
    pub sig_alg: u64,
    pub serial_hex: String,
}

pub fn cert_facts(der: &[u8]) -> Option<CertFacts> {
    let (tbs, alg, _sig) = pki_decode::decode_cert(der)?;
    let spki = spki_der(tbs.key_alg(), tbs.key())?;
    Some(CertFacts {
        der_sha256: sha256_hex(der),
        spki_sha256: sha256_hex(spki.as_slice()),
        key_alg: tbs.key_alg(),
        sig_alg: alg,
        serial_hex: hex(tbs.serial()),
    })
}

pub fn alg_name(a: u64) -> &'static str {
    if a == 87 { "ML-DSA-87" } else { "ML-DSA-65" }
}

/// A `credentials` record (the CA's).
pub fn credential_record(role: &str, der: &[u8], issuer_role: Option<&str>, dns: Option<&str>) -> Option<String> {
    let c = cert_facts(der)?;
    let mut j = Json::new();
    j.raw("{");
    j.key("role"); j.str(role); j.raw(",");
    j.key("der_sha256"); j.str(&c.der_sha256); j.raw(",");
    j.key("spki_sha256"); j.str(&c.spki_sha256); j.raw(",");
    let mut serial = c.serial_hex.clone();
    if serial.is_empty() {
        serial = String::from("00");
    }
    j.key("serial_hex"); j.str(&serial); j.raw(",");
    if let Some(i) = issuer_role {
        j.key("issuer_role"); j.str(i); j.raw(",");
    }
    j.key("public_key_alg"); j.str(alg_name(c.key_alg)); j.raw(",");
    j.key("signature_alg"); j.str(alg_name(c.sig_alg));
    if let Some(d) = dns {
        j.raw(",");
        j.key("dns_names"); j.raw("["); j.str(d); j.raw("]");
    }
    j.raw("}");
    Some(j.out)
}

/// A `fingerprint_observations` record.
pub fn fingerprint_record(where_: &str, der: &[u8]) -> Option<String> {
    let c = cert_facts(der)?;
    let mut j = Json::new();
    j.raw("{");
    j.key("where"); j.str(where_); j.raw(",");
    j.key("der_sha256"); j.str(&c.der_sha256); j.raw(",");
    j.key("spki_sha256"); j.str(&c.spki_sha256);
    j.raw("}");
    Some(j.out)
}

/// What one request is (B6): operation, method, route, resource, POST-as-GET. The resource of a
/// creating request (new-account, new-order) is the one its reply's `Location` names.
pub struct Classified {
    pub operation: &'static str,
    pub method: &'static str,
    pub route: &'static str,
    pub resource: String,
    pub post_as_get: Option<bool>,
}

fn decimal_of(t: &[u8]) -> Option<u64> {
    if t.is_empty() || t.len() > 6 || !t.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut v: u64 = 0;
    for &c in t {
        v = v * 10 + (c - b'0') as u64;
    }
    Some(v)
}

fn resource(kind: &str, prefix: char, id: Option<u64>) -> String {
    match id {
        Some(n) if n < 10000 => format!("{{\"kind\":\"{}\",\"id\":\"{}{}\"}}", kind, prefix, n),
        _ => String::from("{\"kind\":\"none\"}"),
    }
}

/// The path part of a URL or request target (everything from the first `/` after `//host`).
pub fn path_of(url: &[u8]) -> &[u8] {
    let start = if url.starts_with(b"https://") { 8 } else { 0 };
    let rest = &url[start..];
    if start == 0 {
        return rest;
    }
    match rest.iter().position(|&c| c == b'/') {
        Some(i) => &rest[i..],
        None => b"/",
    }
}

/// The id after `prefix` in `path` (`/acme/acct/7` with prefix `/acme/acct/` is 7), if the rest
/// is exactly `suffix`.
fn id_in(path: &[u8], prefix: &[u8], suffix: &[u8]) -> Option<u64> {
    if !path.starts_with(prefix) || path.len() < prefix.len() + suffix.len() {
        return None;
    }
    let mid = &path[prefix.len()..path.len() - suffix.len()];
    if !path.ends_with(suffix) {
        return None;
    }
    decimal_of(mid)
}

pub fn classify(method: http1_types::Method, target: &[u8], post_as_get: bool, location: Option<&[u8]>) -> Option<Classified> {
    let m = match method {
        http1_types::Method::Get => "GET",
        http1_types::Method::Head => "HEAD",
        http1_types::Method::Post => "POST",
    };
    let path = path_of(target);
    let path = match path.iter().position(|&c| c == b'?') {
        Some(i) => &path[..i],
        None => path,
    };
    let loc = location.map(path_of);
    let none = String::from("{\"kind\":\"none\"}");
    let c = |operation, route, resource, pag| Some(Classified { operation, method: m, route, resource, post_as_get: pag });
    if path == b"/directory" {
        return c("directory", "/directory", none, None);
    }
    if path == b"/health" {
        return c("health", "/health", none, None);
    }
    if path == b"/acme/new-nonce" {
        return c("new_nonce", "/acme/new-nonce", none, None);
    }
    if path == b"/acme/new-account" {
        let id = loc.and_then(|l| id_in(l, b"/acme/acct/", b""));
        return c("new_account", "/acme/new-account", resource("account", 'a', id), Some(false));
    }
    if path == b"/acme/new-order" {
        let id = loc.and_then(|l| id_in(l, b"/acme/order/", b""));
        return c("new_order", "/acme/new-order", resource("order", 'o', id), Some(false));
    }
    if let Some(n) = id_in(path, b"/acme/acct/", b"/orders") {
        return c("list_orders", "/acme/acct/{id}/orders", resource("account", 'a', Some(n)), Some(post_as_get));
    }
    if let Some(n) = id_in(path, b"/acme/acct/", b"") {
        return c("get_account", "/acme/acct/{id}", resource("account", 'a', Some(n)), Some(post_as_get));
    }
    if let Some(n) = id_in(path, b"/acme/order/", b"/finalize") {
        return c("finalize", "/acme/order/{id}/finalize", resource("order", 'o', Some(n)), Some(post_as_get));
    }
    if let Some(n) = id_in(path, b"/acme/order/", b"") {
        return c("get_order", "/acme/order/{id}", resource("order", 'o', Some(n)), Some(post_as_get));
    }
    if let Some(n) = id_in(path, b"/acme/authz/", b"") {
        return c("get_authz", "/acme/authz/{id}", resource("authz", 'z', Some(n)), Some(post_as_get));
    }
    if let Some(n) = id_in(path, b"/acme/chall/", b"") {
        let op = if post_as_get { "get_challenge" } else { "challenge_ack" };
        return c(op, "/acme/chall/{id}", resource("challenge", 'h', Some(n)), Some(post_as_get));
    }
    if let Some(n) = id_in(path, b"/acme/cert/", b"") {
        return c("get_cert", "/acme/cert/{id}", resource("cert", 'k', Some(n)), Some(post_as_get));
    }
    None
}

/// Whether a JWS body (flattened JSON) carries the empty payload of a POST-as-GET.
pub fn jws_payload_empty(body: &[u8]) -> bool {
    let pat = b"\"payload\":\"\"";
    body.windows(pat.len()).any(|w| w == pat)
}

/// The ACME problem type of a response body, as schema v2 names it.
pub fn problem_of(body: &[u8]) -> Option<&'static str> {
    let names: [&'static str; 10] = ["malformed", "badNonce", "badCSR", "orderNotReady", "unauthorized",
        "accountDoesNotExist", "rejectedIdentifier", "serverInternal", "badSignatureAlgorithm", "badPublicKey"];
    for n in names.iter() {
        let pat = format!("\"type\":\"urn:ietf:params:acme:error:{}\"", n);
        if body.windows(pat.len()).any(|w| w == pat.as_bytes()) {
            return Some(n);
        }
    }
    None
}

/// The first value of a response field (exact name, case-insensitive), for the client's view.
pub fn header<'a>(r: &'a http1_types::Response, name: &[u8]) -> Option<&'a [u8]> {
    for f in r.fields.iter() {
        if f.name.len() == name.len() && f.name.iter().zip(name.iter()).all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase()) {
            return Some(f.value.as_slice());
        }
    }
    None
}

const STATUSES: [u16; 12] = [200, 201, 204, 400, 401, 403, 404, 405, 413, 415, 500, 501];

/// An `http_responses` (server) or `http_deliveries` (client) record. `status` None for a
/// delivery with no response; `disposition` Some for a response (`sent`/`dropped`, with the
/// injection that dropped it).
pub fn http_record(seq: u32, conn_id: u32, server_role: &str, c: &Classified, status: Option<u16>, problem: Option<&str>,
    disposition: Option<(&str, Option<&str>)>) -> String {
    let mut j = Json::new();
    j.raw("{");
    j.key("seq"); j.num(seq as u64); j.raw(",");
    j.key("conn_id"); j.str(&format!("c{}", conn_id % 100000)); j.raw(",");
    j.key("server_role"); j.str(server_role); j.raw(",");
    j.key("operation"); j.str(c.operation); j.raw(",");
    j.key("method"); j.str(c.method); j.raw(",");
    j.key("route"); j.str(c.route); j.raw(",");
    if let Some(p) = c.post_as_get {
        j.key("post_as_get"); j.bool(p); j.raw(",");
    }
    j.key("resource"); j.raw(c.resource.as_str()); j.raw(",");
    j.key("version"); j.str("HTTP/1.1"); j.raw(",");
    match disposition {
        Some((d, inj)) => {
            if let Some(s) = status {
                if STATUSES.contains(&s) {
                    j.key("status"); j.num(s as u64); j.raw(",");
                }
            }
            if let Some(p) = problem {
                j.key("problem"); j.str(p); j.raw(",");
            }
            if let Some(i) = inj {
                j.key("injection"); j.str(i); j.raw(",");
            }
            j.key("disposition"); j.str(d);
        }
        None => match status {
            Some(s) => {
                j.key("outcome"); j.str("received"); j.raw(",");
                j.key("status"); j.num(s as u64);
                if let Some(p) = problem {
                    j.raw(",");
                    j.key("problem"); j.str(p);
                }
            }
            None => {
                j.key("outcome"); j.str("no_response");
            }
        },
    }
    j.raw("}");
    j.out
}

/// `"name":[r1,r2,…]`
pub fn write_list(j: &mut Json, name: &str, records: &[String]) {
    j.key(name);
    j.raw("[");
    for (i, r) in records.iter().enumerate() {
        if i > 0 {
            j.raw(",");
        }
        j.raw(r.as_str());
    }
    j.raw("]");
}

/// The request's Host field value (the first; E has checked it equals the server's authority).
pub fn request_host(r: &http1_types::Request) -> Option<Vec<u8>> {
    for f in r.fields.iter() {
        if f.name.len() == 4 && f.name.iter().zip(b"host".iter()).all(|(a, b)| a.to_ascii_lowercase() == *b) {
            return Some(f.value.clone());
        }
    }
    None
}

/// The one line `ca` writes to its log (stderr, the launcher's ca.log) before exiting 1 when
/// the transition record overflowed (CR-9 #14).
pub const TRAIL_ABORT_LINE: &str = "aborted: acme trail overflow (256)";

/// The emitter's decision on the dispatcher's transition record (CR-9 #14, PROFILE "Size
/// limits"): a record that overflowed its bound (`Ca::trail_overflowed`) is never emitted as a
/// normal run's: the run is aborted (Err), whatever entries were kept.
pub fn transitions_or_abort(overflowed: bool, transitions: Vec<String>) -> Result<Vec<String>, &'static str> {
    if overflowed {
        Err(TRAIL_ABORT_LINE)
    } else {
        Ok(transitions)
    }
}
