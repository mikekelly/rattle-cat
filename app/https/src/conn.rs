// The HTTPS connection state machines over the proved core (lib.rt): one TLS engine of D2 and one
// HTTP engine of E per connection, sans IO. The Rust dialect: proved safe, with no functional
// contract; the ordering below is what `//app/https/check` tests.
//
// - `Conn::server` / `Conn::client` build the TLS engine and step it once with `NetInput(&[])`
//   (D2: "a driver steps once with NetInput(&[]) after new to receive the first NetWrite").
// - `net_input` keeps the bytes TLS has not consumed (TLS consumes whole records only), at most
//   `NET_IN_MAX` of them (`net_room` says how many more fit), steps TLS once, and steps again at
//   once with the rest only after a step that emitted `HandshakeComplete` (D2 decision 7). After
//   `Fail`, `Close` or `AppEof` later input is discarded (D2: it is not consumed).
// - `NetWrite(n)` exposes the first n bytes of TLS's queue (`net_output`); `net_written(k)` is
//   `NetWriteCompleted(k)`, k at most the exposure.
// - `HandshakeComplete` keeps the facts; only then do `AppData` reach E (through the core's
//   `feed`, which takes the facts) and E's output reach `AppSend` (the core's send functions).
//   The client's E is opened by the driver's `submit`, after the driver has checked the peer
//   (B2: pinning before any request byte), or the driver `abandon`s the connection.
//   `AppData` before it breaks the connection (`Broken::AppDataBeforeHandshake`).
// - The server's E answers its dispatched request through the core's `ServerWrite` (from
//   `ServerRead::respond`, E's `Dispatched` phase only): the proved write loop, whose invariant is
//   E's `server_writes` with the bytes sent `take t q`. E's own error responses (after a read
//   failure or EOF) go through the core's `server_send`.
// - The HTTPS observations are the core's proved functions, transcribed: `http_responded` is
//   `ServerWrite::responded` when E closes; the client's delivered response is
//   `ClientRead::answer` (read back from the admitted stream with E's parser, for the fully
//   acknowledged request), and `health` is `ClientRead::health` (HANDOFF item 8).
// - E's output goes to TLS one chunk at a time; if TLS takes nothing (back pressure) the offer
//   is repeated after the next `net_written`. When E closes (its response sent, or its request
//   delivered), the adapter sends `AppClose` (close_notify).
// - `AppEof` is E's `eof` (close_notify or truncation, as `app_eof` records); `Fail(a)` and
//   `Close` end the connection.
//
// F-CR7 (rattle-tls d2-crs, form (b)): `Server::new` consumes the `ServerConfig` and
// `Server::retire` gives it back; `ServerCredential::for_connection` is the one place that hands a
// configuration to a new server connection, and `give_back(conn.retire_config())` returns it
// when that connection is over (one connection at a time).

use crate::{
    failure_view, server_input, server_send, Category, ClientRead, ClientTls, Decider, NetIn,
    Reader, Receipt, Sent, ServerRead, ServerWrite,
};
pub use crate::NET_IN_MAX;
use http1_engine::{Action as HAction, Client as HClient, Reason, Server as HServer, Step as HStep};
use http1_types::{Request, Response};
use rattle_http_shared::sig::CryptoLog;
use pki_validate::ValidationError;
use tls_engine::conn::{ReadSide, Status, WriteSide};
use tls_engine::{
    ClientConfig, ClientEntropy, Failure, HandshakeFacts, Server as TServer, ServerConfig, ServerEntropy,
    Step as TStep, TlsAction, TlsEvent,
};

/// Why the adapter stopped a connection that TLS had not ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Broken {
    /// TLS emitted `AppData` before `HandshakeComplete`.
    AppDataBeforeHandshake,
    /// The admitted stream would pass `ADMIT_MAX`.
    AdmitFull,
    /// The driver presented more network bytes than `net_room`.
    NetInputFull,
    /// TLS reported consuming more input than it was given.
    ConsumedTooMuch,
    /// TLS consumed neither 0 nor the offered bytes of an `AppSend`.
    SendCount,
    /// The driver acknowledged more than TLS exposed.
    WrittenTooMuch,
    /// E refused to encode the client's request.
    Unencodable,
}

/// The client's engine is the core's `ClientTls` (every client step goes through its proved fold,
/// which keeps the completion's facts); the server's is D2's `Server` itself.
/// D2's public observations of a connection (F-CR9: write side, read side, status, the client's
/// validation refusal; M6: the failure and who decided it), kept when the server engine is retired.
#[derive(Clone, Copy)]
pub struct Observed {
    pub close_notify_sent: bool,
    pub close_notify_received: bool,
    pub failed: bool,
    pub validation_error: Option<&'static str>,
    /// D2's proved failure origin (`Client::failure` / `Server::failure`, rattle-tls M6).
    pub failure: Option<Failure>,
}

fn observe(ws: &WriteSide, rs: &ReadSide, st: &Status, ve: Option<ValidationError>, failure: Option<Failure>) -> Observed {
    Observed {
        close_notify_sent: matches!(ws, WriteSide::CloseSent),
        close_notify_received: matches!(rs, ReadSide::PeerClosed),
        failed: matches!(st, Status::Failed),
        failure,
        validation_error: match ve {
            None => None,
            Some(ValidationError::Malformed) => Some("malformed"),
            Some(ValidationError::ChainShape) => Some("chain_shape"),
            Some(ValidationError::Algorithm) => Some("algorithm"),
            Some(ValidationError::Extensions) => Some("extensions"),
            Some(ValidationError::CaConstraints) => Some("ca_constraints"),
            Some(ValidationError::WrongAnchor) => Some("wrong_anchor"),
            Some(ValidationError::Linkage) => Some("linkage"),
            Some(ValidationError::Expired) => Some("expired"),
            Some(ValidationError::WrongName) => Some("wrong_name"),
            Some(ValidationError::BadSignature) => Some("bad_signature"),
            Some(ValidationError::LogFull) => Some("log_full"),
        },
    }
}

/// An event for a retired engine: consumed, nothing done.
fn discard(ev: TlsEvent) {
    match ev {
        TlsEvent::NetInput(_) => {}
        TlsEvent::NetEof => {}
        TlsEvent::NetWriteCompleted(_) => {}
        TlsEvent::AppSend(_) => {}
        TlsEvent::AppClose => {}
    }
}

enum Tls {
    C(ClientTls),
    S(TServer),
    /// The server engine after `Server::retire` gave its configuration back (F-CR7).
    Retired,
}

impl Tls {
    /// One step: what TLS consumed, its actions (the client's without its completion), and
    /// whether the client completed in it.
    fn step(&mut self, ev: TlsEvent, now: u64) -> (usize, Vec<TlsAction>, bool) {
        match self {
            Tls::C(c) => c.step(ev, now),
            Tls::S(s) => {
                let TStep { consumed, actions } = s.step(ev, now);
                (consumed, actions, false)
            }
            Tls::Retired => {
                discard(ev);
                (0, Vec::new(), false)
            }
        }
    }
    fn output(&self) -> &[u8] {
        match self {
            Tls::C(c) => c.output(),
            Tls::S(s) => s.output(),
            Tls::Retired => &[],
        }
    }
    fn observed(&self) -> Option<Observed> {
        match self {
            Tls::C(c) => {
                let e = c.engine();
                Some(observe(&e.write_side(), &e.read_side(), &e.status(), e.validation_error(), e.failure()))
            }
            Tls::S(s) => Some(observe(&s.write_side(), &s.read_side(), &s.status(), None, s.failure())),
            Tls::Retired => None,
        }
    }
    fn log(&self) -> Option<&CryptoLog> {
        match self {
            Tls::C(c) => Some(c.log()),
            Tls::S(s) => Some(s.log()),
            Tls::Retired => None,
        }
    }
}

enum Side {
    /// The server reading its request or the client awaiting its response.
    Reading(Reader),
    /// The server's E has dispatched its request (its read phase is over: later application
    /// data is not given to it); the driver's response comes next.
    SDispatched(ServerRead),
    /// The server's E answering its dispatched request: the core's proved write loop.
    SWriting(ServerWrite),
    /// The server's E outside the write loop (after a read failure or the peer's EOF): its own
    /// output, an error response, is still sent.
    SOther(HServer),
    /// The client, waiting for `HandshakeComplete` and then for the driver's `submit` (which
    /// first checks the peer: B2's pinning happens before any request byte is sent).
    CWaiting,
    /// The client's E after it delivered its response: kept for its proved observations
    /// (`answer`, `health`); later application data is not given to it.
    CDone(ClientRead),
    /// E has finished.
    Gone,
}

/// One HTTPS connection, either role.
pub struct Conn {
    tls: Tls,
    side: Side,
    auth: Vec<u8>,
    facts: Option<HandshakeFacts>,
    net_in: NetIn,
    exposed: usize,
    sent: Vec<u8>,
    request: Option<Request>,
    response: Option<Response>,
    http_failure: Option<Reason>,
    alert: Option<u8>,
    app_eof: Option<bool>,
    tls_closed: bool,
    app_closed: bool,
    broken: Option<Broken>,
    ignored: usize,
    read_stream: Vec<u8>,
    alert_sent: bool,
    blocked: u32,
    kept: Option<Observed>,
    http_dispatched: bool,
    http_responded: bool,
    http_delivered: bool,
    appdata_bytes: usize,
}

/// The server's TLS configuration source (F-CR7).
pub struct ServerCredential {
    cfg: Option<ServerConfig>,
    served: usize,
}

impl ServerCredential {
    pub fn new(cfg: ServerConfig) -> ServerCredential {
        ServerCredential { cfg: Some(cfg), served: 0 }
    }

    /// **The F-CR7 seam.** The configuration for the next server connection: the one
    /// configuration, which `Server::new` consumes and `Server::retire` gives back (F-CR7 form
    /// (b), rattle-tls d2-crs): the driver returns it with `give_back(conn.retire_config())` once
    /// a connection is over, before it accepts the next (one connection at a time). None while a
    /// connection holds it (the driver then closes a new connection without TLS).
    pub fn for_connection(&mut self) -> Option<ServerConfig> {
        let c = self.cfg.take();
        if c.is_some() {
            self.served += 1;
        }
        c
    }

    /// The configuration back from a finished connection's `Server::retire`.
    pub fn give_back(&mut self, cfg: Option<ServerConfig>) {
        if self.cfg.is_none() {
            self.cfg = cfg;
        }
    }

    /// How many connections have been given a configuration.
    pub fn served(&self) -> usize {
        self.served
    }
}

fn new_conn(tls: Tls, side: Side, auth: &[u8]) -> Conn {
    Conn {
        tls,
        side,
        auth: auth.to_vec(),
        facts: None,
        net_in: NetIn::new(),
        exposed: 0,
        sent: Vec::new(),
        request: None,
        response: None,
        http_failure: None,
        alert: None,
        app_eof: None,
        tls_closed: false,
        app_closed: false,
        broken: None,
        ignored: 0,
        read_stream: Vec::new(),
        alert_sent: false,
        blocked: 0,
        kept: None,
        http_dispatched: false,
        http_responded: false,
        http_delivered: false,
        appdata_bytes: 0,
    }
}

// Steps with no active HTTP reader, and events other than NetInput, do
// not feed HTTP. A late AppData action still counts towards TLS delivery.
fn signals(actions: Vec<TlsAction>) -> Vec<(TlsAction, Receipt)> {
    let mut out = Vec::new();
    for a in actions {
        out.push((a, Receipt::Signal));
    }
    out
}

impl Conn {
    /// A server connection: TLS under `cfg` (owning the fresh `log`), E's server for authority
    /// `auth` and connection date `date`. None if E refuses `auth` or `date`.
    pub fn server(cfg: ServerConfig, log: CryptoLog, e: ServerEntropy, auth: &[u8], date: &[u8], now: u64) -> Option<Conn> {
        let read = ServerRead::open(auth, date)?;
        let tls = Tls::S(TServer::new(cfg, log, e));
        let mut c = new_conn(tls, Side::Reading(Reader::Server(read)), auth);
        c.start(now);
        Some(c)
    }

    /// A client connection: TLS under `cfg` (owning the fresh `log`); E's client for authority
    /// `auth` is opened by `submit`, once the handshake is complete.
    pub fn client(cfg: ClientConfig, log: CryptoLog, e: ClientEntropy, auth: &[u8], now: u64) -> Conn {
        let tls = Tls::C(ClientTls::new(cfg, log, e));
        let mut c = new_conn(tls, Side::CWaiting, auth);
        c.start(now);
        c
    }

    /// Whether the client may `submit` now: the handshake is complete, nothing submitted yet,
    /// and the connection is still running.
    pub fn ready_to_submit(&self) -> bool {
        self.facts().is_some() && matches!(self.side, Side::CWaiting) && !self.finished() && self.alert.is_none() && !self.app_closed
    }

    /// The client's one request, after the driver has checked the peer (`facts().peer()`). False,
    /// with nothing sent, unless `ready_to_submit`; a request E cannot encode breaks the
    /// connection (`Broken::Unencodable`).
    pub fn submit(&mut self, req: &Request, now: u64) -> bool {
        if !self.ready_to_submit() {
            return false;
        }
        match ClientRead::submit(self.auth.as_slice(), req) {
            Some(c) => self.side = Side::Reading(Reader::Client(c)),
            None => {
                self.side = Side::Gone;
                self.broken = Some(Broken::Unencodable);
                return false;
            }
        }
        self.pump(now);
        true
    }

    /// The client gives up before submitting (the peer failed the driver's check): our
    /// close_notify, and nothing else is sent.
    pub fn abandon(&mut self, now: u64) {
        if let Side::CWaiting = self.side {
            self.side = Side::Gone;
        }
        self.app_close(now);
    }

    fn start(&mut self, now: u64) {
        let (_, actions, _) = self.tls.step(TlsEvent::NetInput(&[]), now);
        self.apply(actions, now);
        self.pump(now);
    }

    // ---- What the driver sees

    /// Whether the connection is over: TLS closed it, or the adapter broke it off.
    pub fn finished(&self) -> bool {
        self.tls_closed || self.broken.is_some()
    }
    /// The bytes that may be written to the transport now.
    pub fn net_output(&self) -> &[u8] {
        let out = self.tls.output();
        let n = if self.exposed <= out.len() { self.exposed } else { out.len() };
        &out[..n]
    }
    /// How many more network bytes `net_input` takes.
    pub fn net_room(&self) -> usize {
        if self.read_closed() {
            return NET_IN_MAX;
        }
        self.net_in.room()
    }
    /// Whether TLS takes no more input (failed, closed, or the peer's close_notify or EOF).
    pub fn read_closed(&self) -> bool {
        self.tls_closed || self.alert.is_some() || self.app_eof.is_some() || self.broken.is_some()
    }
    /// The completion's facts: for the client, those `ClientTls` kept from its own engine's step
    /// (proved to satisfy D2's `CFacts` against the engine's current state).
    pub fn facts(&self) -> Option<&HandshakeFacts> {
        match &self.tls {
            Tls::C(c) => c.facts().as_ref(),
            Tls::S(_) => self.facts.as_ref(),
            Tls::Retired => self.facts.as_ref(),
        }
    }
    pub fn alert(&self) -> Option<u8> {
        self.alert
    }
    /// `Some(true)`: the peer's close_notify; `Some(false)`: EOF without it (truncation).
    pub fn app_eof(&self) -> Option<bool> {
        self.app_eof
    }
    pub fn http_failure(&self) -> Option<Reason> {
        self.http_failure
    }
    pub fn broken(&self) -> Option<Broken> {
        self.broken
    }
    pub fn tls_closed(&self) -> bool {
        self.tls_closed
    }
    /// How many offers of E's output TLS refused for want of queue space (back pressure).
    pub fn blocked(&self) -> u32 {
        self.blocked
    }
    /// Whether TLS queued our own alert with its `Fail` (D2: "sent iff a NetWrite follows in
    /// the same step").
    pub fn alert_sent(&self) -> bool {
        self.alert_sent
    }
    /// E's server dispatched a request on this connection (E's `Dispatch`, its read success).
    pub fn http_dispatched(&self) -> bool {
        self.http_dispatched
    }
    /// **The server side's HTTP observation** (`ca:http_server`, `enroll:http_server_origin`):
    /// `ServerWrite::responded` when E closed, proved to mean that TLS accepted E's whole queue
    /// `respond_queue m r date` and that it is r's own serialization (not E's 500), for the
    /// request of method m that the admitted stream completed.
    pub fn http_responded(&self) -> bool {
        self.http_responded
    }
    /// E's client delivered a response (E's `Deliver` action): tested, not an observation.
    pub fn http_delivered(&self) -> bool {
        self.http_delivered
    }
    /// **The client side's HTTP observation** (`enroll:http_client`): `ClientRead::answer`, the
    /// response E delivered for its fully acknowledged request, read back from the admitted
    /// stream with E's parser (proved). None before E delivered, or for a server.
    pub fn answer(&self) -> Option<Response> {
        match &self.side {
            Side::CDone(c) => c.answer(),
            _ => None,
        }
    }
    /// **The health observation** (`enroll:health`): `ClientRead::health`, `answer()` a 200 with
    /// exactly the health body (proved).
    pub fn health(&self) -> bool {
        match &self.side {
            Side::CDone(c) => c.health(),
            _ => false,
        }
    }
    /// D2's observations of this connection (F-CR9), live or as kept at retirement.
    pub fn observed(&self) -> Option<Observed> {
        match self.tls.observed() {
            Some(o) => Some(o),
            None => self.kept,
        }
    }
    /// Whether our close_notify was sent (D2's write side `CloseSent`).
    pub fn close_notify_sent(&self) -> bool {
        match self.observed() {
            Some(o) => o.close_notify_sent,
            None => self.app_closed && self.tls_closed && self.alert.is_none(),
        }
    }
    /// Whether the peer's close_notify was received (D2's read side `PeerClosed`).
    pub fn close_notify_received(&self) -> bool {
        match self.observed() {
            Some(o) => o.close_notify_received,
            None => self.app_eof == Some(true),
        }
    }
    /// The client's validation refusal of the server's chain, by name (D2's `validation_error`).
    pub fn validation_error(&self) -> Option<&'static str> {
        self.observed().and_then(|o| o.validation_error)
    }
    /// **The failure origin** (HANDOFF item 9): D2's proved failure of this connection (M6), read
    /// by the core's proved `failure_view` as the deciding side and category, with its alert.
    /// None if TLS recorded no failure.
    pub fn failure_view(&self) -> Option<(Decider, Category, u8)> {
        let o = self.observed()?;
        let f = o.failure?;
        let (d, k) = failure_view(&f, o.validation_error.is_some());
        Some((d, k, f.alert))
    }
    /// The bytes TLS accepted from E, in order (the core's witness: `ServerWrite`'s while E
    /// answers, a copy of it after).
    pub fn sent(&self) -> &[u8] {
        match &self.side {
            Side::SWriting(w) => w.sent(),
            _ => self.sent.as_slice(),
        }
    }
    /// The application data admitted to E, in order: while E reads, the core's stream; after,
    /// a copy of it taken when E's read phase ended.
    pub fn admitted(&self) -> &[u8] {
        match &self.side {
            Side::Reading(Reader::Server(r)) => r.admitted(),
            Side::SDispatched(r) => r.admitted(),
            Side::SWriting(w) => w.admitted(),
            Side::Reading(Reader::Client(c)) => c.admitted(),
            Side::CDone(c) => c.admitted(),
            _ => self.read_stream.as_slice(),
        }
    }
    /// Every byte of TLS application data this connection received, admitted to E or not
    /// (including data before submit). The counts overlap when `ignored()`
    /// includes an unconsumed suffix of the final `admitted()` chunk.
    pub fn appdata_bytes(&self) -> usize {
        self.appdata_bytes
    }
    /// TLS's own counts of application bytes delivered and accepted, modulo 2^64.
    /// These remain independent of the adapter's action and acknowledgement loops.
    pub fn tls_counts(&self) -> Option<(u64, u64)> {
        match &self.tls {
            Tls::C(c) => Some((c.engine().app_received(), c.engine().app_sent())),
            Tls::S(s) => Some((s.app_received(), s.app_sent())),
            Tls::Retired => None,
        }
    }
    /// Application data that E never consumed (after its read phase, or a pipelined rest).
    pub fn ignored(&self) -> usize {
        self.ignored
    }
    /// The connection's own log (None once the server engine is retired).
    pub fn log(&self) -> Option<&CryptoLog> {
        self.tls.log()
    }

    /// The server's configuration, by D2's `Server::retire` (F-CR7), for the next connection; the
    /// connection is finished from then on. None for a client, or if already retired.
    pub fn retire_config(&mut self) -> Option<ServerConfig> {
        if self.kept.is_none() {
            self.kept = self.tls.observed();
        }
        let t = core::mem::replace(&mut self.tls, Tls::Retired);
        match t {
            Tls::S(s) => {
                self.tls_closed = true;
                Some(s.retire())
            }
            other => {
                self.tls = other;
                None
            }
        }
    }
    /// The server's dispatched request, once.
    pub fn take_request(&mut self) -> Option<Request> {
        self.request.take()
    }
    /// The client's delivered response, once.
    pub fn take_response(&mut self) -> Option<Response> {
        self.response.take()
    }

    // ---- Events from the driver

    /// Bytes read from the transport.
    pub fn net_input(&mut self, b: &[u8], now: u64) {
        if self.finished() || self.read_closed() {
            return;
        }
        if !self.net_in.push(b) {
            self.broken = Some(Broken::NetInputFull);
            return;
        }
        loop {
            if self.read_closed() {
                self.net_in.clear();
                return;
            }
            // The proved input functions run the HTTP reader only while it is
            // live, then preserve all later TLS actions as well as their order.
            let bytes = self.net_in.bytes();
            let (consumed, batch, client_done) = match (&mut self.tls, &mut self.side) {
                (Tls::C(t), Side::Reading(r)) => t.input(r, bytes, now),
                (Tls::S(t), Side::Reading(r)) => server_input(t, &self.facts, r, bytes, now),
                _ => {
                    let (k, actions, done) = self.tls.step(TlsEvent::NetInput(bytes), now);
                    (k, signals(actions), done)
                }
            };
            if !self.net_in.consume(consumed) {
                self.broken = Some(Broken::ConsumedTooMuch);
                return;
            }
            let completed = self.apply_batch(batch, now) || client_done;
            self.pump(now);
            if !completed || self.net_in.bytes().is_empty() {
                break;
            }
        }
        if self.read_closed() {
            self.net_in.clear();
        }
    }

    /// The transport reported end of input.
    pub fn net_eof(&mut self, now: u64) {
        if self.finished() {
            return;
        }
        self.net_in.clear();
        let (_, actions, _) = self.tls.step(TlsEvent::NetEof, now);
        self.apply(actions, now);
        self.pump(now);
    }

    /// The transport wrote the first k bytes of `net_output`.
    pub fn net_written(&mut self, k: usize, now: u64) {
        if self.finished() || k == 0 {
            return;
        }
        if k > self.exposed {
            self.broken = Some(Broken::WrittenTooMuch);
            return;
        }
        self.exposed -= k;
        let (_, actions, _) = self.tls.step(TlsEvent::NetWriteCompleted(k), now);
        self.apply(actions, now);
        self.pump(now);
    }

    /// The server's one response to its dispatched request: the core's `ServerRead::respond`
    /// (E's `Dispatched` phase only), then its proved write loop.
    pub fn respond(&mut self, r: Response, now: u64) {
        let side = core::mem::replace(&mut self.side, Side::Gone);
        match side {
            Side::SDispatched(read) => match read.respond(r) {
                Ok((w, st)) => {
                    self.side = Side::SWriting(w);
                    self.on_http(st, now);
                    self.pump(now);
                }
                Err(read) => self.side = Side::SDispatched(read),
            },
            other => self.side = other,
        }
    }

    // ---- Internals

    /// TLS's actions, in order; true if one was `HandshakeComplete`.
    fn apply(&mut self, actions: Vec<TlsAction>, now: u64) -> bool {
        self.apply_batch(signals(actions), now)
    }

    fn apply_batch(&mut self, batch: Vec<(TlsAction, Receipt)>, now: u64) -> bool {
        let mut completed = false;
        let mut failed_here = false;
        for (a, receipt) in batch {
            match a {
                TlsAction::NeedInput => {}
                TlsAction::NetWrite(n) => {
                    self.exposed = n;
                    if failed_here {
                        self.alert_sent = true;
                    }
                }
                TlsAction::HandshakeComplete(f) => {
                    self.facts = Some(f);
                    completed = true;
                }
                TlsAction::AppData(d) => {
                    self.appdata_bytes += d.len();
                    match receipt {
                        Receipt::Input(st) => self.on_http(st, now),
                        Receipt::Full => self.broken = Some(Broken::AdmitFull),
                        Receipt::Unconfirmed => self.broken = Some(Broken::AppDataBeforeHandshake),
                        Receipt::Tail => self.ignored += d.len(),
                        Receipt::Signal => {
                            if self.facts().is_none() {
                                self.broken = Some(Broken::AppDataBeforeHandshake);
                            } else {
                                self.ignored += d.len();
                            }
                        }
                    }
                }
                TlsAction::AppEof { close_notify } => {
                    self.app_eof = Some(close_notify);
                    self.on_app_eof(now);
                }
                TlsAction::Close => self.tls_closed = true,
                TlsAction::Fail(alert) => {
                    self.alert = Some(alert);
                    failed_here = true;
                }
            }
        }
        completed
    }

    fn on_app_eof(&mut self, now: u64) {
        let side = core::mem::replace(&mut self.side, Side::Gone);
        match side {
            Side::Reading(Reader::Server(r)) => {
                self.read_stream = r.admitted().to_vec();
                let mut http = r.into_server();
                let st = http.eof();
                self.side = Side::SOther(http);
                self.on_http(st, now);
            }
            // E ignores EOF once it has dispatched (rattle-http1 `server_eof` in `Dispatched`,
            // `Responding` and `Closed`: a half-close, the response is still sent), so the
            // dispatched reader and the write loop are kept as they are.
            Side::SDispatched(r) => self.side = Side::SDispatched(r),
            Side::SWriting(w) => self.side = Side::SWriting(w),
            Side::Reading(Reader::Client(c)) => {
                self.read_stream = c.admitted().to_vec();
                let mut http: HClient = c.into_client();
                let st = http.eof();
                self.on_http(st, now);
            }
            Side::SOther(mut http) => {
                let st = http.eof();
                self.side = Side::SOther(http);
                self.on_http(st, now);
            }
            Side::CDone(c) => self.side = Side::CDone(c),
            Side::CWaiting => self.side = Side::Gone,
            Side::Gone => {}
        }
    }

    /// E's actions, in order.
    fn on_http(&mut self, st: HStep, now: u64) {
        for a in st.actions {
            match a {
                HAction::NeedInput => {}
                HAction::Write(_) => {}
                HAction::Dispatch(req) => {
                    self.http_dispatched = true;
                    self.request = Some(req);
                    self.end_reading(true);
                }
                HAction::Deliver(_) => {
                    // The response the driver gets is the core's proved answer (`answer`): E's
                    // parse of the admitted stream, for the fully acknowledged request.
                    self.http_delivered = true;
                    let side = core::mem::replace(&mut self.side, Side::Gone);
                    match side {
                        Side::Reading(Reader::Client(c)) => {
                            self.read_stream = c.admitted().to_vec();
                            self.ignored += c.pending().len();
                            self.response = c.answer();
                            self.side = Side::CDone(c);
                        }
                        other => self.side = other,
                    }
                }
                HAction::Fail(reason) => {
                    self.http_failure = Some(reason);
                    self.end_reading(false);
                }
                HAction::Close => {
                    let side = core::mem::replace(&mut self.side, Side::Gone);
                    match side {
                        Side::SWriting(w) => {
                            // The server's E closes after the whole response to its dispatched
                            // request was acknowledged (E's `Responding` → `Closed`): the proved
                            // observation.
                            self.http_responded = w.responded();
                            self.sent = w.sent().to_vec();
                        }
                        Side::CDone(c) => self.side = Side::CDone(c),
                        other => {
                            self.side = other;
                            self.end_reading(false);
                            self.side = Side::Gone;
                        }
                    }
                    self.app_close(now);
                }
            }
        }
    }

    /// E leaves its read phase: the server's waits for its response if it dispatched, and
    /// otherwise sends its own error response; the client's is done.
    fn end_reading(&mut self, dispatched: bool) {
        let side = core::mem::replace(&mut self.side, Side::Gone);
        match side {
            Side::Reading(Reader::Server(r)) => {
                self.ignored += r.pending().len();
                self.read_stream = r.admitted().to_vec();
                self.side = if dispatched { Side::SDispatched(r) } else { Side::SOther(r.into_server()) };
            }
            Side::Reading(Reader::Client(c)) => {
                self.read_stream = c.admitted().to_vec();
                self.ignored += c.pending().len();
                let _ = c.into_client();
                self.side = Side::Gone;
            }
            other => self.side = other,
        }
    }

    /// The server ends the exchange without its response (the CA's injected `response_delivery`
    /// loss, PROFILE D-T9 (a)): E's output is never offered; our close_notify is sent, so the
    /// connection still closes in order.
    pub fn close_without_response(&mut self, now: u64) {
        let unanswered = match &self.side {
            Side::SDispatched(_) => true,
            _ => false,
        };
        if unanswered {
            self.side = Side::Gone;
        }
        self.app_close(now);
    }

    /// Our close_notify, once.
    fn app_close(&mut self, now: u64) {
        if self.app_closed || self.tls_closed {
            return;
        }
        self.app_closed = true;
        let (_, actions, _) = self.tls.step(TlsEvent::AppClose, now);
        self.apply(actions, now);
    }

    /// E's output to TLS, one chunk at a time, while TLS takes it.
    fn pump(&mut self, now: u64) {
        loop {
            if self.finished() || self.alert.is_some() || self.app_closed {
                return;
            }
            let side = core::mem::replace(&mut self.side, Side::Gone);
            let mut acts: Vec<TlsAction> = Vec::new();
            let (side, sent) = match side {
                Side::SWriting(mut w) => {
                    let r = match (&mut self.tls, &self.facts) {
                        (Tls::S(t), Some(f)) => w.send(t, f, &mut acts, now),
                        _ => Sent::Idle,
                    };
                    (Side::SWriting(w), r)
                }
                Side::SOther(mut http) => {
                    let r = match (&mut self.tls, &self.facts) {
                        (Tls::S(t), Some(f)) => server_send(&mut http, t, f, &mut self.sent, &mut acts, now),
                        _ => Sent::Idle,
                    };
                    (Side::SOther(http), r)
                }
                Side::Reading(Reader::Client(mut c)) => {
                    let r = match &mut self.tls {
                        Tls::C(t) => t.send(&mut c, &mut self.sent, &mut acts, now),
                        Tls::S(_) => Sent::Idle,
                        Tls::Retired => Sent::Idle,
                    };
                    (Side::Reading(Reader::Client(c)), r)
                }
                other => (other, Sent::Idle),
            };
            self.side = side;
            self.apply(acts, now);
            match sent {
                Sent::Accepted(_, st) => self.on_http(st, now),
                Sent::Idle => return,
                Sent::Blocked => {
                    self.blocked += 1;
                    return;
                }
                Sent::Broken => {
                    self.broken = Some(Broken::SendCount);
                    return;
                }
            }
        }
    }
}

/// The IMF-fixdate (RFC 9110 §5.6.7) of `secs` seconds after the epoch, for E's `Date`.
pub fn imf_date(secs: u64) -> Vec<u8> {
    let days = secs / 86400;
    let rem = secs % 86400;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let wday = ((days + 4) % 7) as usize; // 1970-01-01 was a Thursday
    // Civil date from days (Howard Hinnant's algorithm).
    let z = days as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let names = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
    let months = [b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec"];
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(names[wday]);
    out.extend_from_slice(b", ");
    push2(&mut out, d as u64);
    out.push(b' ');
    out.extend_from_slice(months[(m - 1) as usize]);
    out.push(b' ');
    let yy = y as u64;
    out.push(b'0' + ((yy / 1000) % 10) as u8);
    out.push(b'0' + ((yy / 100) % 10) as u8);
    out.push(b'0' + ((yy / 10) % 10) as u8);
    out.push(b'0' + (yy % 10) as u8);
    out.push(b' ');
    push2(&mut out, h);
    out.push(b':');
    push2(&mut out, mi);
    out.push(b':');
    push2(&mut out, s);
    out.extend_from_slice(b" GMT");
    out
}

fn push2(out: &mut Vec<u8>, n: u64) {
    out.push(b'0' + ((n / 10) % 10) as u8);
    out.push(b'0' + (n % 10) as u8);
}
