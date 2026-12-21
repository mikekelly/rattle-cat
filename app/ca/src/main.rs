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
// 4. Write D/ca.observations.json (schema-v3 fragments this process owns, B5) and exit 0.
//
// The dispatcher is `cat_dispatch` (`Ca::bootstrap`, `dispatch`) with C's JOSE (`cat_jose_c`) and
// `cat_wire`'s JSON payload decoder; nonces from getrandom (`OsNonces`, A-ENT); the clock is
// the system's (A-CLK).
//
// Evidence (B5: the records this process owns): the server side of its connections, the
// `http_responses` it produced (with `disposition`, and the injection that dropped one), the
// `credentials` (root, intermediate, bootstrap leaf, and the enrolled leaf once committed), the
// `ca_commit` fingerprint, and `acme`'s `injections`. Not yet emitted (the dispatcher's
// observation views, Open): `acme.transitions`, `acme.orders`, `acme.issuers`.
//
// F-CR7 (D2): one `ServerConfig` serves one connection (`ServerCredential::for_connection`);
// later connections are closed without TLS and counted (`refused_no_config`).

use cat_dispatch::{cause_name, id_prefix, phase_name, resource_name, Ca, Clock, Dispatched, Inject, Validation};
use cat_https::conn::ServerCredential;
use cat_jose_c::CJose;
use cat_nonce::OsNonces;
use cat_wire::payloads::JsonPayloads;
use cat_https_net::{
    accept_one, classify, credential_record, fingerprint_record, header, http_record, jws_payload_empty, listen_loopback,
    now_secs, parse_args, path, problem_of, server_link, sha256_hex, transitions_or_abort, sleep_ms, write_atomic, write_list, Json, Link, TlsRecords,
};
use http1_types::Method;
use pki_x509::issue::IssuerIds;
use rattle_http_shared::keys::OsEntropy;
use rattle_http_shared::sig::LogIds;
use tls_engine::ServerConfig;

/// A connection that has not finished in this many seconds is dropped.
const CONN_TIMEOUT_S: u64 = 60;

/// The claims `ca` emits: exactly acceptance/claims-matrix.json (rattle-cat README "Claims emitted
/// in integration evidence" at ce1f1f2; CR-9, CR-11: R-POLICY on T5-deny and I-D), the same in every scenario: (id, status, hypotheses,
/// review). A constant table, generated from the matrix: never stronger than the README's rows.
fn claims() -> Vec<(&'static str, &'static str, &'static [&'static str], Option<&'static str>)> {
    vec![
        ("T5", "reviewed", &["R-TLS-HIST", "R-APP", "A-ENT", "A-CLK", "A-RES", "A-KEY", "A-BOOT", "A-RUN", "H-WRAP-VERIFY", "H-WRAP-SIGN", "H-WRAP-KEYGEN", "H-TAKEONCE", "H-MLDSA-VERIFY", "H-MLDSA-SIGN", "H-MLDSA-KEYGEN", "H-MLKEM", "C-EUF-CMA-MLDSA65", "C-EUF-CMA-MLDSA87", "C-IND-CCA-MLKEM768", "C-AEAD-AESGCM", "C-PRF-HMAC-SHA384", "C-CR-SHA2", "C-TLS13-HANDSHAKE"], Some("astra-final-2026-12-20")),
        ("T5-deny", "reviewed", &["R-TLS-HIST", "R-APP", "R-POLICY", "A-ENT", "A-CLK", "A-RES", "A-KEY", "A-BOOT", "A-RUN", "H-WRAP-VERIFY", "H-WRAP-SIGN", "H-WRAP-KEYGEN", "H-TAKEONCE", "H-MLDSA-VERIFY", "H-MLDSA-SIGN", "H-MLDSA-KEYGEN", "H-MLKEM", "C-EUF-CMA-MLDSA65", "C-EUF-CMA-MLDSA87", "C-IND-CCA-MLKEM768", "C-AEAD-AESGCM", "C-PRF-HMAC-SHA384", "C-CR-SHA2", "C-TLS13-HANDSHAKE"], Some("astra-final-2026-12-20")),
        ("T5-lost", "reviewed", &["R-TLS-HIST", "R-APP", "A-ENT", "A-CLK", "A-RES", "A-KEY", "A-BOOT", "A-RUN", "H-WRAP-VERIFY", "H-WRAP-SIGN", "H-WRAP-KEYGEN", "H-TAKEONCE", "H-MLDSA-VERIFY", "H-MLDSA-SIGN", "H-MLDSA-KEYGEN", "H-MLKEM", "C-EUF-CMA-MLDSA65", "C-EUF-CMA-MLDSA87", "C-IND-CCA-MLKEM768", "C-AEAD-AESGCM", "C-PRF-HMAC-SHA384", "C-CR-SHA2", "C-TLS13-HANDSHAKE"], Some("astra-final-2026-12-20")),
        ("I-1", "tested_only", &["A-BOOT", "H-WRAP-VERIFY", "R-TLS-HIST"], None),
        ("I-2", "tested_only", &["R-APP"], None),
        ("I-3", "proved_given", &["H-WRAP-VERIFY"], None),
        ("I-4", "tested_only", &["A-BOOT", "R-TLS-HIST", "R-APP"], None),
        ("I-5", "tested_only", &[], None),
        ("I-6", "tested_only", &["H-WRAP-SIGN"], None),
        ("I-7", "tested_only", &["H-WRAP-VERIFY"], None),
        ("I-8", "reviewed", &["A-BOOT", "H-WRAP-VERIFY", "H-MLDSA-VERIFY", "C-EUF-CMA-MLDSA65", "C-TLS13-HANDSHAKE", "C-AEAD-AESGCM", "A-KEY", "R-TLS-HIST", "R-APP"], Some("astra-final-2026-12-20")),
        ("I-9", "reviewed", &["H-WRAP-VERIFY", "H-WRAP-SIGN", "H-MLDSA-VERIFY", "C-EUF-CMA-MLDSA65", "A-KEY", "R-TLS-HIST"], Some("astra-final-2026-12-20")),
        ("I-R", "reviewed", &["H-WRAP-SIGN", "H-WRAP-VERIFY", "H-MLDSA-VERIFY", "C-EUF-CMA-MLDSA87", "A-KEY"], Some("astra-final-2026-12-20")),
        ("I-D", "reviewed", &["A-BOOT", "H-WRAP-VERIFY", "H-MLDSA-VERIFY", "C-EUF-CMA-MLDSA65", "C-TLS13-HANDSHAKE", "C-AEAD-AESGCM", "A-KEY", "R-TLS-HIST", "R-APP", "R-POLICY"], Some("astra-final-2026-12-20")),
        ("I-L", "reviewed", &["A-BOOT", "H-WRAP-VERIFY", "H-MLDSA-VERIFY", "C-EUF-CMA-MLDSA65", "C-TLS13-HANDSHAKE", "C-AEAD-AESGCM", "A-KEY", "R-TLS-HIST", "R-APP"], Some("astra-final-2026-12-20")),
        ("H1", "proved", &[], None),
        ("H2", "proved", &[], None),
        ("H3", "proved", &[], None),
        ("H4", "proved", &[], None),
        ("H5", "proved", &[], None),
        ("H6", "proved", &[], None),
        ("H7", "proved", &[], None),
        ("H8", "proved", &[], None),
        ("H9", "proved", &[], None),
        ("H10", "proved", &[], None),
        ("H11", "proved", &[], None),
        ("H12", "proved", &[], None),
        ("RETRY", "tested_only", &[], None),
    ]
}

fn claim_records() -> Vec<String> {
    let mut out = Vec::new();
    for (id, status, hyps, review) in claims() {
        let mut j = Json::new();
        j.raw("{");
        j.key("id"); j.str(id); j.raw(",");
        j.key("status"); j.str(status);
        if let Some(r) = review {
            j.raw(",");
            j.key("review"); j.str(r);
        }
        if !hyps.is_empty() {
            j.raw(",");
            j.key("hypotheses");
            j.raw("[");
            for (i, h) in hyps.iter().enumerate() {
                if i > 0 {
                    j.raw(",");
                }
                j.str(h);
            }
            j.raw("]");
        }
        j.raw("}");
        out.push(j.out);
    }
    out
}

struct Wall;

impl Clock for Wall {
    fn now(&mut self) -> u64 {
        now_secs()
    }
}

struct Seen {
    authenticated: bool,
    csr_verified: bool,
    transitioned: bool,
    signer: bool,
    leaf: bool,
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
    // R-POLICY: the case selects the policy in the proved `cat_dispatch::launch`, and
    // `Ca::bootstrap` keeps it as the CA's launched policy.
    let (policy, inject) = match cat_dispatch::launch(args.case.as_bytes()) {
        Some(x) => x,
        None => {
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
    let base = format!("https://cat.test:{}", port);
    let t0 = now_secs();
    let mut e = OsEntropy::new();
    // `deny` uses AlwaysValid so that the policy is reached (F-R2 S1).
    let (mut ca, boot) = match Ca::bootstrap(&mut issuers, &mut ids, &run, t0, &mut e, policy, Validation::AlwaysValid, inject, base.as_bytes()) {
        Some(b) => b,
        None => {
            eprintln!("ca: bootstrap refused");
            return 1;
        }
    };
    if !write_atomic(dir, "root.der", boot.root_der.as_slice()) || !write_atomic(dir, "bootstrap-leaf.der", boot.leaf_der.as_slice()) {
        eprintln!("ca: cannot write the bootstrap certificates");
        return 1;
    }
    let mut credentials: Vec<String> = Vec::new();
    for r in [
        credential_record("root", boot.root_der.as_slice(), None, None),
        credential_record("intermediate", boot.inter_der.as_slice(), Some("root"), None),
        credential_record("bootstrap_leaf", boot.leaf_der.as_slice(), Some("intermediate"), Some("cat.test")),
    ] {
        match r {
            Some(c) => credentials.push(c),
            None => {
                eprintln!("ca: a bootstrap certificate does not decode");
                return 1;
            }
        }
    }
    let cfg = match ServerConfig::new(boot.leaf_der.as_slice(), boot.inter_der.as_slice(), boot.leaf_key, b"cat.test") {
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

    let jose = CJose::new();
    let dec = JsonPayloads::new();
    let mut nonces = OsNonces::new();
    let mut clock = Wall;
    let mut responses: Vec<String> = Vec::new();
    let mut fingerprints: Vec<String> = Vec::new();
    let mut injections: Vec<String> = Vec::new();
    let mut committed = false;
    let mut seq: u32 = 0;
    let mut records = TlsRecords::new();
    let mut seen = Seen { authenticated: false, csr_verified: false, transitioned: false, signer: false, leaf: false, socket: false, handshake: false, http: false, dispatched: false, refused_no_config: 0 };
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
                match server_link(sock, &mut cred, &mut ids, auth.as_bytes(), now) {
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
                seen.dispatched = true;
                moved = true;
                let pag = matches!(req.method, Method::Post) && jws_payload_empty(req.body.as_slice());
                let d = cat_dispatch::dispatch(&mut ca, &mut ids, &req, l.date.as_slice(), &jose, &dec, &mut nonces, &mut e, &mut clock);
                let (resp, path, dropped) = match d {
                    Dispatched::Response(r, p) => (Some(r), Some(p), false),
                    // `response_delivery`: produced after commit, then lost: close unwritten.
                    Dispatched::Undelivered(r, p) => (Some(r), Some(p), true),
                    Dispatched::Faulted => (None, None, true),
                    Dispatched::Dropped => (None, None, true),
                };
                // CR-9 #3: no item is credited from the Path tag (a refusal may never have called
                // verify_jws); `authenticate`, `verify_jws` and `verify_csr` come only from the
                // dispatcher's proved success observations.
                let _ = path;
                let x = ca.crossed();
                if x.authenticated {
                    seen.authenticated = true;
                }
                if x.csr_verified {
                    seen.csr_verified = true;
                }
                if x.transitions > 0 {
                    seen.transitioned = true;
                }
                // CR-10: the signer is credited only from a successful execution. An ok production
                // record arises exactly from a `Produced` result (the twin's `run_record`), so
                // `leaves` counts those; `signer_runs` (`Invoked`) also counts failed and unsigned
                // executions and credits nothing.
                if x.leaves > 0 {
                    seen.leaf = true;
                    seen.signer = true;
                }
                match resp {
                    Some(r) => {
                        let loc = header(&r, b"Location").map(|v| v.to_vec());
                        if let Some(c) = classify(req.method, req.target.as_slice(), pag, loc.as_deref()) {
                            seq += 1;
                            let disp = if dropped { ("dropped", Some("response_delivery")) } else { ("sent", None) };
                            responses.push(http_record(seq, l.id, "ca", &c, Some(r.status), problem_of(r.body.as_slice()), Some(disp)));
                            if dropped {
                                let mut j = Json::new();
                                j.raw("{");
                                j.key("point"); j.str("response_delivery"); j.raw(",");
                                j.key("operation"); j.str(c.operation);
                                j.raw("}");
                                injections.push(j.out);
                            }
                        }
                        if dropped {
                            // D-T9 (a): the response is lost, the connection closes in order
                            // (our close_notify, no response bytes).
                            l.injected_loss = true;
                            l.conn.close_without_response(now);
                        } else {
                            l.conn.respond(r, now);
                        }
                    }
                    None => finished = true,
                }
                if !committed {
                    // I-6: C's committed DER for the order whose certificate is 0 (`Ca::committed`).
                    if let Some(der) = ca.committed(0) {
                        committed = true;
                        let der = der.to_vec();
                        if let Some(f) = fingerprint_record("ca_commit", der.as_slice()) {
                            fingerprints.push(f);
                        }
                        if let Some(c) = credential_record("enrolled_leaf", der.as_slice(), Some("intermediate"), Some("example.test")) {
                            credentials.push(c);
                        }
                    }
                }
            }
            if l.done() {
                finished = true;
            } else if now > l.started + CONN_TIMEOUT_S {
                l.timed_out = true;
                finished = true;
            }
        }
        if finished {
            if let Some(mut l) = link.take() {
                // HANDOFF item 8: the server's proved HTTP observation (`ServerWrite::responded`):
                // TLS accepted E's whole queue for the dispatched request, r's own serialization.
                if l.conn.http_responded() {
                    seen.http = true;
                }
                records.record(&l, "ca", "server");
                // F-CR7: the one configuration back from `Server::retire`, for the next connection.
                cred.give_back(l.conn.retire_config());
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
    if seen.dispatched {
        items.push("ca:dispatch");
    }

    // CR-9 #3: each from the dispatcher's proved per-dispatch success observation (`Ca::crossed`).
    if seen.authenticated {
        items.push("ca:authenticate");
        items.push("ca:verify_jws");
    }
    if seen.transitioned {
        items.push("ca:transition");
    }
    if seen.csr_verified {
        items.push("ca:verify_csr");
    }

    if seen.leaf {
        items.push("ca:issue_leaf");
    }
    if seen.signer {
        items.push("ca:signer");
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
    j.raw(",");
    write_list(&mut j, "credentials", credentials.as_slice());
    j.raw(",");
    write_list(&mut j, "fingerprint_observations", fingerprints.as_slice());
    j.raw(",");
    write_list(&mut j, "http_responses", responses.as_slice());
    j.raw(",");
    write_list(&mut j, "claims", claim_records().as_slice());
    j.raw(",");
    // acme.transitions: the dispatcher's proved record of A's steps (S2, `Ca::acme_transitions`),
    // in step order.
    let mut transitions: Vec<String> = Vec::new();
    for (i, t) in ca.acme_transitions().iter().enumerate() {
        let mut tj = Json::new();
        tj.raw("{");
        tj.key("seq"); tj.num(i as u64 + 1); tj.raw(",");
        tj.key("resource"); tj.str(&String::from_utf8_lossy(resource_name(t.resource))); tj.raw(",");
        tj.key("id"); tj.str(&format!("{}{}", id_prefix(t.resource) as char, t.id)); tj.raw(",");
        tj.key("from"); tj.str(&String::from_utf8_lossy(phase_name(t.from))); tj.raw(",");
        tj.key("to"); tj.str(&String::from_utf8_lossy(phase_name(t.to))); tj.raw(",");
        tj.key("cause"); tj.str(&String::from_utf8_lossy(cause_name(t.cause)));
        tj.raw("}");
        transitions.push(tj.out);
    }
    // PROFILE "Size limits" (CR-9 #14): a transition record past its bound aborts the run: no
    // observations are written and the driver exits 1, so the launcher refuses the run
    // (no_ca_observations, driver_exit_status); `outcome` is enroll's record, not ca's.
    let transitions = match transitions_or_abort(ca.trail_overflowed(), transitions) {
        Ok(t) => t,
        Err(why) => {
            // The log's last line names the reason (the launcher quotes it on a non-zero exit).
            eprintln!("{}", why);
            return 1;
        }
    };
    // acme.orders and acme.issuers: the dispatcher's proved observations of A's state (S2,
    // `Ca::acme_orders`, `Ca::acme_issuers`).
    let mut orders: Vec<String> = Vec::new();
    for o in ca.acme_orders().iter() {
        let mut oj = Json::new();
        oj.raw("{");
        oj.key("id"); oj.str(&format!("o{}", o.id)); oj.raw(",");
        oj.key("identifiers"); oj.raw("[");
        for (i, n) in o.names.iter().enumerate() {
            if i > 0 {
                oj.raw(",");
            }
            oj.str(&String::from_utf8_lossy(n.as_slice()));
        }
        oj.raw("],");
        oj.key("final_status"); oj.str(&String::from_utf8_lossy(phase_name(o.status))); oj.raw(",");
        oj.key("policy"); oj.str(match o.policy { 1 => "approve", 2 => "deny", _ => "none" }); oj.raw(",");
        oj.key("sign_effects_emitted"); oj.num(o.counters.emitted); oj.raw(",");
        oj.key("sign_actions"); oj.num(o.counters.actions); oj.raw(",");
        oj.key("sign_successes"); oj.num(o.counters.successes); oj.raw(",");
        oj.key("signatures"); oj.num(o.counters.signatures); oj.raw(",");
        oj.key("commits"); oj.num(o.counters.commits); oj.raw(",");
        oj.key("account_id"); oj.str(&format!("a{}", o.account));
        let csr_error = match o.csr_error {
            1 => Some("malformed"),
            2 => Some("unsupported_profile"),
            3 => Some("name_mismatch"),
            4 => Some("key_prohibited"),
            5 => Some("bad_signature"),
            6 => Some("der_mismatch"),
            _ => None,
        };
        if let Some(c) = csr_error {
            oj.raw(","); oj.key("csr_error"); oj.str(c);
        }
        if let Some(z) = o.authz {
            oj.raw(","); oj.key("authz_id"); oj.str(&format!("z{}", z));
        }
        if let Some(h) = o.challenge {
            oj.raw(","); oj.key("challenge_id"); oj.str(&format!("h{}", h));
        }
        if let Some(r) = o.reservation {
            oj.raw(","); oj.key("reservation_id"); oj.str(&format!("r{}", r));
        }
        if let Some(k) = o.cert {
            if let Some(der) = ca.der(k) {
                oj.raw(","); oj.key("cert_id"); oj.str(&format!("k{}", k));
                oj.raw(","); oj.key("cert_der_sha256"); oj.str(&sha256_hex(der));
            }
        }
        oj.raw("}");
        orders.push(oj.out);
    }
    let mut issuers: Vec<String> = Vec::new();
    for i in ca.acme_issuers().iter() {
        issuers.push(format!(
            "{{\"role\":\"{}\",\"serials_allocated\":{},\"bootstrap_sign_actions\":{},\"acme_sign_actions\":{}}}",
            if i.root { "root" } else { "intermediate" },
            i.serials_allocated, i.bootstrap_sign_actions, i.acme_sign_actions
        ));
    }
    j.key("acme");
    j.raw("{");
    write_list(&mut j, "transitions", transitions.as_slice());
    j.raw(",");
    write_list(&mut j, "orders", orders.as_slice());
    j.raw(",");
    write_list(&mut j, "issuers", issuers.as_slice());
    j.raw(",");
    write_list(&mut j, "injections", injections.as_slice());
    j.raw("}");
    j.raw("}");
    if !write_atomic(dir, "ca.observations.json", j.out.as_bytes()) {
        return 1;
    }
    eprintln!("ca: done; connections refused for want of a ServerConfig (F-CR7): {}", seen.refused_no_config);
    0
}
