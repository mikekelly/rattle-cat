//! The client's payload encoder (`cat_client::PayloadEncoder`; docs/WIRE.md "Requests"): the
//! canonical JSON that `payloads::JsonPayloads` reads. No clause rests on it (the CA checks the
//! payload). Replaced by C's bounded JSON at F-M5.

use cat_client::{Payload, PayloadEncoder};
use crate::text::b64url;

/// The canonical payload encoder.
pub struct JsonEncoder;

impl JsonEncoder {
    pub fn new() -> JsonEncoder {
        JsonEncoder
    }
}

impl PayloadEncoder for JsonEncoder {
    fn encode(&self, p: &Payload) -> Vec<u8> {
        let mut out = Vec::new();
        match p {
            Payload::NoBody => {}
            Payload::EmptyBody => {}
            Payload::AccountBody => out.extend_from_slice(b"{\"termsOfServiceAgreed\":true}"),
            Payload::OrderBody(name) => {
                out.extend_from_slice(b"{\"identifiers\":[{\"type\":\"dns\",\"value\":\"");
                out.extend_from_slice(name.as_slice());
                out.extend_from_slice(b"\"}]}");
            }
            Payload::AckBody => out.extend_from_slice(b"{}"),
            Payload::CsrBody(der) => {
                out.extend_from_slice(b"{\"csr\":\"");
                out.extend_from_slice(b64url(der.as_slice()).as_slice());
                out.extend_from_slice(b"\"}");
            }
        }
        out
    }
}
