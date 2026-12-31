//! Entry points for the coverage-guided targets in `fuzz/`.
//!
//! Compiled only under `cfg(fuzzing)`, which cargo-fuzz sets, so it is not
//! part of the API and no normal build sees it. Each function takes the
//! fuzzer's bytes and panics only where the edge broke one of its rules.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

use crate::backend::Backend;
use crate::caller::Caller;
use crate::credential::Credential;
use crate::peer_id::PeerId;
use crate::token_policy::TokenPolicy;
use crate::{exchange, framing, headers, http_head, oracle};

/// The token the [`exchange`] target's listener enforces, when it has one.
pub const TOKEN: &str = "sk-fuzz-the-credential";

/// The token that listener holds under [`DEVICE`], when it holds one.
const DEVICE_TOKEN: &str = "sk-fuzz-the-laptop";

/// The name [`DEVICE_TOKEN`] is held under.
const DEVICE: &str = "laptop";

/// The bearer that listener presents to the backend, when it has one.
const UPSTREAM: &str = "sk-fuzz-the-backend";

/// The caller's name, which the backend is told in `X-Modelpipe-Peer`.
const PEER: &str = "3ca82708b995";

/// The backend's authority, which the edge writes as `Host`.
const AUTHORITY: &str = "127.0.0.1:11434";

/// `data[1..]` as a chunked body, `data[0]` bytes of it already read with
/// the head. If the edge accepts it, httparse must read the same body.
pub fn chunked_body(data: &[u8]) {
    let Some((&split, input)) = data.split_first() else {
        return;
    };
    let (forwarded, out) = oracle::forward_chunked(input, usize::from(split));
    if let Ok(total) = forwarded {
        let read = oracle::chunked(&out).expect("httparse reads what the edge forwarded");
        assert_eq!(read.len() as u64, total, "and reads the same length");
    }
}

/// `data` as a request head and as a response head, and the framing of a
/// request head that parses. None of it may panic.
pub fn head(data: &[u8]) {
    if let Ok(Some((head, _))) = http_head::parse_request(data) {
        let _ = framing::framing(&head.headers, false);
        let _ = http_head::expects_continue(&head.headers);
    }
    if let Ok(Some((head, _))) = http_head::parse_response(data) {
        let _ = framing::response_framing(head.status, "GET", &head.headers);
    }
}

/// `data[1..]` as everything a client sends, through the whole edge to a
/// backend that answers at once. `data[0]` chooses the listener: see
/// [`Setup`].
///
/// What reaches the backend, if anything does, is a head httparse reads
/// whole, in which each field the edge writes stands once, with the edge's
/// value, whatever the client sent under that name:
///
/// - `Host`, `Via`, `X-Modelpipe-Peer` and `Connection`, on every listener;
/// - `Authorization`: the backend's bearer where the listener has one.
///   Where it has none the client's own is forwarded, which is one token
///   the listener admits, or on a listener serving open at most one value
///   of any kind;
/// - `X-Modelpipe-Device`, carrying the name, when the token held by name
///   admitted, and not at all when it did not.
///
/// On a listener that enforces a credential, a request that carries no
/// token it admits never contacts the backend at all.
pub fn exchange(data: &[u8]) {
    let Some((&setup, data)) = data.split_first() else {
        return;
    };
    let setup = Setup::from_byte(setup);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    let received = runtime.block_on(async {
        let credential = setup.credential();
        let backend = Recording::default();
        let caller = Caller {
            id: PeerId::from_bytes([0x3c; 32]),
            name: PEER.into(),
            at: PeerId::from_bytes([0xd7; 32]),
        };
        // Sized to the input, so the write returns whatever its length:
        // nothing reads this pipe until the edge is called below.
        let (mut edge, mut client) = duplex(data.len().max(1));
        client
            .write_all(data)
            .await
            .expect("the client side takes the input");
        // The client stops sending, and stops reading too: the edge sees the
        // end of the request and every write it makes back fails, as it
        // would to a client that hung up.
        drop(client);
        let _ = exchange::serve_exchange(&mut edge, &credential, &backend, &caller).await;
        drop(edge);
        backend.received().await
    });
    let Some(received) = received else {
        return;
    };
    setup.check(data, &received);
}

/// What a listener enforces of its own.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Policy {
    /// [`TOKEN`].
    Token,
    /// Nothing: it serves open.
    Open,
    /// Nothing of its own: only a token held by name admits.
    Names,
}

/// The listener one input of the [`exchange`] target runs against, read
/// from the input's first byte.
///
/// The two low bits are the [`Policy`]: 1 is open, 2 is names only, 0 and 3
/// are a token. Bit 2 adds [`DEVICE_TOKEN`] under [`DEVICE`], and bit 3
/// gives the backend [`UPSTREAM`]. The seeds spell the byte as a character
/// from `0` to `>`, whose low four bits are these.
#[derive(Clone, Copy)]
struct Setup {
    policy: Policy,
    named: bool,
    upstream: bool,
}

impl Setup {
    const fn from_byte(byte: u8) -> Self {
        Self {
            policy: match byte & 0b11 {
                1 => Policy::Open,
                2 => Policy::Names,
                _ => Policy::Token,
            },
            named: byte & 0b100 != 0,
            upstream: byte & 0b1000 != 0,
        }
    }

    /// The credential of a listener set up this way.
    fn credential(self) -> Credential {
        let policy = match self.policy {
            Policy::Token => TokenPolicy::Supplied(TOKEN.to_owned()),
            Policy::Open => TokenPolicy::InsecureNoAuth,
            Policy::Names => TokenPolicy::Named,
        };
        let (credential, _) = Credential::new(&policy).expect("a usable policy");
        if self.named {
            credential
                .add_named(DEVICE, DEVICE_TOKEN.to_owned(), None)
                .expect("a usable name and token");
        }
        if self.upstream {
            assert!(
                credential.set_upstream(Some(UPSTREAM.to_owned())),
                "a usable bearer"
            );
        }
        credential
    }

    /// The tokens this listener admits a client by. A listener serving open
    /// asks for none, and this is not consulted for it.
    fn admitting(self) -> impl Iterator<Item = &'static str> {
        let own = (self.policy == Policy::Token).then_some(TOKEN);
        own.into_iter().chain(self.named.then_some(DEVICE_TOKEN))
    }

    /// Whether a request that reached the backend was admitted by the token
    /// held by name, as far as the `Authorization` the backend received can
    /// tell. `None` where the backend's bearer has taken the client's place
    /// and either of two tokens could have admitted.
    fn admitted_by_name(self, authorization: &[&[u8]]) -> Option<bool> {
        match (self.policy, self.named) {
            (Policy::Open, _) | (_, false) => Some(false),
            (Policy::Names, true) => Some(true),
            (Policy::Token, true) if self.upstream => None,
            (Policy::Token, true) => Some(presents(authorization[0], DEVICE_TOKEN)),
        }
    }

    /// Panic unless `received`, what the backend was sent for the request in
    /// `sent`, keeps the rules [`exchange`] states for this listener.
    fn check(self, sent: &[u8], received: &[u8]) {
        // Room for the longest head the edge reads and every field it then
        // writes, so a full array is never the reason httparse stops.
        let mut fields =
            [httparse::EMPTY_HEADER; http_head::MAX_HEADER_FIELDS + http_head::MAX_ADDED_FIELDS];
        let mut request = httparse::Request::new(&mut fields);
        let parsed = request.parse(received);
        let Ok(httparse::Status::Complete(end)) = parsed else {
            panic!("the backend was sent a head httparse cannot read: {parsed:?}");
        };
        let head = String::from_utf8_lossy(&received[..end]);
        let values = |name: &str| -> Vec<&[u8]> {
            request
                .headers
                .iter()
                .filter(|field| field.name.eq_ignore_ascii_case(name))
                .map(|field| field.value)
                .collect()
        };

        assert!(
            values("host") == [AUTHORITY.as_bytes()],
            "Host is not the backend's authority, once: {head}"
        );
        assert!(
            values("via") == [headers::VIA.as_bytes()],
            "Via is not the edge's, once: {head}"
        );
        assert!(
            values(headers::PEER_HEADER) == [PEER.as_bytes()],
            "the peer is not the caller, once: {head}"
        );
        assert!(
            values("connection") == [b"close".as_slice()],
            "Connection is not close, once: {head}"
        );

        let authorization = values("authorization");
        if self.upstream {
            assert!(
                authorization == [format!("Bearer {UPSTREAM}").as_bytes()],
                "Authorization is not the backend's bearer, once: {head}"
            );
        } else if self.policy == Policy::Open {
            assert!(
                authorization.len() <= 1,
                "an open listener forwarded more than one credential: {head}"
            );
        } else {
            assert!(
                authorization.len() == 1,
                "not exactly one credential went upstream: {head}"
            );
            assert!(
                self.admitting()
                    .any(|token| presents(authorization[0], token)),
                "the credential is not a token this listener admits: {head}"
            );
        }

        let device = values(headers::DEVICE_HEADER);
        let named = [DEVICE.as_bytes()];
        match self.admitted_by_name(&authorization) {
            Some(true) => assert!(
                device == named,
                "a token held by name admitted without its name, once: {head}"
            ),
            Some(false) => assert!(
                device.is_empty(),
                "a device is named though no token held by name admitted: {head}"
            ),
            None => assert!(
                device.is_empty() || device == named,
                "the device is neither absent nor the name, once: {head}"
            ),
        }

        if self.policy != Policy::Open {
            assert!(
                self.admitting()
                    .any(|token| contains(sent, token.as_bytes())),
                "a request carrying no token this listener admits reached the backend: {head}"
            );
        }
    }
}

/// Whether an `Authorization` value presents `token` as a bearer: the scheme
/// in any case, one space, and then exactly the token.
fn presents(value: &[u8], token: &str) -> bool {
    value.split_at_checked(7).is_some_and(|(scheme, rest)| {
        scheme.eq_ignore_ascii_case(b"bearer ") && rest == token.as_bytes()
    })
}

/// Whether `needle` appears anywhere in `haystack`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// A backend that answers every connection at once and records what it was
/// sent.
#[derive(Default)]
struct Recording {
    sent: Arc<Mutex<Option<tokio::task::JoinHandle<Vec<u8>>>>>,
}

impl Recording {
    /// What the backend was sent, or `None` when nothing connected.
    async fn received(&self) -> Option<Vec<u8>> {
        let handle = self.sent.lock().expect("not poisoned").take()?;
        Some(handle.await.expect("the backend task finishes"))
    }
}

impl Backend for Recording {
    type Stream = DuplexStream;

    fn authority(&self) -> &'static str {
        AUTHORITY
    }

    async fn connect(&self) -> std::io::Result<DuplexStream> {
        let (mine, mut theirs) = duplex(64 * 1024);
        let handle = tokio::spawn(async move {
            let _ = theirs
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
            let mut sent = Vec::new();
            let _ = theirs.read_to_end(&mut sent).await;
            sent
        });
        *self.sent.lock().expect("not poisoned") = Some(handle);
        Ok(mine)
    }
}
