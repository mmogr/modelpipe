//! Which headers cross the tunnel, and which stop at its edge.
//!
//! Pure: transforms over an owned header list, no I/O and no knowledge of
//! how those headers were parsed or will be written back. Header names are
//! compared ASCII-case-insensitively throughout, because that is what they
//! are.
//!
//! The list is a `Vec` of pairs rather than a map on purpose. Headers may
//! legitimately repeat — `Set-Cookie` most obviously — and order is
//! observable, so collapsing them into a map would silently rewrite traffic
//! this crate has no business rewriting.

/// A field value, or one member of a list-valued one, without the optional
/// whitespace around it.
///
/// OWS is SP and HTAB, per RFC 9110 §5.6.3. Not `str::trim`, which also
/// removes Unicode whitespace: a value this edge trimmed to `chunked` from
/// `chunked` and a no-break space is one the next hop reads differently.
pub(crate) fn ows(value: &str) -> &str {
    value.trim_matches([' ', '\t'])
}

/// Headers that describe *this* connection rather than the message, and so
/// must not be forwarded onto a different one. RFC 9110 §7.6.1.
///
/// `Transfer-Encoding` is on the list, and stripping it is only correct
/// because the edge re-frames the body it forwards. A component that
/// stripped it and then copied the body through unchanged would be
/// forwarding chunked bytes with nothing left to say so — the framing
/// confusion that request smuggling is built out of. The check for a
/// message that arrives with conflicting framing to begin with belongs to
/// the edge, not here: it is a question about the whole message, and this
/// module only sees the headers.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Headers describing a proxy chain in front of the client.
///
/// Stripped inbound and never added outbound. modelpipe is a private tunnel
/// between two machines someone owns, not a reverse proxy in front of a
/// fleet: there is no chain to describe, and forwarding a client-supplied
/// one into a local backend hands an attacker a free way to claim any
/// origin address they like to whatever reads the backend's logs.
const FORWARDING: &[&str] = &[
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
];

/// Headers this edge sets to say that a request came through the tunnel,
/// and from which peer.
///
/// Stripped inbound and then set outbound, which is the *replace* half of
/// the rule [`FORWARDING`] applies and not the *append* RFC 9110 §7.6.3
/// describes for `Via`. The RFC's chain is worth describing when there is
/// one; a private tunnel between two machines has exactly one hop, and a
/// field a client may extend is a field a client may forge. So the backend
/// sees what this edge says and nothing a peer said before it — which is
/// what lets a backend *restrict* on these (refuse a route to tunnelled
/// requests, count them) but never *trust* them for more than that: a
/// local client forging them only denies itself.
const TUNNEL_MARKERS: &[&str] = &["via", "x-modelpipe-peer", "x-modelpipe-device"];

/// The `Via` this edge sets. The protocol version is the one the backend
/// hop speaks, as the RFC asks; the pseudonym is the product.
pub(crate) const VIA: &str = "1.1 modelpipe";

/// The header carrying the connecting peer's fingerprint — the same twelve
/// hex characters the `peer` log field shows, so a backend can name a
/// device the way the operator's log does.
pub(crate) const PEER_HEADER: &str = "X-Modelpipe-Peer";

/// The header carrying the name of the token that admitted the request,
/// when one added by name did — so a backend can tell one paired machine
/// from another without holding their tokens itself. Absent when the
/// primary admitted, which is what a backend with one client sees and is
/// how it stays unaware that names exist.
pub(crate) const DEVICE_HEADER: &str = "X-Modelpipe-Device";

/// Fields a `Connection` header may not nominate, whatever it says.
///
/// RFC 9110 §7.6.1 forbids a sender from naming a field that is meaningful
/// to every recipient, and this is the recipient half of that rule: these
/// describe the *message*, not the hop, so deleting one on a peer's say-so
/// changes what the message means rather than what the connection does.
///
/// `content-length` is the one that matters. Framing is decided from the
/// headers as they arrived; the strip happens afterwards; and the
/// serializer re-declares framing only for chunked. So honouring
/// `Connection: content-length` deletes the length from the head while the
/// body is still forwarded under it — the edge emitting a body beneath a
/// head that declares none, which is the framing confusion the module
/// comment above says stripping must not create.
///
/// `authorization` says who is asking, which is the message's business and
/// not the hop's. A head keeps it, and [`set_authorization`] replaces it
/// when the backend has a bearer of its own. Where the edge admits on it,
/// the strip runs afterwards, so honouring `Connection: authorization`
/// would forward an admitted request with no credential, to a backend that
/// may be checking the same key itself.
const NEVER_NOMINABLE: &[&str] = &[
    "authorization",
    "connection",
    "content-length",
    "host",
    "transfer-encoding",
];

/// Remove the hop-by-hop headers, including the ones this message nominates.
///
/// `Connection` may name further headers as hop-by-hop for this connection
/// only, and honouring that is not optional: a header a peer marked
/// connection-scoped is one it did not intend to reach anybody else. A
/// nomination of a message-level field is the exception and is ignored —
/// see [`NEVER_NOMINABLE`].
pub(crate) fn strip_hop_by_hop(headers: &mut Vec<(String, String)>) {
    // Collected before anything is removed, because `Connection` is itself
    // hop-by-hop and is about to be deleted along with the list it carries.
    let nominated: Vec<String> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, value)| value.split(','))
        // `str::trim` rather than [`ows`], deliberately: a wider trim here
        // can only strip more, and `Connection` itself never goes upstream.
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        // A peer may not redefine what its own message means.
        .filter(|token| !NEVER_NOMINABLE.contains(&token.as_str()))
        .collect();

    headers.retain(|(name, _)| {
        let lower = name.to_ascii_lowercase();
        !HOP_BY_HOP.contains(&lower.as_str()) && !nominated.contains(&lower)
    });
}

/// Whether a field name is one the edge removes from a head.
///
/// The head strip's own rule, and one part of the trailer rule: trailers go
/// through [`is_forbidden_in_trailer`] below, which is this plus
/// [`NEVER_NOMINABLE`]. The two are separate
/// because they answer different questions — what this hop removes from a
/// head it is forwarding, and what a field is not allowed to be *at all*
/// when it arrives after the body.
pub(crate) fn is_stripped(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    HOP_BY_HOP.contains(&lower.as_str())
        || FORWARDING.contains(&lower.as_str())
        || TUNNEL_MARKERS.contains(&lower.as_str())
}

/// Whether a field name is one a *trailer* may not carry.
///
/// Everything [`is_stripped`] covers, plus [`NEVER_NOMINABLE`] — which is
/// where `content-length`, `host` and `authorization` live, and which
/// `is_stripped` does not consult. `body.rs` filtered trailers through
/// `is_stripped` alone while the comment above that filter said a backend
/// could not use one to put back "`Connection` or a second
/// `Content-Length`". Half of that was true: `Connection` is hop-by-hop and
/// was caught, `Content-Length` is neither hop-by-hop nor a forwarding
/// header and sailed through.
///
/// The rule is RFC 9110 §6.5.1: a trailer may not carry a field that
/// affects message framing, routing, authentication, or processing. The
/// head strip's lists and [`NEVER_NOMINABLE`] are this crate's spelling of
/// the first three, and a trailer restating one is the head strip undone a
/// few hundred bytes later — on the one part of the message nothing else
/// filters.
///
/// `authorization` is the authentication case, and the RFC's own example.
/// Nothing replaces a trailer the way [`set_authorization`] replaces the
/// head's, so a device's key sent as one would reach a backend that should
/// see only the edge's bearer, or arrive as a second `Authorization` after
/// the one the edge checked.
///
/// Still deliberately ignores `Connection` nominations, for the reason
/// [`is_stripped`] gives: those describe the head they arrived with, and
/// re-reading one here would hand a peer the message-rewriting lever
/// [`NEVER_NOMINABLE`] exists to take away.
pub(crate) fn is_forbidden_in_trailer(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    is_stripped(name) || NEVER_NOMINABLE.contains(&lower.as_str())
}

/// Remove any inbound description of a proxy chain, and add none.
pub(crate) fn strip_inbound_forwarded(headers: &mut Vec<(String, String)>) {
    headers.retain(|(name, _)| {
        let lower = name.to_ascii_lowercase();
        !FORWARDING.contains(&lower.as_str())
    });
}

/// Replace `Host` with the backend's authority.
///
/// The client's `Host` names the local listener it connected to, which the
/// backend has never heard of. Rewriting rather than passing through is also
/// what keeps a name-based backend from being addressed as something it is
/// not: whatever the client asked for, what arrives is the authority the
/// operator configured.
///
/// Every existing `Host` is removed first — a request carrying two is
/// ambiguous, and resolving it by appending a third would be worse.
pub(crate) fn set_host(headers: &mut Vec<(String, String)>, authority: &str) {
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case("host"));
    headers.insert(0, ("Host".to_owned(), authority.to_owned()));
}

/// Present `token` to the backend as the bearer, in place of whatever the
/// client sent.
///
/// Every inbound `Authorization` is removed first, for the reason
/// [`set_host`] removes every `Host`: what the backend reads must be what
/// this edge wrote. Here that is the point rather than a tidiness — the
/// value removed is a device's own credential, and the backend is the one
/// party that must never see it.
pub(crate) fn set_authorization(headers: &mut Vec<(String, String)>, token: &str) {
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
    headers.push(("Authorization".to_owned(), format!("Bearer {token}")));
}

/// Mark the request as tunnelled, from `peer`.
///
/// Every inbound copy of either marker is removed first, for the reason
/// [`set_host`] removes every `Host`: what the backend reads must be what
/// this edge wrote. Appended rather than inserted at the front, so `Host`
/// keeps the first position the tests pin it to.
pub(crate) fn set_tunnel_markers(
    headers: &mut Vec<(String, String)>,
    peer: &str,
    device: Option<&str>,
) {
    headers.retain(|(name, _)| {
        let lower = name.to_ascii_lowercase();
        !TUNNEL_MARKERS.contains(&lower.as_str())
    });
    headers.push(("Via".to_owned(), VIA.to_owned()));
    headers.push((PEER_HEADER.to_owned(), peer.to_owned()));
    if let Some(device) = device {
        headers.push((DEVICE_HEADER.to_owned(), device.to_owned()));
    }
}

#[cfg(test)]
#[path = "headers_tests.rs"]
mod headers_tests;
