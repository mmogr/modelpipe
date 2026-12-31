//! Tests for [`super`] — head parsing and body framing.
//!
//! Split out via `#[path]` so `http_head.rs` stays inside the file-size
//! budget.
//!
//! The framing tests are the security-relevant ones. Request smuggling is
//! not a parser bug; it is two correct parsers disagreeing about where a
//! body ends, so what is asserted here is that this edge refuses to be one
//! of the two rather than that it resolves the ambiguity some particular
//! way.

use super::*;
use crate::framing::{Framing, framing};

/// A forward that changes nothing about who the request is from or what it
/// presents — the shape every version before `backend_auth` produced.
fn passthrough() -> Forward {
    Forward {
        device: None,
        upstream: None,
    }
}

fn fields(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

const POST: &[u8] =
    b"POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc";

// ── Parsing ──────────────────────────────────────────────────────────────

#[test]
fn a_request_head_parses_into_its_parts() {
    let (head, consumed) = parse_request(POST).expect("valid").expect("complete");
    assert_eq!(head.method, "POST");
    assert_eq!(head.target, "/v1/chat/completions");
    assert_eq!(
        head.headers,
        fields(&[("Host", "x"), ("Content-Length", "3")])
    );
    assert_eq!(&POST[consumed..], b"abc", "the body starts where it says");
}

#[test]
fn a_response_head_parses_into_its_parts() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: hi\n\n";
    let (head, consumed) = parse_response(raw).expect("valid").expect("complete");
    assert_eq!(head.status, 200);
    assert_eq!(head.reason, "OK");
    assert_eq!(
        head.headers,
        fields(&[("Content-Type", "text/event-stream")])
    );
    assert_eq!(&raw[consumed..], b"data: hi\n\n");
}

/// A head arriving in pieces is the normal case on a stream, and must not
/// be mistaken for a malformed one.
#[test]
fn an_incomplete_head_asks_for_more_rather_than_failing() {
    for cut in 1..POST.len() - 3 {
        assert_eq!(
            parse_request(&POST[..cut]),
            Ok(None),
            "a {cut}-byte prefix is incomplete, not malformed"
        );
    }
}

#[test]
fn a_head_that_is_not_http_is_malformed() {
    for raw in [
        &b"not http at all\r\n\r\n"[..],
        &b"GET\r\n\r\n"[..],
        &b"\0\0\0\0"[..],
    ] {
        assert_eq!(parse_request(raw), Err(HeadError::Malformed), "{raw:?}");
    }
}

#[test]
fn an_over_long_head_is_refused_rather_than_buffered() {
    let mut raw = b"GET / HTTP/1.1\r\n".to_vec();
    raw.resize(MAX_HEAD_BYTES + 1, b'x');
    assert_eq!(parse_request(&raw), Err(HeadError::TooLarge));
}

#[test]
fn too_many_header_fields_is_refused() {
    let mut raw = b"GET / HTTP/1.1\r\n".to_vec();
    for i in 0..MAX_HEADER_FIELDS + 10 {
        raw.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
    assert_eq!(parse_request(&raw), Err(HeadError::TooLarge));
}

/// Forwarding bytes the edge itself could not read is how a header means
/// one thing here and another downstream.
#[test]
fn a_header_value_that_is_not_utf8_is_malformed() {
    let raw = b"GET / HTTP/1.1\r\nX-Bad: \xff\xfe\r\n\r\n";
    assert_eq!(parse_request(raw), Err(HeadError::Malformed));
}

/// A folded line — RFC 9112 §5.2's obsolete line folding — carries a field
/// value on to a line that starts with a space or a tab. Accepted, the line
/// break can travel on inside the value; skipped, the rest of the value is
/// dropped. Both heads refuse it, whether the fold follows a value or comes
/// straight after the colon, two shapes httparse reads down separate paths.
#[test]
fn an_obsolete_folded_header_is_refused_rather_than_unfolded() {
    for value in [" hello", ""] {
        for fold in ["\r\n there", "\r\n\tthere", "\r\n \r\n there"] {
            let field = format!("X-Folded:{value}{fold}");
            let request = format!("GET / HTTP/1.1\r\nHost: x\r\n{field}\r\n\r\n");
            assert_eq!(
                parse_request(request.as_bytes()),
                Err(HeadError::Malformed),
                "a request carrying {field:?}"
            );
            let response = format!("HTTP/1.1 200 OK\r\n{field}\r\n\r\n");
            assert_eq!(
                parse_response(response.as_bytes()),
                Err(HeadError::Malformed),
                "a response carrying {field:?}"
            );
        }
    }
}

// ── Framing that is accepted ─────────────────────────────────────────────

#[test]
fn a_content_length_frames_a_body_of_that_size() {
    assert_eq!(
        framing(&fields(&[("Content-Length", "42")]), false),
        Ok(Framing::Length(42))
    );
    assert_eq!(
        framing(&fields(&[("content-length", " 42 ")]), false),
        Ok(Framing::Length(42)),
        "the name is case-insensitive and the value is trimmed"
    );
}

#[test]
fn chunked_frames_a_body_ending_at_its_terminal_chunk() {
    assert_eq!(
        framing(&fields(&[("Transfer-Encoding", "chunked")]), false),
        Ok(Framing::Chunked)
    );
    assert_eq!(
        framing(&fields(&[("transfer-encoding", "CHUNKED")]), false),
        Ok(Framing::Chunked)
    );
}

/// Repeated `Content-Length` is legal when the values agree. Only a
/// disagreement is ambiguous.
#[test]
fn repeated_agreeing_content_lengths_are_accepted() {
    assert_eq!(
        framing(
            &fields(&[("Content-Length", "7"), ("Content-Length", "7")]),
            false
        ),
        Ok(Framing::Length(7))
    );
}

/// A request with no framing headers has no body; a response with none is
/// framed by the connection closing. The asymmetry is real: a server cannot
/// tell "I have finished asking" from "I have gone away".
#[test]
fn an_unframed_request_is_empty_and_an_unframed_response_runs_to_close() {
    assert_eq!(
        framing(&fields(&[("Host", "x")]), false),
        Ok(Framing::Empty)
    );
    assert_eq!(
        framing(&fields(&[("Content-Type", "text/plain")]), true),
        Ok(Framing::UntilClose)
    );
}

// ── Framing that is refused ──────────────────────────────────────────────

/// The classic smuggling shape. RFC 9112 says Transfer-Encoding wins, and a
/// proxy that follows that rule is correct *and* still exploitable — the
/// attack works because the next hop resolves the same ambiguity the other
/// way. An edge that refuses cannot disagree with anybody.
#[test]
fn content_length_and_transfer_encoding_together_are_refused() {
    for pairs in [
        &[("Content-Length", "6"), ("Transfer-Encoding", "chunked")][..],
        &[("Transfer-Encoding", "chunked"), ("Content-Length", "6")][..],
        &[("content-length", "0"), ("TRANSFER-ENCODING", "chunked")][..],
    ] {
        assert_eq!(
            framing(&fields(pairs), false),
            Err(HeadError::ConflictingFraming),
            "{pairs:?}"
        );
    }
}

/// The same ambiguity by another route.
#[test]
fn two_content_lengths_that_disagree_are_refused() {
    assert_eq!(
        framing(
            &fields(&[("Content-Length", "6"), ("Content-Length", "7")]),
            false
        ),
        Err(HeadError::ConflictingFraming)
    );
}

#[test]
fn a_content_length_that_is_not_a_number_is_refused() {
    for value in [
        "", "abc", "-1", "6, 7", "0x10", "6 7", "１２",
        // `u64::from_str` accepts a leading `+`, and RFC 9112 §6.2 does
        // not: a length is `1*DIGIT`. `+5` framed a five-byte body here
        // and went to the backend verbatim, for its parser to disagree
        // about — the exact ambiguity this module refuses rather than
        // resolves.
        "+5", "+0", "5_0", " +5",
    ] {
        assert_eq!(
            framing(&fields(&[("Content-Length", value)]), false),
            Err(HeadError::ConflictingFraming),
            "{value:?} is not a length"
        );
    }
}

/// A coding the edge cannot apply is not something to pass through blind:
/// forwarding a body it did not decode, under framing it did not
/// understand, is exactly the disagreement being avoided.
#[test]
fn a_transfer_coding_this_edge_cannot_apply_is_refused() {
    for value in [
        "gzip",
        "gzip, chunked",
        "chunked, gzip",
        "chunked, chunked",
        "",
    ] {
        assert_eq!(
            framing(&fields(&[("Transfer-Encoding", value)]), false),
            Err(HeadError::UnsupportedTransferCoding),
            "{value:?}"
        );
    }
}

// ── Serialization ────────────────────────────────────────────────────────

/// `Transfer-Encoding` is hop-by-hop and stripped on the way through, so a
/// chunked body would otherwise reach the backend with nothing left to say
/// how it is framed. Each hop declares its own.
#[test]
fn a_chunked_body_is_re_declared_on_the_outbound_head() {
    let head = RequestHead {
        method: "POST".to_owned(),
        target: "/v1/chat/completions".to_owned(),
        headers: fields(&[("Host", "127.0.0.1:11434")]),
    };
    let out = serialize_request(&head, Framing::Chunked);
    let text = String::from_utf8(out).expect("ascii");

    assert!(text.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"));
    assert!(
        text.contains("Transfer-Encoding: chunked\r\n"),
        "the framing must survive the hop: {text}"
    );
    assert!(text.ends_with("\r\n\r\n"));
}

#[test]
fn a_length_framed_body_gains_no_transfer_encoding() {
    let head = RequestHead {
        method: "POST".to_owned(),
        target: "/".to_owned(),
        headers: fields(&[("Content-Length", "3")]),
    };
    let text = String::from_utf8(serialize_request(&head, Framing::Length(3))).unwrap();
    assert!(!text.to_ascii_lowercase().contains("transfer-encoding"));
}

/// A serialized head must parse back to what it came from, or the edge and
/// the backend are reading different messages.
#[test]
fn a_serialized_head_round_trips() {
    let head = RequestHead {
        method: "POST".to_owned(),
        target: "/v1/models".to_owned(),
        headers: fields(&[("Host", "b"), ("Accept", "*/*")]),
    };
    let bytes = serialize_request(&head, Framing::Empty);
    let (parsed, consumed) = parse_request(&bytes).unwrap().unwrap();
    assert_eq!(parsed, head);
    assert_eq!(consumed, bytes.len(), "nothing left over");
}

// ── Helpers ──────────────────────────────────────────────────────────────

#[test]
fn the_authorization_header_is_found_whatever_its_case() {
    assert_eq!(
        authorization(&fields(&[("AUTHORIZATION", "Bearer x")])),
        Some(&b"Bearer x"[..])
    );
    assert_eq!(authorization(&fields(&[("Accept", "*/*")])), None);
}

/// A credential is one value. A head repeating it is refused whatever the
/// copies say and whatever their case, so the edge never checks one while
/// the backend reads another; one beside a `Proxy-Authorization` is still
/// one.
#[test]
fn two_authorization_headers_are_refused_rather_than_resolved() {
    for pair in [
        "Authorization: Bearer a\r\nAuthorization: Bearer b",
        "Authorization: Bearer a\r\nAuthorization: Bearer a",
        "authorization: Bearer a\r\nAccept: */*\r\nAUTHORIZATION: Bearer b",
        "Authorization: Bearer a\r\nAuthorization: ",
    ] {
        let raw = format!("GET / HTTP/1.1\r\nHost: x\r\n{pair}\r\n\r\n");
        assert_eq!(
            parse_request(raw.as_bytes()),
            Err(HeadError::DuplicateAuthorization),
            "{pair:?}"
        );
    }
    let one = b"GET / HTTP/1.1\r\nProxy-Authorization: Basic p\r\nAuthorization: Bearer a\r\n\r\n";
    let (head, _) = parse_request(one).expect("valid").expect("complete");
    assert_eq!(authorization(&head.headers), Some(&b"Bearer a"[..]));
}

/// The three header rules applied in the order the edge applies them,
/// pinned once as a combination.
#[test]
fn rewriting_for_the_backend_replaces_the_connection_and_keeps_the_message() {
    let mut head = RequestHead {
        method: "POST".to_owned(),
        target: "/".to_owned(),
        headers: fields(&[
            ("Host", "127.0.0.1:8080"),
            ("Connection", "keep-alive"),
            ("X-Forwarded-For", "203.0.113.1"),
            ("Transfer-Encoding", "chunked"),
            ("Authorization", "Bearer secret"),
            ("Content-Type", "application/json"),
        ]),
    };
    rewrite_for_backend(&mut head, "127.0.0.1:11434", "3ca82708b995", &passthrough());

    let names: Vec<String> = head
        .headers
        .iter()
        .map(|(n, _)| n.to_ascii_lowercase())
        .collect();
    // `Connection: close` is the edge's own, not the client's `keep-alive`
    // surviving: one bi-stream carries one exchange and the backend socket
    // is dropped after it, so the edge says so rather than letting HTTP/1.1
    // default keep-alive apply to a connection it is about to close.
    assert_eq!(
        names,
        [
            "host",
            "authorization",
            "content-type",
            "via",
            "x-modelpipe-peer",
            "connection"
        ]
    );
    assert_eq!(head.headers[0].1, "127.0.0.1:11434");
    assert_eq!(head.headers[3].1, "1.1 modelpipe", "the edge names itself");
    assert_eq!(head.headers[4].1, "3ca82708b995", "and the peer");
    assert_eq!(
        head.headers.last().expect("connection"),
        &("Connection".to_owned(), "close".to_owned())
    );
}

/// The redaction primitive, tested where it lives rather than only through
/// the exchange that calls it.
///
/// `path_only` is the sole point at which a request target is narrowed
/// before it reaches a log field, so what it does and does not remove is
/// worth pinning here — the end-to-end assertion in `exchange_tests`
/// proves the Azure `?api-key=` case and nothing about the edges.
#[test]
fn a_target_loses_its_query_string_and_its_fragment() {
    assert_eq!(path_only("/v1/models?api-key=secret"), "/v1/models");
    assert_eq!(path_only("/v1/models#frag"), "/v1/models");
    // The *first* delimiter wins, so a second one inside the discarded
    // part cannot smuggle anything back.
    assert_eq!(path_only("/v1/x?a=1?b=2#c"), "/v1/x");
    assert_eq!(path_only("/v1/x#a?b=2"), "/v1/x");
}

/// The negative control: a target with nothing to remove comes back whole.
///
/// Without this, a `path_only` that returned `""` — or the first path
/// segment, or any other truncation — would satisfy every assertion above
/// while making the diagnostics useless.
#[test]
fn a_target_with_no_query_is_returned_unchanged() {
    for target in ["/v1/models", "/", "", "*", "/v1/chat/completions"] {
        assert_eq!(path_only(target), target, "{target:?} lost something");
    }
}

/// A percent-encoded `?` is a path byte, not a delimiter.
///
/// The function splits on bytes and does no decoding, which is the
/// intended behaviour: decoding here would mean this edge and the backend
/// could disagree about where the path ends, which is the class of
/// disagreement `framing` exists to refuse.
#[test]
fn an_encoded_delimiter_is_not_a_delimiter() {
    assert_eq!(path_only("/v1/a%3Fb"), "/v1/a%3Fb");
    assert_eq!(path_only("/v1/a%23b?q=1"), "/v1/a%23b");
}

/// What an absolute-form target keeps, stated as a test rather than left
/// to be discovered.
///
/// RFC 9112 §3.2.2 requires a proxy to accept this form, and the query is
/// still removed from it. The authority is not: it is text the client put
/// in its request line, and this edge never reads it — the backend comes
/// from what `serve` was started with. Pinned so that a later change which
/// starts *routing* on it has to come past this test.
#[test]
fn an_absolute_form_target_loses_its_query_and_keeps_its_authority() {
    assert_eq!(
        path_only("http://example.test/v1/models?api-key=secret"),
        "http://example.test/v1/models"
    );
    assert_eq!(
        path_only("http://who:what@example.test/v1"),
        "http://who:what@example.test/v1"
    );
}

/// The negative control for the refusals above: an ordinary length, and a
/// length with the surrounding whitespace HTTP allows, are still accepted.
///
/// Without this the digits-only check could be satisfied by refusing every
/// `Content-Length` there is, which would frame every request as empty.
#[test]
fn an_ordinary_content_length_is_still_a_length() {
    for (value, expected) in [("0", 0u64), ("5", 5), (" 42 ", 42), ("00042", 42)] {
        assert_eq!(
            framing(&fields(&[("Content-Length", value)]), false),
            Ok(Framing::Length(expected)),
            "{value:?} is a length"
        );
    }
}

/// Field values are trimmed of OWS, which RFC 9110 §5.6.3 defines as SP and
/// HTAB — not of Unicode whitespace, which `str::trim` also removes.
///
/// The header goes to the backend verbatim, so a value this edge trims more
/// aggressively than the next hop is a value the two read differently: a
/// no-break space before the digits was trimmed away here, framed a body,
/// and travelled on with the space still in it.
#[test]
fn a_content_length_is_trimmed_of_http_whitespace_and_no_more() {
    // SP and HTAB are OWS and are trimmed.
    for value in [" 42", "42 ", "\t42\t", "  42  "] {
        assert_eq!(
            framing(&fields(&[("Content-Length", value)]), false),
            Ok(Framing::Length(42)),
            "{value:?} is 42 surrounded by OWS"
        );
    }
    // Everything else is part of the value, and the value must be digits.
    for value in ["\u{a0}42", "42\u{a0}", "\u{2007}42", "\n42", "\r42"] {
        assert_eq!(
            framing(&fields(&[("Content-Length", value)]), false),
            Err(HeadError::ConflictingFraming),
            "{value:?} is not a length this edge and the next hop agree on"
        );
    }
}

#[test]
fn a_transfer_coding_is_trimmed_of_http_whitespace_and_no_more() {
    for value in [" chunked", "chunked\t", " \tchunked \t"] {
        assert_eq!(
            framing(&fields(&[("Transfer-Encoding", value)]), false),
            Ok(Framing::Chunked),
            "{value:?} is chunked surrounded by OWS"
        );
    }
    for value in ["\u{a0}chunked", "chunked\u{a0}", "\u{2007}chunked"] {
        assert_eq!(
            framing(&fields(&[("Transfer-Encoding", value)]), false),
            Err(HeadError::UnsupportedTransferCoding),
            "{value:?} is not a coding this edge and the next hop agree on"
        );
    }
}

#[test]
fn an_expectation_is_trimmed_of_http_whitespace_and_no_more() {
    for value in [" 100-continue", "100-continue\t", "foo, 100-continue "] {
        assert!(
            expects_continue(&fields(&[("Expect", value)])),
            "{value:?} asks for a continue"
        );
    }
    for value in ["\u{a0}100-continue", "100-continue\u{a0}"] {
        assert!(
            !expects_continue(&fields(&[("Expect", value)])),
            "{value:?} is not an expectation this edge answers for the backend"
        );
    }
}

/// With an upstream bearer, the client's `Authorization` — every copy of
/// it, whatever its case — is gone and the edge's is in its place, and the
/// device marker rides alongside. Built by hand, because [`parse_request`]
/// refuses the second copy; the rewrite does not lean on that.
#[test]
fn rewrite_presents_the_upstream_bearer_and_drops_the_clients() {
    let mut head = RequestHead {
        method: "GET".to_owned(),
        target: "/v1/models".to_owned(),
        headers: fields(&[
            ("Host", "x"),
            ("Authorization", "Bearer device-key"),
            ("authorization", "Bearer twice"),
        ]),
    };
    let forward = Forward {
        device: Some("laptop".into()),
        upstream: Some("backend-key".into()),
    };
    rewrite_for_backend(&mut head, "127.0.0.1:11434", "3ca82708b995", &forward);
    let auth: Vec<&str> = head
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(auth, ["Bearer backend-key"], "{:?}", head.headers);
    assert!(
        head.headers
            .iter()
            .any(|(n, v)| n == "X-Modelpipe-Device" && v == "laptop"),
        "{:?}",
        head.headers
    );
    assert!(
        !head.headers.iter().any(|(_, v)| v.contains("device-key")),
        "the device's own key must not reach the backend: {:?}",
        head.headers
    );
}

/// A head at the field limit that carries none of the fields the rewrite
/// writes gains one of each, and [`MAX_ADDED_FIELDS`] is that count. The
/// `exchange` fuzz target sizes its oracle from the two constants, so a
/// field added to the rewrite and not to the constant fails here.
#[test]
fn a_head_at_the_field_limit_gains_exactly_the_fields_the_rewrite_writes() {
    let mut head = RequestHead {
        method: "GET".to_owned(),
        target: "/v1/models".to_owned(),
        headers: (0..MAX_HEADER_FIELDS)
            .map(|i| (format!("X-H{i}"), "v".to_owned()))
            .collect(),
    };
    let forward = Forward {
        device: Some("laptop".into()),
        upstream: Some("backend-key".into()),
    };
    rewrite_for_backend(&mut head, "127.0.0.1:11434", "3ca82708b995", &forward);
    assert_eq!(head.headers.len(), MAX_HEADER_FIELDS + MAX_ADDED_FIELDS);
}
