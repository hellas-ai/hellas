use hellas_authority::model::http_usage::*;
use std::io::Write;
fn counts(input: u64, output: u64) -> StrictUsage {
    StrictUsage {
        input,
        cached: None,
        output,
    }
}
fn compressed(bytes: &[u8], encoding: &str) -> Vec<u8> {
    match encoding {
        "identity" => bytes.to_vec(),
        "gzip" => {
            let mut w = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
            w.write_all(bytes).unwrap();
            w.finish().unwrap()
        }
        "deflate" => {
            let mut w = flate2::write::ZlibEncoder::new(vec![], flate2::Compression::fast());
            w.write_all(bytes).unwrap();
            w.finish().unwrap()
        }
        "br" => {
            let mut w = brotli::CompressorWriter::new(vec![], 4096, 3, 22);
            w.write_all(bytes).unwrap();
            w.into_inner()
        }
        "zstd" => zstd::stream::encode_all(bytes, 0).unwrap(),
        _ => unreachable!(),
    }
}
#[test]
fn strict_json_and_sse_verify_every_compression_and_fragment_boundary() {
    let json = br#"{"usage":{"prompt_tokens":7,"completion_tokens":3}}"#;
    let sse = [
        &b"data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}],\"usage\":null}\r\n\r\ndata: {\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}\n\ndata: [DONE]\n\n"[..],
        // `id`/`retry` metadata (including a non-numeric retry, which is
        // ignored) and every accepted line ending, fragmented at every byte.
        b"id: 7\rretry: 1500\rdata: {\"choices\":[{\"delta\":{\"content\":\"a\"}}],\"usage\":null}\r\rdata: {\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}\r\n\r\nid: 8\nretry: ignored\ndata: [DONE]\r\n\r\n",
    ];
    for (wire, content) in [
        (&json[..], "application/json"),
        (sse[0], "text/event-stream"),
        (sse[1], "text/event-stream"),
    ] {
        for encoding in ["identity", "gzip", "deflate", "br"] {
            let wire = compressed(wire, encoding);
            for size in 1..=wire.len() {
                let mut usage = UsageDecoder::new(
                    Mode::Strict(AccountingProfile::OpenaiChat),
                    Some(content),
                    Some(encoding),
                );
                for chunk in wire.chunks(size) {
                    usage.push(chunk);
                }
                usage.finish();
                assert_eq!(
                    usage.strict_usage(),
                    Ok(counts(7, 3)),
                    "encoding {encoding}, fragment {size}"
                );
            }
        }
    }
}
#[test]
fn multiline_sse_events_wait_for_the_complete_frame_at_every_fragment() {
    let lf = b"data: {\"usage\":\ndata: {\"prompt_tokens\":7,\"completion_tokens\":3}}\n\ndata: [DONE]\n\n";
    let cr = b"data: {\"usage\":\rdata: {\"prompt_tokens\":7,\"completion_tokens\":3}}\r\rdata: [DONE]\r\r";
    let crlf = b"data: {\"usage\":\r\ndata: {\"prompt_tokens\":7,\"completion_tokens\":3}}\r\n\r\ndata: [DONE]\r\n\r\n";
    for wire in [&lf[..], &cr[..], &crlf[..]] {
        for size in 1..=wire.len() {
            let mut usage = UsageDecoder::new(
                Mode::Strict(AccountingProfile::OpenaiChat),
                Some("text/event-stream"),
                None,
            );
            for chunk in wire.chunks(size) {
                usage.push(chunk);
            }
            usage.finish();
            assert_eq!(
                usage.strict_usage(),
                Ok(counts(7, 3)),
                "fragment {size} of {wire:?}"
            );
        }
    }
}

#[test]
fn strict_refuses_missing_duplicate_regressing_and_ambiguous_usage() {
    for body in [
        &b"data: {\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":8}}\n\n"[..],
        b"data: [DONE]\n\n",
        b"data: {\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":8}}\n\ndata: {\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":7}}\n\ndata: [DONE]\n\n",
        b"data: {\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":8}}\n\ndata: [DONE]\n\ndata: {\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":8}}\n\n",
        br#"{"usage":{"prompt_tokens":1,"completion_tokens":8,"completion_tokens":1}}"#,
        br#"{"usage":{"prompt_tokens":1,"completion_tokens":-1}}"#,
        br#"{"usage":{"prompt_tokens":1,"completion_tokens":3.5}}"#,
        br#"{"usage":{"input_tokens":1,"output_tokens":3}}"#,
        br#"{"error":"no usage"}"#,
    ] {
        let mut usage=UsageDecoder::new(Mode::Strict(AccountingProfile::OpenaiChat),None,None);
        for chunk in body.chunks(3){usage.push(chunk);}
        usage.finish();assert!(usage.strict_usage().is_err(),"body {body:?}");
    }
    let mut telemetry = UsageDecoder::default();
    telemetry.push(b"data: {\"usage\":{\"input_tokens\":1,\"output_tokens\":8}}\n\ndata: {\"usage\":{\"output_tokens\":7}}\n\n");
    telemetry.finish();
    assert_eq!((telemetry.input, telemetry.output), (Some(1), Some(8)));
}
#[test]
fn responses_meters_only_its_terminal_event() {
    let terminal = |ending: &str| {
        format!(
            "event: {ending}\ndata: {{\"type\":\"{ending}\",\"response\":{{\"usage\":{{\"input_tokens\":2,\"output_tokens\":4}}}}}}\n\n"
        )
    };
    // Unknown events, SSE fields and usage outside the terminal, and frames
    // after it, cannot change what is metered.
    let other = "event: response.in_progress\nid: 1\nfuture: x\ndata: {\"type\":\"response.in_progress\",\"response\":{\"usage\":{\"input_tokens\":0,\"output_tokens\":0}}}\n\ndata: {\"type\":\"response.metadata\"}\n\n";
    for body in [
        terminal("response.completed"),
        terminal("response.incomplete"),
        format!(
            "{other}{}{other}data: [DONE]\n\n",
            terminal("response.completed")
        ),
    ] {
        let mut u = UsageDecoder::new(
            Mode::Strict(AccountingProfile::OpenaiResponses),
            Some("text/event-stream"),
            None,
        );
        u.push(body.as_bytes());
        u.finish();
        assert_eq!(u.strict_usage(), Ok(counts(2, 4)), "{body}");
    }
    for body in [
        "data: {\"response\":{\"usage\":{\"input_tokens\":2,\"output_tokens\":4}}}\n\ndata: [DONE]\n\n".to_string(),
        terminal("response.completed").repeat(2),
    ] {
        let mut u = UsageDecoder::new(
            Mode::Strict(AccountingProfile::OpenaiResponses),
            Some("text/event-stream"),
            None,
        );
        u.push(body.as_bytes());
        u.finish();
        assert!(u.strict_usage().is_err(), "{body}");
    }
}
#[test]
fn decompression_errors_and_bombs_never_leave_chargeable_partial_usage() {
    let good = compressed(
        br#"{"usage":{"prompt_tokens":1,"completion_tokens":1}}"#,
        "gzip",
    );
    for (bytes, encoding) in [
        (&good[..good.len() - 4], "gzip"),
        (good.as_slice(), "br"),
        (good.as_slice(), "zstd"),
    ] {
        let mut u = UsageDecoder::new(
            Mode::Strict(AccountingProfile::OpenaiChat),
            None,
            Some(encoding),
        );
        u.push(bytes);
        u.finish();
        assert!(u.strict_usage().is_err());
    }
    let bomb = compressed(&b": ping\n\n".repeat(MAX_DECODED_BYTES / 8 + 1), "gzip");
    let mut u = UsageDecoder::new(
        Mode::Strict(AccountingProfile::OpenaiChat),
        Some("text/event-stream"),
        Some("gzip"),
    );
    u.push(&bomb);
    u.finish();
    assert_eq!(u.strict_usage(), Err(UsageFault::Bounds));
}

#[test]
fn zstd_usage_matches_identity_and_truncated_frames_are_faulted() {
    let json = br#"{"usage":{"prompt_tokens":7,"completion_tokens":3}}"#;
    let mut identity = UsageDecoder::new(
        Mode::Strict(AccountingProfile::OpenaiChat),
        Some("application/json"),
        Some("identity"),
    );
    identity.push(json);
    identity.finish();
    let expected = identity.strict_usage();
    assert_eq!(expected, Ok(counts(7, 3)));
    let wire = compressed(json, "zstd");
    for size in 1..=wire.len() {
        let mut usage = UsageDecoder::new(
            Mode::Strict(AccountingProfile::OpenaiChat),
            Some("application/json"),
            Some("zstd"),
        );
        for chunk in wire.chunks(size) {
            usage.push(chunk);
        }
        usage.finish();
        assert_eq!(usage.strict_usage(), expected, "fragment {size}");
    }
    let mut truncated = UsageDecoder::new(
        Mode::Strict(AccountingProfile::OpenaiChat),
        Some("application/json"),
        Some("zstd"),
    );
    truncated.push(&wire[..wire.len() / 2]);
    truncated.finish();
    assert_eq!(truncated.strict_usage(), Err(UsageFault::Compression));
}

#[test]
fn strict_identity_decode_and_sse_pending_limits_cannot_be_bypassed() {
    let mut trailing = UsageDecoder::new(
        Mode::Strict(AccountingProfile::OpenaiChat),
        Some("application/json"),
        None,
    );
    trailing.push(br#"{"usage":{"prompt_tokens":1,"completion_tokens":1}} trailing"#);
    trailing.finish();
    assert_eq!(trailing.strict_usage(), Err(UsageFault::Malformed));
    for (mime, size) in [
        ("application/json", MAX_DECODED_BYTES + 1),
        ("text/event-stream", 512 * 1024 + 1),
    ] {
        let mut usage = UsageDecoder::new(
            Mode::Strict(AccountingProfile::OpenaiChat),
            Some(mime),
            Some("identity"),
        );
        usage.push(&vec![b' '; size]);
        usage.finish();
        assert_eq!(usage.strict_usage(), Err(UsageFault::Bounds));
    }
}

#[test]
fn long_fragmented_sse_line_keeps_usage_and_split_crlf_semantics() {
    let body = serde_json::json!({
        "padding": "x".repeat(64 * 1024),
        "usage": {"prompt_tokens": 7, "completion_tokens": 3}
    });
    let wire = format!("data: {body}\r\n\r\ndata: [DONE]\r\n\r\n");
    for size in [1, 2, 3, 127, 16 * 1024, wire.len()] {
        let mut usage = UsageDecoder::new(
            Mode::Strict(AccountingProfile::OpenaiChat),
            Some("text/event-stream"),
            None,
        );
        for chunk in wire.as_bytes().chunks(size) {
            usage.push(chunk);
        }
        usage.finish();
        assert_eq!(usage.strict_usage(), Ok(counts(7, 3)), "chunk size {size}");
    }
}
/// A strict profile reads its own cached-input detail and no other vendor's.
#[test]
fn strict_profiles_read_their_own_cached_input_detail() {
    for (profile, body, cached) in [
        (
            AccountingProfile::OpenaiChat,
            r#"{"usage":{"prompt_tokens":12,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":8}}}"#,
            Some(8),
        ),
        (
            AccountingProfile::OpenaiResponses,
            r#"{"usage":{"input_tokens":12,"output_tokens":3,"input_tokens_details":{"cached_tokens":8}}}"#,
            Some(8),
        ),
        (
            AccountingProfile::OpenaiChat,
            r#"{"usage":{"prompt_tokens":12,"completion_tokens":3,"cache_read_input_tokens":8}}"#,
            None,
        ),
    ] {
        let mut usage = UsageDecoder::new(Mode::Strict(profile), Some("application/json"), None);
        usage.push(body.as_bytes());
        usage.finish();
        assert_eq!(
            usage.strict_usage(),
            Ok(StrictUsage {
                input: 12,
                cached,
                output: 3
            }),
            "{body}"
        );
    }
}
