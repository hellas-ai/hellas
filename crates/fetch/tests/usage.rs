use hellas_fetch::dialect::Dialect::*;
use hellas_fetch::usage::*;
use std::io::Write;

fn counts(input: u64, output: u64) -> StrictUsage {
    StrictUsage {
        input,
        cached: None,
        cache_write: None,
        output,
    }
}

fn zip(bytes: &[u8], enc: &str) -> Vec<u8> {
    match enc {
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

fn strict(
    d: hellas_fetch::dialect::Dialect,
    ct: Option<&str>,
    enc: Option<&str>,
    b: &[u8],
    n: usize,
) -> Result<StrictUsage, UsageFault> {
    let mut u = UsageDecoder::new(Mode::Strict(d), ct, enc);
    for c in b.chunks(n.max(1)) {
        u.push(c);
    }
    u.finish();
    u.strict_usage()
}

#[test]
fn compression_fragmentation_and_bounds() {
    let (json, ct_j, ct_s) = (
        br#"{"usage":{"prompt_tokens":7,"completion_tokens":3}}"#,
        "application/json",
        "text/event-stream",
    );
    let sse = b"id: 7\rretry: 1500\rdata: {\"usage\":null}\r\rdata: {\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}\r\n\r\ndata: [DONE]\r\n\r\n";
    for (raw, ct) in [(&json[..], ct_j), (&sse[..], ct_s)] {
        for enc in ["identity", "gzip", "deflate", "br", "zstd"] {
            let w = zip(raw, enc);
            for n in [1, 7, w.len()] {
                assert_eq!(
                    strict(OpenaiChat, Some(ct), Some(enc), &w, n),
                    Ok(counts(7, 3))
                );
            }
        }
    }
    let ml = b"data: {\"usage\":\r\ndata: {\"prompt_tokens\":7,\"completion_tokens\":3}}\r\n\r\ndata: [DONE]\r\n\r\n";
    assert_eq!(
        strict(OpenaiChat, Some(ct_s), None, ml, 3),
        Ok(counts(7, 3))
    );
    let pad = "x".repeat(64 * 1024);
    let long = format!(
        "data: {{\"p\":\"{pad}\",\"usage\":{{\"prompt_tokens\":7,\"completion_tokens\":3}}}}\r\n\r\ndata: [DONE]\r\n\r\n"
    );
    assert_eq!(
        strict(OpenaiChat, Some(ct_s), None, long.as_bytes(), 127),
        Ok(counts(7, 3))
    );

    let (gz, zs) = (zip(json, "gzip"), zip(json, "zstd"));
    for (b, e) in [
        (&gz[..gz.len() - 4], "gzip"),
        (&gz[..], "br"),
        (&zs[..zs.len() / 2], "zstd"),
    ] {
        assert_eq!(
            strict(OpenaiChat, None, Some(e), b, b.len()),
            Err(UsageFault::Compression)
        );
    }
    let bomb = zip(&b": ping\n\n".repeat(MAX_DECODED_BYTES / 8 + 1), "gzip");
    assert_eq!(
        strict(OpenaiChat, Some(ct_s), Some("gzip"), &bomb, bomb.len()),
        Err(UsageFault::Bounds)
    );
    let trail = br#"{"usage":{"prompt_tokens":1,"completion_tokens":1}} trailing"#;
    assert_eq!(
        strict(OpenaiChat, Some(ct_j), None, trail, 64),
        Err(UsageFault::Malformed)
    );
    for (ct, n) in [(ct_j, MAX_DECODED_BYTES + 1), (ct_s, 512 * 1024 + 1)] {
        assert_eq!(
            strict(OpenaiChat, Some(ct), Some("identity"), &vec![b' '; n], n),
            Err(UsageFault::Bounds)
        );
    }
}

#[test]
fn strict_dialects_cached_details_and_refusals() {
    let (ct_j, ct_s) = (Some("application/json"), Some("text/event-stream"));
    for bad in [
        &b"data: {\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":8}}\n\n"[..],
        b"data: [DONE]\n\n",
        b"data: {\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":8}}\n\ndata: {\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":7}}\n\ndata: [DONE]\n\n",
        br#"{"usage":{"prompt_tokens":1,"completion_tokens":8,"completion_tokens":1}}"#,
        br#"{"usage":{"prompt_tokens":1,"completion_tokens":-1}}"#,
        br#"{"usage":{"prompt_tokens":1,"completion_tokens":3.5}}"#,
        br#"{"usage":{"input_tokens":1,"output_tokens":3}}"#,
    ] {
        assert!(strict(OpenaiChat, None, None, bad, 3).is_err());
    }
    let mut tel = UsageDecoder::default();
    tel.push(b"data: {\"usage\":{\"input_tokens\":1,\"output_tokens\":8}}\n\ndata: {\"usage\":{\"output_tokens\":7}}\n\n");
    tel.finish();
    assert_eq!((tel.input, tel.output), (Some(1), Some(8)));

    for (d, b, cached) in [
        (
            OpenaiChat,
            r#"{"usage":{"prompt_tokens":12,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":8}}}"#,
            Some(8),
        ),
        (
            OpenaiResponses,
            r#"{"usage":{"input_tokens":12,"output_tokens":3,"input_tokens_details":{"cached_tokens":8}}}"#,
            Some(8),
        ),
        (
            OpenaiChat,
            r#"{"usage":{"prompt_tokens":12,"completion_tokens":3,"cache_read_input_tokens":8}}"#,
            None,
        ),
    ] {
        let want = StrictUsage {
            input: 12,
            cached,
            cache_write: None,
            output: 3,
        };
        assert_eq!(strict(d, ct_j, None, b.as_bytes(), b.len()), Ok(want));
    }

    let st = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5,\"cache_creation_input_tokens\":3,\"cache_read_input_tokens\":20,\"output_tokens\":1}}}\n\n";
    let dl = "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":9}}\n\n";
    let sp = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
    let want = StrictUsage {
        input: 25,
        cached: Some(20),
        cache_write: Some(3),
        output: 9,
    };
    let ok = format!("{st}{dl}{sp}");
    assert_eq!(
        strict(AnthropicMessages, ct_s, None, ok.as_bytes(), 7),
        Ok(want)
    );
    let j = br#"{"type":"message","usage":{"input_tokens":5,"cache_creation_input_tokens":3,"cache_read_input_tokens":20,"output_tokens":9}}"#;
    assert_eq!(strict(AnthropicMessages, ct_j, None, j, 7), Ok(want));
    for bad in [
        format!("{st}{dl}"),
        format!("{st}{sp}"),
        format!("{dl}{st}{sp}"),
        format!("{st}{st}{dl}{sp}"),
        format!(
            "{st}event: message_delta\ndata: {{\"type\":\"message_delta\",\"usage\":{{\"output_tokens\":0}}}}\n\n{sp}"
        ),
        format!("{st}{dl}data: [DONE]\n\n"),
    ] {
        assert!(strict(AnthropicMessages, ct_s, None, bad.as_bytes(), 7).is_err());
    }
}
