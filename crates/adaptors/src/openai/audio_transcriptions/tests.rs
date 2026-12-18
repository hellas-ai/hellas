use super::*;

fn form(fields: &[(&str, &[u8])]) -> Result<Transcription, RequestError> {
    let mut form = TranscriptionForm::default();
    for (name, bytes) in fields {
        form.admit(name)?;
        form.insert(name, bytes.to_vec())?;
    }
    form.finish("tiny")
}

#[test]
fn transcription_forms_parse_or_reject_with_their_status() {
    let (tiny, file) = (("model", &b"tiny"[..]), ("file", &b""[..]));
    let text = ("response_format", &b"text"[..]);
    let parsed = form(&[("file", b"w"), ("language", b"en"), tiny, text]);
    let expected = Transcription {
        file: b"w".to_vec(),
        language: Some("en".into()),
        text: true,
        stream: false,
    };
    assert_eq!(parsed, Ok(expected));
    let long = [b'a'; MAX_FIELD_BYTES + 1];
    let srt = ("response_format", &b"srt"[..]);
    let plain = form(&[tiny, file]).unwrap();
    assert!(!plain.text && !plain.stream);
    let streamed = form(&[tiny, file, ("stream", b"true")]).unwrap();
    assert!(streamed.stream && !streamed.text);
    assert!(!form(&[tiny, file, ("stream", b"false")]).unwrap().stream);
    for (fields, status, message) in [
        (&[tiny, tiny][..], 400, "duplicate model field"),
        (&[("prompt", b"")], 400, "unsupported field prompt"),
        (&[("language", &long[..])], 400, "form field too long"),
        (&[("model", b"\xff")], 400, "invalid UTF-8 form field"),
        (&[("model", b"no"), srt], 404, "unknown model"),
        (&[tiny, srt], 400, "response_format must be json or text"),
        (
            &[tiny, ("stream", b"1")],
            400,
            "stream must be true or false",
        ),
        (
            &[tiny, ("stream", b""), ("stream", b"")],
            400,
            "duplicate stream field",
        ),
        (&[tiny], 400, "file field is required"),
        (&[("model", b""), file], 400, "model field is required"),
    ] {
        let message = message.into();
        assert_eq!(form(fields), Err(RequestError { status, message }));
    }
}
