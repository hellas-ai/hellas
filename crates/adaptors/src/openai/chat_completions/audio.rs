use super::ParsedChatCompletionRequest;
use crate::{
    AdaptorError, AdaptorResult, AudioFormat, AudioOutput, ContentPart, InputItem, Message,
    json::{optional_array, present},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hellas_rpc::output::PCM16_24KHZ;
use serde::Deserialize;
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use std::io::Cursor;

pub(super) fn output(
    object: &JsonMap<String, JsonValue>,
    stream: bool,
) -> AdaptorResult<Option<AudioOutput>> {
    let modalities = optional_array(object, "modalities")?;
    let requested = match modalities.as_deref() {
        None => false,
        Some([text]) if text == "text" => false,
        Some([a, b]) if (a == "text" && b == "audio") || (a == "audio" && b == "text") => true,
        _ => {
            return Err(AdaptorError::invalid_request(
                "`modalities` must contain text and optionally audio",
            ));
        }
    };
    let audio = present(object, "audio");
    if requested != audio.is_some() {
        return Err(AdaptorError::invalid_request(
            "`audio` and the audio modality must be requested together",
        ));
    }
    let Some(audio) = audio else { return Ok(None) };
    let output = AudioOutput::deserialize(audio)?;
    if output.voice.trim().is_empty() {
        return Err(AdaptorError::invalid_request(
            "`audio.voice` must not be empty",
        ));
    }
    if stream && output.format != AudioFormat::Pcm16 {
        return Err(AdaptorError::unsupported(
            "streaming chat audio requires pcm16",
        ));
    }
    Ok(Some(output))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InputAudio<'a> {
    data: &'a str,
    format: &'a str,
}

fn input(value: &JsonValue) -> AdaptorResult<ContentPart> {
    let audio = InputAudio::deserialize(value)?;
    if audio.format != "wav" {
        return Err(AdaptorError::unsupported(
            "`input_audio.format` must be wav",
        ));
    }
    let bytes = STANDARD.decode(audio.data)?;
    let mut wav = hound::WavReader::new(bytes.as_slice())?;
    let spec = wav.spec();
    if spec.channels != 1
        || spec.bits_per_sample != 16
        || spec.sample_format != hound::SampleFormat::Int
        || !(8000..=48000).contains(&spec.sample_rate)
        || !(1..=30 * spec.sample_rate).contains(&wav.duration())
    {
        return Err(AdaptorError::invalid_request(
            "`input_audio` requires a mono PCM16 WAV at 8–48 kHz, up to 30 seconds",
        ));
    }
    Ok(ContentPart::Audio {
        sample_rate: spec.sample_rate,
        samples: wav.samples().collect::<Result<_, _>>()?,
    })
}

pub(super) fn message(value: JsonValue) -> AdaptorResult<InputItem> {
    let Some(parts) = value["content"].as_array() else {
        return Ok(InputItem::Raw(value));
    };
    if !parts.iter().any(|part| part["type"] == "input_audio") {
        return Ok(InputItem::Raw(value));
    }
    if value["role"] != "user" || !value["tool_calls"].is_null() {
        return Err(AdaptorError::invalid_request(
            "`input_audio` requires a user message",
        ));
    }
    let content = parts
        .iter()
        .map(|part| match part["type"].as_str() {
            Some("input_audio") => input(&part["input_audio"]),
            Some("text") => crate::openai::responses::project_content_part(part),
            _ => Err(AdaptorError::unsupported(
                "chat audio accepts text and input_audio parts",
            )),
        })
        .collect::<AdaptorResult<_>>()?;
    Ok(InputItem::Message(Message {
        role: "user".into(),
        name: value["name"].as_str().map(str::to_owned),
        content,
        tool_calls: Vec::new(),
    }))
}

pub(super) fn render(
    request: &ParsedChatCompletionRequest,
    id: &str,
    format: &str,
    data: &[u8],
    transcript: &str,
) -> AdaptorResult<JsonValue> {
    let output = request
        .audio
        .as_ref()
        .ok_or_else(|| AdaptorError::invalid_response("unexpected chat audio"))?;
    if format != PCM16_24KHZ || !data.len().is_multiple_of(2) {
        return Err(AdaptorError::invalid_response(
            "expected 24 kHz PCM16 audio",
        ));
    }
    let encoded = match output.format {
        AudioFormat::Pcm16 => STANDARD.encode(data),
        AudioFormat::Wav => STANDARD.encode(wav(data).map_err(AdaptorError::AudioOutput)?),
    };
    Ok(json!({"id": format!("audio_{id}"), "data": encoded, "transcript": transcript}))
}

fn wav(data: &[u8]) -> Result<Vec<u8>, hound::Error> {
    let mut buf = Cursor::new(Vec::with_capacity(44 + data.len()));
    let mut writer = hound::WavWriter::new(
        &mut buf,
        hound::WavSpec {
            channels: 1,
            sample_rate: 24000,
            bits_per_sample: 16,
            sample_format: hound::SampleFormat::Int,
        },
    )?;
    for sample in data.as_chunks::<2>().0 {
        writer.write_sample(i16::from_le_bytes(*sample))?;
    }
    writer.finalize()?;
    Ok(buf.into_inner())
}
