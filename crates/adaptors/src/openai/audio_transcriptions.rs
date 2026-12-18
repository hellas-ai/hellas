//! OpenAI `/v1/audio/transcriptions`: the multipart form fields a server
//! extracts, interpreted. Multipart framing, the audio payload limit and
//! the response bodies are the HTTP server's.

/// The longest non-file form field accepted, in bytes.
pub const MAX_FIELD_BYTES: usize = 256;

use super::RequestError;

fn bad(message: impl Into<String>) -> RequestError {
    RequestError::new(400, message)
}

/// The form fields of one transcription request, in arrival order.
#[derive(Debug, Default)]
pub struct TranscriptionForm {
    model: Option<String>,
    file: Option<Vec<u8>>,
    language: Option<String>,
    response_format: Option<String>,
    stream: Option<String>,
}

/// A complete transcription request.
#[derive(Debug, PartialEq, Eq)]
pub struct Transcription {
    pub file: Vec<u8>,
    pub language: Option<String>,
    /// Respond with `text` rather than `json`.
    pub text: bool,
    /// Respond with server-sent `transcript.text.delta` events and a final
    /// `transcript.text.done`, where the model streams its text.
    pub stream: bool,
}

impl TranscriptionForm {
    fn slot(&mut self, name: &str) -> Option<&mut Option<String>> {
        match name {
            "model" => Some(&mut self.model),
            "language" => Some(&mut self.language),
            "response_format" => Some(&mut self.response_format),
            "stream" => Some(&mut self.stream),
            _ => None,
        }
    }

    /// Admit a field by name, before its bytes are read.
    pub fn admit(&mut self, name: &str) -> Result<(), RequestError> {
        let seen = match name {
            "file" => self.file.is_some(),
            _ => self
                .slot(name)
                .ok_or_else(|| bad(format!("unsupported field {name}")))?
                .is_some(),
        };
        if seen {
            return Err(bad(format!("duplicate {name} field")));
        }
        Ok(())
    }

    /// Record the bytes of a field [`Self::admit`] accepted.
    pub fn insert(&mut self, name: &str, bytes: Vec<u8>) -> Result<(), RequestError> {
        if name == "file" {
            self.file = Some(bytes);
            return Ok(());
        }
        if bytes.len() > MAX_FIELD_BYTES {
            return Err(bad("form field too long"));
        }
        let value = String::from_utf8(bytes).map_err(|_| bad("invalid UTF-8 form field"))?;
        *self.slot(name).expect("an admitted field") = Some(value);
        Ok(())
    }

    /// The requested model name.
    pub fn model(&self) -> Result<&str, RequestError> {
        (self.model.as_deref())
            .filter(|model| !model.is_empty())
            .ok_or_else(|| bad("model field is required"))
    }

    /// The request, if the form names `served_model` and is complete.
    pub fn finish(self, served_model: &str) -> Result<Transcription, RequestError> {
        if self.model()? != served_model {
            return Err(RequestError::new(404, "unknown model"));
        }
        let text = match self.response_format.as_deref().unwrap_or("json") {
            "json" => false,
            "text" => true,
            _ => return Err(bad("response_format must be json or text")),
        };
        let stream = match self.stream.as_deref().unwrap_or("false") {
            "false" => false,
            "true" => true,
            _ => return Err(bad("stream must be true or false")),
        };
        let file = self.file.ok_or_else(|| bad("file field is required"))?;
        Ok(Transcription {
            file,
            language: self.language,
            text,
            stream,
        })
    }
}

#[cfg(test)]
mod tests;
