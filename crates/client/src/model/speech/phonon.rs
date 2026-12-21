//! The Phonon voice catalog a snapshot stages: every voice file it names.
use anyhow::{Result, ensure};
use std::collections::BTreeMap;

/// A voice name as a single file name: it names a package file and an asset.
pub fn validate_voice(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name != "."
            && name != ".."
            && !name.contains(['/', '\\'])
            && !name.chars().any(char::is_control),
        "invalid voice name {name:?}"
    );
    Ok(())
}

/// Resolve the complete published voice catalog before computing the model identity.
pub(in crate::model) fn catalog(text: &str) -> Result<BTreeMap<String, String>> {
    #[derive(serde::Deserialize)]
    struct Entry {
        name: String,
        filename: String,
    }
    let mut voices = BTreeMap::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let Entry { name, filename } = serde_json::from_str(line)?;
        validate_voice(&name)?;
        super::super::native::relative(&filename)?;
        ensure!(
            filename.ends_with(".safetensors"),
            "invalid voice filename {filename:?}"
        );
        ensure!(
            voices.insert(name.clone(), filename).is_none(),
            "ambiguous Phonon voice {name:?}"
        );
    }
    ensure!(!voices.is_empty(), "empty Phonon voice catalog");
    Ok(voices)
}

#[cfg(test)]
mod tests;
