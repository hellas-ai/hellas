use anyhow::{Context, Result, bail, ensure};
use hellas_adaptors::ToolSpec;
use serde_json::{Value as JsonValue, json};
use std::collections::HashMap;

/// `tool` as the chat templates render it.
pub(super) fn template_tool(tool: &ToolSpec) -> JsonValue {
    json!({
        "type": "function",
        "function": {"name": tool.name, "description": tool.description, "parameters": tool.parameters}
    })
}

/// The argument schemas of the offered functions, by name.
pub struct ToolDirectory(HashMap<String, jsonschema::Validator>);

impl ToolDirectory {
    pub fn new<'a>(tools: impl IntoIterator<Item = &'a ToolSpec>) -> Result<Self> {
        let mut validators = HashMap::new();
        for tool in tools {
            ensure!(!tool.name.is_empty(), "tool name must not be empty");
            let validator = jsonschema::validator_for(&tool.parameters)
                .with_context(|| format!("invalid schema for tool {}", tool.name))?;
            ensure!(
                validators.insert(tool.name.clone(), validator).is_none(),
                "duplicate tool name: {}",
                tool.name
            );
        }
        Ok(Self(validators))
    }

    pub fn validator(&self, name: &str) -> Option<&jsonschema::Validator> {
        self.0.get(name)
    }

    /// Whether a call names an offered function and fits its schema.
    pub fn check(&self, name: &str, arguments: &JsonValue) -> Result<()> {
        let Some(validator) = self.validator(name) else {
            bail!("model called an unavailable tool: {name}");
        };
        let errors = validator
            .iter_errors(arguments)
            .map(|error| format!("{}: {error}", error.instance_path()))
            .collect::<Vec<_>>();
        ensure!(
            errors.is_empty(),
            "model produced invalid arguments for {name}: {}",
            errors.join("; ")
        );
        Ok(())
    }
}
