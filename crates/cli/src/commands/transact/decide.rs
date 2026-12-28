//! `hellas decide`: one decision request, expanded here into a prompt per
//! question and run as a Compute job.
use super::*;
use std::io::Read;

const MAX_REQUEST_BYTES: usize = 1 << 20;

#[derive(Debug, Args)]
pub struct DecideArgs {
    #[command(flatten)]
    placement: ModelArgs,
    /// Request JSON file; `-` reads standard input.
    #[arg(long, value_name = "FILE", default_value = "-")]
    request: PathBuf,
    #[arg(short = 'o', long, value_name = "DIR")]
    output: Option<PathBuf>,
    /// Standard input, once claimed for the request.
    #[arg(skip)]
    stdin: Option<std::io::Stdin>,
}

impl DecideArgs {
    /// Claims standard input when the request comes from it.
    pub fn claim_stdin(&mut self) -> std::io::Result<()> {
        if hellas_private::is_stdin(&self.request) && self.stdin.is_none() {
            self.stdin = Some(hellas_private::claim_stdin()?);
        }
        Ok(())
    }
}

pub async fn decide(mut args: DecideArgs, context: &Context) -> super::super::CliResult<()> {
    let body = if hellas_private::is_stdin(&args.request) {
        args.claim_stdin()?;
        let stdin = args.stdin.take().context("standard input is unavailable")?;
        args.placement
            .read_stdin(context, move || {
                let mut body = Vec::new();
                stdin
                    .take(MAX_REQUEST_BYTES as u64 + 1)
                    .read_to_end(&mut body)?;
                ensure!(
                    body.len() <= MAX_REQUEST_BYTES,
                    "request exceeds {MAX_REQUEST_BYTES} bytes"
                );
                Ok(body)
            })
            .await?
    } else {
        super::super::read_bounded_regular_file(&args.request, "request", MAX_REQUEST_BYTES)?
    };
    let body = serde_json::from_slice(&body).context("request is not JSON")?;
    let package = args.placement.open(context, None).await?;
    let preparing = package.clone();
    let request = tokio::task::spawn_blocking(move || preparing.decision_request(body)).await??;
    // The model's name is its file's, as on a gateway route.
    let name = package.gguf_name()?;
    ensure!(
        request.model().is_none_or(|model| model == name),
        "request names another model than {name}"
    );
    let rendered = package.render_job(&request.job()).await?;
    args.placement
        .run(
            context,
            &package,
            rendered,
            |_| args.output.clone(),
            |response| {
                let response = package.decision_response(name, &request, response)?;
                Ok(line(response.to_string()))
            },
        )
        .await
}
