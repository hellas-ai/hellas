//! Fetching content from HuggingFace's Xet CAS.
//!
//! Three requests, in order:
//!
//! 1. `GET huggingface.co/api/{type}s/{repo}/xet-read-token/{rev}` for a
//!    short-lived CAS token and the CAS URL. The node's HF credential is
//!    used only for HF HTTPS origins; anonymous public reads also work.
//! 2. `GET {cas}/v2/reconstructions/{file_id}` for the file's terms.
//! 3. `GET` each signed CDN URL for the xorb bytes those terms name.
//!
//! # Two conventions that differ inside one JSON object
//!
//! A term's `range` is over **chunk indices, half-open** `[start, end)`.
//! A fetch entry's `bytes` is a **byte range, inclusive** `[start, end]`.
//! Getting these the same way round produces off-by-one downloads that
//! decode as truncated xorbs rather than as anything obviously wrong.
//!
//! # The URL is signed, so ask for exactly what you were offered
//!
//! Use the advertised byte ranges with their signed URLs; changing offsets
//! can invalidate authorization.
//!
//! # Verification
//!
//! Whole-file: the reassembled bytes are re-chunked and their file hash
//! compared with the id that was asked for, so a wrong or tampered
//! response cannot be written into the store under a name it does not
//! own.

use std::io::Read as _;

use hellas_xet::XetHash;
mod file;
mod proof;
pub use file::{ModelReference, PinnedFile, PinnedRepo, Revisions, is_bare_repo};
const HUB: &str = "https://huggingface.co";

/// Which kind of repository a model lives in. The API path pluralises
/// it, which is why this is not just a string.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepoKind {
    Model,
    Dataset,
}

impl RepoKind {
    const fn path_segment(self) -> &'static str {
        match self {
            Self::Model => "models",
            Self::Dataset => "datasets",
        }
    }
}

/// The repository a token is minted for.
///
/// HuggingFace's CAS is content-addressed for *reads* but not for
/// *authorisation*: a token is scoped to one repository and one
/// revision, so fetching by content id alone is not possible against
/// this source. A peer source would not need this.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repo {
    pub kind: RepoKind,
    /// `org/name`.
    pub id: String,
    /// Branch, tag or commit SHA.
    pub revision: String,
    /// Resolve the repository's default branch when no ref was supplied.
    pub default_branch: bool,
}

/// The most a token response may be.
///
/// It is a small JSON object with a token and a URL in it. Everything
/// here is read into memory before anything about it is checked, so
/// every body needs a number — a response is a stranger's choice of
/// length until it has been read.
const TOKEN_BODY_LIMIT: u64 = 64 * 1024;

/// The most a reconstruction response may be.
///
/// It lists every term and signed URL for one file: a 14 GB model runs
/// to a few hundred terms of a few hundred bytes each. Two orders of
/// magnitude of headroom, and still a bound.
const RECONSTRUCTION_BODY_LIMIT: u64 = 8 * 1024 * 1024;

/// Why a fetch failed.
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("source scratch reservation exhausted")]
    Capacity,
    #[error("{context}: {source}")]
    Http {
        context: String,
        #[source]
        source: Box<ureq::Error>,
    },
    #[error("invalid HF data: {0}")]
    Malformed(String),
    #[error("invalid HF locator: {0}; expected hf://ORG/REPO[@ref][/path]")]
    Locator(&'static str),
    #[error("HF repository or revision not found: {0}")]
    NotFound(String),
    #[error(
        "HF authorization failed for {0}; pass --hf-token-file naming a token with repository access"
    )]
    Unauthorized(String),
    #[error("Hub file I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("decoding a xorb: {0}")]
    Xorb(#[from] crate::xorb::XorbError),
    #[error("{context}: response is longer than the {limit} bytes allowed")]
    TooLarge { context: String, limit: u64 },
}

pub(crate) const LEGACY_CHUNKING: &str =
    "HF file uses legacy (pre-2026) Xet chunking; not supported";

type Result<T> = std::result::Result<T, FetchError>;

/// A CAS read token and where to spend it.
#[derive(Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XetToken {
    pub access_token: String,
    /// Where the CAS lives. Dynamic — do not hardcode it.
    pub cas_url: String,
}

/// One contiguous run of chunks inside one xorb.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
pub struct Term {
    #[serde(rename = "hash", deserialize_with = "hub_hash")]
    pub xorb: XetHash,
    /// Chunk indices, half-open.
    #[serde(rename = "range")]
    pub chunks: core::ops::Range<u64>,
    pub unpacked_length: u64,
}

fn hub_hash<'de, D: serde::Deserializer<'de>>(input: D) -> std::result::Result<XetHash, D::Error> {
    let text = <String as serde::Deserialize>::deserialize(input)?;
    text.parse().map_err(serde::de::Error::custom)
}

/// Where to get some of a xorb's bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FetchRange {
    pub url: String,
    /// Chunk indices, half-open.
    pub chunks: core::ops::Range<u64>,
    /// Byte range, INCLUSIVE — unlike `chunks`.
    pub bytes: core::ops::RangeInclusive<u64>,
}

/// A file's layout across xorbs.
#[derive(Clone, Debug)]
pub struct Reconstruction {
    /// Bytes to drop from the front of the first term's output.
    pub offset_into_first_range: u64,
    pub terms: Vec<Term>,
    /// Fetch entries per xorb hash.
    pub fetches: Vec<(XetHash, Vec<FetchRange>)>,
}

impl Reconstruction {
    /// Parses a `/v2/reconstructions` response.
    pub fn parse(json: &str) -> Result<Self> {
        #[derive(serde::Deserialize)]
        struct Plan {
            #[serde(default)]
            offset_into_first_range: serde_json::Value,
            terms: Vec<Term>,
            xorbs: std::collections::BTreeMap<String, Vec<Fetch>>,
        }
        #[derive(serde::Deserialize)]
        struct Fetch {
            url: String,
            ranges: Vec<Ranges>,
        }
        #[derive(serde::Deserialize)]
        struct Ranges {
            chunks: std::ops::Range<u64>,
            bytes: std::ops::RangeInclusive<u64>,
        }
        let plan: Plan =
            serde_json::from_str(json).map_err(|err| FetchError::Malformed(err.to_string()))?;
        let terms = plan.terms;
        let mut fetches = Vec::with_capacity(plan.xorbs.len());
        for (hash, entries) in plan.xorbs {
            let hash = hash
                .parse()
                .map_err(|_| FetchError::Malformed("invalid xorb hash".into()))?;
            let mut ranges = Vec::new();
            for fetch in entries {
                for range in fetch.ranges {
                    if range.chunks.end < range.chunks.start || range.bytes.is_empty() {
                        return Err(FetchError::Malformed("backwards Hub fetch range".into()));
                    }
                    ranges.push(FetchRange {
                        url: fetch.url.clone(),
                        chunks: range.chunks,
                        bytes: range.bytes,
                    });
                }
            }
            fetches.push((hash, ranges));
        }
        let mut allowed: std::collections::BTreeMap<XetHash, Vec<std::ops::Range<u64>>> =
            std::collections::BTreeMap::new();
        for term in &terms {
            if term.chunks.end < term.chunks.start {
                return Err(FetchError::Malformed("backwards Hub term range".into()));
            }
            allowed
                .entry(term.xorb)
                .or_default()
                .push(term.chunks.clone());
        }
        for ranges in allowed.values_mut() {
            ranges.sort_by_key(|range| range.start);
            ranges.dedup_by(|range, previous| {
                if range.start <= previous.end {
                    previous.end = previous.end.max(range.end);
                    true
                } else {
                    false
                }
            });
        }
        for (xorb, ranges) in &fetches {
            for range in ranges {
                let covered = allowed.get(xorb).is_some_and(|allowed| {
                    let index = allowed.partition_point(|term| term.start <= range.chunks.start);
                    index != 0 && allowed[index - 1].end >= range.chunks.end
                });
                if !covered {
                    return Err(FetchError::Malformed(
                        "fetch chunk range exceeds requested term union".into(),
                    ));
                }
            }
        }
        Ok(Self {
            offset_into_first_range: plan.offset_into_first_range.as_u64().unwrap_or(0),
            terms,
            fetches,
        })
    }

    /// Fetch entries covering `term`, in chunk order.
    #[must_use]
    pub fn ranges_for(&self, term: &Term) -> Vec<&FetchRange> {
        let mut ranges: Vec<&FetchRange> = self
            .fetches
            .iter()
            .filter(|(hash, _)| *hash == term.xorb)
            .flat_map(|(_, entries)| entries)
            .filter(|range| {
                range.chunks.start < term.chunks.end && term.chunks.start < range.chunks.end
            })
            .collect();
        ranges.sort_by_key(|range| range.chunks.start);
        ranges
    }
}

/// A HuggingFace-backed source for one repository.
#[derive(Clone, Debug)]
pub struct HfCas {
    repo: Repo,
    /// Hub base, overridable for testing against another endpoint.
    hub: String,
}

impl HfCas {
    /// A source reading `repo` from huggingface.co.
    #[must_use]
    pub fn new(repo: Repo) -> Self {
        Self {
            repo,
            hub: HUB.into(),
        }
    }

    /// Points this source at another hub.
    ///
    /// The field was always here and its comment always said "overridable
    /// for testing"; without a way to set it, that was an aspiration.
    /// Every bound in this module is about what a *response* may do, and
    /// a response is the one thing production cannot be asked for on
    /// demand.
    #[must_use]
    pub fn with_hub(mut self, hub: impl Into<String>) -> Self {
        self.hub = hub.into();
        self
    }

    /// Obtains a CAS read token.
    ///
    /// Uses the node user's HF credential only for authenticated HF origins.
    pub fn token(&self) -> Result<XetToken> {
        self.repo.validate()?;
        let url = self.hub_url(true, &["xet-read-token", &self.repo.revision])?;
        let body =
            get(url.as_str(), None, None, TOKEN_BODY_LIMIT).map_err(|e| self.repo_error(e))?;
        serde_json::from_slice(&body)
            .map_err(|err| FetchError::Malformed(format!("token response: {err}")))
    }

    /// Reads the layout across xorbs of the file, or of the file bytes in `range`.
    pub fn reconstruction(
        &self,
        token: &XetToken,
        id: XetHash,
        range: Option<&std::ops::Range<u64>>,
    ) -> Result<Reconstruction> {
        let url = format!("{}/v2/reconstructions/{id}", token.cas_url);
        let range = range.map(|range| ("Range", range));
        let body = get(
            &url,
            Some(&token.access_token),
            range,
            RECONSTRUCTION_BODY_LIMIT,
        )?;
        let json = String::from_utf8(body)
            .map_err(|_| FetchError::Malformed("reconstruction is not UTF-8".to_string()))?;
        Reconstruction::parse(&json)
    }
}

fn get(
    url: &str,
    bearer: Option<&str>,
    range: Option<(&str, &std::ops::Range<u64>)>,
    limit: u64,
) -> Result<Vec<u8>> {
    let mut request = authenticated_get(url, bearer);
    if let Some((header, range)) = range {
        request = request.header(header, format!("bytes={}-{}", range.start, range.end - 1));
    }
    let mut response = request.call().map_err(|source| FetchError::Http {
        context: format!("GET {url}"),
        source: Box::new(source),
    })?;
    read_body(response.body_mut(), url, limit)
}

/// ureq probes the byte after the bound and rejects overlong bodies, including streamed responses.
fn read_body(body: &mut ureq::Body, url: &str, limit: u64) -> Result<Vec<u8>> {
    body.with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|source| match source {
            ureq::Error::BodyExceedsLimit(_) => FetchError::TooLarge {
                context: url.to_owned(),
                limit,
            },
            source => FetchError::Http {
                context: url.to_owned(),
                source: Box::new(source),
            },
        })
}

impl std::fmt::Debug for XetToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("XetToken").finish_non_exhaustive()
    }
}
fn hf_origin(value: &str) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.host_str().is_some_and(|host| {
            host == "huggingface.co"
                || host.ends_with(".huggingface.co")
                || host == "hf.co"
                || host.ends_with(".hf.co")
        })
}
/// The Hugging Face token the operator named with `--hf-token-file`, sent
/// only to HF origins. Without one, Hub requests are anonymous: no
/// environment variable or other tool's token file is read.
pub enum Token {
    /// Read once, from standard input or a passed descriptor.
    Value(hellas_private::Zeroizing<String>),
    /// A key file, re-read when it is replaced.
    File(hellas_private::KeyFile),
}
static TOKEN: std::sync::OnceLock<Token> = std::sync::OnceLock::new();

/// Sets the process's HF token, once, at startup.
pub fn set_token(token: Token) -> std::result::Result<(), Token> {
    TOKEN.set(token)
}
fn configured_token() -> Option<hellas_private::Zeroizing<String>> {
    match TOKEN.get()? {
        Token::Value(token) => Some(token.clone()),
        Token::File(file) => file
            .read()
            .inspect_err(|error| {
                tracing::warn!(%error, "HF token file unreadable; the Hub request is anonymous");
            })
            .ok(),
    }
}
fn hf_home(env: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<std::path::PathBuf> {
    let path = |key| {
        env(key)
            .filter(|value| !value.is_empty())
            .map(std::path::PathBuf::from)
    };
    path("HF_HOME")
        .or_else(|| path("XDG_CACHE_HOME").map(|path| path.join("huggingface")))
        .or_else(|| path("HOME").map(|path| path.join(".cache/huggingface")))
}

/// The standard Hub snapshot path for a repository and exact revision, without network access.
pub fn cached_snapshot(repo: &str, revision: &str) -> Option<std::path::PathBuf> {
    if !valid_hub_repo(repo) || !immutable_sha(revision) {
        return None;
    }
    let hub = std::env::var_os("HF_HUB_CACHE")
        .filter(|path| !path.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| hf_home(|key| std::env::var_os(key)).map(|home| home.join("hub")))?;
    Some(
        hub.join(format!("models--{}", repo.replace('/', "--")))
            .join("snapshots")
            .join(revision),
    )
}
/// How long a Hub or content download waits without progress. Only
/// connecting, the wait for response headers and each body read are bounded:
/// a download that keeps making progress has no total deadline, however
/// large it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Patience {
    connect: std::time::Duration,
    idle: std::time::Duration,
}
const PATIENCE: Patience = Patience {
    connect: std::time::Duration::from_secs(10),
    idle: std::time::Duration::from_secs(30),
};
impl Patience {
    fn apply(
        self,
        config: ureq::config::ConfigBuilder<ureq::typestate::AgentScope>,
    ) -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
        config
            .timeout_connect(Some(self.connect))
            .timeout_recv_response(Some(self.idle))
            .timeout_per_read(Some(self.idle))
    }
}

pub(crate) fn http() -> &'static ureq::Agent {
    static HTTP: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    HTTP.get_or_init(|| {
        PATIENCE
            .apply(ureq::Agent::config_builder())
            .https_only(!cfg!(test))
            .build()
            .into()
    })
}
fn authenticated_get(
    url: &str,
    bearer: Option<&str>,
) -> ureq::RequestBuilder<ureq::typestate::WithoutBody> {
    #[cfg(feature = "test-support")]
    if url::Url::parse(url)
        .is_ok_and(|url| url.scheme() == "http" && url.host_str() == Some("127.0.0.1"))
    {
        let loopback: ureq::Agent = PATIENCE
            .apply(ureq::Agent::config_builder())
            .max_redirects(0)
            .build()
            .into();
        return loopback.get(url);
    }
    let request = http().get(url);
    if hf_origin(url)
        && let Some(token) = bearer
            .map(|bearer| hellas_private::Zeroizing::new(bearer.to_owned()))
            .or_else(configured_token)
    {
        let header = hellas_private::Zeroizing::new(format!("Bearer {}", token.as_str()));
        return request.header("Authorization", header.as_str());
    }
    request
}

#[derive(Clone, Debug, serde::Deserialize)]
pub(crate) struct RepoFile {
    pub path: String,
    pub size: u64,
    #[serde(rename = "xetHash", default)]
    pub xet_hash: Option<String>,
    #[serde(default)]
    pub lfs: Option<serde_json::Value>,
}
impl RepoFile {
    pub(crate) fn advertised(&self) -> Result<Option<hellas_rpc::ContentRef>> {
        self.xet_hash
            .as_deref()
            .map(|hash| {
                let id = hash.parse().map_err(|_| {
                    FetchError::Malformed(format!(
                        "invalid published Xet identity for {}",
                        self.path
                    ))
                })?;
                Ok(hellas_rpc::ContentRef::new(id, self.size))
            })
            .transpose()
    }

    pub(crate) fn lfs_sha256(&self) -> Result<Option<[u8; 32]>> {
        self.lfs
            .as_ref()
            .map(|lfs| {
                lfs["oid"]
                    .as_str()
                    .and_then(|oid| hellas_auth::hex::parse(oid).ok())
                    .ok_or_else(|| FetchError::Malformed("Hub LFS SHA-256".into()))
            })
            .transpose()
    }

    /// Hash the complete Git/LFS object while copying it to the buyer's selected storage.
    /// Small render metadata and fallback weight files share this exact-length check.
    fn download(
        &self,
        cas: &HfCas,
        out: &mut impl std::io::Write,
    ) -> Result<hellas_rpc::ContentRef> {
        let indexed = crate::index_stream(
            &mut cas.small_file(&self.path)?,
            self.size,
            self.lfs_sha256()?,
            |chunk| out.write_all(chunk),
        )?
        .ok_or_else(|| {
            FetchError::Malformed(format!(
                "incorrect file length or SHA-256 for {}",
                self.path
            ))
        })?;
        let object = indexed.object();
        if self.advertised()?.is_some_and(|id| id != object) {
            return Err(FetchError::Malformed(format!(
                "incorrect file digest for {}",
                self.path
            )));
        }
        Ok(object)
    }
}
impl std::str::FromStr for Repo {
    type Err = FetchError;

    fn from_str(value: &str) -> Result<Self> {
        let reference = ModelReference::parse(value)?;
        if reference.selector.is_some() {
            return Err(FetchError::Locator(
                "expected a repository without a file path",
            ));
        }
        Ok(reference.repo)
    }
}

/// `ORG/REPO`, or `ORG/REPO@REF` when a ref was named.
impl std::fmt::Display for Repo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.default_branch {
            write!(f, "{}", self.id)
        } else {
            write!(f, "{}@{}", self.id, self.revision)
        }
    }
}

impl Repo {
    pub fn uri(&self) -> String {
        if self.default_branch {
            return format!("hf://{}", self.id);
        }
        let revision = percent_encoding::utf8_percent_encode(
            &self.revision,
            percent_encoding::NON_ALPHANUMERIC,
        );
        format!("hf://{}@{revision}", self.id)
    }

    fn new(id: &str, revision: Option<&str>) -> Result<Self> {
        // A slash in a branch or tag can be escaped when the URI also names a file.
        let default_branch = revision.is_none();
        let mut revision = percent_encoding::percent_decode_str(revision.unwrap_or("main"))
            .decode_utf8()
            .map_err(|_| FetchError::Locator("invalid UTF-8 in revision"))?
            .into_owned();
        if immutable_sha(&revision) {
            revision.make_ascii_lowercase();
        }
        let repo = Self {
            kind: RepoKind::Model,
            id: id.into(),
            revision,
            default_branch,
        };
        repo.validate()?;
        Ok(repo)
    }
    pub(crate) fn validate(&self) -> Result<()> {
        if !valid_hub_repo(&self.id)
            || self.revision.is_empty()
            || self.revision.chars().any(char::is_control)
            || self.revision.contains(['@', '?', '#', '\\'])
        {
            return Err(FetchError::Locator("invalid repository or revision"));
        }
        Ok(())
    }
}

/// The first `rel=next` target among a response's `Link` fields (RFC 8288).
/// A field that cannot be parsed is an error, because reading it as "no next
/// page" would pass off a partial listing as the whole.
fn next_link(headers: &ureq::http::HeaderMap) -> Result<Option<String>> {
    let mut next = None;
    for header in headers.get_all("link") {
        let found = header
            .to_str()
            .ok()
            .and_then(parse_links)
            .ok_or_else(|| FetchError::Malformed("Link header".into()))?;
        next = next.or(found);
    }
    Ok(next)
}

fn is_http_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn is_reg_rel_type(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
}

fn is_ext_rel_type(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once(':') else {
        return false;
    };
    let mut sb = scheme.bytes();
    if !sb.next().is_some_and(|b| b.is_ascii_alphabetic())
        || !sb.all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        return false;
    }
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if bytes
                .get(i + 1..i + 3)
                .is_none_or(|h| !h.iter().all(u8::is_ascii_hexdigit))
            {
                return false;
            }
            i += 3;
            continue;
        }
        if !bytes[i].is_ascii_alphanumeric() && !b"-._~:/?#[]@!$&'()*+,;=".contains(&bytes[i]) {
            return false;
        }
        i += 1;
    }
    let (before_frag, frag) = rest.split_once('#').map_or((rest, ""), |(a, b)| (a, b));
    let (hier, query) = before_frag
        .split_once('?')
        .map_or((before_frag, ""), |(a, b)| (a, b));
    if frag.contains(['#', '[', ']']) || query.contains(['[', ']']) {
        return false;
    }
    let non_host = match hier.strip_prefix("//") {
        Some(after) => {
            let (auth, path) = after.split_once('/').map_or((after, ""), |(a, p)| (a, p));
            if let Some((user, host_port)) = auth.split_once('@')
                && (user.contains(['[', ']']) || host_port.contains('@'))
            {
                return false;
            }
            path
        }
        None => hier,
    };
    !non_host.contains(['[', ']']) && url::Url::parse(value).is_ok()
}

fn is_valid_quoted_relation_list(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with(' ')
        && !value.ends_with(' ')
        && value
            .split(' ')
            .filter(|part| !part.is_empty())
            .all(|rel| is_reg_rel_type(rel) || is_ext_rel_type(rel))
}

/// Parse one `Link` field value; `None` means it is malformed, and
/// `Some(None)` that no unanchored link in it has the `next` relation.
fn parse_links(field: &str) -> Option<Option<String>> {
    const SPACE: [char; 2] = [' ', '\t'];
    let mut next = None;
    let mut rest = field;
    loop {
        rest = rest.trim_start_matches([' ', '\t', ',']);
        if rest.is_empty() {
            return Some(next);
        }
        let (target, mut params) = rest.strip_prefix('<')?.split_once('>')?;
        // RFC 8288 §3.3 (first `rel` wins) & §3.2 (ignore anchored links).
        let mut relation: Option<Option<(String, bool)>> = None;
        let mut anchored = false;
        loop {
            params = params.trim_start_matches(SPACE);
            if params.is_empty() || params.starts_with(',') {
                break;
            }
            params = params.strip_prefix(';')?.trim_start_matches(SPACE);
            if params.is_empty() || params.starts_with(',') {
                break;
            }
            let end = params
                .find([' ', '\t', '=', ';', ',', '"', '<', '>'])
                .unwrap_or(params.len());
            let name;
            (name, params) = params.split_at(end);
            params = params.trim_start_matches(SPACE);
            if name.is_empty() {
                if params.starts_with(';') {
                    continue;
                }
                return None;
            }
            if !is_http_token(name) {
                return None;
            }
            let value = if let Some(after) = params.strip_prefix('=') {
                let after = after.trim_start_matches(SPACE);
                if let Some(quoted) = after.strip_prefix('"') {
                    let mut val = String::new();
                    let mut chars = quoted.chars();
                    loop {
                        match chars.next()? {
                            '"' => break,
                            '\\' => val.push(chars.next()?),
                            c => val.push(c),
                        }
                    }
                    params = chars.as_str();
                    Some((val, true))
                } else {
                    let end = after
                        .find([' ', '\t', ';', ',', '"', '<', '>'])
                        .unwrap_or(after.len());
                    if end == 0 {
                        return None;
                    }
                    params = &after[end..];
                    Some((after[..end].to_owned(), false))
                }
            } else {
                None
            };
            if name.eq_ignore_ascii_case("rel") {
                relation.get_or_insert(value);
            } else if name.eq_ignore_ascii_case("anchor") {
                anchored = true;
            }
        }
        let (rel, quoted) = relation??;
        let valid = if quoted {
            is_valid_quoted_relation_list(&rel)
        } else {
            is_reg_rel_type(&rel)
        };
        if !valid {
            return None;
        }
        if !anchored && next.is_none() && rel.split(' ').any(|r| r.eq_ignore_ascii_case("next")) {
            next = Some(target.to_owned());
        }
        rest = params;
    }
}

impl HfCas {
    fn repo_error(&self, error: FetchError) -> FetchError {
        match error {
            FetchError::Http { source, .. } if matches!(*source, ureq::Error::StatusCode(404)) => {
                FetchError::NotFound(self.repo.to_string())
            }
            FetchError::Http { source, .. }
                if matches!(*source, ureq::Error::StatusCode(401 | 403)) =>
            {
                FetchError::Unauthorized(self.repo.to_string())
            }
            error => error,
        }
    }

    fn hub_url(&self, api: bool, tail: &[&str]) -> Result<url::Url> {
        let mut url =
            url::Url::parse(&self.hub).map_err(|_| FetchError::Malformed("Hub origin".into()))?;
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| FetchError::Malformed("Hub origin".into()))?;
            segments.pop_if_empty();
            if api {
                segments.push("api").push(self.repo.kind.path_segment());
            } else if self.repo.kind == RepoKind::Dataset {
                segments.push("datasets");
            }
            segments
                .extend(self.repo.id.split('/'))
                .extend(tail.iter().copied());
        }
        Ok(url)
    }
    pub(crate) fn resolve_revision(
        &self,
        default_branch: bool,
        pool: &crate::content::Reservations,
    ) -> Result<String> {
        self.repo.validate()?;
        let _metadata = pool
            .reserve(RECONSTRUCTION_BODY_LIMIT)
            .map_err(|_| FetchError::Capacity)?;
        let url = if default_branch {
            self.hub_url(true, &[])?
        } else {
            self.hub_url(true, &["revision", &self.repo.revision])?
        };
        let value: serde_json::Value = serde_json::from_slice(
            &get(url.as_str(), None, None, RECONSTRUCTION_BODY_LIMIT)
                .map_err(|error| self.repo_error(error))?,
        )
        .map_err(|_| FetchError::Malformed("repository revision response".into()))?;
        value
            .get("sha")
            .and_then(serde_json::Value::as_str)
            .filter(|sha| immutable_sha(sha))
            .map(str::to_ascii_lowercase)
            .ok_or_else(|| FetchError::Malformed("repository has no immutable SHA".into()))
    }
    pub(crate) fn files(
        &self,
        pool: &crate::content::Reservations,
    ) -> Result<(
        Vec<RepoFile>,
        Vec<std::sync::Arc<crate::content::reservation::Reservation>>,
    )> {
        self.files_with(pool, |url| authenticated_get(url, None))
    }

    fn files_with(
        &self,
        pool: &crate::content::Reservations,
        get: impl Fn(&str) -> ureq::RequestBuilder<ureq::typestate::WithoutBody>,
    ) -> Result<(
        Vec<RepoFile>,
        Vec<std::sync::Arc<crate::content::reservation::Reservation>>,
    )> {
        self.repo.validate()?;
        let mut initial = self.hub_url(true, &["tree", &self.repo.revision])?;
        initial.set_query(Some("recursive=true"));
        let mut url = initial.to_string();
        let mut seen = std::collections::BTreeSet::new();
        let mut files = Vec::new();
        let mut charges = Vec::new();
        loop {
            if !seen.insert(url.clone()) {
                return Err(FetchError::Malformed("cyclic Hub pagination".into()));
            }
            let charge = pool
                .reserve(RECONSTRUCTION_BODY_LIMIT)
                .map_err(|_| FetchError::Capacity)?;
            let mut response = get(&url).call().map_err(|source| {
                self.repo_error(FetchError::Http {
                    context: format!("GET {url}"),
                    source: Box::new(source),
                })
            })?;
            let effective = {
                use ureq::ResponseExt as _;
                url::Url::parse(&response.get_uri().to_string())
                    .map_err(|_| FetchError::Malformed("Hub response URL".into()))?
            };
            if effective.as_str() != url && !seen.insert(effective.to_string()) {
                return Err(FetchError::Malformed("cyclic Hub pagination".into()));
            }
            let next = next_link(response.headers())?;
            let body = read_body(response.body_mut(), &url, RECONSTRUCTION_BODY_LIMIT).map_err(
                |error| match error {
                    FetchError::TooLarge { .. } => FetchError::Capacity,
                    other => other,
                },
            )?;
            let values: Vec<serde_json::Value> = serde_json::from_slice(&body)
                .map_err(|_| FetchError::Malformed("Hub listing encoding".into()))?;
            for value in values.into_iter().filter(|value| {
                value.get("type").and_then(serde_json::Value::as_str) == Some("file")
            }) {
                let file: RepoFile = serde_json::from_value(value)
                    .map_err(|_| FetchError::Malformed("Hub file metadata".into()))?;
                crate::content::tree::validate_path(&file.path, true)
                    .map_err(|_| FetchError::Malformed("Hub file path".into()))?;
                files.push(file);
            }
            charges.push(charge);
            match next {
                Some(next) => {
                    let origin = url::Url::parse(&self.hub)
                        .map_err(|_| FetchError::Malformed("Hub URL".into()))?;
                    let next = effective
                        .join(&next)
                        .map_err(|_| FetchError::Malformed("Hub next URL".into()))?;
                    if next.origin() != origin.origin() {
                        return Err(FetchError::Malformed("cross-origin Hub pagination".into()));
                    }
                    url = next.into();
                }
                None => return Ok((files, charges)),
            }
        }
    }
    fn file_url(&self, path: &str) -> Result<url::Url> {
        let mut url = self.hub_url(false, &["resolve", &self.repo.revision])?;
        url.path_segments_mut()
            .map_err(|_| FetchError::Malformed("Hub path".into()))?
            .extend(path.split('/'));
        Ok(url)
    }

    pub(crate) fn small_file(&self, path: &str) -> Result<impl std::io::Read + use<>> {
        let url = self.file_url(path)?;
        let url = url.as_str();
        let response = authenticated_get(url, None).call().map_err(|source| {
            self.repo_error(FetchError::Http {
                context: "Hub file request failed".into(),
                source: Box::new(source),
            })
        })?;
        if response.status() != 200 {
            return Err(FetchError::Malformed("Hub file status".into()));
        }
        Ok(response.into_body().into_reader())
    }
    pub(crate) fn write_xet(
        &self,
        id: XetHash,
        len: u64,
        writer: &mut impl std::io::Write,
        pool: &crate::content::Reservations,
    ) -> Result<()> {
        let _metadata = pool
            .reserve(TOKEN_BODY_LIMIT + RECONSTRUCTION_BODY_LIMIT)
            .map_err(|_| FetchError::Capacity)?;
        let token = self.token()?;
        let plan = self.reconstruction(&token, id, None)?;
        self.write_plan(&plan, len, writer, pool)
    }

    /// Writes the `len` bytes `plan` reconstructs, decoded from its fetched xorb frames.
    fn write_plan(
        &self,
        plan: &Reconstruction,
        len: u64,
        writer: &mut impl std::io::Write,
        pool: &crate::content::Reservations,
    ) -> Result<()> {
        let declared = plan
            .terms
            .iter()
            .try_fold(0u64, |sum, term| sum.checked_add(term.unpacked_length))
            .ok_or_else(|| FetchError::Malformed("reconstruction length overflow".into()))?;
        if declared.checked_sub(plan.offset_into_first_range) != Some(len) {
            return Err(FetchError::Malformed(
                "reconstruction length contract".into(),
            ));
        }
        let mut skip = plan.offset_into_first_range;
        let mut written = 0u64;
        for term in &plan.terms {
            if term.chunks.end - term.chunks.start
                > term.unpacked_length / hellas_xet::MIN_CHUNK_SIZE as u64 + 1
            {
                return Err(FetchError::Malformed("reconstruction chunk count".into()));
            }
            let mut next = term.chunks.start;
            let mut unpacked = 0u64;
            for range in plan.ranges_for(term) {
                let length = range
                    .bytes
                    .end()
                    .checked_sub(*range.bytes.start())
                    .and_then(|length| length.checked_add(1))
                    .ok_or_else(|| FetchError::Malformed("reconstruction byte range".into()))?;
                let count = range.chunks.end - range.chunks.start;
                if count > length / crate::xorb::HEADER as u64 {
                    return Err(FetchError::Malformed("reconstruction framing count".into()));
                }
                let mut response = http()
                    .get(&range.url)
                    .header(
                        "Range",
                        &format!("bytes={}-{}", range.bytes.start(), range.bytes.end()),
                    )
                    .call()
                    .map_err(|_| FetchError::Malformed("CAS range request failed".into()))?;
                if response.status() != 206 {
                    return Err(FetchError::Malformed("CAS range status".into()));
                }
                let mut reader = response
                    .body_mut()
                    .as_reader()
                    .take(length.saturating_add(1));
                let mut consumed = 0u64;
                for index in range.chunks.clone() {
                    let mut header = [0u8; crate::xorb::HEADER];
                    reader
                        .read_exact(&mut header)
                        .map_err(|_| FetchError::Malformed("truncated xorb header".into()))?;
                    let compressed =
                        u32::from_le_bytes([header[1], header[2], header[3], 0]) as usize;
                    consumed = consumed
                        .checked_add((header.len() + compressed) as u64)
                        .filter(|bytes| *bytes <= length)
                        .ok_or_else(|| FetchError::Malformed("xorb frame exceeds range".into()))?;
                    let _scratch = pool
                        .reserve(
                            (header.len()
                                + compressed
                                + 2 * (hellas_xet::MAX_CHUNK_SIZE + 1)
                                + if header[4] == 0 {
                                    0
                                } else {
                                    crate::xorb::LZ4_SCRATCH_BYTES
                                }) as u64,
                        )
                        .map_err(|_| FetchError::Capacity)?;
                    let mut frame = Vec::with_capacity(header.len() + compressed);
                    frame.extend_from_slice(&header);
                    frame.resize(header.len() + compressed, 0);
                    reader
                        .read_exact(&mut frame[header.len()..])
                        .map_err(|_| FetchError::Malformed("truncated xorb payload".into()))?;
                    let in_term = term.chunks.contains(&index);
                    let decoded = crate::xorb::decode_chunk(&frame)?;
                    if !in_term {
                        continue;
                    }
                    if index != next {
                        return Err(FetchError::Malformed(
                            "overlapping or missing reconstruction chunks".into(),
                        ));
                    }
                    next += 1;
                    unpacked = unpacked
                        .checked_add(decoded.data.len() as u64)
                        .ok_or_else(|| FetchError::Malformed("term length overflow".into()))?;
                    let trim = skip.min(decoded.data.len() as u64) as usize;
                    skip -= trim as u64;
                    let bytes = &decoded.data[trim..];
                    written = written
                        .checked_add(bytes.len() as u64)
                        .filter(|written| *written <= len)
                        .ok_or_else(|| {
                            FetchError::Malformed("reconstruction exceeds reservation".into())
                        })?;
                    if written < len && decoded.data.len() < hellas_xet::MIN_CHUNK_SIZE {
                        return Err(FetchError::Malformed(LEGACY_CHUNKING.into()));
                    }
                    writer
                        .write_all(bytes)
                        .map_err(|_| FetchError::Malformed("staging reconstructed bytes".into()))?;
                }
                let mut sentinel = [0];
                if consumed != length
                    || reader
                        .read(&mut sentinel)
                        .map_err(|_| FetchError::Malformed("CAS range sentinel".into()))?
                        != 0
                {
                    return Err(FetchError::Malformed("CAS range length".into()));
                }
            }
            if next != term.chunks.end || unpacked != term.unpacked_length {
                return Err(FetchError::Malformed("reconstruction term length".into()));
            }
        }
        if written != len || skip != 0 {
            return Err(FetchError::Malformed("short reconstruction".into()));
        }
        Ok(())
    }
}
/// A Hub model repository at its root, without a revision or file selector.
fn valid_hub_repo(id: &str) -> bool {
    let component = |s: &str| {
        !matches!(s, "" | "." | "..")
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    };
    id.len() <= 256
        && id
            .split_once('/')
            .is_some_and(|(org, repo)| component(org) && component(repo))
}

pub fn immutable_sha(sha: &str) -> bool {
    sha.len() == 40 && sha.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod credentials_tests {
    use super::*;
    #[test]
    fn supplied_token_is_sent_only_to_hf_origins() {
        let secret = "sentinel-private-token";
        for origin in [
            "https://huggingface.co/private/file",
            "https://cas-server.xethub.hf.co/file",
        ] {
            let request = authenticated_get(origin, Some(secret));
            assert_eq!(
                request.headers_ref().unwrap()["authorization"],
                "Bearer sentinel-private-token"
            );
        }
        for origin in [
            "http://huggingface.co/file",
            "https://huggingface.co.evil.invalid/file",
            "https://evil.invalid/file",
        ] {
            assert!(
                !authenticated_get(origin, Some(secret))
                    .headers_ref()
                    .unwrap()
                    .contains_key("authorization")
            );
        }
    }
    /// A child process with `HF_TOKEN` set and a huggingface-cli token file
    /// under `HOME`, `XDG_CACHE_HOME` and `HF_HOME` sends no token until the
    /// operator configures one.
    #[test]
    fn ambient_hf_token_and_token_files_are_ignored() {
        const CHILD: &str = "HELLAS_HF_AMBIENT_TOKEN_PROBE";
        const HUB: &str = "https://huggingface.co/private/file";
        let sent = || {
            authenticated_get(HUB, None)
                .headers_ref()
                .unwrap()
                .get("authorization")
                .map(|value| value.to_str().unwrap().to_owned())
        };
        if std::env::var_os(CHILD).is_some() {
            assert_eq!(sent(), None);
            let configured = Token::Value(hellas_private::Zeroizing::new("configured".into()));
            assert!(set_token(configured).is_ok());
            assert_eq!(sent().as_deref(), Some("Bearer configured"));
            return;
        }
        let home = tempfile::tempdir().unwrap();
        for directory in [
            home.path().join("hf"),
            home.path().join("xdg/huggingface"),
            home.path().join(".cache/huggingface"),
        ] {
            std::fs::create_dir_all(&directory).unwrap();
            hellas_private::write_secret_file(&directory.join("token"), ".tmp", b"file-token")
                .unwrap();
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "hf::credentials_tests::ambient_hf_token_and_token_files_are_ignored",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("HF_TOKEN", "env-token")
            .env("HUGGING_FACE_HUB_TOKEN", "env-token")
            .env("HF_HOME", home.path().join("hf"))
            .env("XDG_CACHE_HOME", home.path().join("xdg"))
            .env("HOME", home.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }
    #[test]
    fn revision_metadata_requires_a_reservation_before_any_request() {
        let cas = HfCas::new(Repo {
            kind: RepoKind::Model,
            id: "org/repo".into(),
            revision: "main".into(),
            default_branch: false,
        });
        assert!(matches!(
            cas.resolve_revision(false, &crate::content::Reservations::ram(0)),
            Err(FetchError::Capacity)
        ));
    }
    #[test]
    fn redirects_strip_the_authorization_header() {
        use std::io::{BufRead, Write};
        use std::net::TcpListener;
        let first = TcpListener::bind("127.0.0.1:0").unwrap();
        let second = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", first.local_addr().unwrap());
        let target = format!("http://{}", second.local_addr().unwrap());
        let serving = std::thread::spawn(move || {
            for (listener, auth, redirect) in [(first, true, Some(target)), (second, false, None)] {
                let (mut socket, _) = listener.accept().unwrap();
                let mut input = std::io::BufReader::new(socket.try_clone().unwrap());
                let mut authorization = None;
                loop {
                    let mut line = String::new();
                    input.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if line.to_ascii_lowercase().starts_with("authorization:") {
                        authorization = Some(line);
                    }
                }
                assert_eq!(authorization.is_some(), auth);
                if auth {
                    assert!(authorization.unwrap().contains("sentinel-private-token"));
                }
                if let Some(target) = redirect {
                    write!(socket, "HTTP/1.1 302 Found\r\nLocation: {target}/file\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                } else {
                    write!(
                        socket,
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    )
                    .unwrap();
                }
            }
        });
        let mut response = ureq::get(&url)
            .header("Authorization", "Bearer sentinel-private-token")
            .call()
            .unwrap();
        let body = read_body(response.body_mut(), &url, 2).unwrap();
        assert_eq!(body, b"ok");
        serving.join().unwrap();
    }

    /// One loopback connection that reads the request, writes `respond`'s
    /// bytes, then holds the socket open and silent until the client is done
    /// or 10 s pass. A client without a bound waits out the 10 s and then
    /// sees the connection close.
    fn stalling(
        respond: &'static [u8],
    ) -> (
        String,
        std::sync::mpsc::Sender<()>,
        std::thread::JoinHandle<()>,
    ) {
        use std::io::{BufRead, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/file", listener.local_addr().unwrap());
        let (done, finished) = std::sync::mpsc::channel();
        let serving = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut input = std::io::BufReader::new(socket.try_clone().unwrap());
            let mut line = String::new();
            while input.read_line(&mut line).unwrap() > 2 {
                line.clear();
            }
            socket.write_all(respond).unwrap();
            let _ = finished.recv_timeout(std::time::Duration::from_secs(10));
        });
        (url, done, serving)
    }

    /// The production bounds with a one-second idle limit. Sockets time out
    /// on the wall clock, and this crate holds no clock to read one with, so
    /// the tests do not time the stall: they check which bound ended it. A
    /// timeout can only come from a configured bound, and the idle limit is
    /// the only one that applies to a read.
    fn fetch(url: &str) -> std::result::Result<Vec<u8>, ureq::Error> {
        let agent: ureq::Agent = Patience {
            connect: PATIENCE.connect,
            idle: std::time::Duration::from_secs(1),
        }
        .apply(ureq::Agent::config_builder())
        .build()
        .into();
        agent.get(url).call()?.body_mut().read_to_vec()
    }

    #[test]
    fn downloads_bound_connecting_and_each_wait_but_not_the_whole_transfer() {
        let timeouts = http().config().timeouts();
        assert_eq!(timeouts.connect, Some(PATIENCE.connect));
        assert_eq!(timeouts.recv_response, Some(PATIENCE.idle));
        assert_eq!(http().config().timeout_per_read(), Some(PATIENCE.idle));
        assert_eq!(
            (timeouts.global, timeouts.per_call, timeouts.recv_body),
            (None, None, None),
            "a download that keeps making progress has no total deadline"
        );
    }

    #[test]
    fn a_server_that_never_answers_fails_at_the_idle_limit() {
        let (url, done, serving) = stalling(b"");
        let error = fetch(&url).unwrap_err();
        assert!(
            matches!(
                error,
                ureq::Error::Timeout(ureq::Timeout::RecvResponse | ureq::Timeout::PerRead)
            ),
            "{error:?}"
        );
        drop(done);
        serving.join().unwrap();
    }

    #[test]
    fn a_body_that_stops_fails_at_the_idle_limit() {
        let (url, done, serving) = stalling(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nok");
        let error = fetch(&url).unwrap_err();
        assert!(
            matches!(error, ureq::Error::Timeout(ureq::Timeout::PerRead)),
            "{error:?}"
        );
        drop(done);
        serving.join().unwrap();
    }

    #[test]
    fn link_fields_follow_rfc_8288() {
        let ok = "|</a>;rel=next=>/a|</a>; rel=\"https://e.org/r#x%23y  NEXT\"=>/a|</o>; anchor=\"/o\"; rel=next, </t>; rel=next=>/t";
        for c in ok.split('|') {
            let (f, want) = c
                .split_once("=>")
                .map_or((c, None), |(f, t)| (f, Some(t.into())));
            assert_eq!(parse_links(f), Some(want));
        }
        let bad = "</a>|</a>; rel|</a>; rel=\"\"|</a>; rel=\" prev \"|</a>; rel=https://e.org/r|</a>; rel=\"https://e.org/r#x#y\"|</a>; rel=\"https://e.org/r[1]\"";
        assert!(bad.split('|').all(|b| parse_links(b).is_none()));
    }
}
