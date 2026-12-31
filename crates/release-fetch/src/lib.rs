#![forbid(unsafe_code)]

mod bundle;
pub use bundle::VerifiedReleaseBundle;

use reqwest::{
    Client, StatusCode, Url,
    header::{ACCEPT, ACCEPT_ENCODING},
};
use serde::Serialize;
use sirinvpn_release::{
    ArtifactKind, BUNDLED_RELEASE_TRUST_ROOT_PEM, MAX_MANIFEST_BYTES, MAX_RELEASE_NOTES_BYTES,
    MAX_SIGNATURE_BYTES, MAX_TRUST_POLICY_BYTES, MAX_TRUST_SIGNATURE_BYTES, ReleaseArtifact,
    ReleaseChannel, ReleaseError, verify_manifest_with_trust_policy,
    verify_release_artifact_with_trust_policy, verify_release_notes_with_trust_policy,
    verify_trust_policy,
};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::{Builder as TempBuilder, TempDir};
use thiserror::Error;

pub const RELEASE_MANIFEST_FILE_NAME: &str = "sirinvpn-release.json";
pub const RELEASE_SIGNATURE_FILE_NAME: &str = "sirinvpn-release.sig.json";
pub const TRUST_POLICY_FILE_NAME: &str = "sirinvpn-release-trust.json";
pub const TRUST_SIGNATURE_FILE_NAME: &str = "sirinvpn-release-trust.sig.json";
/// Optional; older releases have none and older clients never request it.
pub const RELEASE_NOTES_FILE_NAME: &str = "sirinvpn-release-notes.json";
pub const ARTIFACT_DIRECTORY_NAME: &str = "artifact";

const MAX_SOURCE_URL_BYTES: usize = 2 * 1024;
const MAX_ARTIFACT_TARGET_BYTES: usize = 256;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const USER_AGENT: &str = "SirinVPN-release-fetch/1";

/// The `source` value that selects the built-in source: this project's GitHub Releases.
pub const GITHUB_SOURCE: &str = "github";
/// Where the built-in source looks. GitHub's answer only chooses which release folder to try;
/// everything fetched from that folder is verified exactly like a custom source's files.
const GITHUB: GitHubEndpoints = GitHubEndpoints {
    releases: "https://api.github.com/repos/RamazanBerk20/SirinVPN/releases?per_page=10",
    latest: "https://api.github.com/repos/RamazanBerk20/SirinVPN/releases/latest",
    downloads: "https://github.com/RamazanBerk20/SirinVPN/releases/download/",
    redirect_hosts: &[
        // A renamed or transferred repository answers with a redirect on the API host.
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    ],
};
/// GitHub answers an asset download with one redirect to its storage host.
const MAX_GITHUB_REDIRECTS: usize = 3;
const MAX_GITHUB_RELEASE_LIST_BYTES: u64 = 1024 * 1024;
const MAX_GITHUB_TAG_BYTES: usize = 128;

struct GitHubEndpoints {
    /// Preview: the newest releases, of which the first pre-release is used.
    releases: &'static str,
    /// Stable: GitHub's newest full release, however many pre-releases follow it.
    latest: &'static str,
    downloads: &'static str,
    /// HTTPS redirects are followed only to these hosts, and only for the built-in source.
    redirect_hosts: &'static [&'static str],
}

/// A validated `source`: the built-in GitHub source, or a typed HTTPS folder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReleaseSource {
    GitHub,
    Directory(Url),
}

/// Why a fetch failed, coarsely, for callers that word their own messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FetchFailure {
    /// GitHub refused the release list (HTTP 403 or 429): its hourly limit per IP address.
    RateLimited,
    /// No connection, or the source didn't answer in time.
    Offline,
    /// GitHub has no published release for the requested channel.
    NoRelease,
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseFetchRequest {
    pub source: String,
    pub expected_channel: ReleaseChannel,
    pub artifact_kind: ArtifactKind,
    pub artifact_target: String,
    pub destination: PathBuf,
    /// Also request the optional signed notes. The CLI asks only on `--release-notes`, so an
    /// older app still running after an in-place upgrade never meets a field or request it
    /// doesn't know.
    pub release_notes: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FetchedRelease {
    pub release_version: String,
    pub release_sequence: u64,
    pub channel: ReleaseChannel,
    pub security_update: bool,
    pub trust_policy_sequence: u64,
    pub root_key_id_sha256: String,
    pub release_key_id_sha256: String,
    /// The verified one-line summary, when the source publishes valid notes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_notes: Option<String>,
    pub artifact: ReleaseArtifact,
    pub bundle_directory: PathBuf,
    pub artifact_directory: PathBuf,
}

#[derive(Debug, Error)]
pub enum FetchError {
    #[error("the release source URL is empty, too long, or invalid")]
    InvalidSourceUrl,
    #[error("the release source must use HTTPS")]
    SourceMustUseHttps,
    #[error("the release source must not contain credentials, a query, or a fragment")]
    SourceContainsPrivateData,
    #[error("the release source must be a base directory URL ending in '/'")]
    SourceIsNotDirectory,
    #[error("the requested artifact target is empty or exceeds 256 bytes")]
    InvalidArtifactTarget,
    #[error("the destination must be a normalized absolute path below an existing real directory")]
    InvalidDestination,
    #[error("the destination already exists; refusing to replace it")]
    DestinationExists,
    #[error("could not construct the bounded HTTPS release client")]
    ClientConfiguration(#[source] reqwest::Error),
    #[error("the HTTPS request for {resource} failed")]
    Request {
        resource: String,
        #[source]
        source: reqwest::Error,
    },
    #[error("the release source returned HTTP status {status} for {resource}")]
    HttpStatus { resource: String, status: u16 },
    #[error(
        "the release source returned an encoded response for {0}; only identity encoding is accepted"
    )]
    EncodedResponse(String),
    #[error("the response for {resource} exceeds its {maximum_bytes}-byte limit")]
    ResponseTooLarge {
        resource: String,
        maximum_bytes: u64,
    },
    #[error("the response size for {resource} does not match the signed release manifest")]
    ResponseSizeMismatch { resource: String },
    #[error("the root-authorized release channel is {actual}, not the requested {expected}")]
    ChannelMismatch {
        expected: ReleaseChannel,
        actual: ReleaseChannel,
    },
    #[error(
        "this platform cannot atomically publish a fetched release without replacing an existing path"
    )]
    AtomicCommitUnsupported,
    #[error("the fetched release was committed at {path}, but syncing its parent directory failed")]
    CommitDurability {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("release file operation failed: {0}")]
    Io(#[from] io::Error),
    #[error("release authenticity verification failed: {0}")]
    Release(#[from] ReleaseError),
    #[error("GitHub is limiting release checks from this network (HTTP {0}); try again later")]
    GitHubRateLimited(u16),
    #[error("GitHub lists no {0} release")]
    GitHubReleaseUnavailable(ReleaseChannel),
    #[error("GitHub's release list is malformed or too large")]
    GitHubResponseInvalid,
}

impl FetchError {
    pub fn failure(&self) -> FetchFailure {
        match self {
            Self::GitHubRateLimited(_) => FetchFailure::RateLimited,
            Self::GitHubReleaseUnavailable(_) => FetchFailure::NoRelease,
            Self::Request { source, .. } if source.is_connect() || source.is_timeout() => {
                FetchFailure::Offline
            }
            _ => FetchFailure::Other,
        }
    }
}

pub async fn fetch_release(request: ReleaseFetchRequest) -> Result<FetchedRelease, FetchError> {
    let client = client_builder(&validate_source_url(&request.source)?)
        .build()
        .map_err(FetchError::ClientConfiguration)?;
    fetch_release_with_client_and_root(request, &client, BUNDLED_RELEASE_TRUST_ROOT_PEM).await
}

/// One public HTTPS file, such as a DNS blocklist: no redirects, no content encoding, bounded
/// size and a two-minute deadline. The caller validates the address and the content.
pub async fn fetch_public_file(url: &str, maximum_bytes: u64) -> Result<Vec<u8>, FetchError> {
    let url = Url::parse(url).map_err(|_| FetchError::InvalidSourceUrl)?;
    if url.scheme() != "https" {
        return Err(FetchError::SourceMustUseHttps);
    }
    let client = secure_client_builder()
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(FetchError::ClientConfiguration)?;
    fetch_bounded(&client, url, "public file", maximum_bytes).await
}

fn secure_client_builder() -> reqwest::ClientBuilder {
    #[allow(unused_mut)]
    let mut builder = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .referer(false)
        .no_proxy()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .user_agent(USER_AGENT);
    #[cfg(target_os = "android")]
    for pem in sirinvpn_platform::android_root_certificates() {
        if let Ok(root) = reqwest::Certificate::from_pem(&pem) {
            builder = builder.add_root_certificate(root);
        }
    }
    builder
}

/// The one place a source picks its client: only the built-in source may follow redirects.
fn client_builder(source: &ReleaseSource) -> reqwest::ClientBuilder {
    match source {
        ReleaseSource::GitHub => github_client_builder(GITHUB.redirect_hosts, None),
        ReleaseSource::Directory(_) => secure_client_builder(),
    }
}

/// The built-in source's client: as strict as `secure_client_builder`, except that it follows
/// up to `MAX_GITHUB_REDIRECTS` HTTPS redirects to the listed GitHub hosts.
/// `port` is the only explicit port allowed: none in production, the mock server's in tests.
fn github_client_builder(
    hosts: &'static [&'static str],
    port: Option<u16>,
) -> reqwest::ClientBuilder {
    secure_client_builder().redirect(reqwest::redirect::Policy::custom(move |attempt| {
        let url = attempt.url();
        let allowed = url.scheme() == "https"
            && url.host_str().is_some_and(|host| hosts.contains(&host))
            && url.port() == port
            && url.username().is_empty()
            && url.password().is_none()
            && attempt.previous().len() <= MAX_GITHUB_REDIRECTS;
        if allowed {
            attempt.follow()
        } else {
            attempt.error("redirect refused")
        }
    }))
}

async fn fetch_release_with_client_and_root(
    request: ReleaseFetchRequest,
    client: &Client,
    root_public_key_pem: &str,
) -> Result<FetchedRelease, FetchError> {
    fetch_release_via(request, client, root_public_key_pem, &GITHUB).await
}

async fn fetch_release_via(
    request: ReleaseFetchRequest,
    client: &Client,
    root_public_key_pem: &str,
    github: &GitHubEndpoints,
) -> Result<FetchedRelease, FetchError> {
    let source = validate_source_url(&request.source)?;
    validate_artifact_target(&request.artifact_target)?;
    let destination = validate_destination(&request.destination)?;
    let source = match source {
        ReleaseSource::Directory(source) => source,
        ReleaseSource::GitHub => {
            github_release_directory(client, github, request.expected_channel).await?
        }
    };
    let parent = destination.parent().ok_or(FetchError::InvalidDestination)?;
    let staging = TempBuilder::new()
        .prefix(".sirinvpn-release-fetch.")
        .tempdir_in(parent)?;
    sirinvpn_platform::files::restrict_temporary_directory(&staging)?;

    let policy = fetch_bounded(
        client,
        source_file_url(&source, TRUST_POLICY_FILE_NAME)?,
        TRUST_POLICY_FILE_NAME,
        MAX_TRUST_POLICY_BYTES,
    )
    .await?;
    let trust_signature = fetch_bounded(
        client,
        source_file_url(&source, TRUST_SIGNATURE_FILE_NAME)?,
        TRUST_SIGNATURE_FILE_NAME,
        MAX_TRUST_SIGNATURE_BYTES,
    )
    .await?;
    let trust = verify_trust_policy(&policy, &trust_signature, root_public_key_pem)?;

    let manifest = fetch_bounded(
        client,
        source_file_url(&source, RELEASE_MANIFEST_FILE_NAME)?,
        RELEASE_MANIFEST_FILE_NAME,
        MAX_MANIFEST_BYTES,
    )
    .await?;
    let release_signature = fetch_bounded(
        client,
        source_file_url(&source, RELEASE_SIGNATURE_FILE_NAME)?,
        RELEASE_SIGNATURE_FILE_NAME,
        MAX_SIGNATURE_BYTES,
    )
    .await?;
    let verified_manifest =
        verify_manifest_with_trust_policy(&manifest, &release_signature, &trust)?;
    if verified_manifest.manifest.channel != request.expected_channel {
        return Err(FetchError::ChannelMismatch {
            expected: request.expected_channel,
            actual: verified_manifest.manifest.channel,
        });
    }
    let artifact = verified_manifest
        .manifest
        .artifacts
        .iter()
        .find(|artifact| {
            artifact.kind == request.artifact_kind && artifact.target == request.artifact_target
        })
        .cloned()
        .ok_or_else(|| ReleaseError::ArtifactUnavailable {
            kind: request.artifact_kind,
            target: request.artifact_target.clone(),
        })?;
    // Cosmetic: missing, unreachable, oversized or unverified notes are dropped, never shown.
    let notes = if request.release_notes {
        fetch_bounded(
            client,
            source_file_url(&source, RELEASE_NOTES_FILE_NAME)?,
            RELEASE_NOTES_FILE_NAME,
            MAX_RELEASE_NOTES_BYTES,
        )
        .await
        .ok()
        .and_then(|bytes| {
            verify_release_notes_with_trust_policy(&bytes, &manifest, &release_signature, &trust)
                .ok()
                .map(|summary| (bytes, summary))
        })
    } else {
        None
    };

    write_private_file(&staging.path().join(TRUST_POLICY_FILE_NAME), &policy)?;
    write_private_file(
        &staging.path().join(TRUST_SIGNATURE_FILE_NAME),
        &trust_signature,
    )?;
    write_private_file(&staging.path().join(RELEASE_MANIFEST_FILE_NAME), &manifest)?;
    write_private_file(
        &staging.path().join(RELEASE_SIGNATURE_FILE_NAME),
        &release_signature,
    )?;
    if let Some((bytes, _)) = &notes {
        write_private_file(&staging.path().join(RELEASE_NOTES_FILE_NAME), bytes)?;
    }

    let artifact_directory = staging.path().join(ARTIFACT_DIRECTORY_NAME);
    sirinvpn_platform::files::create_private_directory(&artifact_directory)?;
    let artifact_path = artifact_directory.join(&artifact.file_name);
    fetch_exact_file(
        client,
        source_file_url(&source, &artifact.file_name)?,
        &artifact.file_name,
        artifact.size_bytes,
        &artifact_path,
    )
    .await?;

    let verified = verify_release_artifact_with_trust_policy(
        &manifest,
        &release_signature,
        &trust,
        &artifact_directory,
        request.artifact_kind,
        &request.artifact_target,
    )?;
    sync_directory(&artifact_directory)?;
    sync_directory(staging.path())?;
    commit_staging(staging, &destination)?;

    Ok(FetchedRelease {
        release_version: verified.manifest.release_version,
        release_sequence: verified.manifest.release_sequence,
        channel: verified.manifest.channel,
        security_update: verified.manifest.security_update,
        trust_policy_sequence: trust.policy.sequence,
        root_key_id_sha256: trust.root_key_id_sha256,
        release_key_id_sha256: verified.key_id_sha256,
        release_notes: notes.map(|(_, summary)| summary),
        artifact: verified.artifact,
        artifact_directory: destination.join(ARTIFACT_DIRECTORY_NAME),
        bundle_directory: destination,
    })
}

pub fn validate_source_url(value: &str) -> Result<ReleaseSource, FetchError> {
    if value == GITHUB_SOURCE {
        return Ok(ReleaseSource::GitHub);
    }
    if value.is_empty() || value.len() > MAX_SOURCE_URL_BYTES {
        return Err(FetchError::InvalidSourceUrl);
    }
    let source = Url::parse(value).map_err(|_| FetchError::InvalidSourceUrl)?;
    if source.scheme() != "https" {
        return Err(FetchError::SourceMustUseHttps);
    }
    if source.host_str().is_none() || source.cannot_be_a_base() {
        return Err(FetchError::InvalidSourceUrl);
    }
    if !source.username().is_empty()
        || source.password().is_some()
        || source.query().is_some()
        || source.fragment().is_some()
    {
        return Err(FetchError::SourceContainsPrivateData);
    }
    if !source.path().ends_with('/') {
        return Err(FetchError::SourceIsNotDirectory);
    }
    Ok(ReleaseSource::Directory(source))
}

/// The release folder of the newest published GitHub release for `channel`: preview releases
/// are GitHub pre-releases (the newest of the last ten releases), stable ones the full release
/// GitHub marks latest. Only the tag name is used, to build the folder URL; the files in it are
/// then verified like any source's, including the signed channel.
async fn github_release_directory(
    client: &Client,
    github: &GitHubEndpoints,
    channel: ReleaseChannel,
) -> Result<Url, FetchError> {
    #[derive(serde::Deserialize)]
    struct GitHubRelease {
        tag_name: String,
        #[serde(default)]
        draft: bool,
        #[serde(default)]
        prerelease: bool,
    }
    let preview = channel == ReleaseChannel::Preview;
    let wanted = |release: &GitHubRelease| !release.draft && release.prerelease == preview;
    let tag = if preview {
        let bytes = github_api(client, github.releases, channel).await?;
        serde_json::from_slice::<Vec<GitHubRelease>>(&bytes)
            .map_err(|_| FetchError::GitHubResponseInvalid)?
            .into_iter()
            .find(wanted)
    } else {
        let bytes = github_api(client, github.latest, channel).await?;
        Some(
            serde_json::from_slice::<GitHubRelease>(&bytes)
                .map_err(|_| FetchError::GitHubResponseInvalid)?,
        )
        .filter(wanted)
    }
    .ok_or(FetchError::GitHubReleaseUnavailable(channel))?
    .tag_name;
    let safe_tag = !tag.is_empty()
        && tag.len() <= MAX_GITHUB_TAG_BYTES
        && tag != "."
        && tag != ".."
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+'));
    if !safe_tag {
        return Err(FetchError::GitHubResponseInvalid);
    }
    Url::parse(github.downloads)
        .and_then(|base| base.join(&format!("{tag}/")))
        .map_err(|_| FetchError::InvalidSourceUrl)
}

/// One bounded GitHub API answer. 429, or 403 with GitHub's rate-limit headers, is a rate
/// limit; 404 means the repository has no such release.
async fn github_api(
    client: &Client,
    url: &str,
    channel: ReleaseChannel,
) -> Result<Vec<u8>, FetchError> {
    let resource = "GitHub release list";
    let url = Url::parse(url).map_err(|_| FetchError::InvalidSourceUrl)?;
    let response = client
        .get(url)
        .header(ACCEPT, "application/vnd.github+json")
        .header(ACCEPT_ENCODING, "identity")
        .send()
        .await
        .map_err(|source| FetchError::Request {
            resource: resource.to_owned(),
            source,
        })?;
    let status = response.status();
    let headers = response.headers();
    let limited = status == StatusCode::TOO_MANY_REQUESTS
        || (status == StatusCode::FORBIDDEN
            && (headers
                .get("x-ratelimit-remaining")
                .is_some_and(|value| value.as_bytes() == b"0")
                || headers.contains_key(reqwest::header::RETRY_AFTER)));
    if limited {
        return Err(FetchError::GitHubRateLimited(status.as_u16()));
    }
    if status == StatusCode::NOT_FOUND {
        return Err(FetchError::GitHubReleaseUnavailable(channel));
    }
    read_bounded(
        checked_response(response, resource)?,
        resource,
        MAX_GITHUB_RELEASE_LIST_BYTES,
    )
    .await
    .map_err(|error| match error {
        FetchError::ResponseTooLarge { .. } => FetchError::GitHubResponseInvalid,
        other => other,
    })
}

fn validate_artifact_target(value: &str) -> Result<(), FetchError> {
    if value.is_empty() || value.len() > MAX_ARTIFACT_TARGET_BYTES {
        return Err(FetchError::InvalidArtifactTarget);
    }
    Ok(())
}

fn validate_destination(destination: &Path) -> Result<PathBuf, FetchError> {
    if !destination.is_absolute() {
        return Err(FetchError::InvalidDestination);
    }
    let file_name = destination
        .file_name()
        .filter(|name| !name.is_empty())
        .ok_or(FetchError::InvalidDestination)?;
    let parent = destination.parent().ok_or(FetchError::InvalidDestination)?;
    let canonical_parent = fs::canonicalize(parent).map_err(|_| FetchError::InvalidDestination)?;
    let metadata = fs::symlink_metadata(parent).map_err(|_| FetchError::InvalidDestination)?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(FetchError::InvalidDestination);
    }
    let canonical_destination = canonical_parent.join(file_name);
    #[cfg(not(windows))]
    if canonical_destination != destination {
        return Err(FetchError::InvalidDestination);
    }
    #[cfg(windows)]
    validate_windows_destination(destination, &canonical_destination)?;
    match fs::symlink_metadata(destination) {
        Ok(_) => Err(FetchError::DestinationExists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(canonical_destination),
        Err(error) => Err(FetchError::Io(error)),
    }
}

fn source_file_url(source: &Url, file_name: &str) -> Result<Url, FetchError> {
    source
        .join(file_name)
        .map_err(|_| FetchError::InvalidSourceUrl)
}

async fn fetch_bounded(
    client: &Client,
    url: Url,
    resource: &str,
    maximum_bytes: u64,
) -> Result<Vec<u8>, FetchError> {
    read_bounded(
        request(client, url, resource).await?,
        resource,
        maximum_bytes,
    )
    .await
}

async fn read_bounded(
    mut response: reqwest::Response,
    resource: &str,
    maximum_bytes: u64,
) -> Result<Vec<u8>, FetchError> {
    if response
        .content_length()
        .is_some_and(|length| length > maximum_bytes)
    {
        return Err(FetchError::ResponseTooLarge {
            resource: resource.to_owned(),
            maximum_bytes,
        });
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|source| FetchError::Request {
            resource: resource.to_owned(),
            source,
        })?
    {
        if (bytes.len() as u64)
            .checked_add(chunk.len() as u64)
            .is_none_or(|length| length > maximum_bytes)
        {
            return Err(FetchError::ResponseTooLarge {
                resource: resource.to_owned(),
                maximum_bytes,
            });
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn fetch_exact_file(
    client: &Client,
    url: Url,
    resource: &str,
    expected_bytes: u64,
    path: &Path,
) -> Result<(), FetchError> {
    let mut response = request(client, url, resource).await?;
    if response
        .content_length()
        .is_some_and(|length| length != expected_bytes)
    {
        return Err(FetchError::ResponseSizeMismatch {
            resource: resource.to_owned(),
        });
    }
    let mut file = sirinvpn_platform::files::create_private_file(path)?;
    let mut received = 0_u64;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|source| FetchError::Request {
            resource: resource.to_owned(),
            source,
        })?
    {
        received = received.checked_add(chunk.len() as u64).ok_or_else(|| {
            FetchError::ResponseSizeMismatch {
                resource: resource.to_owned(),
            }
        })?;
        if received > expected_bytes {
            return Err(FetchError::ResponseSizeMismatch {
                resource: resource.to_owned(),
            });
        }
        file.write_all(&chunk)?;
    }
    if received != expected_bytes {
        return Err(FetchError::ResponseSizeMismatch {
            resource: resource.to_owned(),
        });
    }
    file.sync_all()?;
    Ok(())
}

async fn request(
    client: &Client,
    url: Url,
    resource: &str,
) -> Result<reqwest::Response, FetchError> {
    let response = client
        .get(url)
        .header(ACCEPT, "application/octet-stream")
        .header(ACCEPT_ENCODING, "identity")
        .send()
        .await
        .map_err(|source| FetchError::Request {
            resource: resource.to_owned(),
            source,
        })?;
    checked_response(response, resource)
}

fn checked_response(
    response: reqwest::Response,
    resource: &str,
) -> Result<reqwest::Response, FetchError> {
    if response.status() != StatusCode::OK {
        return Err(FetchError::HttpStatus {
            resource: resource.to_owned(),
            status: response.status().as_u16(),
        });
    }
    if response
        .headers()
        .get(reqwest::header::CONTENT_ENCODING)
        .is_some_and(|value| value.as_bytes() != b"identity")
    {
        return Err(FetchError::EncodedResponse(resource.to_owned()));
    }
    Ok(response)
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), FetchError> {
    let mut file = sirinvpn_platform::files::create_private_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), FetchError> {
    sirinvpn_platform::files::sync_directory(path)?;
    Ok(())
}

// rustix issues renameat2 directly, so glibc, musl and Android (bionic) share this path.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn commit_staging(staging: TempDir, destination: &Path) -> Result<(), FetchError> {
    use rustix::{
        fs::{CWD, RenameFlags, renameat_with},
        io::Errno,
    };

    match renameat_with(
        CWD,
        staging.path(),
        CWD,
        destination,
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {}
        Err(Errno::EXIST) => return Err(FetchError::DestinationExists),
        Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => {
            return Err(FetchError::AtomicCommitUnsupported);
        }
        Err(error) => return Err(FetchError::Io(error.into())),
    }
    let _ = staging.keep();
    let parent = destination.parent().ok_or(FetchError::InvalidDestination)?;
    sirinvpn_platform::files::sync_directory(parent).map_err(|source| {
        FetchError::CommitDurability {
            path: destination.to_path_buf(),
            source,
        }
    })?;
    Ok(())
}

#[cfg(windows)]
fn commit_staging(staging: TempDir, destination: &Path) -> Result<(), FetchError> {
    sirinvpn_platform::files::rename_directory_noreplace(staging.path(), destination).map_err(
        |error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                FetchError::DestinationExists
            } else {
                FetchError::Io(error)
            }
        },
    )?;
    let _ = staging.keep();
    Ok(())
}

#[cfg(windows)]
fn validate_windows_destination(destination: &Path, canonical: &Path) -> Result<(), FetchError> {
    use std::{
        os::windows::fs::MetadataExt,
        path::{Component, Prefix},
    };
    fn comparable(path: &Path) -> Result<PathBuf, FetchError> {
        let mut components = path.components();
        let disk = match components.next() {
            Some(Component::Prefix(prefix)) => match prefix.kind() {
                Prefix::Disk(disk) | Prefix::VerbatimDisk(disk) => disk,
                _ => return Err(FetchError::InvalidDestination),
            },
            _ => return Err(FetchError::InvalidDestination),
        };
        if components.next() != Some(Component::RootDir) {
            return Err(FetchError::InvalidDestination);
        }
        let mut normalized = PathBuf::from(format!("{}:\\", char::from(disk.to_ascii_uppercase())));
        for component in components {
            let Component::Normal(name) = component else {
                return Err(FetchError::InvalidDestination);
            };
            normalized.push(name);
        }
        Ok(normalized)
    }
    if !comparable(destination)?
        .to_string_lossy()
        .eq_ignore_ascii_case(&comparable(canonical)?.to_string_lossy())
    {
        return Err(FetchError::InvalidDestination);
    }
    for parent in destination.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(parent)?;
        // Reject junctions and every other reparse-point kind, including ancestors.
        if !metadata.is_dir() || metadata.file_attributes() & 0x400 != 0 {
            return Err(FetchError::InvalidDestination);
        }
    }
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
fn commit_staging(_staging: TempDir, _destination: &Path) -> Result<(), FetchError> {
    Err(FetchError::AtomicCommitUnsupported)
}

#[cfg(test)]
mod tests;
