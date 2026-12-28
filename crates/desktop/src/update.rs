//! Explicit, user-approved, Ed25519-signed full-package updater built on Velopack.
//!
//! Native installer builds use the signed GitHub release path in `installer`.
//! The optional Velopack path stays disabled
//! until both `DOTWAY_UPDATE_REPO` and `DOTWAY_UPDATE_PUBLIC_KEY` are supplied at
//! compile time. Automatic startup application is never enabled; callers must explicitly
//! check for updates, present [`UpdateOffer`] to the user, construct [`UserApproval`] only
//! after explicit consent, download and verify the signed full package (including the
//! `dotway-stdio` helper), and call [`Updater::wait_exit_then_apply`] before stopping
//! owned processes and exiting.
//!
//! Limitations and security boundaries:
//! - Release notes (`notes_markdown`) are untrusted feed text; render as plain text only.
//! - `velopack 1.2.161`'s built-in `GithubSource` has no configurable HTTP timeout or
//!   mid-stream size cap; post-download size, SHA-256, Ed25519, and zip-bomb checks run
//!   before extraction, rename, or execution.
//! - `velopack::sources::GithubSource::download_release_entry` searches recent releases by
//!   filename rather than tag; the detached Ed25519 signature binds repository, channel,
//!   package ID, version, filename, byte size, and SHA-256 to defeat cross-release swaps.
//! - OS-level Authenticode / macOS Developer ID codesigning and notarization of the initial
//!   installer and runtime binaries are separate release-pipeline requirements.

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signature, VerifyingKey};
use semver::Version;
use sha2::{Digest, Sha256};
use url::Url;
use velopack::bundle::Manifest;
use velopack::locator::{LocationContext, VelopackLocator, VelopackLocatorConfig};
use velopack::sources::{GithubSource, UpdateSource};
use velopack::{
    UpdateCheck, UpdateInfo, UpdateManager, UpdateOptions, VelopackAsset, VelopackAssetFeed,
};
use zip::ZipArchive;

/// Build-time GitHub repository URL (`https://github.com/<owner>/<repo>`).
/// Unset in this build.
pub const CONFIGURED_REPOSITORY: Option<&'static str> = option_env!("DOTWAY_UPDATE_REPO");

/// Build-time Ed25519 verifying key (64 lowercase hex characters, 32 raw bytes).
/// Unset in this build.
pub const CONFIGURED_PUBLIC_KEY: Option<&'static str> = option_env!("DOTWAY_UPDATE_PUBLIC_KEY");

/// Build-time Velopack package ID. Defaults to `"DotWay"`.
pub const CONFIGURED_PACKAGE_ID: &str = match option_env!("DOTWAY_UPDATE_PACKAGE_ID") {
    Some(id) => id,
    None => "DotWay",
};

/// Build-time release channel override. Defaults to Velopack's platform channel
/// (`"win"`, `"osx"`, or `"linux"`).
pub const CONFIGURED_CHANNEL: Option<&'static str> = option_env!("DOTWAY_UPDATE_CHANNEL");

pub(crate) mod installer;
pub(crate) mod native;

/// Domain separation header for detached Ed25519 update signatures.

pub const SIGNATURE_DOMAIN: &str = "dotbridge-update-v1";

/// Maximum accepted compressed `.nupkg` package size (256 MiB).
pub const MAX_PACKAGE_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum accepted total uncompressed archive size (512 MiB).
pub const MAX_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum accepted `.nuspec` size inside a package (1 MiB).
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Maximum accepted updater binary size inside a package (64 MiB).
pub const MAX_UPDATER_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum accepted detached `.sig` file size (512 bytes).
pub const MAX_SIGNATURE_FILE_BYTES: u64 = 512;

/// Maximum accepted zip archive entry count.
pub const MAX_ARCHIVE_ENTRIES: usize = 4096;

#[cfg(target_os = "windows")]
pub const DEFAULT_MAIN_EXE: &str = "Dot Way.exe";
#[cfg(not(target_os = "windows"))]
pub const DEFAULT_MAIN_EXE: &str = "Dot Way";

#[cfg(target_os = "windows")]
pub const DEFAULT_HELPER_EXE: &str = "dotway-stdio.exe";
#[cfg(not(target_os = "windows"))]
pub const DEFAULT_HELPER_EXE: &str = "dotway-stdio";

#[cfg(target_os = "windows")]
pub const DEFAULT_UPDATER_EXE: &str = "Squirrel.exe";
#[cfg(target_os = "macos")]
pub const DEFAULT_UPDATER_EXE: &str = "UpdateMac";
#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
pub const DEFAULT_UPDATER_EXE: &str = "UpdateNix";

/// Errors returned by explicit update configuration, checking, download, or apply gates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    NotConfigured,
    InvalidConfiguration(&'static str),
    NotInstalled,
    ApprovalMismatch,
    UnsignedOrInvalidSignature,
    IntegrityMismatch(&'static str),
    InvalidPackage(&'static str),
    DowngradeRejected,
    UnsafePath(&'static str),
    Network(String),
    FeedUnavailable,
    RateLimited,
    InvalidFeed,
    Io(String),
    Backend(String),
}

impl UpdateError {
    /// Returns a static user-facing notice suitable for `Desktop::notice`.
    pub fn user_message(&self) -> &'static str {
        match self {
            Self::NotConfigured => "Updates aren’t configured in this build.",
            Self::InvalidConfiguration(_) => "Update settings in this build are invalid.",
            Self::NotInstalled => {
                "In-place updates aren’t available for this standalone or development copy."
            }
            Self::ApprovalMismatch => "Update approval didn’t match the selected release.",
            Self::UnsignedOrInvalidSignature => {
                "Update blocked because its signature is missing or invalid."
            }
            Self::IntegrityMismatch(_) => "Update blocked because integrity verification failed.",
            Self::InvalidPackage(_) => {
                "Update blocked because the full package is incomplete or invalid."
            }
            Self::DowngradeRejected => "Older or prerelease updates are blocked.",
            Self::UnsafePath(_) => "Update blocked because the package path isn’t safe.",
            Self::FeedUnavailable => "GitHub releases aren’t available. Try again later.",
            Self::RateLimited => "GitHub blocked the update check. Try again later.",
            Self::InvalidFeed => "Couldn’t read the release details. Try again later.",
            Self::Network(_) => "Couldn’t check GitHub Releases. Try again later.",
            Self::Io(_) => "Couldn’t access the update folder. Check permissions and try again.",
            Self::Backend(_) => "Couldn’t complete the update. Try again later.",
        }
    }
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.user_message())
    }
}

impl std::error::Error for UpdateError {}

/// Validated configuration for update checks and signature verification.
#[derive(Clone, Debug)]
pub struct UpdateConfig {
    repository: String,
    verifying_key: VerifyingKey,
    package_id: String,
    channel: String,
    main_exe: String,
    helper_exe: String,
    updater_exe: String,
    allow_prerelease: bool,
}

impl UpdateConfig {
    /// Returns `true` only when both build-time repository and signing key are valid.
    pub fn is_configured() -> bool {
        Self::from_build_env().is_ok()
    }

    /// Loads and validates compile-time configuration from `DOTWAY_UPDATE_*`.
    pub fn from_build_env() -> Result<Self, UpdateError> {
        let repo = CONFIGURED_REPOSITORY
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(UpdateError::NotConfigured)?;
        let key = CONFIGURED_PUBLIC_KEY
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(UpdateError::NotConfigured)?;
        let channel = CONFIGURED_CHANNEL
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(velopack::constants::DEFAULT_CHANNEL_NAME);
        Self::new(repo, key, CONFIGURED_PACKAGE_ID, channel)
    }

    /// Constructs and validates an explicit updater configuration.
    pub fn new(
        repository: &str,
        public_key_hex: &str,
        package_id: &str,
        channel: &str,
    ) -> Result<Self, UpdateError> {
        let repository = validate_github_repo_url(repository)?;
        let key_bytes: [u8; 32] = decode_lower_hex_fixed(public_key_hex)
            .map_err(|_| UpdateError::InvalidConfiguration("invalid Ed25519 public key hex"))?;
        let verifying_key = VerifyingKey::from_bytes(&key_bytes)
            .map_err(|_| UpdateError::InvalidConfiguration("invalid Ed25519 public key"))?;
        validate_identifier(package_id, "package ID")?;
        validate_identifier(channel, "channel")?;
        Ok(Self {
            repository,
            verifying_key,
            package_id: package_id.to_owned(),
            channel: channel.to_owned(),
            main_exe: DEFAULT_MAIN_EXE.to_owned(),
            helper_exe: DEFAULT_HELPER_EXE.to_owned(),
            updater_exe: DEFAULT_UPDATER_EXE.to_owned(),
            allow_prerelease: false,
        })
    }

    /// Controls whether semver prereleases are accepted (default: `false`).
    pub fn with_allow_prerelease(mut self, allow: bool) -> Self {
        self.allow_prerelease = allow;
        self
    }

    /// Overrides the expected executable filenames inside full packages.
    pub fn with_executables(
        mut self,
        main_exe: &str,
        helper_exe: &str,
        updater_exe: &str,
    ) -> Result<Self, UpdateError> {
        validate_single_filename(main_exe)
            .map_err(|_| UpdateError::InvalidConfiguration("invalid main executable name"))?;
        validate_single_filename(helper_exe)
            .map_err(|_| UpdateError::InvalidConfiguration("invalid helper executable name"))?;
        validate_single_filename(updater_exe)
            .map_err(|_| UpdateError::InvalidConfiguration("invalid updater executable name"))?;
        self.main_exe = main_exe.to_owned();
        self.helper_exe = helper_exe.to_owned();
        self.updater_exe = updater_exe.to_owned();
        Ok(self)
    }

    pub fn repository(&self) -> &str {
        &self.repository
    }
    pub fn package_id(&self) -> &str {
        &self.package_id
    }
    pub fn channel(&self) -> &str {
        &self.channel
    }
    pub fn main_exe(&self) -> &str {
        &self.main_exe
    }
    pub fn helper_exe(&self) -> &str {
        &self.helper_exe
    }
    pub fn updater_exe(&self) -> &str {
        &self.updater_exe
    }
    pub fn allow_prerelease(&self) -> bool {
        self.allow_prerelease
    }
    pub fn public_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }
}

/// Summary of an available full release offered to the user before download/apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateOffer {
    pub repository: String,
    pub channel: String,
    pub package_id: String,
    pub current_version: Version,
    pub version: Version,
    pub file_name: String,
    pub size: u64,
    pub sha256: String,
    /// Untrusted plain text from the release feed. Never render as HTML.
    pub notes_markdown: String,
}

impl UpdateOffer {
    fn to_asset(&self) -> VelopackAsset {
        VelopackAsset {
            PackageId: self.package_id.clone(),
            Version: self.version.to_string(),
            Type: "Full".to_owned(),
            FileName: self.file_name.clone(),
            SHA1: String::new(),
            SHA256: self.sha256.clone(),
            Size: self.size,
            NotesMarkdown: self.notes_markdown.clone(),
            NotesHtml: String::new(),
        }
    }
}

/// Result of an explicit update check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateAvailability {
    NoReleases { current_version: Version },
    UpToDate { current_version: Version },
    Available(UpdateOffer),
}

/// Explicit user consent token bound to one exact [`UpdateOffer`].
///
/// Intentionally has no `Default`, `Deserialize`, or `From<bool>` implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserApproval {
    repository: String,
    channel: String,
    package_id: String,
    version: Version,
    file_name: String,
    size: u64,
    sha256: String,
}

impl UserApproval {
    /// Call only after the user explicitly approves installing this exact offer.
    pub fn confirm(offer: &UpdateOffer) -> Self {
        Self {
            repository: offer.repository.clone(),
            channel: offer.channel.clone(),
            package_id: offer.package_id.clone(),
            version: offer.version.clone(),
            file_name: offer.file_name.clone(),
            size: offer.size,
            sha256: offer.sha256.clone(),
        }
    }

    pub fn matches(&self, offer: &UpdateOffer) -> bool {
        self.repository == offer.repository
            && self.channel == offer.channel
            && self.package_id == offer.package_id
            && self.version == offer.version
            && self.file_name == offer.file_name
            && self.size == offer.size
            && self.sha256 == offer.sha256
    }
}

/// Verified package downloaded and staged in the Velopack packages directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedUpdate {
    offer: UpdateOffer,
    package_path: PathBuf,
    signature_path: PathBuf,
    updater_sha256: String,
}

impl StagedUpdate {
    pub fn offer(&self) -> &UpdateOffer {
        &self.offer
    }
    pub fn package_path(&self) -> &Path {
        &self.package_path
    }
    pub fn signature_path(&self) -> &Path {
        &self.signature_path
    }
}

/// Evidence returned by [`Updater::verify_before_apply`] immediately prior to handoff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPackage {
    pub version: Version,
    pub package_sha256: String,
    pub updater_sha256: String,
}

/// Platform package layout rules checked inside every `.nupkg` archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformLayout {
    Windows,
    MacOs,
    Linux,
}

impl PlatformLayout {
    pub fn current() -> Self {
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
        {
            Self::Linux
        }
    }
}

fn ensure_no_control_chars(value: &str) -> Result<(), UpdateError> {
    if value.is_empty() || value.chars().any(|c| c.is_control()) {
        return Err(UpdateError::InvalidConfiguration(
            "empty or control character in field",
        ));
    }
    Ok(())
}

fn validate_identifier(value: &str, label: &'static str) -> Result<(), UpdateError> {
    ensure_no_control_chars(value).map_err(|_| UpdateError::InvalidConfiguration(label))?;
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || value == "."
        || value == ".."
    {
        return Err(UpdateError::InvalidConfiguration(label));
    }
    Ok(())
}

fn validate_single_filename(name: &str) -> Result<(), UpdateError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', ':', '\0'])
        || name.chars().any(|c| c.is_control())
    {
        return Err(UpdateError::UnsafePath("unsafe filename"));
    }
    Ok(())
}

fn validate_full_package_filename(name: &str) -> Result<(), UpdateError> {
    validate_single_filename(name)?;
    if !name.ends_with("-full.nupkg") {
        return Err(UpdateError::InvalidPackage(
            "filename must end with -full.nupkg",
        ));
    }
    Ok(())
}

fn decode_lower_hex_fixed<const N: usize>(raw: &str) -> Result<[u8; N], ()> {
    if raw.len() != N * 2
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(());
    }
    let mut out = [0u8; N];
    let bytes = raw.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(()),
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Validates a canonical GitHub HTTPS repository URL (`https://github.com/<owner>/<repo>`).
pub fn validate_github_repo_url(raw: &str) -> Result<String, UpdateError> {
    if !raw.starts_with("https://github.com/")
        || raw.contains(['\\', '@', '#', '?'])
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(UpdateError::InvalidConfiguration(
            "repository must be https://github.com/owner/repo",
        ));
    }
    let parsed =
        Url::parse(raw).map_err(|_| UpdateError::InvalidConfiguration("invalid repository URL"))?;
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("github.com")
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(UpdateError::InvalidConfiguration(
            "repository host must be github.com over HTTPS",
        ));
    }
    let path = parsed.path().trim_end_matches('/');
    let mut segments = path.strip_prefix('/').unwrap_or(path).split('/');
    let Some(owner) = segments.next() else {
        return Err(UpdateError::InvalidConfiguration(
            "missing repository owner",
        ));
    };
    let Some(repo) = segments.next() else {
        return Err(UpdateError::InvalidConfiguration("missing repository name"));
    };
    if segments.next().is_some() {
        return Err(UpdateError::InvalidConfiguration(
            "extra repository path segments",
        ));
    }
    let valid_seg = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !valid_seg(owner) || !valid_seg(repo) || repo.ends_with(".git") {
        return Err(UpdateError::InvalidConfiguration(
            "invalid repository owner or name",
        ));
    }
    Ok(format!("https://github.com/{owner}/{repo}"))
}

/// Builds the canonical domain-separated bytes signed by the release key.
pub fn signature_payload(
    repository: &str,
    channel: &str,
    package_id: &str,
    version: &Version,
    file_name: &str,
    size: u64,
    sha256_lower_hex: &str,
) -> Result<Vec<u8>, UpdateError> {
    let repo = validate_github_repo_url(repository)?;
    validate_identifier(channel, "channel")?;
    validate_identifier(package_id, "package ID")?;
    validate_full_package_filename(file_name)?;
    let version_str = version.to_string();
    ensure_no_control_chars(&version_str)?;
    if size == 0 || size > MAX_PACKAGE_BYTES {
        return Err(UpdateError::IntegrityMismatch("invalid package size"));
    }
    decode_lower_hex_fixed::<32>(sha256_lower_hex)
        .map_err(|_| UpdateError::IntegrityMismatch("invalid lowercase SHA-256 digest"))?;
    Ok(format!(
        "{SIGNATURE_DOMAIN}\n\
repository={repo}\n\
channel={channel}\n\
package_id={package_id}\n\
version={version_str}\n\
file_name={file_name}\n\
size={size}\n\
sha256={sha256_lower_hex}\n"
    )
    .into_bytes())
}

fn ensure_regular_file(path: &Path, max_bytes: Option<u64>) -> Result<u64, UpdateError> {
    let meta = fs::symlink_metadata(path).map_err(|e| UpdateError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(UpdateError::UnsafePath("refusing symlink"));
    }
    if !meta.file_type().is_file() {
        return Err(UpdateError::UnsafePath("expected regular file"));
    }
    let len = meta.len();
    if let Some(limit) = max_bytes
        && len > limit
    {
        return Err(UpdateError::IntegrityMismatch("file exceeds maximum size"));
    }
    Ok(len)
}

fn ensure_absent_or_regular(path: &Path) -> Result<(), UpdateError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(UpdateError::UnsafePath("refusing symlink"))
        }
        Ok(meta) if !meta.file_type().is_file() => {
            Err(UpdateError::UnsafePath("refusing non-regular file"))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(UpdateError::Io(e.to_string())),
    }
}

fn remove_if_regular(path: &Path) -> Result<(), UpdateError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(UpdateError::UnsafePath("refusing to delete symlink"))
        }
        Ok(meta) if !meta.file_type().is_file() => Err(UpdateError::UnsafePath(
            "refusing to delete non-regular file",
        )),
        Ok(_) => fs::remove_file(path).map_err(|e| UpdateError::Io(e.to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(UpdateError::Io(e.to_string())),
    }
}

fn hash_regular_file(
    path: &Path,
    expected_size: Option<u64>,
) -> Result<(u64, String), UpdateError> {
    let meta_len = ensure_regular_file(path, Some(MAX_PACKAGE_BYTES))?;
    if let Some(expected) = expected_size
        && meta_len != expected
    {
        return Err(UpdateError::IntegrityMismatch("package size mismatch"));
    }
    let mut file = File::open(path).map_err(|e| UpdateError::Io(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| UpdateError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or(UpdateError::IntegrityMismatch("package size overflow"))?;
        if total > MAX_PACKAGE_BYTES {
            return Err(UpdateError::IntegrityMismatch(
                "package exceeds maximum size",
            ));
        }
        hasher.update(&buf[..n]);
    }
    if let Some(expected) = expected_size
        && total != expected
    {
        return Err(UpdateError::IntegrityMismatch("package size mismatch"));
    }
    Ok((total, encode_lower_hex(&hasher.finalize())))
}

fn parse_signature_bytes(raw: &[u8]) -> Result<(String, Signature), UpdateError> {
    if raw.len() as u64 > MAX_SIGNATURE_FILE_BYTES {
        return Err(UpdateError::UnsignedOrInvalidSignature);
    }
    let text = std::str::from_utf8(raw).map_err(|_| UpdateError::UnsignedOrInvalidSignature)?;
    let trimmed = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    let sig_bytes: [u8; 64] =
        decode_lower_hex_fixed(trimmed).map_err(|_| UpdateError::UnsignedOrInvalidSignature)?;
    Ok((trimmed.to_owned(), Signature::from_bytes(&sig_bytes)))
}

fn read_signature_file(path: &Path) -> Result<(String, Signature), UpdateError> {
    ensure_regular_file(path, Some(MAX_SIGNATURE_FILE_BYTES))?;
    let file = File::open(path).map_err(|e| UpdateError::Io(e.to_string()))?;
    let mut bytes = Vec::new();
    file.take(MAX_SIGNATURE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| UpdateError::Io(e.to_string()))?;
    parse_signature_bytes(&bytes)
}

fn verify_detached_signature(
    config: &UpdateConfig,
    offer: &UpdateOffer,
    sig: &Signature,
) -> Result<(), UpdateError> {
    let payload = signature_payload(
        &config.repository,
        &config.channel,
        &config.package_id,
        &offer.version,
        &offer.file_name,
        offer.size,
        &offer.sha256,
    )?;
    config
        .verifying_key
        .verify_strict(&payload, sig)
        .map_err(|_| UpdateError::UnsignedOrInvalidSignature)
}

fn parse_safe_zip_path(raw: &str) -> Result<(String, bool), UpdateError> {
    if raw.is_empty() || raw.contains(['\0', ':']) || raw.chars().any(|c| c.is_control()) {
        return Err(UpdateError::InvalidPackage("unsafe entry path in archive"));
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(UpdateError::InvalidPackage(
            "absolute entry path in archive",
        ));
    }
    let is_dir = normalized.ends_with('/');
    let trimmed = if is_dir {
        normalized.trim_end_matches('/')
    } else {
        normalized.as_str()
    };
    if trimmed.is_empty() || trimmed.ends_with(".__symlink") {
        return Err(UpdateError::InvalidPackage(
            "invalid or symlink entry in archive",
        ));
    }
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(UpdateError::InvalidPackage(
                "traversal or empty segment in archive",
            ));
        }
    }
    Ok((trimmed.to_owned(), is_dir))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn count_xml_element(xml: &str, name: &str) -> usize {
    let mut count = 0usize;
    let bytes = xml.as_bytes();
    let name_bytes = name.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"<!--") {
            if let Some(end) = find_bytes(&bytes[i + 4..], b"-->") {
                i += 4 + end + 3;
                continue;
            }
            break;
        }
        if bytes[i..].starts_with(b"<![CDATA[") {
            if let Some(end) = find_bytes(&bytes[i + 9..], b"]]>") {
                i += 9 + end + 3;
                continue;
            }
            break;
        }
        if bytes[i] == b'<'
            && bytes[i + 1..].starts_with(name_bytes)
            && bytes[i + 1 + name_bytes.len()..]
                .first()
                .is_some_and(|b| matches!(b, b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n'))
        {
            count += 1;
            i += 1 + name_bytes.len();
            continue;
        }
        i += 1;
    }
    count
}

fn parse_and_validate_manifest(
    xml: &str,
    config: &UpdateConfig,
    expected_version: &Version,
    layout: PlatformLayout,
) -> Result<(), UpdateError> {
    if xml.contains('\0') || xml.contains("<!DOCTYPE") || xml.contains("<!ENTITY") {
        return Err(UpdateError::InvalidPackage(
            "disallowed XML construct in manifest",
        ));
    }
    if count_xml_element(xml, "id") != 1 || count_xml_element(xml, "version") != 1 {
        return Err(UpdateError::InvalidPackage(
            "manifest must declare id and version once",
        ));
    }
    let main_exe_count = count_xml_element(xml, "mainExe");
    if (layout == PlatformLayout::Windows && main_exe_count != 1) || main_exe_count > 1 {
        return Err(UpdateError::InvalidPackage(
            "manifest mainExe element invalid",
        ));
    }
    let manifest = velopack::bundle::read_manifest_from_string(xml)
        .map_err(|_| UpdateError::InvalidPackage("failed to parse .nuspec manifest"))?;
    if manifest.id != config.package_id {
        return Err(UpdateError::InvalidPackage("manifest package id mismatch"));
    }
    if manifest.version != *expected_version {
        return Err(UpdateError::InvalidPackage("manifest version mismatch"));
    }
    if (layout == PlatformLayout::Windows || !manifest.main_exe.is_empty())
        && manifest.main_exe != config.main_exe
    {
        return Err(UpdateError::InvalidPackage("manifest mainExe mismatch"));
    }
    if !manifest.channel.is_empty() && manifest.channel != config.channel {
        return Err(UpdateError::InvalidPackage("manifest channel mismatch"));
    }
    Ok(())
}

fn split_parent_name(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some((parent, name)) => (parent, name),
        None => ("", path),
    }
}

fn is_valid_main_path(
    parent: &str,
    name: &str,
    expected_name: &str,
    layout: PlatformLayout,
) -> bool {
    if name != expected_name {
        return false;
    }
    let parts: Vec<&str> = if parent.is_empty() {
        vec![]
    } else {
        parent.split('/').collect()
    };
    match layout {
        PlatformLayout::Windows => parts.len() == 2 && parts[0] == "lib",
        PlatformLayout::MacOs => {
            parts.len() >= 4
                && parts[0] == "lib"
                && parts[parts.len() - 2] == "Contents"
                && parts[parts.len() - 1] == "MacOS"
        }
        PlatformLayout::Linux => {
            parts.len() >= 2 && parts[parts.len() - 2] == "usr" && parts[parts.len() - 1] == "bin"
        }
    }
}

fn is_valid_windows_updater_parent(parent: &str) -> bool {
    if parent.is_empty() || parent == "tools" {
        return true;
    }
    let parts: Vec<&str> = parent.split('/').collect();
    parts.len() == 2 && parts[0] == "lib"
}

fn verify_entry_non_empty<R: Read>(entry: &mut R, declared_size: u64) -> Result<(), UpdateError> {
    if declared_size == 0 {
        return Err(UpdateError::InvalidPackage("required binary is empty"));
    }
    let mut byte = [0u8; 1];
    let n = entry
        .read(&mut byte)
        .map_err(|_| UpdateError::InvalidPackage("failed reading required binary"))?;
    if n == 0 {
        return Err(UpdateError::InvalidPackage("required binary is empty"));
    }
    Ok(())
}

/// Validates a full `.nupkg` archive on disk for safe paths, manifest match, main binary,
/// `dotway-stdio` helper alongside the main binary, and updater helper binary.
/// Returns the lowercase SHA-256 hex digest of the updater binary inside the archive.
pub(crate) fn verify_archive_for_layout(
    package_path: &Path,
    config: &UpdateConfig,
    expected_version: &Version,
    layout: PlatformLayout,
) -> Result<String, UpdateError> {
    ensure_regular_file(package_path, Some(MAX_PACKAGE_BYTES))?;
    let file = File::open(package_path).map_err(|e| UpdateError::Io(e.to_string()))?;
    let mut archive =
        ZipArchive::new(file).map_err(|_| UpdateError::InvalidPackage("invalid zip archive"))?;
    if archive.is_empty() || archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(UpdateError::InvalidPackage(
            "archive entry count out of bounds",
        ));
    }

    let mut seen = HashSet::with_capacity(archive.len());
    let mut total_uncompressed = 0u64;
    let mut nuspec_idx = None;
    let mut main_entry: Option<(usize, String)> = None;
    let mut helper_entry: Option<(usize, String)> = None;
    let mut updater_entry: Option<(usize, String)> = None;

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|_| UpdateError::InvalidPackage("corrupt archive entry"))?;
        if entry.is_symlink()
            || entry
                .unix_mode()
                .is_some_and(|m| (m & 0o170000) == 0o120000)
        {
            return Err(UpdateError::InvalidPackage(
                "archive contains symlink entry",
            ));
        }
        let (clean, is_dir) = parse_safe_zip_path(entry.name())?;
        let dedup_key = if layout == PlatformLayout::Windows {
            clean.to_ascii_lowercase()
        } else {
            clean.clone()
        };
        if !seen.insert(dedup_key) {
            return Err(UpdateError::InvalidPackage("duplicate path in archive"));
        }
        if is_dir || entry.is_dir() {
            continue;
        }
        total_uncompressed = total_uncompressed
            .checked_add(entry.size())
            .ok_or(UpdateError::InvalidPackage("archive size overflow"))?;
        if total_uncompressed > MAX_UNCOMPRESSED_BYTES {
            return Err(UpdateError::InvalidPackage(
                "archive exceeds uncompressed size limit",
            ));
        }

        let (parent, name) = split_parent_name(&clean);
        let is_nuspec = if layout == PlatformLayout::Windows {
            name.to_ascii_lowercase().ends_with(".nuspec")
        } else {
            name.ends_with(".nuspec")
        };
        if is_nuspec && nuspec_idx.replace(i).is_some() {
            return Err(UpdateError::InvalidPackage("multiple .nuspec manifests"));
        }
        if name == config.main_exe && is_valid_main_path(parent, name, &config.main_exe, layout) {
            if main_entry.replace((i, parent.to_owned())).is_some() {
                return Err(UpdateError::InvalidPackage("multiple main executables"));
            }
        } else if name == config.helper_exe
            && helper_entry.replace((i, parent.to_owned())).is_some()
        {
            return Err(UpdateError::InvalidPackage("multiple helper executables"));
        }
        if layout == PlatformLayout::Windows && name.to_ascii_lowercase().ends_with("squirrel.exe")
        {
            if name != config.updater_exe || !is_valid_windows_updater_parent(parent) {
                return Err(UpdateError::InvalidPackage("unexpected Squirrel.exe entry"));
            }
            if updater_entry.replace((i, parent.to_owned())).is_some() {
                return Err(UpdateError::InvalidPackage("multiple updater binaries"));
            }
        } else if layout != PlatformLayout::Windows
            && name == config.updater_exe
            && updater_entry.replace((i, parent.to_owned())).is_some()
        {
            return Err(UpdateError::InvalidPackage("multiple updater binaries"));
        }
    }

    let nuspec_idx = nuspec_idx.ok_or(UpdateError::InvalidPackage("missing .nuspec manifest"))?;
    let (main_idx, main_parent) =
        main_entry.ok_or(UpdateError::InvalidPackage("missing main executable"))?;
    let (helper_idx, helper_parent) =
        helper_entry.ok_or(UpdateError::InvalidPackage("missing dotway-stdio helper"))?;
    if helper_parent != main_parent {
        return Err(UpdateError::InvalidPackage(
            "helper must be beside main executable",
        ));
    }
    let (updater_idx, updater_parent) =
        updater_entry.ok_or(UpdateError::InvalidPackage("missing updater binary"))?;
    if layout != PlatformLayout::Windows && updater_parent != main_parent {
        return Err(UpdateError::InvalidPackage(
            "updater must be beside main executable",
        ));
    }

    {
        let entry = archive
            .by_index(nuspec_idx)
            .map_err(|_| UpdateError::InvalidPackage("cannot read .nuspec"))?;
        if entry.size() > MAX_MANIFEST_BYTES {
            return Err(UpdateError::InvalidPackage(".nuspec exceeds size limit"));
        }
        let mut xml = String::new();
        entry
            .take(MAX_MANIFEST_BYTES + 1)
            .read_to_string(&mut xml)
            .map_err(|_| UpdateError::InvalidPackage("invalid .nuspec encoding"))?;
        if xml.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(UpdateError::InvalidPackage(".nuspec exceeds size limit"));
        }
        parse_and_validate_manifest(&xml, config, expected_version, layout)?;
    }
    {
        let mut entry = archive
            .by_index(main_idx)
            .map_err(|_| UpdateError::InvalidPackage("cannot read main executable"))?;
        let declared = entry.size();
        verify_entry_non_empty(&mut entry, declared)?;
    }
    {
        let mut entry = archive
            .by_index(helper_idx)
            .map_err(|_| UpdateError::InvalidPackage("cannot read helper executable"))?;
        let declared = entry.size();
        verify_entry_non_empty(&mut entry, declared)?;
    }
    let updater_sha256 = {
        let entry = archive
            .by_index(updater_idx)
            .map_err(|_| UpdateError::InvalidPackage("cannot read updater binary"))?;
        let declared = entry.size();
        if declared == 0 || declared > MAX_UPDATER_BYTES {
            return Err(UpdateError::InvalidPackage(
                "updater binary size out of bounds",
            ));
        }
        let mut hasher = Sha256::new();
        let mut limited = entry.take(MAX_UPDATER_BYTES + 1);
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = limited
                .read(&mut buf)
                .map_err(|_| UpdateError::InvalidPackage("failed reading updater binary"))?;
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .ok_or(UpdateError::InvalidPackage("updater binary size overflow"))?;
            if total > MAX_UPDATER_BYTES {
                return Err(UpdateError::InvalidPackage(
                    "updater binary exceeds size limit",
                ));
            }
            hasher.update(&buf[..n]);
        }
        if total == 0 {
            return Err(UpdateError::InvalidPackage("updater binary is empty"));
        }
        encode_lower_hex(&hasher.finalize())
    };
    Ok(updater_sha256)
}

fn validate_offer_fields(
    config: &UpdateConfig,
    current_version: &Version,
    offer: &UpdateOffer,
) -> Result<(), UpdateError> {
    if offer.repository != config.repository
        || offer.channel != config.channel
        || offer.package_id != config.package_id
    {
        return Err(UpdateError::InvalidPackage(
            "offer does not match updater configuration",
        ));
    }
    if !config.allow_prerelease && !offer.version.pre.is_empty() {
        return Err(UpdateError::DowngradeRejected);
    }
    if offer.version <= *current_version {
        return Err(UpdateError::DowngradeRejected);
    }
    validate_full_package_filename(&offer.file_name)?;
    if offer.size == 0 || offer.size > MAX_PACKAGE_BYTES {
        return Err(UpdateError::IntegrityMismatch("package size out of bounds"));
    }
    decode_lower_hex_fixed::<32>(&offer.sha256)
        .map_err(|_| UpdateError::IntegrityMismatch("missing or invalid SHA-256 digest"))?;
    let _ = signature_payload(
        &offer.repository,
        &offer.channel,
        &offer.package_id,
        &offer.version,
        &offer.file_name,
        offer.size,
        &offer.sha256,
    )?;
    Ok(())
}

fn verify_staged_files(
    config: &UpdateConfig,
    offer: &UpdateOffer,
    package_path: &Path,
    signature_path: &Path,
    layout: PlatformLayout,
) -> Result<String, UpdateError> {
    let (_, actual_sha) = hash_regular_file(package_path, Some(offer.size))?;
    if actual_sha != offer.sha256 {
        return Err(UpdateError::IntegrityMismatch("package SHA-256 mismatch"));
    }
    let (_, sig) = read_signature_file(signature_path)?;
    verify_detached_signature(config, offer, &sig)?;
    verify_archive_for_layout(package_path, config, &offer.version, layout)
}

#[derive(Default)]
struct VerificationState {
    last_error: Option<UpdateError>,
    saw_any_assets: bool,
    verified_download: Option<(Vec<u8>, String)>,
}

#[derive(Clone)]
struct VerifiedSource<S> {
    inner: S,
    config: UpdateConfig,
    current_version: Version,
    layout: PlatformLayout,
    expected_offer: Option<UpdateOffer>,
    state: Arc<Mutex<VerificationState>>,
}

impl<S> VerifiedSource<S> {
    fn fail(&self, err: UpdateError) -> velopack::Error {
        let msg = err.user_message().to_owned();
        if let Ok(mut guard) = self.state.lock() {
            guard.last_error = Some(err);
        }
        velopack::Error::Other(msg)
    }

    fn take_error(&self) -> Option<UpdateError> {
        self.state.lock().ok().and_then(|mut g| g.last_error.take())
    }
}

impl<S: UpdateSource> UpdateSource for VerifiedSource<S> {
    fn get_release_feed(
        &self,
        channel: &str,
        app: &Manifest,
        staged_user_id: &str,
    ) -> Result<VelopackAssetFeed, velopack::Error> {
        let feed = self
            .inner
            .get_release_feed(channel, app, staged_user_id)
            .map_err(|e| self.fail(map_velopack_error(e)))?;
        if let Ok(mut guard) = self.state.lock() {
            guard.saw_any_assets = !feed.Assets.is_empty();
        }
        let mut accepted = Vec::new();
        let mut newer_full_versions = HashSet::new();
        let mut newer_delta_versions = HashSet::new();

        for asset in feed.Assets {
            if asset.PackageId != self.config.package_id {
                continue;
            }
            let version = match Version::parse(&asset.Version) {
                Ok(v) => v,
                Err(_) if asset.Type.eq_ignore_ascii_case("Full") => {
                    return Err(self.fail(UpdateError::InvalidPackage("invalid release version")));
                }
                Err(_) => continue,
            };
            if !self.config.allow_prerelease && !version.pre.is_empty() {
                continue;
            }
            if version <= self.current_version {
                continue;
            }
            if asset.Type.eq_ignore_ascii_case("Delta") {
                newer_delta_versions.insert(version);
                continue;
            }
            if !asset.Type.eq_ignore_ascii_case("Full") {
                continue;
            }
            if let Err(err) = validate_full_package_filename(&asset.FileName) {
                return Err(self.fail(err));
            }
            if asset.Size == 0 || asset.Size > MAX_PACKAGE_BYTES {
                return Err(self.fail(UpdateError::IntegrityMismatch("package size out of bounds")));
            }
            if decode_lower_hex_fixed::<32>(&asset.SHA256).is_err() {
                return Err(self.fail(UpdateError::IntegrityMismatch(
                    "missing or invalid SHA-256 digest",
                )));
            }
            if let Err(err) = signature_payload(
                &self.config.repository,
                &self.config.channel,
                &asset.PackageId,
                &version,
                &asset.FileName,
                asset.Size,
                &asset.SHA256,
            ) {
                return Err(self.fail(err));
            }
            newer_full_versions.insert(version);
            accepted.push(VelopackAsset {
                SHA1: String::new(),
                NotesHtml: String::new(),
                ..asset
            });
        }
        if accepted.is_empty()
            && newer_delta_versions
                .iter()
                .any(|v| !newer_full_versions.contains(v))
        {
            return Err(self.fail(UpdateError::InvalidPackage(
                "release feed has no full package for the update",
            )));
        }
        Ok(VelopackAssetFeed { Assets: accepted })
    }

    fn download_release_entry(
        &self,
        asset: &VelopackAsset,
        local_file: &Path,
        progress_sender: Option<Sender<i16>>,
    ) -> Result<(), velopack::Error> {
        let Some(offer) = &self.expected_offer else {
            return Err(self.fail(UpdateError::ApprovalMismatch));
        };
        if asset.PackageId != offer.package_id
            || asset.Version != offer.version.to_string()
            || !asset.Type.eq_ignore_ascii_case("Full")
            || asset.FileName != offer.file_name
            || asset.Size != offer.size
            || asset.SHA256 != offer.sha256
        {
            return Err(self.fail(UpdateError::InvalidPackage("download asset mismatch")));
        }
        if let Err(err) = ensure_absent_or_regular(local_file) {
            return Err(self.fail(err));
        }
        let parent = local_file
            .parent()
            .ok_or_else(|| self.fail(UpdateError::UnsafePath("missing package directory")))?;
        let sig_partial = parent.join(format!("{}.sig.partial", offer.file_name));
        if let Err(err) = remove_if_regular(&sig_partial) {
            return Err(self.fail(err));
        }

        let result = (|| -> Result<(Vec<u8>, String), UpdateError> {
            self.inner
                .download_release_entry(asset, local_file, progress_sender)
                .map_err(map_velopack_error)?;
            let (_, actual_sha) = hash_regular_file(local_file, Some(offer.size))?;
            if actual_sha != offer.sha256 {
                return Err(UpdateError::IntegrityMismatch(
                    "downloaded package SHA-256 mismatch",
                ));
            }
            let sig_asset = VelopackAsset {
                PackageId: offer.package_id.clone(),
                Version: offer.version.to_string(),
                Type: "Signature".to_owned(),
                FileName: format!("{}.sig", offer.file_name),
                ..Default::default()
            };
            self.inner
                .download_release_entry(&sig_asset, &sig_partial, None)
                .map_err(|_| UpdateError::UnsignedOrInvalidSignature)?;
            let (sig_hex, sig) = read_signature_file(&sig_partial)?;
            verify_detached_signature(&self.config, offer, &sig)?;
            let updater_sha256 =
                verify_archive_for_layout(local_file, &self.config, &offer.version, self.layout)?;
            Ok((sig_hex.into_bytes(), updater_sha256))
        })();

        let _ = remove_if_regular(&sig_partial);
        match result {
            Ok(verified) => {
                if let Ok(mut guard) = self.state.lock() {
                    guard.verified_download = Some(verified);
                }
                Ok(())
            }
            Err(err) => {
                let _ = remove_if_regular(local_file);
                Err(self.fail(err))
            }
        }
    }
}

fn map_velopack_error(err: velopack::Error) -> UpdateError {
    match err {
        velopack::Error::NotInstalled(_) => UpdateError::NotInstalled,
        velopack::Error::Io(e) => UpdateError::Io(e.to_string()),
        velopack::Error::Network(e) => UpdateError::Network(e.to_string()),
        other => UpdateError::Backend(other.to_string()),
    }
}

fn write_file_atomic(target: &Path, temp: &Path, bytes: &[u8]) -> Result<(), UpdateError> {
    ensure_absent_or_regular(target)?;
    remove_if_regular(temp)?;
    let mut f = File::create(temp).map_err(|e| UpdateError::Io(e.to_string()))?;
    f.write_all(bytes)
        .map_err(|e| UpdateError::Io(e.to_string()))?;
    f.sync_all().map_err(|e| UpdateError::Io(e.to_string()))?;
    drop(f);
    fs::rename(temp, target).map_err(|e| {
        let _ = remove_if_regular(temp);
        UpdateError::Io(e.to_string())
    })
}

fn resolve_paths(
    locator_config: Option<VelopackLocatorConfig>,
) -> Result<(VelopackLocator, Option<VelopackLocatorConfig>), UpdateError> {
    match locator_config {
        Some(cfg) => {
            let locator = VelopackLocator::new(&cfg).map_err(map_velopack_error)?;
            let mut resolved = cfg;
            resolved.PackagesDir = locator.get_packages_dir();
            resolved.UpdateExePath = locator.get_update_path();
            Ok((locator, Some(resolved)))
        }
        None => {
            let locator =
                velopack::locator::auto_locate_app_manifest(LocationContext::FromCurrentExe)
                    .map_err(map_velopack_error)?;
            Ok((locator, None))
        }
    }
}

fn update_options(config: &UpdateConfig) -> UpdateOptions {
    UpdateOptions {
        AllowVersionDowngrade: false,
        ExplicitChannel: Some(config.channel.clone()),
        MaximumDeltasBeforeFallback: -1,
    }
}

/// Runs Velopack startup hooks with automatic startup application explicitly disabled.
pub fn handle_startup_hooks() {
    velopack::VelopackApp::build()
        .set_auto_apply_on_startup(false)
        .run();
}

/// Explicit, signed full-package updater wrapping Velopack's `UpdateManager`.
pub struct Updater<S = GithubSource> {
    config: UpdateConfig,
    source: S,
    locator_config: Option<VelopackLocatorConfig>,
    current_version: Version,
    packages_dir: PathBuf,
    update_exe_path: PathBuf,
    layout: PlatformLayout,
}

impl Updater<GithubSource> {
    /// Creates an updater from compile-time `DOTWAY_UPDATE_*` settings and auto-located install paths.
    pub fn from_build_env() -> Result<Self, UpdateError> {
        let config = UpdateConfig::from_build_env()?;
        Self::with_github(config, None)
    }

    /// Creates an updater targeting GitHub Releases with an explicit validated configuration.
    pub fn with_github(
        config: UpdateConfig,
        locator_config: Option<VelopackLocatorConfig>,
    ) -> Result<Self, UpdateError> {
        let source = GithubSource::new(config.repository(), None, config.allow_prerelease());
        Self::with_source(config, source, locator_config)
    }
}

impl<S: UpdateSource + Clone + 'static> Updater<S> {
    /// Creates an updater backed by any Velopack `UpdateSource` (used by offline tests).
    pub fn with_source(
        config: UpdateConfig,
        source: S,
        locator_config: Option<VelopackLocatorConfig>,
    ) -> Result<Self, UpdateError> {
        let (locator, resolved_cfg) = resolve_paths(locator_config)?;
        Ok(Self {
            config,
            source,
            locator_config: resolved_cfg,
            current_version: locator.get_manifest_version(),
            packages_dir: locator.get_packages_dir(),
            update_exe_path: locator.get_update_path(),
            layout: PlatformLayout::current(),
        })
    }

    pub fn current_version(&self) -> &Version {
        &self.current_version
    }
    pub fn config(&self) -> &UpdateConfig {
        &self.config
    }
    pub fn packages_dir(&self) -> &Path {
        &self.packages_dir
    }
    pub fn update_exe_path(&self) -> &Path {
        &self.update_exe_path
    }

    fn manager_with(&self, source: VerifiedSource<S>) -> Result<UpdateManager, UpdateError> {
        UpdateManager::new(
            source,
            Some(update_options(&self.config)),
            self.locator_config.clone(),
        )
        .map_err(map_velopack_error)
    }

    fn cleanup_stale_signatures(&self) {
        let Ok(entries) = fs::read_dir(&self.packages_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".sig") || name.ends_with(".sig.partial") {
                let _ = remove_if_regular(&entry.path());
            }
        }
    }

    /// Explicitly checks for a newer full package release.
    pub fn check_for_updates(&self) -> Result<UpdateAvailability, UpdateError> {
        let state = Arc::new(Mutex::new(VerificationState::default()));
        let verified = VerifiedSource {
            inner: self.source.clone(),
            config: self.config.clone(),
            current_version: self.current_version.clone(),
            layout: self.layout,
            expected_offer: None,
            state: Arc::clone(&state),
        };
        let manager = self.manager_with(verified.clone())?;
        match manager.check_for_updates() {
            Ok(UpdateCheck::RemoteIsEmpty) => {
                let saw_any = state.lock().map(|g| g.saw_any_assets).unwrap_or(false);
                if saw_any {
                    Ok(UpdateAvailability::UpToDate {
                        current_version: self.current_version.clone(),
                    })
                } else {
                    Ok(UpdateAvailability::NoReleases {
                        current_version: self.current_version.clone(),
                    })
                }
            }
            Ok(UpdateCheck::NoUpdateAvailable) => Ok(UpdateAvailability::UpToDate {
                current_version: self.current_version.clone(),
            }),
            Ok(UpdateCheck::UpdateAvailable(info)) => {
                if info.IsDowngrade || info.BaseRelease.is_some() || !info.DeltasToTarget.is_empty()
                {
                    return Err(UpdateError::InvalidPackage(
                        "only full upgrades are allowed",
                    ));
                }
                let target = info.TargetFullRelease;
                let version = Version::parse(&target.Version)
                    .map_err(|_| UpdateError::InvalidPackage("invalid release version"))?;
                let offer = UpdateOffer {
                    repository: self.config.repository.clone(),
                    channel: self.config.channel.clone(),
                    package_id: target.PackageId,
                    current_version: self.current_version.clone(),
                    version,
                    file_name: target.FileName,
                    size: target.Size,
                    sha256: target.SHA256,
                    notes_markdown: target.NotesMarkdown,
                };
                validate_offer_fields(&self.config, &self.current_version, &offer)?;
                Ok(UpdateAvailability::Available(offer))
            }
            Err(err) => Err(verified
                .take_error()
                .unwrap_or_else(|| map_velopack_error(err))),
        }
    }

    /// Downloads, verifies (SHA-256, size, Ed25519 signature, archive layout incl. helper),
    /// and stages a user-approved update package.
    pub fn download_and_verify(
        &self,
        offer: &UpdateOffer,
        approval: &UserApproval,
        progress: Option<Sender<i16>>,
    ) -> Result<StagedUpdate, UpdateError> {
        if !approval.matches(offer) {
            return Err(UpdateError::ApprovalMismatch);
        }
        validate_offer_fields(&self.config, &self.current_version, offer)?;
        if let Ok(meta) = fs::symlink_metadata(&self.packages_dir)
            && meta.file_type().is_symlink()
        {
            return Err(UpdateError::UnsafePath("packages directory is a symlink"));
        }
        fs::create_dir_all(&self.packages_dir).map_err(|e| UpdateError::Io(e.to_string()))?;

        let final_path = self.packages_dir.join(&offer.file_name);
        let partial_path = final_path.with_extension("partial");
        let sig_path = self.packages_dir.join(format!("{}.sig", offer.file_name));
        let sig_partial = self
            .packages_dir
            .join(format!("{}.sig.partial", offer.file_name));

        // Defeat Velopack's skip-if-exists check and refuse symlink targets.
        remove_if_regular(&final_path)?;
        remove_if_regular(&partial_path)?;
        remove_if_regular(&sig_path)?;
        remove_if_regular(&sig_partial)?;
        self.cleanup_stale_signatures();

        let state = Arc::new(Mutex::new(VerificationState::default()));
        let verified = VerifiedSource {
            inner: self.source.clone(),
            config: self.config.clone(),
            current_version: self.current_version.clone(),
            layout: self.layout,
            expected_offer: Some(offer.clone()),
            state: Arc::clone(&state),
        };
        let manager = self.manager_with(verified.clone())?;
        let info = UpdateInfo {
            TargetFullRelease: offer.to_asset(),
            BaseRelease: None,
            DeltasToTarget: Vec::new(),
            IsDowngrade: false,
        };

        let cleanup_all = || {
            let _ = remove_if_regular(&final_path);
            let _ = remove_if_regular(&partial_path);
            let _ = remove_if_regular(&sig_path);
            let _ = remove_if_regular(&sig_partial);
        };

        if let Err(err) = manager.download_updates(&info, progress) {
            cleanup_all();
            return Err(verified
                .take_error()
                .unwrap_or_else(|| map_velopack_error(err)));
        }
        let Some((sig_bytes, updater_sha256)) = state
            .lock()
            .ok()
            .and_then(|mut g| g.verified_download.take())
        else {
            cleanup_all();
            return Err(UpdateError::UnsignedOrInvalidSignature);
        };

        let post_check = (|| -> Result<(), UpdateError> {
            write_file_atomic(&sig_path, &sig_partial, &sig_bytes)?;
            let recomputed_updater_sha =
                verify_staged_files(&self.config, offer, &final_path, &sig_path, self.layout)?;
            if recomputed_updater_sha != updater_sha256 {
                return Err(UpdateError::IntegrityMismatch("updater digest changed"));
            }
            if self.layout == PlatformLayout::Windows {
                let (_, on_disk_updater_sha) = hash_regular_file(&self.update_exe_path, None)?;
                if on_disk_updater_sha != updater_sha256 {
                    return Err(UpdateError::IntegrityMismatch(
                        "installed Update.exe does not match signed package",
                    ));
                }
            } else {
                ensure_regular_file(&self.update_exe_path, None)?;
            }
            Ok(())
        })();

        if let Err(err) = post_check {
            cleanup_all();
            return Err(err);
        }

        Ok(StagedUpdate {
            offer: offer.clone(),
            package_path: final_path,
            signature_path: sig_path,
            updater_sha256,
        })
    }

    /// Re-verifies user approval, package, signature, archive contents (incl. helper), and
    /// updater binary integrity without launching anything.
    pub fn verify_before_apply(
        &self,
        staged: &StagedUpdate,
        approval: &UserApproval,
    ) -> Result<VerifiedPackage, UpdateError> {
        if !approval.matches(&staged.offer) {
            return Err(UpdateError::ApprovalMismatch);
        }
        validate_offer_fields(&self.config, &self.current_version, &staged.offer)?;
        let expected_pkg = self.packages_dir.join(&staged.offer.file_name);
        let expected_sig = self
            .packages_dir
            .join(format!("{}.sig", staged.offer.file_name));
        if staged.package_path != expected_pkg || staged.signature_path != expected_sig {
            return Err(UpdateError::UnsafePath(
                "staged paths do not match packages dir",
            ));
        }
        let updater_sha256 = verify_staged_files(
            &self.config,
            &staged.offer,
            &staged.package_path,
            &staged.signature_path,
            self.layout,
        )?;
        if updater_sha256 != staged.updater_sha256 {
            return Err(UpdateError::IntegrityMismatch("updater digest changed"));
        }
        if self.layout == PlatformLayout::Windows {
            let (_, on_disk_updater_sha) = hash_regular_file(&self.update_exe_path, None)?;
            if on_disk_updater_sha != updater_sha256 {
                return Err(UpdateError::IntegrityMismatch(
                    "installed Update.exe does not match signed package",
                ));
            }
        } else {
            ensure_regular_file(&self.update_exe_path, None)?;
        }
        Ok(VerifiedPackage {
            version: staged.offer.version.clone(),
            package_sha256: staged.offer.sha256.clone(),
            updater_sha256,
        })
    }

    /// Re-verifies everything via [`Self::verify_before_apply`] and asks Velopack's updater
    /// helper to wait for this process to exit before applying the update. The caller must
    /// stop owned processes and exit after `Ok(())`.
    pub fn wait_exit_then_apply(
        &self,
        staged: &StagedUpdate,
        approval: &UserApproval,
        restart: bool,
        restart_args: &[String],
    ) -> Result<(), UpdateError> {
        let _verified = self.verify_before_apply(staged, approval)?;
        if restart_args.iter().any(|arg| arg.contains('\0')) {
            return Err(UpdateError::InvalidConfiguration(
                "NUL byte in restart args",
            ));
        }
        let verified = VerifiedSource {
            inner: self.source.clone(),
            config: self.config.clone(),
            current_version: self.current_version.clone(),
            layout: self.layout,
            expected_offer: Some(staged.offer.clone()),
            state: Arc::default(),
        };
        let manager = self.manager_with(verified)?;
        manager
            .wait_exit_then_apply_updates(staged.offer.to_asset(), false, restart, restart_args)
            .map_err(map_velopack_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use velopack::sources::FileSource;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    const TEST_REPO: &str = "https://github.com/dotway-test/dotway";
    const TEST_PACKAGE_ID: &str = "DotWay";
    const TEST_CHANNEL: &str = velopack::constants::DEFAULT_CHANNEL_NAME;

    fn sha256_file(path: &Path) -> (u64, String) {
        let bytes = fs::read(path).unwrap();
        let digest = Sha256::digest(&bytes);
        (bytes.len() as u64, encode_lower_hex(&digest))
    }

    fn test_signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn test_config(key: &SigningKey) -> UpdateConfig {
        let pub_hex = encode_lower_hex(&key.verifying_key().to_bytes());
        UpdateConfig::new(TEST_REPO, &pub_hex, TEST_PACKAGE_ID, TEST_CHANNEL).unwrap()
    }

    fn nuspec_xml(id: &str, version: &str, main_exe: &str, channel: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2010/07/nuspec.xsd">
  <metadata>
    <id>{id}</id>
    <version>{version}</version>
    <title>Dot Way</title>
    <authors>Dot Way</authors>
    <description>Dot Way fixture</description>
    <mainExe>{main_exe}</mainExe>
    <channel>{channel}</channel>
  </metadata>
</package>"#
        )
    }

    fn make_locator(root: &Path, current_version: &str, channel: &str) -> VelopackLocatorConfig {
        let current = root.join("current");
        let packages = root.join("packages");
        fs::create_dir_all(&current).unwrap();
        fs::create_dir_all(&packages).unwrap();
        let update_exe = root.join(DEFAULT_UPDATER_EXE);
        let manifest_path = current.join("sq.version");
        fs::write(&update_exe, b"initial-updater").unwrap();
        fs::write(
            &manifest_path,
            nuspec_xml(TEST_PACKAGE_ID, current_version, DEFAULT_MAIN_EXE, channel),
        )
        .unwrap();
        VelopackLocatorConfig {
            RootAppDir: root.to_path_buf(),
            UpdateExePath: update_exe,
            PackagesDir: packages,
            ManifestPath: manifest_path,
            CurrentBinaryDir: current,
            IsPortable: true,
        }
    }

    fn write_zip(path: &Path, entries: &[(&str, &[u8], Option<u32>)]) {
        let file = fs::File::create(path).unwrap();
        let mut writer = ZipWriter::new(file);
        for (name, bytes, unix_mode) in entries {
            if unix_mode.is_some_and(|m| (m & 0o170000) == 0o120000) {
                writer
                    .add_symlink(
                        *name,
                        std::str::from_utf8(bytes).unwrap(),
                        SimpleFileOptions::default(),
                    )
                    .unwrap();
                continue;
            }
            let mut opts = SimpleFileOptions::default();
            if let Some(mode) = unix_mode {
                opts = opts.unix_permissions(*mode);
            }
            writer.start_file(*name, opts).unwrap();
            writer.write_all(bytes).unwrap();
        }
        writer.finish().unwrap();
    }

    fn write_signed_full_release(
        feed_dir: &Path,
        key: &SigningKey,
        version: &str,
        repo: &str,
        channel: &str,
        package_id: &str,
    ) -> (String, PathBuf, Vec<u8>) {
        let file_name = format!("{package_id}-{version}-full.nupkg");
        let pkg_path = feed_dir.join(&file_name);
        let nuspec = nuspec_xml(package_id, version, DEFAULT_MAIN_EXE, channel);
        let updater_bytes = format!("updater-for-{version}").into_bytes();
        let (main_entry, helper_entry, updater_entry) = match PlatformLayout::current() {
            PlatformLayout::Windows => (
                format!("lib/app/{DEFAULT_MAIN_EXE}"),
                format!("lib/app/{DEFAULT_HELPER_EXE}"),
                DEFAULT_UPDATER_EXE.to_owned(),
            ),
            PlatformLayout::MacOs => (
                format!("lib/app/Dot Way.app/Contents/MacOS/{DEFAULT_MAIN_EXE}"),
                format!("lib/app/Dot Way.app/Contents/MacOS/{DEFAULT_HELPER_EXE}"),
                format!("lib/app/Dot Way.app/Contents/MacOS/{DEFAULT_UPDATER_EXE}"),
            ),
            PlatformLayout::Linux => (
                format!("usr/bin/{DEFAULT_MAIN_EXE}"),
                format!("usr/bin/{DEFAULT_HELPER_EXE}"),
                format!("usr/bin/{DEFAULT_UPDATER_EXE}"),
            ),
        };
        let nuspec_name = format!("{package_id}.nuspec");
        write_zip(
            &pkg_path,
            &[
                (&nuspec_name, nuspec.as_bytes(), None),
                (&main_entry, b"main-binary-fixture", None),
                (&helper_entry, b"helper-binary-fixture", None),
                (&updater_entry, &updater_bytes, None),
            ],
        );
        let (size, sha256) = sha256_file(&pkg_path);
        let parsed = Version::parse(version).unwrap();
        let payload = signature_payload(
            repo, channel, package_id, &parsed, &file_name, size, &sha256,
        )
        .unwrap();
        let sig_hex = encode_lower_hex(&key.sign(&payload).to_bytes());
        fs::write(feed_dir.join(format!("{file_name}.sig")), sig_hex).unwrap();
        let feed = VelopackAssetFeed {
            Assets: vec![VelopackAsset {
                PackageId: package_id.to_owned(),
                Version: version.to_owned(),
                Type: "Full".to_owned(),
                FileName: file_name.clone(),
                SHA1: String::new(),
                SHA256: sha256,
                Size: size,
                NotesMarkdown: "Bug fixes".to_owned(),
                NotesHtml: "<script>alert(1)</script>".to_owned(),
            }],
        };
        fs::write(
            feed_dir.join(format!("releases.{channel}.json")),
            serde_json::to_string(&feed).unwrap(),
        )
        .unwrap();
        (file_name, pkg_path, updater_bytes)
    }

    #[derive(Clone)]
    struct CountingSource<S> {
        inner: S,
        feed_calls: Arc<AtomicUsize>,
        download_calls: Arc<AtomicUsize>,
    }

    impl<S> CountingSource<S> {
        fn new(inner: S) -> Self {
            Self {
                inner,
                feed_calls: Arc::default(),
                download_calls: Arc::default(),
            }
        }
    }

    impl<S: UpdateSource> UpdateSource for CountingSource<S> {
        fn get_release_feed(
            &self,
            channel: &str,
            app: &Manifest,
            staged_user_id: &str,
        ) -> Result<VelopackAssetFeed, velopack::Error> {
            self.feed_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.get_release_feed(channel, app, staged_user_id)
        }

        fn download_release_entry(
            &self,
            asset: &VelopackAsset,
            local_file: &Path,
            progress_sender: Option<Sender<i16>>,
        ) -> Result<(), velopack::Error> {
            self.download_calls.fetch_add(1, Ordering::SeqCst);
            self.inner
                .download_release_entry(asset, local_file, progress_sender)
        }
    }

    #[derive(Clone)]
    struct StaticFeedSource(VelopackAssetFeed);

    impl UpdateSource for StaticFeedSource {
        fn get_release_feed(
            &self,
            _channel: &str,
            _app: &Manifest,
            _staged_user_id: &str,
        ) -> Result<VelopackAssetFeed, velopack::Error> {
            Ok(self.0.clone())
        }

        fn download_release_entry(
            &self,
            _asset: &VelopackAsset,
            _local_file: &Path,
            _progress_sender: Option<Sender<i16>>,
        ) -> Result<(), velopack::Error> {
            panic!("must never download during check-only tests")
        }
    }

    #[test]
    fn build_env_unconfigured_fails_closed() {
        assert!(CONFIGURED_REPOSITORY.is_none());
        assert!(CONFIGURED_PUBLIC_KEY.is_none());
        assert!(!UpdateConfig::is_configured());
        assert_eq!(
            UpdateConfig::from_build_env().unwrap_err(),
            UpdateError::NotConfigured
        );
        assert!(matches!(
            Updater::from_build_env(),
            Err(UpdateError::NotConfigured)
        ));
    }

    #[test]
    fn github_repo_url_validation() {
        assert_eq!(
            validate_github_repo_url("https://github.com/Acme-Org/DotWay_App").unwrap(),
            "https://github.com/Acme-Org/DotWay_App"
        );
        assert_eq!(
            validate_github_repo_url("https://github.com/acme/dotway/").unwrap(),
            "https://github.com/acme/dotway"
        );
        for bad in [
            "",
            "http://github.com/acme/dotway",
            "https://api.github.com/acme/dotway",
            "https://github.com.evil.example/acme/dotway",
            "https://gitlab.com/acme/dotway",
            "https://github.com:443/acme/dotway",
            "https://user:pass@github.com/acme/dotway",
            "https://github.com/acme/dotway?x=1",
            "https://github.com/acme/dotway#frag",
            "https://github.com/acme",
            "https://github.com/acme/dotway/extra",
            "https://github.com/acme/dotway.git",
            "https://github.com/../dotway",
            "https://github.com/acme/..",
            "https://github.com/acme\\dotway",
            "https://github.com/acme/dot bridge",
        ] {
            assert!(
                validate_github_repo_url(bad).is_err(),
                "expected reject for {bad:?}"
            );
        }
    }

    #[test]
    fn config_validation_rejects_bad_keys_and_names() {
        let key = test_signing_key(7);
        let pub_hex = encode_lower_hex(&key.verifying_key().to_bytes());
        assert!(UpdateConfig::new(TEST_REPO, &pub_hex, TEST_PACKAGE_ID, TEST_CHANNEL).is_ok());
        assert!(UpdateConfig::new(TEST_REPO, "", TEST_PACKAGE_ID, TEST_CHANNEL).is_err());
        assert!(
            UpdateConfig::new(
                TEST_REPO,
                &pub_hex.to_uppercase(),
                TEST_PACKAGE_ID,
                TEST_CHANNEL
            )
            .is_err()
        );
        assert!(UpdateConfig::new(TEST_REPO, "00", TEST_PACKAGE_ID, TEST_CHANNEL).is_err());
        assert!(UpdateConfig::new(TEST_REPO, &pub_hex, "../evil", TEST_CHANNEL).is_err());
        assert!(UpdateConfig::new(TEST_REPO, &pub_hex, TEST_PACKAGE_ID, "win\nprod").is_err());
        let cfg = test_config(&key);
        assert!(
            cfg.with_executables("a/b.exe", DEFAULT_HELPER_EXE, DEFAULT_UPDATER_EXE)
                .is_err()
        );
    }

    #[test]
    fn canonical_payload_binds_fields_and_rejects_control_chars() {
        let v = Version::parse("0.2.0").unwrap();
        let sha = "ab".repeat(32);
        let bytes = signature_payload(
            TEST_REPO,
            TEST_CHANNEL,
            TEST_PACKAGE_ID,
            &v,
            "DotWay-0.2.0-full.nupkg",
            42,
            &sha,
        )
        .unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("dotbridge-update-v1\n"));
        assert!(text.contains(&format!("repository={TEST_REPO}\n")));
        assert!(text.contains(&format!("channel={TEST_CHANNEL}\n")));
        assert!(text.contains(&format!("package_id={TEST_PACKAGE_ID}\n")));
        assert!(text.contains("version=0.2.0\n"));
        assert!(text.contains("file_name=DotWay-0.2.0-full.nupkg\n"));
        assert!(text.contains("size=42\n"));
        assert!(text.contains(&format!("sha256={sha}\n")));
        assert!(
            signature_payload(
                TEST_REPO,
                "win\nevil=1",
                TEST_PACKAGE_ID,
                &v,
                "DotWay-0.2.0-full.nupkg",
                42,
                &sha,
            )
            .is_err()
        );
    }

    #[test]
    fn check_handles_empty_up_to_date_delta_only_and_prefers_full() {
        let dir = tempfile::tempdir().unwrap();
        let key = test_signing_key(1);
        let cfg = test_config(&key);
        let loc = make_locator(dir.path(), "0.2.0", TEST_CHANNEL);

        let empty = Updater::with_source(
            cfg.clone(),
            StaticFeedSource(VelopackAssetFeed { Assets: vec![] }),
            Some(loc.clone()),
        )
        .unwrap();
        assert_eq!(
            empty.check_for_updates().unwrap(),
            UpdateAvailability::NoReleases {
                current_version: Version::parse("0.2.0").unwrap()
            }
        );

        let older = VelopackAsset {
            PackageId: TEST_PACKAGE_ID.into(),
            Version: "0.1.9".into(),
            Type: "Full".into(),
            FileName: "DotWay-0.1.9-full.nupkg".into(),
            SHA256: "11".repeat(32),
            Size: 100,
            ..Default::default()
        };
        let same = VelopackAsset {
            Version: "0.2.0".into(),
            FileName: "DotWay-0.2.0-full.nupkg".into(),
            ..older.clone()
        };
        let up_to_date = Updater::with_source(
            cfg.clone(),
            StaticFeedSource(VelopackAssetFeed {
                Assets: vec![older, same],
            }),
            Some(loc.clone()),
        )
        .unwrap();
        assert_eq!(
            up_to_date.check_for_updates().unwrap(),
            UpdateAvailability::UpToDate {
                current_version: Version::parse("0.2.0").unwrap()
            }
        );

        let delta_only = VelopackAsset {
            PackageId: TEST_PACKAGE_ID.into(),
            Version: "0.3.0".into(),
            Type: "Delta".into(),
            FileName: "DotWay-0.3.0-delta.nupkg".into(),
            SHA256: "22".repeat(32),
            Size: 50,
            ..Default::default()
        };
        let delta_updater = Updater::with_source(
            cfg.clone(),
            StaticFeedSource(VelopackAssetFeed {
                Assets: vec![delta_only.clone()],
            }),
            Some(loc.clone()),
        )
        .unwrap();
        assert!(matches!(
            delta_updater.check_for_updates(),
            Err(UpdateError::InvalidPackage(_))
        ));

        let full = VelopackAsset {
            PackageId: TEST_PACKAGE_ID.into(),
            Version: "0.3.0".into(),
            Type: "Full".into(),
            FileName: "DotWay-0.3.0-full.nupkg".into(),
            SHA256: "33".repeat(32),
            Size: 500,
            NotesMarkdown: "Release 0.3.0".into(),
            NotesHtml: "<script>bad</script>".into(),
            ..Default::default()
        };
        let mixed = Updater::with_source(
            cfg,
            StaticFeedSource(VelopackAssetFeed {
                Assets: vec![delta_only, full],
            }),
            Some(loc),
        )
        .unwrap();
        match mixed.check_for_updates().unwrap() {
            UpdateAvailability::Available(offer) => {
                assert_eq!(offer.version, Version::parse("0.3.0").unwrap());
                assert_eq!(offer.file_name, "DotWay-0.3.0-full.nupkg");
                assert_eq!(offer.sha256, "33".repeat(32));
                assert_eq!(offer.notes_markdown, "Release 0.3.0");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn check_rejects_sha1_only_bad_size_prerelease_and_unsafe_filename() {
        let dir = tempfile::tempdir().unwrap();
        let key = test_signing_key(2);
        let cfg = test_config(&key);
        let loc = make_locator(dir.path(), "0.1.0", TEST_CHANNEL);

        let cases = [
            VelopackAsset {
                PackageId: TEST_PACKAGE_ID.into(),
                Version: "0.2.0".into(),
                Type: "Full".into(),
                FileName: "DotWay-0.2.0-full.nupkg".into(),
                SHA1: "aa".repeat(20),
                SHA256: String::new(),
                Size: 100,
                ..Default::default()
            },
            VelopackAsset {
                PackageId: TEST_PACKAGE_ID.into(),
                Version: "0.2.0".into(),
                Type: "Full".into(),
                FileName: "DotWay-0.2.0-full.nupkg".into(),
                SHA256: "AA".repeat(32),
                Size: 100,
                ..Default::default()
            },
            VelopackAsset {
                PackageId: TEST_PACKAGE_ID.into(),
                Version: "0.2.0".into(),
                Type: "Full".into(),
                FileName: "DotWay-0.2.0-full.nupkg".into(),
                SHA256: "bb".repeat(32),
                Size: 0,
                ..Default::default()
            },
            VelopackAsset {
                PackageId: TEST_PACKAGE_ID.into(),
                Version: "0.2.0".into(),
                Type: "Full".into(),
                FileName: "DotWay-0.2.0-full.nupkg".into(),
                SHA256: "bb".repeat(32),
                Size: MAX_PACKAGE_BYTES + 1,
                ..Default::default()
            },
            VelopackAsset {
                PackageId: TEST_PACKAGE_ID.into(),
                Version: "0.2.0".into(),
                Type: "Full".into(),
                FileName: "../DotWay-0.2.0-full.nupkg".into(),
                SHA256: "bb".repeat(32),
                Size: 100,
                ..Default::default()
            },
            VelopackAsset {
                PackageId: TEST_PACKAGE_ID.into(),
                Version: "0.2.0".into(),
                Type: "Full".into(),
                FileName: "DotWay-0.2.0-delta.nupkg".into(),
                SHA256: "bb".repeat(32),
                Size: 100,
                ..Default::default()
            },
        ];
        for asset in cases {
            let updater = Updater::with_source(
                cfg.clone(),
                StaticFeedSource(VelopackAssetFeed {
                    Assets: vec![asset.clone()],
                }),
                Some(loc.clone()),
            )
            .unwrap();
            assert!(
                updater.check_for_updates().is_err(),
                "expected error for {asset:?}"
            );
        }

        let prerelease = VelopackAsset {
            PackageId: TEST_PACKAGE_ID.into(),
            Version: "0.2.0-rc.1".into(),
            Type: "Full".into(),
            FileName: "DotWay-0.2.0-rc.1-full.nupkg".into(),
            SHA256: "cc".repeat(32),
            Size: 100,
            ..Default::default()
        };
        let updater = Updater::with_source(
            cfg,
            StaticFeedSource(VelopackAssetFeed {
                Assets: vec![prerelease],
            }),
            Some(loc),
        )
        .unwrap();
        assert!(matches!(
            updater.check_for_updates().unwrap(),
            UpdateAvailability::UpToDate { .. }
        ));
    }

    #[test]
    fn offline_source_io_failures_survive_check_and_interrupted_download() {
        #[derive(Clone)]
        struct InterruptedSource(Option<FileSource>);

        impl UpdateSource for InterruptedSource {
            fn get_release_feed(
                &self,
                channel: &str,
                app: &Manifest,
                staged_user_id: &str,
            ) -> Result<VelopackAssetFeed, velopack::Error> {
                let Some(source) = &self.0 else {
                    return Err(velopack::Error::Io(std::io::Error::other(
                        "feed unavailable",
                    )));
                };
                source.get_release_feed(channel, app, staged_user_id)
            }

            fn download_release_entry(
                &self,
                _asset: &VelopackAsset,
                local_file: &Path,
                _progress_sender: Option<Sender<i16>>,
            ) -> Result<(), velopack::Error> {
                fs::write(local_file, b"incomplete").unwrap();
                Err(velopack::Error::Io(std::io::Error::other("write failed")))
            }
        }

        let install = tempfile::tempdir().unwrap();
        let feed = tempfile::tempdir().unwrap();
        let key = test_signing_key(3);
        let loc = make_locator(install.path(), "0.1.0", TEST_CHANNEL);
        write_signed_full_release(
            feed.path(),
            &key,
            "0.2.0",
            TEST_REPO,
            TEST_CHANNEL,
            TEST_PACKAGE_ID,
        );
        let offline = Updater::with_source(
            test_config(&key),
            InterruptedSource(None),
            Some(loc.clone()),
        )
        .unwrap();
        assert_eq!(
            offline.check_for_updates().unwrap_err(),
            UpdateError::Io("feed unavailable".into())
        );

        let source = InterruptedSource(Some(FileSource::new(feed.path())));
        let updater = Updater::with_source(test_config(&key), source, Some(loc)).unwrap();
        let UpdateAvailability::Available(offer) = updater.check_for_updates().unwrap() else {
            panic!("expected available update");
        };
        let approval = UserApproval::confirm(&offer);
        let err = updater
            .download_and_verify(&offer, &approval, None)
            .unwrap_err();
        assert_eq!(err, UpdateError::Io("write failed".into()));
        let package = updater.packages_dir().join(&offer.file_name);
        assert!(!package.exists());
        assert!(!package.with_extension("partial").exists());
    }

    #[test]
    fn download_requires_matching_user_approval_before_touching_source() {
        let install = tempfile::tempdir().unwrap();
        let feed_dir = tempfile::tempdir().unwrap();
        let key = test_signing_key(3);
        let cfg = test_config(&key);
        let loc = make_locator(install.path(), "0.1.0", TEST_CHANNEL);
        write_signed_full_release(
            feed_dir.path(),
            &key,
            "0.2.0",
            TEST_REPO,
            TEST_CHANNEL,
            TEST_PACKAGE_ID,
        );
        let source = CountingSource::new(FileSource::new(feed_dir.path()));
        let updater = Updater::with_source(cfg, source.clone(), Some(loc)).unwrap();
        let UpdateAvailability::Available(offer) = updater.check_for_updates().unwrap() else {
            panic!("expected available update");
        };
        let mut wrong_offer = offer.clone();
        wrong_offer.sha256 = "00".repeat(32);
        let wrong_approval = UserApproval::confirm(&wrong_offer);
        let before_downloads = source.download_calls.load(Ordering::SeqCst);
        let before_feeds = source.feed_calls.load(Ordering::SeqCst);
        assert_eq!(
            updater
                .download_and_verify(&offer, &wrong_approval, None)
                .unwrap_err(),
            UpdateError::ApprovalMismatch
        );
        assert_eq!(
            source.download_calls.load(Ordering::SeqCst),
            before_downloads
        );
        assert_eq!(source.feed_calls.load(Ordering::SeqCst), before_feeds);
    }

    #[test]
    fn download_verifies_signed_full_package_and_detects_pre_apply_tampering() {
        let install = tempfile::tempdir().unwrap();
        let feed_dir = tempfile::tempdir().unwrap();
        let key = test_signing_key(4);
        let cfg = test_config(&key);
        let loc = make_locator(install.path(), "0.1.0", TEST_CHANNEL);
        let (_, _, expected_updater_bytes) = write_signed_full_release(
            feed_dir.path(),
            &key,
            "0.2.0",
            TEST_REPO,
            TEST_CHANNEL,
            TEST_PACKAGE_ID,
        );
        let expected_updater_sha = encode_lower_hex(&Sha256::digest(&expected_updater_bytes));

        let updater =
            Updater::with_source(cfg, FileSource::new(feed_dir.path()), Some(loc)).unwrap();
        let UpdateAvailability::Available(offer) = updater.check_for_updates().unwrap() else {
            panic!("expected available update");
        };
        let approval = UserApproval::confirm(&offer);
        let staged = updater
            .download_and_verify(&offer, &approval, None)
            .unwrap();
        assert!(staged.package_path().is_file());
        assert!(staged.signature_path().is_file());

        #[cfg(target_os = "windows")]
        {
            let (_, actual_updater_sha) = sha256_file(updater.update_exe_path());
            assert_eq!(actual_updater_sha, expected_updater_sha);
        }

        let verified = updater.verify_before_apply(&staged, &approval).unwrap();
        assert_eq!(verified.version, Version::parse("0.2.0").unwrap());
        assert_eq!(verified.updater_sha256, expected_updater_sha);

        // Wrong approval fails before apply.
        let mut altered_offer = offer.clone();
        altered_offer.version = Version::parse("0.2.1").unwrap();
        assert_eq!(
            updater
                .verify_before_apply(&staged, &UserApproval::confirm(&altered_offer))
                .unwrap_err(),
            UpdateError::ApprovalMismatch
        );

        // Tampering Update.exe on disk fails before execution on Windows.
        #[cfg(target_os = "windows")]
        {
            let saved = fs::read(updater.update_exe_path()).unwrap();
            fs::write(updater.update_exe_path(), b"tampered-updater").unwrap();
            assert!(matches!(
                updater.verify_before_apply(&staged, &approval),
                Err(UpdateError::IntegrityMismatch(_))
            ));
            fs::write(updater.update_exe_path(), saved).unwrap();
        }

        // Tampering detached signature fails before apply.
        let saved_sig = fs::read(staged.signature_path()).unwrap();
        fs::write(staged.signature_path(), "00".repeat(64)).unwrap();
        assert_eq!(
            updater.verify_before_apply(&staged, &approval).unwrap_err(),
            UpdateError::UnsignedOrInvalidSignature
        );
        fs::write(staged.signature_path(), saved_sig).unwrap();

        // Tampering package bytes fails before apply.
        fs::write(staged.package_path(), b"corrupted").unwrap();
        assert!(updater.verify_before_apply(&staged, &approval).is_err());
    }

    #[test]
    fn download_rejects_unsigned_wrong_key_replayed_and_oversized_sig() {
        let key = test_signing_key(5);
        let wrong_key = test_signing_key(6);

        for case in [
            "missing",
            "wrong-key",
            "bad-hex",
            "replay-channel",
            "replay-repo",
            "oversized",
        ] {
            let install = tempfile::tempdir().unwrap();
            let feed_dir = tempfile::tempdir().unwrap();
            let cfg = test_config(&key);
            let loc = make_locator(install.path(), "0.1.0", TEST_CHANNEL);
            let (file_name, _, _) = match case {
                "wrong-key" => write_signed_full_release(
                    feed_dir.path(),
                    &wrong_key,
                    "0.2.0",
                    TEST_REPO,
                    TEST_CHANNEL,
                    TEST_PACKAGE_ID,
                ),
                "replay-channel" => {
                    let (name, pkg, _) = write_signed_full_release(
                        feed_dir.path(),
                        &key,
                        "0.2.0",
                        TEST_REPO,
                        TEST_CHANNEL,
                        TEST_PACKAGE_ID,
                    );
                    let (size, sha) = sha256_file(&pkg);
                    let payload = signature_payload(
                        TEST_REPO,
                        "beta",
                        TEST_PACKAGE_ID,
                        &Version::parse("0.2.0").unwrap(),
                        &name,
                        size,
                        &sha,
                    )
                    .unwrap();
                    fs::write(
                        feed_dir.path().join(format!("{name}.sig")),
                        encode_lower_hex(&key.sign(&payload).to_bytes()),
                    )
                    .unwrap();
                    (name, pkg, vec![])
                }
                "replay-repo" => {
                    let (name, pkg, _) = write_signed_full_release(
                        feed_dir.path(),
                        &key,
                        "0.2.0",
                        TEST_REPO,
                        TEST_CHANNEL,
                        TEST_PACKAGE_ID,
                    );
                    let (size, sha) = sha256_file(&pkg);
                    let payload = signature_payload(
                        "https://github.com/other/repo",
                        TEST_CHANNEL,
                        TEST_PACKAGE_ID,
                        &Version::parse("0.2.0").unwrap(),
                        &name,
                        size,
                        &sha,
                    )
                    .unwrap();
                    fs::write(
                        feed_dir.path().join(format!("{name}.sig")),
                        encode_lower_hex(&key.sign(&payload).to_bytes()),
                    )
                    .unwrap();
                    (name, pkg, vec![])
                }
                _ => write_signed_full_release(
                    feed_dir.path(),
                    &key,
                    "0.2.0",
                    TEST_REPO,
                    TEST_CHANNEL,
                    TEST_PACKAGE_ID,
                ),
            };
            let sig_path = feed_dir.path().join(format!("{file_name}.sig"));
            if case == "missing" {
                fs::remove_file(&sig_path).unwrap();
            } else if case == "bad-hex" {
                fs::write(&sig_path, "not-hex").unwrap();
            } else if case == "oversized" {
                fs::write(
                    &sig_path,
                    "a".repeat((MAX_SIGNATURE_FILE_BYTES + 10) as usize),
                )
                .unwrap();
            }

            let updater =
                Updater::with_source(cfg, FileSource::new(feed_dir.path()), Some(loc)).unwrap();
            let UpdateAvailability::Available(offer) = updater.check_for_updates().unwrap() else {
                panic!("expected available update in case {case}");
            };
            let approval = UserApproval::confirm(&offer);
            assert!(
                updater
                    .download_and_verify(&offer, &approval, None)
                    .is_err(),
                "case {case} must fail"
            );
            assert!(
                !updater.packages_dir().join(&file_name).exists(),
                "case {case} left nupkg"
            );
            assert!(
                !updater
                    .packages_dir()
                    .join(format!("{file_name}.sig"))
                    .exists(),
                "case {case} left sig"
            );
            assert_eq!(
                fs::read(updater.update_exe_path()).unwrap(),
                b"initial-updater",
                "case {case} overwrote updater binary"
            );
        }
    }

    #[test]
    fn preexisting_unsigned_file_cannot_bypass_verification() {
        let install = tempfile::tempdir().unwrap();
        let feed_dir = tempfile::tempdir().unwrap();
        let key = test_signing_key(8);
        let cfg = test_config(&key);
        let loc = make_locator(install.path(), "0.1.0", TEST_CHANNEL);
        let (file_name, _, _) = write_signed_full_release(
            feed_dir.path(),
            &key,
            "0.2.0",
            TEST_REPO,
            TEST_CHANNEL,
            TEST_PACKAGE_ID,
        );
        fs::remove_file(feed_dir.path().join(format!("{file_name}.sig"))).unwrap();

        let planted = loc.PackagesDir.join(&file_name);
        fs::write(&planted, b"unsigned-planted-payload").unwrap();

        let updater =
            Updater::with_source(cfg, FileSource::new(feed_dir.path()), Some(loc)).unwrap();
        let UpdateAvailability::Available(offer) = updater.check_for_updates().unwrap() else {
            panic!("expected available update");
        };
        let approval = UserApproval::confirm(&offer);
        assert!(
            updater
                .download_and_verify(&offer, &approval, None)
                .is_err()
        );
        assert!(!planted.exists(), "planted unsigned file must be removed");
    }

    #[test]
    fn package_layout_checks_windows_macos_linux_and_rejects_bad_archives() {
        let dir = tempfile::tempdir().unwrap();
        let key = test_signing_key(9);
        let v = Version::parse("0.2.0").unwrap();
        let pub_hex = encode_lower_hex(&key.verifying_key().to_bytes());

        let win_cfg = UpdateConfig::new(TEST_REPO, &pub_hex, TEST_PACKAGE_ID, "win")
            .unwrap()
            .with_executables("Dot Way.exe", "dotway-stdio.exe", "Squirrel.exe")
            .unwrap();
        let win_ok = dir.path().join("win-ok.nupkg");
        write_zip(
            &win_ok,
            &[
                (
                    "DotWay.nuspec",
                    nuspec_xml(TEST_PACKAGE_ID, "0.2.0", "Dot Way.exe", "win").as_bytes(),
                    None,
                ),
                ("lib/app/Dot Way.exe", b"exe", None),
                ("lib/app/dotway-stdio.exe", b"helper", None),
                ("Squirrel.exe", b"updater", None),
            ],
        );
        assert!(verify_archive_for_layout(&win_ok, &win_cfg, &v, PlatformLayout::Windows).is_ok());

        let mac_cfg = UpdateConfig::new(TEST_REPO, &pub_hex, TEST_PACKAGE_ID, "osx")
            .unwrap()
            .with_executables("Dot Way", "dotway-stdio", "UpdateMac")
            .unwrap();
        let mac_ok = dir.path().join("mac-ok.nupkg");
        write_zip(
            &mac_ok,
            &[
                (
                    "DotWay.nuspec",
                    nuspec_xml(TEST_PACKAGE_ID, "0.2.0", "Dot Way", "osx").as_bytes(),
                    None,
                ),
                ("lib/app/Dot Way.app/Contents/MacOS/Dot Way", b"exe", None),
                (
                    "lib/app/Dot Way.app/Contents/MacOS/dotway-stdio",
                    b"helper",
                    None,
                ),
                (
                    "lib/app/Dot Way.app/Contents/MacOS/UpdateMac",
                    b"updater",
                    None,
                ),
            ],
        );
        assert!(verify_archive_for_layout(&mac_ok, &mac_cfg, &v, PlatformLayout::MacOs).is_ok());

        let lin_cfg = UpdateConfig::new(TEST_REPO, &pub_hex, TEST_PACKAGE_ID, "linux")
            .unwrap()
            .with_executables("Dot Way", "dotway-stdio", "UpdateNix")
            .unwrap();
        let lin_ok = dir.path().join("lin-ok.nupkg");
        write_zip(
            &lin_ok,
            &[
                (
                    "DotWay.nuspec",
                    nuspec_xml(TEST_PACKAGE_ID, "0.2.0", "Dot Way", "linux").as_bytes(),
                    None,
                ),
                ("usr/bin/Dot Way", b"exe", None),
                ("usr/bin/dotway-stdio", b"helper", None),
                ("usr/bin/UpdateNix", b"updater", None),
            ],
        );
        assert!(verify_archive_for_layout(&lin_ok, &lin_cfg, &v, PlatformLayout::Linux).is_ok());

        // Cross-platform missing-helper enforcement.
        let mac_no_helper = dir.path().join("mac-no-helper.nupkg");
        write_zip(
            &mac_no_helper,
            &[
                (
                    "DotWay.nuspec",
                    nuspec_xml(TEST_PACKAGE_ID, "0.2.0", "Dot Way", "osx").as_bytes(),
                    None,
                ),
                ("lib/app/Dot Way.app/Contents/MacOS/Dot Way", b"exe", None),
                (
                    "lib/app/Dot Way.app/Contents/MacOS/UpdateMac",
                    b"updater",
                    None,
                ),
            ],
        );
        assert!(
            verify_archive_for_layout(&mac_no_helper, &mac_cfg, &v, PlatformLayout::MacOs).is_err()
        );

        let lin_no_helper = dir.path().join("lin-no-helper.nupkg");
        write_zip(
            &lin_no_helper,
            &[
                (
                    "DotWay.nuspec",
                    nuspec_xml(TEST_PACKAGE_ID, "0.2.0", "Dot Way", "linux").as_bytes(),
                    None,
                ),
                ("usr/bin/Dot Way", b"exe", None),
                ("usr/bin/UpdateNix", b"updater", None),
            ],
        );
        assert!(
            verify_archive_for_layout(&lin_no_helper, &lin_cfg, &v, PlatformLayout::Linux).is_err()
        );

        let win_nuspec = nuspec_xml(TEST_PACKAGE_ID, "0.2.0", "Dot Way.exe", "win");
        let wrong_ver = nuspec_xml(TEST_PACKAGE_ID, "9.9.9", "Dot Way.exe", "win");
        let wrong_id = nuspec_xml("OtherApp", "0.2.0", "Dot Way.exe", "win");
        let wrong_exe = nuspec_xml(TEST_PACKAGE_ID, "0.2.0", "Evil.exe", "win");
        let wrong_chan = nuspec_xml(TEST_PACKAGE_ID, "0.2.0", "Dot Way.exe", "beta");

        type ZipEntry<'a> = (&'a str, &'a [u8], Option<u32>);
        let bad_cases: Vec<(&str, Vec<ZipEntry<'_>>)> = vec![
            (
                "missing-helper",
                vec![
                    ("DotWay.nuspec", win_nuspec.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("Squirrel.exe", b"updater", None),
                ],
            ),
            (
                "helper-wrong-dir",
                vec![
                    ("DotWay.nuspec", win_nuspec.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("lib/other/dotway-stdio.exe", b"helper", None),
                    ("Squirrel.exe", b"updater", None),
                ],
            ),
            (
                "empty-helper",
                vec![
                    ("DotWay.nuspec", win_nuspec.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("lib/app/dotway-stdio.exe", b"", None),
                    ("Squirrel.exe", b"updater", None),
                ],
            ),
            (
                "missing-updater",
                vec![
                    ("DotWay.nuspec", win_nuspec.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("lib/app/dotway-stdio.exe", b"helper", None),
                ],
            ),
            (
                "duplicate-updater",
                vec![
                    ("DotWay.nuspec", win_nuspec.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("lib/app/dotway-stdio.exe", b"helper", None),
                    ("Squirrel.exe", b"updater1", None),
                    ("lib/app/Squirrel.exe", b"updater2", None),
                ],
            ),
            (
                "sneaky-squirrel-suffix",
                vec![
                    ("DotWay.nuspec", win_nuspec.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("lib/app/dotway-stdio.exe", b"helper", None),
                    ("Squirrel.exe", b"updater1", None),
                    ("lib/app/evilSquirrel.exe", b"updater2", None),
                ],
            ),
            (
                "zip-slip",
                vec![
                    ("DotWay.nuspec", win_nuspec.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("lib/app/dotway-stdio.exe", b"helper", None),
                    ("Squirrel.exe", b"updater", None),
                    ("../escape.exe", b"evil", None),
                ],
            ),
            (
                "drive-prefix",
                vec![
                    ("DotWay.nuspec", win_nuspec.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("lib/app/dotway-stdio.exe", b"helper", None),
                    ("Squirrel.exe", b"updater", None),
                    ("C:escape.exe", b"evil", None),
                ],
            ),
            (
                "symlink-marker",
                vec![
                    ("DotWay.nuspec", win_nuspec.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("lib/app/dotway-stdio.exe", b"helper", None),
                    ("Squirrel.exe", b"updater", None),
                    ("lib/app/link.__symlink", b"target", None),
                ],
            ),
            (
                "unix-symlink-mode",
                vec![
                    ("DotWay.nuspec", win_nuspec.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("lib/app/dotway-stdio.exe", b"helper", None),
                    ("Squirrel.exe", b"updater", None),
                    ("lib/app/link", b"target", Some(0o120777)),
                ],
            ),
            (
                "wrong-manifest-version",
                vec![
                    ("DotWay.nuspec", wrong_ver.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("lib/app/dotway-stdio.exe", b"helper", None),
                    ("Squirrel.exe", b"updater", None),
                ],
            ),
            (
                "wrong-manifest-id",
                vec![
                    ("DotWay.nuspec", wrong_id.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("lib/app/dotway-stdio.exe", b"helper", None),
                    ("Squirrel.exe", b"updater", None),
                ],
            ),
            (
                "wrong-manifest-main-exe",
                vec![
                    ("DotWay.nuspec", wrong_exe.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("lib/app/dotway-stdio.exe", b"helper", None),
                    ("Squirrel.exe", b"updater", None),
                ],
            ),
            (
                "wrong-manifest-channel",
                vec![
                    ("DotWay.nuspec", wrong_chan.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("lib/app/dotway-stdio.exe", b"helper", None),
                    ("Squirrel.exe", b"updater", None),
                ],
            ),
            (
                "duplicate-nuspec",
                vec![
                    ("DotWay.nuspec", win_nuspec.as_bytes(), None),
                    ("Extra.nuspec", win_nuspec.as_bytes(), None),
                    ("lib/app/Dot Way.exe", b"exe", None),
                    ("lib/app/dotway-stdio.exe", b"helper", None),
                    ("Squirrel.exe", b"updater", None),
                ],
            ),
        ];

        for (label, entries) in bad_cases {
            let p = dir.path().join(format!("{label}.nupkg"));
            write_zip(&p, &entries);
            assert!(
                verify_archive_for_layout(&p, &win_cfg, &v, PlatformLayout::Windows).is_err(),
                "expected reject for {label}"
            );
        }
    }

    #[test]
    fn manifest_parser_handles_multibyte_utf8_without_panic() {
        let key = test_signing_key(10);
        let cfg = test_config(&key);
        let xml = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2010/07/nuspec.xsd">
  <metadata>
    <id>DotWay</id>
    <version>0.2.0</version>
    <mainExe>{DEFAULT_MAIN_EXE}</mainExe>
    <releaseNotes>café 🎉 — 日本語</releaseNotes>
  </metadata>
</package>"#
        );
        let expected = Version::parse("0.2.0").unwrap();
        assert!(
            parse_and_validate_manifest(&xml, &cfg, &expected, PlatformLayout::current()).is_ok()
        );
    }

    #[test]
    fn user_messages_are_safe_static_strings() {
        for err in [
            UpdateError::NotConfigured,
            UpdateError::FeedUnavailable,
            UpdateError::RateLimited,
            UpdateError::InvalidFeed,
            UpdateError::InvalidConfiguration("secret-internal"),
            UpdateError::NotInstalled,
            UpdateError::ApprovalMismatch,
            UpdateError::UnsignedOrInvalidSignature,
            UpdateError::IntegrityMismatch("secret-internal"),
            UpdateError::InvalidPackage("secret-internal"),
            UpdateError::DowngradeRejected,
            UpdateError::UnsafePath("secret-internal"),
            UpdateError::Network("https://token@example.com".into()),
            UpdateError::Io("C:\\Users\\private\\file".into()),
            UpdateError::Backend("internal".into()),
        ] {
            let msg = err.user_message();
            assert!(!msg.is_empty());
            assert!(!msg.contains("secret-internal"));
            assert!(!msg.contains("token"));
            assert!(!msg.contains("private"));
        }
    }
}
