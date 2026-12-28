//! Pure parser for GitHub `releases/latest` JSON selecting native installers.
//!
//! Download, detached signature verification, and install handoff belong to the caller.

use std::cmp::Ordering;

use semver::Version;
use serde_json::{Map, Value};

/// Maximum accepted native installer asset size (256 MiB).
const MAX_INSTALLER_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum accepted detached `.sig` asset size (512 bytes), matching `update.rs`.
const MAX_SIGNATURE_BYTES: u64 = 512;

/// Metadata for a newer stable native installer from a single GitHub release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Release {
    pub version: String,
    pub name: String,
    pub url: String,
    pub size: u64,
    pub signature_url: String,
}

/// Selects a newer stable native installer and its detached `<name>.sig` from
/// GitHub `releases/latest` JSON.
///
/// - `repo` must be `owner/name`.
/// - `current` must be a valid semver version without a leading `v`.
/// - `os` and `arch` use `std::env::consts` values.
/// - Returns `Ok(None)` for drafts, prereleases, non-newer versions, or releases
///   containing neither the platform installer nor its signature.
/// - Returns `Err(_)` for invalid inputs, malformed JSON, duplicates, oversized
///   assets, missing or orphan signatures, or unsafe names/URLs.
pub(crate) fn select(
    json: &[u8],
    repo: &str,
    current: &str,
    os: &str,
    arch: &str,
) -> Result<Option<Release>, String> {
    validate_repo(repo)?;
    let current_version = parse_current_version(current)?;
    let expected_name = installer_filename(os, arch)?;
    let expected_sig_name = format!("{expected_name}.sig");

    let value: Value =
        serde_json::from_slice(json).map_err(|_| "invalid GitHub release JSON".to_owned())?;
    let obj = value
        .as_object()
        .ok_or_else(|| "GitHub release JSON must be an object".to_owned())?;

    let Some(tag) = stable_tag(obj, repo)? else {
        return Ok(None);
    };
    let Some(version) = parse_release_tag(tag)? else {
        return Ok(None);
    };
    if version.cmp_precedence(&current_version) != Ordering::Greater {
        return Ok(None);
    }

    let assets = obj
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| "release missing assets array".to_owned())?;

    let expected_url = format!("https://github.com/{repo}/releases/download/{tag}/{expected_name}");
    let expected_sig_url =
        format!("https://github.com/{repo}/releases/download/{tag}/{expected_sig_name}");

    let mut installer: Option<(u64, String)> = None;
    let mut signature_url: Option<String> = None;

    for entry in assets {
        let asset = entry
            .as_object()
            .ok_or_else(|| "release asset entry must be an object".to_owned())?;
        let name = asset
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| "release asset missing string name".to_owned())?;
        validate_asset_name(name)?;

        if name == expected_name {
            if installer.is_some() {
                return Err("duplicate installer asset".to_owned());
            }
            let size = validate_asset(asset, MAX_INSTALLER_BYTES, &expected_url, "installer")?;
            installer = Some((size, expected_url.clone()));
        } else if name.eq_ignore_ascii_case(expected_name) {
            return Err("installer asset name casing mismatch".to_owned());
        } else if name == expected_sig_name.as_str() {
            if signature_url.is_some() {
                return Err("duplicate signature asset".to_owned());
            }
            let _ = validate_asset(asset, MAX_SIGNATURE_BYTES, &expected_sig_url, "signature")?;
            signature_url = Some(expected_sig_url.clone());
        } else if name.eq_ignore_ascii_case(&expected_sig_name) {
            return Err("signature asset name casing mismatch".to_owned());
        }
    }

    match (installer, signature_url) {
        (Some((size, url)), Some(sig_url)) => Ok(Some(Release {
            version: version.to_string(),
            name: expected_name.to_owned(),
            url,
            size,
            signature_url: sig_url,
        })),
        (Some(_), None) => Err("missing detached signature asset".to_owned()),
        (None, Some(_)) => Err("detached signature asset without matching installer".to_owned()),
        (None, None) => Ok(None),
    }
}

// A 404 from /latest alone cannot distinguish a missing repository from a
// prerelease-only feed. Never use the list to choose an installer.
pub(super) fn confirm_no_stable(json: &[u8], repo: &str) -> Result<(), String> {
    let releases: Vec<Map<String, Value>> =
        serde_json::from_slice(json).map_err(|_| "invalid release list".to_owned())?;
    for release in &releases {
        if stable_tag(release, repo)?.is_some() {
            return Err("release list contradicts latest".to_owned());
        }
    }
    Ok(())
}

fn stable_tag<'a>(obj: &'a Map<String, Value>, repo: &str) -> Result<Option<&'a str>, String> {
    let draft = obj
        .get("draft")
        .and_then(Value::as_bool)
        .ok_or_else(|| "release missing boolean draft field".to_owned())?;
    let prerelease = obj
        .get("prerelease")
        .and_then(Value::as_bool)
        .ok_or_else(|| "release missing boolean prerelease field".to_owned())?;
    let tag = obj
        .get("tag_name")
        .and_then(Value::as_str)
        .ok_or_else(|| "release missing string tag_name".to_owned())?;
    if tag.trim().is_empty() || tag.chars().any(char::is_control) {
        return Err("invalid release tag".to_owned());
    }
    let assets = obj
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| "release missing assets array".to_owned())?;
    if assets.iter().any(|asset| !asset.is_object()) {
        return Err("release asset entry must be an object".to_owned());
    }
    if let Some(html_url_value) = obj.get("html_url") {
        let html_url = html_url_value
            .as_str()
            .ok_or_else(|| "release html_url must be a string".to_owned())?;
        let expected_html_url = format!("https://github.com/{repo}/releases/tag/{tag}");
        if html_url != expected_html_url {
            return Err("release html_url does not match repository and tag".to_owned());
        }
    }

    Ok((!draft && !prerelease).then_some(tag))
}

fn validate_repo(repo: &str) -> Result<(), String> {
    let (owner, name) = repo
        .split_once('/')
        .ok_or_else(|| "repository must be owner/name".to_owned())?;
    if name.contains('/') {
        return Err("repository must contain exactly one '/'".to_owned());
    }
    let valid_seg = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !valid_seg(owner) || !valid_seg(name) || name.to_ascii_lowercase().ends_with(".git") {
        return Err("invalid repository owner or name".to_owned());
    }
    Ok(())
}

fn parse_current_version(current: &str) -> Result<Version, String> {
    if current.is_empty() || current.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("invalid current version".to_owned());
    }
    Version::parse(current).map_err(|_| "invalid current version".to_owned())
}

/// Returns `Ok(Some(version))` for canonical stable `vX.Y` or `vX.Y.Z`, `Ok(None)` for valid
/// semver prereleases, and `Err(_)` for malformed or unsafe tags.
fn parse_release_tag(tag: &str) -> Result<Option<Version>, String> {
    let stripped = tag
        .strip_prefix('v')
        .ok_or_else(|| "release tag must start with 'v'".to_owned())?;
    // Keep the literal tag for GitHub URLs; the signer uses full semver.
    let expanded;
    let stripped = if stripped.matches('.').count() == 1
        && stripped.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        expanded = format!("{stripped}.0");
        expanded.as_str()
    } else {
        stripped
    };
    let version =
        Version::parse(stripped).map_err(|_| "release tag is not valid semver".to_owned())?;
    if !version.pre.is_empty() {
        return Ok(None);
    }
    if !version.build.is_empty() {
        return Err("release tag must not contain build metadata".to_owned());
    }
    if stripped != version.to_string() {
        return Err("release tag must be canonical vX.Y.Z".to_owned());
    }
    Ok(Some(version))
}

/// Maps `std::env::consts` `(os, arch)` to exact release filenames built by `tools/package.py`.
fn installer_filename(os: &str, arch: &str) -> Result<&'static str, String> {
    match (os, arch) {
        ("windows", "x86_64") => Ok("DotWay-Windows-AMD64-Setup.exe"),
        ("macos", "aarch64") => Ok("DotWay-Darwin-arm64.dmg"),
        ("macos", "x86_64") => Ok("DotWay-Darwin-x86_64.dmg"),
        ("linux", "x86_64") => Ok("DotWay-Linux-x86_64.deb"),
        ("linux", "aarch64") => Ok("DotWay-Linux-aarch64.deb"),
        ("linux-portable", "x86_64") => Ok("DotWay-Linux-x86_64.tar.gz"),
        ("linux-portable", "aarch64") => Ok("DotWay-Linux-aarch64.tar.gz"),
        _ => Err("unsupported platform or architecture".to_owned()),
    }
}

fn validate_asset_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', ':', '\0'])
        || name.chars().any(|c| c.is_control())
    {
        return Err("unsafe release asset name".to_owned());
    }
    Ok(())
}

fn validate_asset(
    asset: &Map<String, Value>,
    max_bytes: u64,
    expected_url: &str,
    label: &str,
) -> Result<u64, String> {
    if let Some(state_value) = asset.get("state") {
        let state = state_value
            .as_str()
            .ok_or_else(|| format!("{label} asset state must be a string"))?;
        if state != "uploaded" {
            return Err(format!("{label} asset is not uploaded"));
        }
    }
    let size = asset
        .get("size")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{label} asset missing valid integer size"))?;
    if size == 0 || size > max_bytes {
        return Err(format!("{label} asset size out of bounds"));
    }
    let url = asset
        .get("browser_download_url")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{label} asset missing string browser_download_url"))?;
    if url != expected_url {
        return Err(format!(
            "{label} asset browser_download_url does not match expected GitHub release URL"
        ));
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const REPO: &str = "dotway-test/dotway";

    fn dl_url(repo: &str, tag: &str, name: &str) -> String {
        format!("https://github.com/{repo}/releases/download/{tag}/{name}")
    }

    fn asset(name: &str, size: u64, url: &str) -> Value {
        json!({
            "name": name,
            "size": size,
            "browser_download_url": url,
            "state": "uploaded"
        })
    }

    fn pair(repo: &str, tag: &str, name: &str, size: u64, sig_size: u64) -> Vec<Value> {
        let sig_name = format!("{name}.sig");
        vec![
            asset(name, size, &dl_url(repo, tag, name)),
            asset(&sig_name, sig_size, &dl_url(repo, tag, &sig_name)),
        ]
    }

    fn release_json(tag: &str, draft: bool, prerelease: bool, assets: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "tag_name": tag,
            "draft": draft,
            "prerelease": prerelease,
            "html_url": format!("https://github.com/{REPO}/releases/tag/{tag}"),
            "assets": assets
        }))
        .unwrap()
    }

    #[test]
    fn selects_exact_package_py_filenames_for_all_supported_targets() {
        let targets = [
            ("windows", "x86_64", "DotWay-Windows-AMD64-Setup.exe"),
            ("macos", "aarch64", "DotWay-Darwin-arm64.dmg"),
            ("macos", "x86_64", "DotWay-Darwin-x86_64.dmg"),
            ("linux", "x86_64", "DotWay-Linux-x86_64.deb"),
            ("linux", "aarch64", "DotWay-Linux-aarch64.deb"),
            ("linux-portable", "x86_64", "DotWay-Linux-x86_64.tar.gz"),
            ("linux-portable", "aarch64", "DotWay-Linux-aarch64.tar.gz"),
        ];
        let mut all_assets = Vec::new();
        for (_, _, name) in targets {
            all_assets.extend(pair(REPO, "v0.2.0", name, 12_345, 128));
        }
        let body = release_json("v0.2.0", false, false, Value::Array(all_assets));

        for (os, arch, name) in targets {
            let selected = select(&body, REPO, "0.1.0", os, arch).unwrap().unwrap();
            assert_eq!(
                selected,
                Release {
                    version: "0.2.0".to_owned(),
                    name: name.to_owned(),
                    url: dl_url(REPO, "v0.2.0", name),
                    size: 12_345,
                    signature_url: dl_url(REPO, "v0.2.0", &format!("{name}.sig")),
                }
            );
        }
    }

    #[test]
    fn short_windows_tag_uses_full_signed_version_but_original_download_path() {
        let name = "DotWay-Windows-AMD64-Setup.exe";
        let body = release_json(
            "v0.2",
            false,
            false,
            Value::Array(pair(REPO, "v0.2", name, 42, 128)),
        );
        let check = |body: &[u8], current: &str| select(body, REPO, current, "windows", "x86_64");
        let offer = check(&body, "0.1.0").unwrap().unwrap();
        assert_eq!(offer.version, "0.2.0");
        assert_eq!(offer.url, dl_url(REPO, "v0.2", name));
        assert_eq!(check(&body, "0.2.0").unwrap(), None);
        let wrong = release_json(
            "v0.2",
            false,
            false,
            Value::Array(pair(REPO, "v0.2.0", name, 42, 128)),
        );
        assert!(check(&wrong, "0.1.0").is_err());
        let preview = release_json(
            "v0.2",
            false,
            true,
            Value::Array(pair(REPO, "v0.2", name, 42, 128)),
        );
        assert_eq!(check(&preview, "0.1.0").unwrap(), None);
    }

    #[test]
    fn accepts_minimal_release_and_asset_objects_without_optional_fields() {
        let name = "DotWay-Linux-x86_64.deb";
        let sig_name = "DotWay-Linux-x86_64.deb.sig";
        let body = serde_json::to_vec(&json!({
            "tag_name": "v1.0.0",
            "draft": false,
            "prerelease": false,
            "assets": [
                {
                    "name": name,
                    "size": 4096,
                    "browser_download_url": dl_url(REPO, "v1.0.0", name)
                },
                {
                    "name": sig_name,
                    "size": 128,
                    "browser_download_url": dl_url(REPO, "v1.0.0", sig_name)
                }
            ]
        }))
        .unwrap();
        let selected = select(&body, REPO, "0.9.9", "linux", "x86_64")
            .unwrap()
            .unwrap();
        assert_eq!(selected.version, "1.0.0");
        assert_eq!(selected.size, 4096);
    }

    #[test]
    fn skips_draft_prerelease_non_newer_and_missing_platform_assets() {
        let name = "DotWay-Windows-AMD64-Setup.exe";
        let assets = Value::Array(pair(REPO, "v0.2.0", name, 1024, 128));

        let draft = release_json("v0.2.0", true, false, assets.clone());
        assert_eq!(
            select(&draft, REPO, "0.1.0", "windows", "x86_64").unwrap(),
            None
        );

        let pre_flag = release_json("v0.2.0", false, true, assets.clone());
        assert_eq!(
            select(&pre_flag, REPO, "0.1.0", "windows", "x86_64").unwrap(),
            None
        );

        let pre_tag = release_json(
            "v0.2.0-rc.1",
            false,
            false,
            Value::Array(pair(REPO, "v0.2.0-rc.1", name, 1024, 128)),
        );
        assert_eq!(
            select(&pre_tag, REPO, "0.1.0", "windows", "x86_64").unwrap(),
            None
        );

        let pre_tag_build = release_json(
            "v0.2.0-rc.1+build.1",
            false,
            false,
            Value::Array(pair(REPO, "v0.2.0-rc.1+build.1", name, 1024, 128)),
        );
        assert_eq!(
            select(&pre_tag_build, REPO, "0.1.0", "windows", "x86_64").unwrap(),
            None
        );

        let equal = release_json("v0.2.0", false, false, assets.clone());
        assert_eq!(
            select(&equal, REPO, "0.2.0", "windows", "x86_64").unwrap(),
            None
        );
        assert_eq!(
            select(&equal, REPO, "0.2.0+local.1", "windows", "x86_64").unwrap(),
            None
        );
        assert_eq!(
            select(&equal, REPO, "0.3.0", "windows", "x86_64").unwrap(),
            None
        );

        // Stable release is newer than a prerelease of the same version number.
        assert!(
            select(&equal, REPO, "0.2.0-rc.1", "windows", "x86_64")
                .unwrap()
                .is_some()
        );

        let linux_only = release_json(
            "v0.2.0",
            false,
            false,
            Value::Array(pair(REPO, "v0.2.0", "DotWay-Linux-x86_64.deb", 1024, 128)),
        );
        assert_eq!(
            select(&linux_only, REPO, "0.1.0", "windows", "x86_64").unwrap(),
            None
        );
    }

    #[test]
    fn enforces_size_bounds_for_installer_and_signature() {
        let name = "DotWay-Windows-AMD64-Setup.exe";
        let max_ok = release_json(
            "v0.2.0",
            false,
            false,
            Value::Array(pair(
                REPO,
                "v0.2.0",
                name,
                MAX_INSTALLER_BYTES,
                MAX_SIGNATURE_BYTES,
            )),
        );
        assert_eq!(
            select(&max_ok, REPO, "0.1.0", "windows", "x86_64")
                .unwrap()
                .unwrap()
                .size,
            MAX_INSTALLER_BYTES
        );

        for (size, sig_size) in [
            (0, 128),
            (MAX_INSTALLER_BYTES + 1, 128),
            (1024, 0),
            (1024, MAX_SIGNATURE_BYTES + 1),
        ] {
            let body = release_json(
                "v0.2.0",
                false,
                false,
                Value::Array(pair(REPO, "v0.2.0", name, size, sig_size)),
            );
            assert!(
                select(&body, REPO, "0.1.0", "windows", "x86_64").is_err(),
                "expected error for size={size}, sig_size={sig_size}"
            );
        }

        let sig_name = format!("{name}.sig");
        for bad_size in [json!(-1), json!(1024.0), json!("1024"), json!(null)] {
            let body = release_json(
                "v0.2.0",
                false,
                false,
                json!([
                    {
                        "name": name,
                        "size": bad_size,
                        "browser_download_url": dl_url(REPO, "v0.2.0", name)
                    },
                    asset(&sig_name, 128, &dl_url(REPO, "v0.2.0", &sig_name))
                ]),
            );
            assert!(select(&body, REPO, "0.1.0", "windows", "x86_64").is_err());
        }
    }

    #[test]
    fn rejects_missing_orphan_duplicate_and_wrong_case_assets() {
        let name = "DotWay-Darwin-arm64.dmg";
        let sig_name = "DotWay-Darwin-arm64.dmg.sig";

        let missing_sig = release_json(
            "v0.2.0",
            false,
            false,
            json!([asset(name, 1024, &dl_url(REPO, "v0.2.0", name))]),
        );
        assert!(select(&missing_sig, REPO, "0.1.0", "macos", "aarch64").is_err());

        let orphan_sig = release_json(
            "v0.2.0",
            false,
            false,
            json!([asset(sig_name, 128, &dl_url(REPO, "v0.2.0", sig_name))]),
        );
        assert!(select(&orphan_sig, REPO, "0.1.0", "macos", "aarch64").is_err());

        let dup_installer = release_json(
            "v0.2.0",
            false,
            false,
            json!([
                asset(name, 1024, &dl_url(REPO, "v0.2.0", name)),
                asset(name, 1024, &dl_url(REPO, "v0.2.0", name)),
                asset(sig_name, 128, &dl_url(REPO, "v0.2.0", sig_name))
            ]),
        );
        assert!(select(&dup_installer, REPO, "0.1.0", "macos", "aarch64").is_err());

        let dup_sig = release_json(
            "v0.2.0",
            false,
            false,
            json!([
                asset(name, 1024, &dl_url(REPO, "v0.2.0", name)),
                asset(sig_name, 128, &dl_url(REPO, "v0.2.0", sig_name)),
                asset(sig_name, 128, &dl_url(REPO, "v0.2.0", sig_name))
            ]),
        );
        assert!(select(&dup_sig, REPO, "0.1.0", "macos", "aarch64").is_err());

        let bad_installer_case = release_json(
            "v0.2.0",
            false,
            false,
            json!([
                asset(
                    &name.to_ascii_lowercase(),
                    1024,
                    &dl_url(REPO, "v0.2.0", name)
                ),
                asset(sig_name, 128, &dl_url(REPO, "v0.2.0", sig_name))
            ]),
        );
        assert!(select(&bad_installer_case, REPO, "0.1.0", "macos", "aarch64").is_err());

        let bad_sig_case = release_json(
            "v0.2.0",
            false,
            false,
            json!([
                asset(name, 1024, &dl_url(REPO, "v0.2.0", name)),
                asset(
                    &format!("{name}.SIG"),
                    128,
                    &dl_url(REPO, "v0.2.0", sig_name)
                )
            ]),
        );
        assert!(select(&bad_sig_case, REPO, "0.1.0", "macos", "aarch64").is_err());

        let non_uploaded = release_json(
            "v0.2.0",
            false,
            false,
            json!([
                {
                    "name": name,
                    "size": 1024,
                    "browser_download_url": dl_url(REPO, "v0.2.0", name),
                    "state": "starter"
                },
                asset(sig_name, 128, &dl_url(REPO, "v0.2.0", sig_name))
            ]),
        );
        assert!(select(&non_uploaded, REPO, "0.1.0", "macos", "aarch64").is_err());
    }

    #[test]
    fn rejects_unsafe_urls_html_url_and_asset_names() {
        let name = "DotWay-Windows-AMD64-Setup.exe";
        let sig_name = "DotWay-Windows-AMD64-Setup.exe.sig";
        let expected_url = dl_url(REPO, "v0.2.0", name);
        let expected_sig_url = dl_url(REPO, "v0.2.0", sig_name);

        let bad_urls = [
            format!("http://github.com/{REPO}/releases/download/v0.2.0/{name}"),
            format!("https://api.github.com/{REPO}/releases/download/v0.2.0/{name}"),
            format!("https://github.com.evil.example/{REPO}/releases/download/v0.2.0/{name}"),
            format!("https://github.com:443/{REPO}/releases/download/v0.2.0/{name}"),
            format!("https://user@github.com/{REPO}/releases/download/v0.2.0/{name}"),
            format!("https://github.com/other/repo/releases/download/v0.2.0/{name}"),
            format!("https://github.com/{REPO}/releases/download/v0.1.9/{name}"),
            format!("https://github.com/{REPO}/releases/download/v0.2.0/../v0.1.9/{name}"),
            format!("{expected_url}?redirect=https://evil.example"),
            format!("{expected_url}#frag"),
            format!("{expected_url}\n"),
            format!(
                "https://github.com/{REPO}/releases/download/v0.2.0/%44otWay-Windows-AMD64-Setup.exe"
            ),
            expected_sig_url.clone(),
        ];
        for bad in bad_urls {
            let body = release_json(
                "v0.2.0",
                false,
                false,
                json!([
                    asset(name, 1024, &bad),
                    asset(sig_name, 128, &expected_sig_url)
                ]),
            );
            assert!(
                select(&body, REPO, "0.1.0", "windows", "x86_64").is_err(),
                "expected reject for installer URL {bad:?}"
            );
        }

        let bad_sig_url = release_json(
            "v0.2.0",
            false,
            false,
            json!([
                asset(name, 1024, &expected_url),
                asset(sig_name, 128, &expected_url)
            ]),
        );
        assert!(select(&bad_sig_url, REPO, "0.1.0", "windows", "x86_64").is_err());

        let bad_html = serde_json::to_vec(&json!({
            "tag_name": "v0.2.0",
            "draft": false,
            "prerelease": false,
            "html_url": "https://github.com/other/repo/releases/tag/v0.2.0",
            "assets": pair(REPO, "v0.2.0", name, 1024, 128)
        }))
        .unwrap();
        assert!(select(&bad_html, REPO, "0.1.0", "windows", "x86_64").is_err());

        for unsafe_name in [
            "../evil.deb",
            "dir/evil.deb",
            "a\\b.deb",
            "a:b",
            "bad\nname",
            "..",
            "",
        ] {
            let body = release_json(
                "v0.2.0",
                false,
                false,
                json!([
                    asset(unsafe_name, 10, &expected_url),
                    asset(name, 1024, &expected_url),
                    asset(sig_name, 128, &expected_sig_url)
                ]),
            );
            assert!(
                select(&body, REPO, "0.1.0", "windows", "x86_64").is_err(),
                "expected reject for asset name {unsafe_name:?}"
            );
        }
    }

    #[test]
    fn rejects_invalid_repo_version_platform_tags_and_malformed_json() {
        let name = "DotWay-Linux-x86_64.deb";
        let body = release_json(
            "v0.2.0",
            false,
            false,
            Value::Array(pair(REPO, "v0.2.0", name, 1024, 128)),
        );

        for bad_repo in [
            "",
            "owner",
            "owner/",
            "/repo",
            "a/b/c",
            "https://github.com/a/b",
            "../repo",
            "owner/..",
            "owner/repo.git",
            "owner/repo.GIT",
            "owner\\repo",
            "owner/re po",
            "owner/repo?x=1",
            "owner/repo#frag",
            "user@owner/repo",
            "owner/re%20po",
        ] {
            assert!(
                select(&body, bad_repo, "0.1.0", "linux", "x86_64").is_err(),
                "expected reject for repo {bad_repo:?}"
            );
        }

        for bad_current in ["", "v0.1.0", "0.1", "01.0.0", " 0.1.0", "0.1.0\n"] {
            assert!(
                select(&body, REPO, bad_current, "linux", "x86_64").is_err(),
                "expected reject for current {bad_current:?}"
            );
        }

        for (os, arch) in [
            ("windows", "aarch64"),
            ("windows", "x86"),
            ("Windows", "x86_64"),
            ("darwin", "aarch64"),
            ("macos", "arm64"),
            ("linux", "amd64"),
            ("freebsd", "x86_64"),
        ] {
            assert!(
                select(&body, REPO, "0.1.0", os, arch).is_err(),
                "expected reject for target ({os:?}, {arch:?})"
            );
        }

        for bad_tag in [
            "0.2.0",
            "V0.2.0",
            "v0",
            "v0.02",
            "v0.2+meta",
            "v01.2.3",
            "v0.2.0+meta",
            "v0.2.0\n",
            "latest",
        ] {
            let tagged = release_json(bad_tag, false, false, json!([]));
            assert!(
                select(&tagged, REPO, "0.1.0", "linux", "x86_64").is_err(),
                "expected reject for tag {bad_tag:?}"
            );
        }

        for raw in [
            b"".as_slice(),
            b"\xff",
            b"[]",
            b"null",
            br#"{"tag_name":"v0.2.0","draft":"false","prerelease":false,"assets":[]}"#,
            br#"{"tag_name":"v0.2.0","draft":false,"prerelease":false}"#,
            br#"{"tag_name":"v0.2.0","draft":false,"prerelease":false,"assets":[1]}"#,
        ] {
            assert!(
                select(raw, REPO, "0.1.0", "linux", "x86_64").is_err(),
                "expected reject for raw {raw:?}"
            );
        }
    }
}
