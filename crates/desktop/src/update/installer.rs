use super::{UpdateError, decode_lower_hex_fixed};
use ed25519_dalek::{Signature, VerifyingKey};
use reqwest::StatusCode;
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    time::Duration,
};

fn verify_bytes(
    key: &str,
    repo: &str,
    version: &str,
    name: &str,
    size: u64,
    data: &[u8],
    signature: &[u8],
) -> Result<(), UpdateError> {
    if data.len() as u64 != size || size == 0 || size > super::MAX_PACKAGE_BYTES {
        return Err(UpdateError::IntegrityMismatch("installer length"));
    }
    let key = decode_lower_hex_fixed::<32>(key)
        .ok()
        .and_then(|raw| VerifyingKey::from_bytes(&raw).ok())
        .filter(|k| !k.is_weak())
        .ok_or(UpdateError::InvalidConfiguration("installer key"))?;
    let sig = std::str::from_utf8(signature)
        .ok()
        .and_then(|s| decode_lower_hex_fixed::<64>(s.trim_end_matches(['\r', '\n'])).ok())
        .ok_or(UpdateError::UnsignedOrInvalidSignature)?;
    let hash = Sha256::digest(data);
    let message = format!("dotway-native-v1\n{repo}\n{version}\n{name}\n{size}\n{hash:x}\n");
    key.verify_strict(message.as_bytes(), &Signature::from_bytes(&sig))
        .map_err(|_| UpdateError::UnsignedOrInvalidSignature)
}

fn get(url: &str, limit: u64) -> Result<Vec<u8>, UpdateError> {
    let (status, data) = request(url, limit)?;
    if status != StatusCode::OK {
        return Err(UpdateError::Network(status.to_string()));
    }
    Ok(data)
}

fn request(url: &str, limit: u64) -> Result<(StatusCode, Vec<u8>), UpdateError> {
    use reqwest::{blocking::Client, redirect::Policy};
    let client = Client::builder()
        .https_only(true)
        .user_agent(concat!("DotWay/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(if limit > super::MAX_MANIFEST_BYTES {
            300
        } else {
            30
        }))
        .redirect(Policy::custom(|attempt| {
            if !attempt
                .previous()
                .iter()
                .any(|url| url.host_str() == Some("api.github.com"))
                && attempt.previous().len() < 4
                && matches!(
                    attempt.url().host_str(),
                    Some(
                        "github.com"
                            | "release-assets.githubusercontent.com"
                            | "objects.githubusercontent.com"
                    )
                )
                && attempt.url().scheme() == "https"
                && attempt.url().port().is_none()
            {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .build()
        .map_err(|_| UpdateError::Network("client".into()))?;
    let response = client
        .get(url)
        .send()
        .map_err(|_| UpdateError::Network("request".into()))?;
    let status = response.status();
    if status != StatusCode::OK {
        return Ok((status, Vec::new()));
    }
    let mut data = Vec::new();
    response
        .take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|_| UpdateError::Network("body".into()))?;
    if data.len() as u64 > limit {
        return Err(UpdateError::IntegrityMismatch("oversized response"));
    }
    Ok((status, data))
}

impl From<std::io::Error> for UpdateError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

fn launch(name: &str, data: &[u8]) -> Result<(), UpdateError> {
    super::validate_single_filename(name)?;
    let dir = tempfile::Builder::new()
        .prefix("dotway-update-")
        .tempdir()?;
    let path = dir.path().join(name);
    let mut file = std::fs::File::create_new(&path)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    #[cfg(windows)]
    std::process::Command::new(&path)
        .current_dir(dir.path())
        .spawn()?;
    #[cfg(not(windows))]
    open::that(&path).map_err(|_| UpdateError::Backend("installer".into()))?;
    // The OS opens the installer asynchronously; it must outlive this process.
    let _ = dir.keep();
    Ok(())
}

const REPO: &str = "arionkrstic/dotway";
const KEY: &str = "a3ffbdcac759b7c633e241475243036536a00bba2c56d46615cf5389ea804cfe";
use super::native::{Release, select};
pub(crate) fn check() -> Result<Option<Release>, UpdateError> {
    check_with(
        env!("CARGO_PKG_VERSION"),
        if cfg!(target_os = "linux")
            && std::env::current_exe()?.as_path() != std::path::Path::new("/opt/dotway/Dot Way")
        {
            "linux-portable"
        } else {
            std::env::consts::OS
        },
        std::env::consts::ARCH,
        request,
    )
}

fn check_with(
    current: &str,
    os: &str,
    arch: &str,
    mut fetch: impl FnMut(&str, u64) -> Result<(StatusCode, Vec<u8>), UpdateError>,
) -> Result<Option<Release>, UpdateError> {
    let releases = format!("https://api.github.com/repos/{REPO}/releases");
    let (status, body) = fetch(&format!("{releases}/latest"), super::MAX_MANIFEST_BYTES)?;
    let confirm = status == StatusCode::NOT_FOUND;
    let (status, body) = if confirm {
        fetch(&releases, super::MAX_MANIFEST_BYTES)?
    } else {
        (status, body)
    };
    match status {
        StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS => Err(UpdateError::RateLimited),
        StatusCode::OK if confirm => {
            super::native::confirm_no_stable(&body, REPO).map_err(|_| UpdateError::InvalidFeed)?;
            Ok(None)
        }
        StatusCode::OK => {
            select(&body, REPO, current, os, arch).map_err(|_| UpdateError::InvalidFeed)
        }
        _ => Err(UpdateError::FeedUnavailable),
    }
}

pub(crate) fn install(release: &Release) -> Result<(), UpdateError> {
    let signature = get(&release.signature_url, super::MAX_SIGNATURE_FILE_BYTES)?;
    let bytes = get(&release.url, release.size)?;
    verify_bytes(
        KEY,
        REPO,
        &release.version,
        &release.name,
        release.size,
        &bytes,
        &signature,
    )?;
    launch(&release.name, &bytes)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "manual public GitHub metadata check only; never downloads an installer"]
    fn public_release_metadata_only() {
        let offer = check().expect("public release check");
        eprintln!("New stable installer available: {}", offer.is_some());
    }
    fn fixture(replies: Vec<(StatusCode, &[u8])>) -> Result<Option<Release>, UpdateError> {
        let mut replies = replies.into_iter();
        let mut urls = [
            "https://api.github.com/repos/arionkrstic/dotway/releases/latest",
            "https://api.github.com/repos/arionkrstic/dotway/releases",
        ]
        .into_iter();
        let result = check_with("0.1.0", "windows", "x86_64", |url, limit| {
            assert_eq!(url, urls.next().unwrap());
            assert_eq!(limit, super::super::MAX_MANIFEST_BYTES);
            let (status, body) = replies.next().unwrap();
            Ok((status, body.to_vec()))
        });
        assert!(replies.next().is_none());
        result
    }

    #[test]
    fn latest_not_found_requires_a_valid_nonstable_feed() {
        let fallback =
            |body: &[u8]| fixture(vec![(StatusCode::NOT_FOUND, b""), (StatusCode::OK, body)]);
        assert_eq!(fallback(b"[]"), Ok(None));
        assert_eq!(
            fallback(br#"[{"tag_name":"v0.1","draft":false,"prerelease":true,"assets":[]}]"#),
            Ok(None)
        );
        for bad in [
            "not JSON",
            "{}",
            "[null]",
            r#"[{"tag_name":"v0.1","draft":false,"prerelease":true,"assets":[null]}]"#,
            r#"[{"draft":false,"prerelease":true}]"#,
            r#"[{"tag_name":"v0.1","draft":false,"prerelease":"true","assets":[]}]"#,
            r#"[{"tag_name":"v1.0","draft":false,"prerelease":false,"assets":[]}]"#,
        ] {
            assert_eq!(fallback(bad.as_bytes()), Err(UpdateError::InvalidFeed));
        }
    }

    #[test]
    fn stable_windows_offer_uses_only_latest() {
        let name = "DotWay-Windows-AMD64-Setup.exe";
        let base = format!("https://github.com/{REPO}/releases/download/v0.2/{name}");
        let body = serde_json::to_vec(&serde_json::json!({
            "tag_name": "v0.2", "draft": false, "prerelease": false,
            "assets": [
                {"name": name, "size": 42, "browser_download_url": base},
                {"name": format!("{name}.sig"), "size": 128,
                 "browser_download_url": format!("{base}.sig")}
            ]
        }))
        .unwrap();
        let offer = fixture(vec![(StatusCode::OK, &body)]).unwrap().unwrap();
        assert_eq!(offer.version, "0.2.0");
        assert_eq!(offer.url, base);
    }

    #[test]
    fn errors_never_mean_no_update() {
        for (status, error) in [
            (StatusCode::NOT_FOUND, UpdateError::FeedUnavailable),
            (StatusCode::FORBIDDEN, UpdateError::RateLimited),
            (StatusCode::TOO_MANY_REQUESTS, UpdateError::RateLimited),
            (StatusCode::BAD_GATEWAY, UpdateError::FeedUnavailable),
            (StatusCode::OK, UpdateError::InvalidFeed),
        ] {
            if status != StatusCode::NOT_FOUND {
                assert_eq!(fixture(vec![(status, b"{}")]), Err(error.clone()));
            }
            assert_eq!(
                fixture(vec![(StatusCode::NOT_FOUND, b""), (status, b"{}")]),
                Err(error)
            );
        }
        let offline = UpdateError::Network("offline".into());
        assert_eq!(
            check_with("0.1.0", "windows", "x86_64", |_, _| Err(offline.clone())),
            Err(offline)
        );
    }

    #[test]
    fn detached_python_signature_binds_release_and_bytes() {
        let key = "b46937d3aa18092ebad902ab94bc38d7aaa5f66ee92aa09dd7f37f6575297f2e";
        let signature=b"530d074294f1aad367b715002854861de2b6a9daa246f08502788fa9975ca6923471392e440a076bb0542ae83363c598bddecf8cf4ee752c07cbfa2c2c135c0d";
        let verify = |repo: &str, version: &str, name: &str, size: u64, data: &[u8]| {
            verify_bytes(key, repo, version, name, size, data, signature)
        };
        assert!(verify("org/project", "1.1.0", "setup.exe", 4, b"test").is_ok());
        assert!(verify("org/project", "1.1.0", "setup.exe", 4, b"best").is_err());
        assert!(verify("org/project", "1.1.1", "setup.exe", 4, b"test").is_err());
        assert!(verify("org/project", "1.1.0", "setup.exe", 5, b"test").is_err());
        assert!(verify("org/project", "1.1.0", "other.exe", 4, b"test").is_err());
        assert!(verify("org/other", "1.1.0", "setup.exe", 4, b"test").is_err());
    }
}
