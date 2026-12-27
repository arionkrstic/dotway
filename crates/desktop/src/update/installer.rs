use super::{UpdateError, decode_lower_hex_fixed};
use ed25519_dalek::{Signature, VerifyingKey};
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
            if attempt.previous().len() < 4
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
    if response.status() != reqwest::StatusCode::OK {
        return Err(UpdateError::Network(response.status().to_string()));
    }
    let mut data = Vec::new();
    response
        .take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|_| UpdateError::Network("body".into()))?;
    if data.len() as u64 > limit {
        return Err(UpdateError::IntegrityMismatch("oversized response"));
    }
    Ok(data)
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
    let json = get(
        &format!("https://api.github.com/repos/{REPO}/releases/latest"),
        super::MAX_MANIFEST_BYTES,
    )?;
    select(
        &json,
        REPO,
        env!("CARGO_PKG_VERSION"),
        if cfg!(target_os = "linux")
            && std::env::current_exe()?.as_path() != std::path::Path::new("/opt/dotway/Dot Way")
        {
            "linux-portable"
        } else {
            std::env::consts::OS
        },
        std::env::consts::ARCH,
    )
    .map_err(|_| UpdateError::InvalidPackage("release"))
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
