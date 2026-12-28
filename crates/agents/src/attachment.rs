use crate::{Error, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt::{self, Write};

const LIMIT: usize = 256 * 1024;
const ENCODED: usize = LIMIT.div_ceil(3) * 4;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Attachment {
    pub name: String,
    pub mime_type: String,
    pub data: String,
}

impl fmt::Debug for Attachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attachment")
            .field("name", &self.name)
            .field("mime_type", &self.mime_type)
            .finish_non_exhaustive()
    }
}

fn safe_name(s: &str) -> bool {
    if s.is_empty()
        || s.len() > 255
        || s.trim() != s
        || s.ends_with('.')
        || s.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*'])
        || s.chars().any(char::is_control)
    {
        return false;
    }
    let stem = s
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) && !matches!(
        stem.strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT")),
        Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
    )
}

fn safe_mime(s: &str) -> bool {
    let token = |t: &str| {
        t.len() <= 127
            && t.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
    };
    s.split_once('/').is_some_and(|(a, b)| token(a) && token(b))
}

impl Attachment {
    pub fn parse(value: Option<&Value>) -> Result<Vec<Self>> {
        let Some(value) = value else {
            return Ok(Vec::new());
        };
        let items = value
            .as_array()
            .filter(|a| (1..=4).contains(&a.len()))
            .ok_or(Error::Invalid)?;
        let mut files = Vec::new();
        for item in items {
            if !item.is_object() || item["data"].as_str().is_none_or(|s| s.len() > ENCODED) {
                return Err(Error::Invalid);
            }
            files.push(Self::deserialize(item).map_err(|_| Error::Invalid)?);
        }
        Self::validate(&files)?;
        Ok(files)
    }

    pub fn validate(files: &[Self]) -> Result<()> {
        if files.len() > 4 {
            return Err(Error::Invalid);
        }
        let mut remaining = LIMIT;
        for (i, file) in files.iter().enumerate() {
            if !safe_name(&file.name)
                || !safe_mime(&file.mime_type)
                || files[..i]
                    .iter()
                    .any(|f| f.name.eq_ignore_ascii_case(&file.name))
                || file.data.is_empty()
                || file.data.len() > ENCODED
            {
                return Err(Error::Invalid);
            }
            // STANDARD requires canonical padding and zero trailing bits.
            let bytes = STANDARD.decode(&file.data).map_err(|_| Error::Invalid)?;
            remaining = remaining.checked_sub(bytes.len()).ok_or(Error::Invalid)?;
        }
        Ok(())
    }

    pub fn summary(&self) -> Value {
        let size = self.data.trim_end_matches('=').len() * 3 / 4;
        json!({"name":self.name,"mimeType":self.mime_type,"size":size})
    }

    pub fn mcp(&self) -> Value {
        let meta = json!({"dotway/name":self.name});
        if matches!(
            self.mime_type.to_ascii_lowercase().as_str(),
            "image/png" | "image/jpeg" | "image/gif" | "image/webp"
        ) {
            return json!({"type":"image","mimeType":self.mime_type,"data":self.data,"_meta":meta});
        }
        let mut uri = String::from("dotway://attachment/");
        for b in self.name.bytes() {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                uri.push(char::from(b));
            } else {
                write!(uri, "%{b:02X}").unwrap();
            }
        }
        json!({"type":"resource","_meta":meta,"resource":{
            "uri":uri,"mimeType":self.mime_type,"blob":self.data
        }})
    }

    pub fn acp(&self) -> Value {
        self.mcp()
    }

    pub fn from_acp(block: &Value, index: usize) -> Result<Self> {
        let (source, mime, data) = match block["type"].as_str() {
            Some(kind @ ("image" | "audio")) => {
                let mime = block["mimeType"].as_str().ok_or(Error::Invalid)?;
                if !mime
                    .split('/')
                    .next()
                    .unwrap_or_default()
                    .eq_ignore_ascii_case(kind)
                {
                    return Err(Error::Invalid);
                }
                let data = block["data"]
                    .as_str()
                    .filter(|s| s.len() <= ENCODED)
                    .ok_or(Error::Invalid)?;
                (block, mime, data.to_owned())
            }
            Some("resource") => {
                let r = &block["resource"];
                let (default, data) = match (r.get("text"), r.get("blob")) {
                    (Some(Value::String(s)), None) if s.len() <= LIMIT => {
                        ("text/plain", STANDARD.encode(s))
                    }
                    (None, Some(Value::String(s))) if s.len() <= ENCODED => {
                        ("application/octet-stream", s.clone())
                    }
                    _ => return Err(Error::Invalid),
                };
                let mime = match r.get("mimeType") {
                    None | Some(Value::Null) => default,
                    Some(v) => v.as_str().ok_or(Error::Invalid)?,
                };
                (r, mime, data)
            }
            _ => return Err(Error::Invalid),
        };
        if !safe_mime(mime) {
            return Err(Error::Invalid);
        }
        let name = match block["_meta"]
            .get("dotway/name")
            .or_else(|| source["_meta"].get("dotway/name"))
        {
            Some(v) => v
                .as_str()
                .filter(|s| safe_name(s))
                .ok_or(Error::Invalid)?
                .to_owned(),
            None => source["uri"]
                .as_str()
                .and_then(|s| {
                    let path = s.split(['?', '#']).next()?;
                    let path = path.split_once("://").map_or(path, |(_, rest)| rest);
                    Some(path.rsplit_once('/')?.1)
                })
                .filter(|n| safe_name(n))
                .map(str::to_owned)
                .unwrap_or_else(|| format!("attachment-{index}")),
        };
        let file = Self {
            name,
            mime_type: mime.into(),
            data,
        };
        Self::validate(std::slice::from_ref(&file))?;
        Ok(file)
    }

    pub fn schema() -> Value {
        json!({"type":"array","minItems":1,"maxItems":4,
        "description":"Inline files with unique plain filenames, at most 256 KiB decoded in total.",
        "items":{"type":"object","additionalProperties":false,"required":["name","mimeType","data"],
            "properties":{
                "name":{"type":"string","minLength":1,"maxLength":255},
                "mimeType":{"type":"string","minLength":3,"maxLength":255},
                "data":{"type":"string","minLength":4,"maxLength":ENCODED,"contentEncoding":"base64"}
            }}})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, mime: &str) -> Attachment {
        Attachment {
            name: name.into(),
            mime_type: mime.into(),
            data: "AP8=".into(),
        }
    }

    #[test]
    fn strict_files_argument() {
        let f = file("資料.zip", "application/zip");
        assert_eq!(Attachment::parse(None), Ok(vec![]));
        assert_eq!(Attachment::parse(Some(&json!([f]))), Ok(vec![f.clone()]));
        for bad in [
            Value::Null,
            json!([]),
            json!([f, f]),
            json!([f, f, f, f, f]),
            json!([["a", "text/plain", "YQ=="]]),
            json!([{"name":"a","mimeType":"text/plain","data":"YQ==","url":"x"}]),
        ] {
            assert_eq!(Attachment::parse(Some(&bad)), Err(Error::Invalid));
        }
        for name in [
            "", ".", "...", "a/b", "a\\b", "C:x", "a\n", " NUL ", "CON.txt",
        ] {
            assert!(Attachment::validate(&[file(name, "text/plain")]).is_err());
        }
        for mime in ["", "a/b/c", "text/", "text/*", "x/y\r\n", "a/b; x=y"] {
            assert!(Attachment::validate(&[file("x", mime)]).is_err());
        }
        for data in ["", "YQ", "YR==", "_w==", "YQ==\n"] {
            assert!(Attachment::validate(&[Attachment {
                data: data.into(),
                ..f.clone()
            }])
            .is_err());
        }
    }

    #[test]
    fn decoded_budget_is_shared() {
        let mut files: Vec<_> = (0..4)
            .map(|i| Attachment {
                data: STANDARD.encode(vec![0; 65536]),
                ..file(&i.to_string(), "application/octet-stream")
            })
            .collect();
        assert_eq!(Attachment::validate(&files), Ok(()));
        files[3].data = STANDARD.encode(vec![0; 65537]);
        assert_eq!(Attachment::validate(&files), Err(Error::Invalid));
    }

    #[test]
    fn inline_round_trip_and_redaction() {
        for mime in [
            "image/png",
            "image/jpeg",
            "image/gif",
            "image/webp",
            "application/pdf",
            "application/zip",
        ] {
            let f = file("a #猫.pdf", mime);
            assert_eq!(f.summary(), json!({"name":f.name,"mimeType":mime,"size":2}));
            assert!(!format!("{f:?}").contains(&f.data));
            let m = f.mcp();
            if mime.starts_with("image/") {
                assert_eq!(m["type"], "image");
                assert_eq!(m["data"], f.data);
            } else {
                assert_eq!(m["resource"]["blob"], f.data);
                assert!(m["resource"]["uri"]
                    .as_str()
                    .unwrap()
                    .starts_with("dotway://"));
            }
            assert_eq!(Attachment::from_acp(&f.acp(), 0), Ok(f));
        }
    }

    #[test]
    fn acp_uses_only_inline_content() {
        let audio = json!({"type":"audio","data":"AP8=","mimeType":"audio/wav","_meta":{"dotway/name":"a.wav"}});
        assert_eq!(
            Attachment::from_acp(&audio, 0),
            Ok(file("a.wav", "audio/wav"))
        );
        let text =
            json!({"type":"resource","resource":{"uri":"file:///private/note.txt","text":"é"}});
        let f = Attachment::from_acp(&text, 0).unwrap();
        assert_eq!((f.name, f.data), ("note.txt".into(), "w6k=".into()));
        for bad in [
            json!({"type":"resource_link","uri":"file:///secret"}),
            json!({"type":"resource","resource":{"uri":"https://example.invalid"}}),
            json!({"type":"resource","resource":{"text":"a","blob":"YQ=="}}),
            json!({"type":"image","data":"AP8=","mimeType":"image/png","_meta":{"dotway/name":"../x"}}),
        ] {
            assert!(Attachment::from_acp(&bad, 0).is_err());
        }
    }
}
