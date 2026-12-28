use crate::{Error, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt::{self, Write};

const LIMIT: usize = crate::MAX_ATTACHMENT_BYTES;
const ENCODED: usize = LIMIT.div_ceil(3) * 4;
// Four files summing to LIMIT decoded can add at most 8 bytes before ceil(/3)*4.
const MAX_ENCODED_TOTAL: usize = ENCODED + 8;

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
        let mut total_encoded = 0usize;
        let mut files = Vec::new();
        for item in items {
            let data = item
                .as_object()
                .and_then(|o| o.get("data"))
                .and_then(Value::as_str)
                .filter(|s| s.len() <= ENCODED)
                .ok_or(Error::Invalid)?;
            total_encoded = total_encoded
                .checked_add(data.len())
                .filter(|&n| n <= MAX_ENCODED_TOTAL)
                .ok_or(Error::Invalid)?;
            files.push(Self::deserialize(item).map_err(|_| Error::Invalid)?);
        }
        Self::validate(&files)?;
        Ok(files)
    }

    fn validate_one(file: &Self, existing: &[Self], remaining: usize) -> Result<usize> {
        if existing.len() >= 4
            || !safe_name(&file.name)
            || !safe_mime(&file.mime_type)
            || existing
                .iter()
                .any(|f| f.name.eq_ignore_ascii_case(&file.name))
            || file.data.is_empty()
            || file.data.len() > ENCODED
        {
            return Err(Error::Invalid);
        }
        // STANDARD requires canonical padding and zero trailing bits.
        let bytes = STANDARD.decode(&file.data).map_err(|_| Error::Invalid)?;
        remaining.checked_sub(bytes.len()).ok_or(Error::Invalid)?;
        Ok(bytes.len())
    }

    pub fn validate(files: &[Self]) -> Result<()> {
        if files.len() > 4 {
            return Err(Error::Invalid);
        }
        let mut remaining = LIMIT;
        for (i, file) in files.iter().enumerate() {
            let size = Self::validate_one(file, &files[..i], remaining)?;
            remaining -= size;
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
        Self::from_acp_budget(block, index, &[], LIMIT).map(|(file, _)| file)
    }

    pub(crate) fn from_acp_budget(
        block: &Value,
        index: usize,
        existing: &[Self],
        remaining: usize,
    ) -> Result<(Self, usize)> {
        if existing.len() >= 4 {
            return Err(Error::Invalid);
        }
        let max_encoded = remaining.div_ceil(3) * 4;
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
                    .filter(|s| s.len() <= max_encoded)
                    .ok_or(Error::Invalid)?;
                (block, mime, data.to_owned())
            }
            Some("resource") => {
                let r = &block["resource"];
                let (default, data) = match (r.get("text"), r.get("blob")) {
                    (Some(Value::String(s)), None) if s.len() <= remaining => {
                        ("text/plain", STANDARD.encode(s))
                    }
                    (None, Some(Value::String(s))) if s.len() <= max_encoded => {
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
        let size = Self::validate_one(&file, existing, remaining)?;
        Ok((file, size))
    }

    pub fn schema() -> Value {
        json!({"type":"array","minItems":1,"maxItems":4,
        "description":"Inline files with unique plain filenames, at most 25 MiB decoded in total.",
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
        let quarter = crate::MAX_ATTACHMENT_BYTES / 4;
        let mut files: Vec<_> = (0..4)
            .map(|i| Attachment {
                data: STANDARD.encode(vec![0; quarter]),
                ..file(&i.to_string(), "application/octet-stream")
            })
            .collect();
        assert_eq!(Attachment::validate(&files), Ok(()));
        files[3].data = STANDARD.encode(vec![0; quarter + 1]);
        assert_eq!(Attachment::validate(&files), Err(Error::Invalid));
    }

    #[test]
    fn twenty_five_mib_aggregate_padding_schema_and_acp() {
        assert_eq!(LIMIT, 25 * 1024 * 1024);
        assert_eq!(ENCODED, 34_952_536);
        assert_eq!(MAX_ENCODED_TOTAL, 34_952_544);
        let schema = Attachment::schema();
        assert!(schema["description"].as_str().unwrap().contains("25 MiB"));
        assert_eq!(schema["items"]["properties"]["data"]["maxLength"], ENCODED);

        let max_padded = vec![
            Attachment {
                data: STANDARD.encode([1u8]),
                ..file("a.bin", "application/octet-stream")
            },
            Attachment {
                data: STANDARD.encode([2u8]),
                ..file("b.bin", "application/octet-stream")
            },
            Attachment {
                data: STANDARD.encode([3u8]),
                ..file("c.bin", "application/octet-stream")
            },
            Attachment {
                data: STANDARD.encode(vec![4u8; LIMIT - 3]),
                ..file("d.bin", "application/octet-stream")
            },
        ];
        assert_eq!(
            max_padded.iter().map(|f| f.data.len()).sum::<usize>(),
            MAX_ENCODED_TOTAL
        );
        assert_eq!(
            Attachment::parse(Some(&json!(max_padded))),
            Ok(max_padded.clone())
        );
        let mut over = max_padded;
        over[3].data = STANDARD.encode(vec![4u8; LIMIT - 2]);
        assert_eq!(Attachment::parse(Some(&json!(over))), Err(Error::Invalid));

        let huge_encoded = "A".repeat(ENCODED);
        let four_huge = json!([
            {"name":"a","mimeType":"application/octet-stream","data":huge_encoded},
            {"name":"b","mimeType":"application/octet-stream","data":huge_encoded},
            {"name":"c","mimeType":"application/octet-stream","data":huge_encoded},
            {"name":"d","mimeType":"application/octet-stream","data":huge_encoded}
        ]);
        assert_eq!(Attachment::parse(Some(&four_huge)), Err(Error::Invalid));

        let ok_text =
            json!({"type":"resource","resource":{"uri":"file:///a.txt","text":"a".repeat(LIMIT)}});
        assert!(Attachment::from_acp(&ok_text, 0).is_ok());
        let bad_text = json!({"type":"resource","resource":{"uri":"file:///a.txt","text":"a".repeat(LIMIT + 1)}});
        assert_eq!(Attachment::from_acp(&bad_text, 0), Err(Error::Invalid));

        let ok_img =
            json!({"type":"image","mimeType":"image/png","data":STANDARD.encode(vec![0u8; LIMIT])});
        assert!(Attachment::from_acp(&ok_img, 0).is_ok());
        let bad_img = json!({"type":"image","mimeType":"image/png","data":STANDARD.encode(vec![0u8; LIMIT + 1])});
        assert_eq!(Attachment::from_acp(&bad_img, 0), Err(Error::Invalid));

        let first = file("dup.txt", "text/plain");
        assert_eq!(
            Attachment::from_acp_budget(&first.acp(), 0, std::slice::from_ref(&first), LIMIT),
            Err(Error::Invalid)
        );
        assert_eq!(
            Attachment::from_acp_budget(&first.acp(), 0, &vec![first.clone(); 4], LIMIT),
            Err(Error::Invalid)
        );
        assert_eq!(
            Attachment::from_acp_budget(&first.acp(), 0, &[], 1),
            Err(Error::Invalid)
        );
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
