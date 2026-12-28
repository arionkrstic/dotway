//! Bounded, request-bound inline files. Kept inside the encrypted journal;
//! no file system paths, external URLs or unscoped blob IDs.
use super::*;

#[derive(Serialize, Deserialize)]
pub(super) struct Exchange {
    binding: String,
    pub(super) until: i64,
    pub(super) sent: Vec<Attachment>,
    pub(super) reply: Vec<Attachment>,
}

impl Destination {
    pub(super) fn binding(&self) -> String {
        format!("{}:{}", self.info.id, self.generation)
    }
}

impl Exchange {
    pub(super) fn new(binding: String, sent: &[Attachment]) -> Self {
        Self {
            binding,
            until: now() + 86_400_000,
            sent: sent.to_vec(),
            reply: vec![],
        }
    }
    fn live(&self, binding: &str) -> bool {
        self.until > now() && self.binding == binding
    }
    pub(super) fn expire(&mut self) {
        if self.until != 0 && self.until <= now() {
            self.sent.clear();
            self.reply.clear();
            self.until = 0;
        }
    }
}

impl Ledger {
    pub(super) fn check_capacity(&self, extra: &[Attachment]) -> Result<()> {
        let used: usize = self
            .entries
            .iter()
            .filter_map(|e| e.exchange.as_ref())
            .flat_map(|x| x.sent.iter().chain(&x.reply))
            .chain(extra)
            .map(|f| f.data.len() + f.name.len() + f.mime_type.len())
            .sum();
        if used > 16 * 1024 * 1024 {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub(super) fn live_exchange<'a>(&self, e: &'a Entry) -> Option<&'a Exchange> {
        e.exchange.as_ref().filter(|x| {
            self.subs.values().any(|d| {
                d.info.channel == e.channel && d.info.expires_ms > now() && x.live(&d.binding())
            })
        })
    }
}

pub(super) fn reply_payload(args: &Value, sent: &[Attachment]) -> Result<Vec<Attachment>> {
    let Some(indices) = args.get("return_files") else {
        return Attachment::parse(args.get("files")).map_err(|_| Error::Invalid);
    };
    let indices = indices
        .as_array()
        .filter(|ids| (1..=4).contains(&ids.len()) && args.get("files").is_none())
        .ok_or(Error::Invalid)?;
    let mut files = Vec::new();
    for index in indices {
        let i = index
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(Error::Invalid)?;
        files.push(sent.get(i).ok_or(Error::Invalid)?.clone());
    }
    Attachment::validate(&files).map_err(|_| Error::Invalid)?;
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file() -> Attachment {
        Attachment {
            name: "notes.txt".into(),
            mime_type: "text/plain".into(),
            data: "aGk=".into(),
        }
    }

    #[test]
    fn expired_payloads_cannot_be_retrieved_or_replaced() {
        let mut e = Exchange::new("destination".into(), &[file()]);
        assert!(e.live("destination"));
        assert!(!e.live("replacement"));
        e.reply.push(file());
        e.until = now() - 1;
        assert!(!e.live("destination"));
        e.expire();
        assert!(e.sent.is_empty() && e.reply.is_empty());
        assert!(!e.live("destination"));
    }

    #[test]
    fn returning_originals_requires_unique_in_range_indices_and_no_added_data() {
        let sent = [file()];
        assert_eq!(
            reply_payload(&json!({"return_files":[0]}), &sent).unwrap(),
            sent
        );
        for args in [
            json!({"return_files":[1]}),
            json!({"return_files":[0,0]}),
            json!({"return_files":[]}),
            json!({"return_files":[0],"files":sent}),
            json!({"files":[{"path":"notes.txt"}]}),
        ] {
            assert!(reply_payload(&args, &sent).is_err());
        }
    }
}
