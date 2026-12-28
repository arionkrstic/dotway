//! Ephemeral, bounded in-memory staging for chunked uploads and oversized
//! `agent_send` results. Owned per `Routes` instance (no global state).
use super::*;

pub(crate) const CHUNK_RAW_BYTES: usize = 73_728;
pub(crate) const CHUNK_ENCODED_MAX: usize = CHUNK_RAW_BYTES.div_ceil(3) * 4;
pub(crate) const CHUNK_TEXT_BYTES: usize = 32_768;
pub(crate) const MAX_ENCODED_BYTES: usize = 128 * 1024 * 1024;
pub(crate) const MAX_UPLOAD_RAW_BYTES: usize = dotway_agents::MAX_ATTACHMENT_BYTES;
pub(crate) const SMALL_INLINE_RAW_BYTES: usize = 256 * 1024;
pub(crate) const MAX_INLINE_RESPONSE_BYTES: usize = 400_000;

const MAX_FILES_PER_REQUEST: usize = 4;
const MAX_STAGED_FILES: usize = 64;
const MAX_CHUNKS_PER_FILE: usize = 4_096;
const MAX_AGENT_RESULTS: usize = 32;
const MAX_COMPLETED_REPLIES: usize = 256;
const STAGING_TTL_MS: i64 = 3_600_000;
const AGENT_RESULT_TTL_MS: i64 = 3_600_000;

pub(crate) fn encoded_len(raw: usize) -> usize {
    raw.div_ceil(3).saturating_mul(4)
}

pub(crate) fn decoded_len(b64: &str) -> Result<usize> {
    if b64.is_empty() || !b64.is_ascii() || b64.len() % 4 != 0 {
        return Err(Error::Invalid);
    }
    let bytes = b64.as_bytes();
    let pad = if bytes.ends_with(b"==") {
        2
    } else if bytes.ends_with(b"=") {
        1
    } else {
        0
    };
    let core = &bytes[..bytes.len() - pad];
    if core.contains(&b'=') {
        return Err(Error::Invalid);
    }
    Ok((bytes.len() / 4) * 3 - pad)
}

pub(crate) fn attachment_encoded_bytes(file: &Attachment) -> usize {
    file.data
        .len()
        .saturating_add(file.name.len())
        .saturating_add(file.mime_type.len())
}

pub(crate) fn fits_inline_read(file: &Attachment) -> bool {
    let Ok(total) = decoded_len(&file.data) else {
        return false;
    };
    if total > SMALL_INLINE_RAW_BYTES {
        return false;
    }
    let candidate = json!({
        "content": [file.mcp()],
        "structuredContent": file.summary(),
        "isError": false,
    });
    serde_json::to_string(&candidate).is_ok_and(|s| s.len() <= MAX_INLINE_RESPONSE_BYTES)
}

/// Returns `(base64_chunk, total_raw_bytes, chunk_raw_len, next_offset)`.
/// Decodes only the base64 quanta covering `[offset, end)` so large files
/// never require a full-file decode per chunk.
pub(crate) fn read_file_chunk(
    file: &Attachment,
    offset: usize,
) -> Result<(String, usize, usize, Option<usize>)> {
    let total = decoded_len(&file.data)?;
    if offset >= total {
        return Err(Error::Invalid);
    }
    let end = offset.saturating_add(CHUNK_RAW_BYTES).min(total);
    let start_b64 = (offset / 3).checked_mul(4).ok_or(Error::Invalid)?;
    let end_b64 = end.div_ceil(3).checked_mul(4).ok_or(Error::Invalid)?;
    let slice = file.data.get(start_b64..end_b64).ok_or(Error::Invalid)?;
    let window = STANDARD.decode(slice).map_err(|_| Error::Storage)?;
    let rel_start = offset % 3;
    let rel_end = rel_start + (end - offset);
    let raw = window.get(rel_start..rel_end).ok_or(Error::Storage)?;
    let next_offset = (end < total).then_some(end);
    Ok((STANDARD.encode(raw), total, raw.len(), next_offset))
}

/// Returns `(utf8_slice, total_bytes, slice_bytes, next_offset)`.
pub(crate) fn read_text_chunk(
    text: &str,
    offset: usize,
) -> Result<(&str, usize, usize, Option<usize>)> {
    let total = text.len();
    if total == 0 {
        return if offset == 0 {
            Ok(("", 0, 0, None))
        } else {
            Err(Error::Invalid)
        };
    }
    if offset >= total || !text.is_char_boundary(offset) {
        return Err(Error::Invalid);
    }
    let max_end = offset.saturating_add(CHUNK_TEXT_BYTES).min(total);
    let end = text.floor_char_boundary(max_end);
    if end <= offset {
        return Err(Error::Invalid);
    }
    let slice = &text[offset..end];
    let next_offset = (end < total).then_some(end);
    Ok((slice, total, slice.len(), next_offset))
}

pub(crate) struct UploadChunk {
    pub(crate) name: String,
    pub(crate) mime_type: String,
    pub(crate) offset: usize,
    pub(crate) total: usize,
    pub(crate) raw: Vec<u8>,
}

pub(crate) struct UploadSpec<'a> {
    pub(crate) request_id: &'a str,
    pub(crate) binding: &'a str,
    pub(crate) exchange_until: i64,
    pub(crate) chunk: UploadChunk,
}

#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) struct UploadAck {
    pub(crate) received: usize,
    pub(crate) total: usize,
    pub(crate) chunk_size: usize,
    pub(crate) complete: bool,
}

pub(crate) fn parse_upload_chunk(args: &Value) -> Result<UploadChunk> {
    let obj = args.as_object().ok_or(Error::Invalid)?;
    if obj.len() != 6
        || !obj.keys().all(|k| {
            matches!(
                k.as_str(),
                "request_id" | "name" | "mimeType" | "offset" | "total" | "data"
            )
        })
    {
        return Err(Error::Invalid);
    }
    let name = args["name"].as_str().ok_or(Error::Invalid)?;
    let mime_type = args["mimeType"].as_str().ok_or(Error::Invalid)?;
    // Reuse dotway-agents' exact filename and MIME rules without duplicating them.
    Attachment::validate(&[Attachment {
        name: name.to_owned(),
        mime_type: mime_type.to_owned(),
        data: "AA==".into(),
    }])
    .map_err(|_| Error::Invalid)?;
    let offset = args["offset"]
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .ok_or(Error::Invalid)?;
    let total = args["total"]
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .filter(|&v| (1..=MAX_UPLOAD_RAW_BYTES).contains(&v))
        .ok_or(Error::Invalid)?;
    let data = args["data"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= CHUNK_ENCODED_MAX)
        .ok_or(Error::Invalid)?;
    let raw = STANDARD.decode(data).map_err(|_| Error::Invalid)?;
    if raw.is_empty() || raw.len() > CHUNK_RAW_BYTES {
        return Err(Error::Invalid);
    }
    let end = offset.checked_add(raw.len()).ok_or(Error::Invalid)?;
    if end > total {
        return Err(Error::Invalid);
    }
    Ok(UploadChunk {
        name: name.to_owned(),
        mime_type: mime_type.to_owned(),
        offset,
        total,
        raw,
    })
}

pub(crate) fn parse_uploaded_files(args: &Value) -> Result<Vec<String>> {
    if args.get("files").is_some() || args.get("return_files").is_some() {
        return Err(Error::Invalid);
    }
    let items = args
        .get("uploaded_files")
        .and_then(Value::as_array)
        .filter(|a| (1..=MAX_FILES_PER_REQUEST).contains(&a.len()))
        .ok_or(Error::Invalid)?;
    let mut names = Vec::with_capacity(items.len());
    for item in items {
        let name = item
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 255)
            .ok_or(Error::Invalid)?;
        Attachment::validate(&[Attachment {
            name: name.to_owned(),
            mime_type: "application/octet-stream".into(),
            data: "AA==".into(),
        }])
        .map_err(|_| Error::Invalid)?;
        if names
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(name))
        {
            return Err(Error::Invalid);
        }
        names.push(name.to_owned());
    }
    Ok(names)
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum ReplyMode {
    Inline,
    Uploaded(Vec<String>),
}

struct CompletedReply {
    until: i64,
    mode: ReplyMode,
}

struct StagedUpload {
    binding: String,
    until: i64,
    name: String,
    mime_type: String,
    total: usize,
    received: usize,
    chunks: BTreeMap<usize, Vec<u8>>,
}

impl StagedUpload {
    fn reserved_encoded(&self) -> usize {
        encoded_len(self.total)
            .saturating_add(self.name.len())
            .saturating_add(self.mime_type.len())
    }

    fn is_complete(&self) -> bool {
        self.received == self.total
            && self.chunks.len() == 1
            && self
                .chunks
                .get(&0)
                .is_some_and(|buf| buf.len() == self.total)
    }

    /// Idempotently merges `[offset, offset + raw.len())` into `self.chunks`.
    /// Verifies byte-equality on every overlap before mutating anything.
    fn insert_chunk(&mut self, offset: usize, raw: Vec<u8>) -> Result<()> {
        let end = offset.checked_add(raw.len()).ok_or(Error::Invalid)?;
        if end > self.total {
            return Err(Error::Invalid);
        }
        let mut contained = false;
        let mut touch_keys = Vec::new();
        let mut merged_start = offset;
        let mut merged_end = end;
        for (&s, buf) in &self.chunks {
            let e = s + buf.len();
            if e < offset {
                continue;
            }
            if s > end {
                break;
            }
            let ov_start = s.max(offset);
            let ov_end = e.min(end);
            if ov_start < ov_end
                && buf[(ov_start - s)..(ov_end - s)] != raw[(ov_start - offset)..(ov_end - offset)]
            {
                return Err(Error::Conflict);
            }
            if s <= offset && e >= end {
                contained = true;
            }
            touch_keys.push(s);
            merged_start = merged_start.min(s);
            merged_end = merged_end.max(e);
        }
        if contained {
            return Ok(());
        }
        if touch_keys.is_empty() {
            if self.chunks.len() >= MAX_CHUNKS_PER_FILE {
                return Err(Error::Invalid);
            }
            self.received += raw.len();
            self.chunks.insert(offset, raw);
            return Ok(());
        }
        // Fast path for sequential append onto a single existing chunk.
        if touch_keys.len() == 1 {
            let s = touch_keys[0];
            let buf = self.chunks.get_mut(&s).ok_or(Error::Storage)?;
            let e = s + buf.len();
            if offset >= s && offset <= e && end > e {
                let tail = &raw[(e - offset)..];
                buf.extend_from_slice(tail);
                self.received += tail.len();
                return Ok(());
            }
        }
        let mut merged = vec![0u8; merged_end - merged_start];
        let mut removed_bytes = 0usize;
        for key in touch_keys {
            if let Some(buf) = self.chunks.remove(&key) {
                removed_bytes += buf.len();
                let dst = key - merged_start;
                merged[dst..dst + buf.len()].copy_from_slice(&buf);
            }
        }
        let dst = offset - merged_start;
        merged[dst..dst + raw.len()].copy_from_slice(&raw);
        let merged_len = merged.len();
        self.received = self.received - removed_bytes + merged_len;
        self.chunks.insert(merged_start, merged);
        Ok(())
    }

    fn to_attachment(&self) -> Result<Attachment> {
        if !self.is_complete() {
            return Err(Error::Invalid);
        }
        let buf = self.chunks.get(&0).ok_or(Error::Invalid)?;
        Ok(Attachment {
            name: self.name.clone(),
            mime_type: self.mime_type.clone(),
            data: STANDARD.encode(buf),
        })
    }
}

pub(crate) struct AgentResult {
    pub(crate) profile: String,
    pub(crate) session: String,
    pub(crate) renewal_binding: Option<String>,
    pub(crate) sharing_allowed: bool,
    pub(crate) until: i64,
    pub(crate) text: String,
    pub(crate) files: Vec<Attachment>,
}

impl AgentResult {
    fn encoded_bytes(&self) -> usize {
        self.text.len().saturating_add(
            self.files
                .iter()
                .map(attachment_encoded_bytes)
                .fold(0usize, usize::saturating_add),
        )
    }
}

pub(crate) struct AgentResultInput {
    pub(crate) profile: String,
    pub(crate) session: String,
    pub(crate) renewal_binding: Option<String>,
    pub(crate) sharing_allowed: bool,
    pub(crate) text: String,
    pub(crate) files: Vec<Attachment>,
}

#[derive(Default)]
pub(crate) struct Staging {
    uploads: BTreeMap<(String, String), StagedUpload>,
    completed: BTreeMap<String, CompletedReply>,
    results: BTreeMap<String, AgentResult>,
}

impl Staging {
    pub(crate) fn prune(&mut self, ts: i64) {
        self.uploads.retain(|_, u| u.until > ts);
        self.completed.retain(|_, c| c.until > ts);
        self.results.retain(|_, r| r.until > ts);
    }

    pub(crate) fn encoded_bytes(&self) -> usize {
        let up = self
            .uploads
            .values()
            .map(StagedUpload::reserved_encoded)
            .fold(0usize, usize::saturating_add);
        let res = self
            .results
            .values()
            .map(AgentResult::encoded_bytes)
            .fold(0usize, usize::saturating_add);
        up.saturating_add(res)
    }

    pub(crate) fn encoded_bytes_excluding_request(&self, request_id: &str) -> usize {
        let up = self
            .uploads
            .iter()
            .filter(|((req, _), _)| req != request_id)
            .map(|(_, u)| u.reserved_encoded())
            .fold(0usize, usize::saturating_add);
        let res = self
            .results
            .values()
            .map(AgentResult::encoded_bytes)
            .fold(0usize, usize::saturating_add);
        up.saturating_add(res)
    }

    pub(crate) fn stage_chunk(
        &mut self,
        spec: UploadSpec<'_>,
        ledger_encoded: usize,
        ts: i64,
    ) -> Result<UploadAck> {
        self.prune(ts);
        let chunk = spec.chunk;
        let chunk_size = chunk.raw.len();
        let key = (spec.request_id.to_owned(), chunk.name.to_ascii_lowercase());
        // Drop a stale entry for the same request/name only if its binding changed.
        if self
            .uploads
            .get(&key)
            .is_some_and(|u| u.binding != spec.binding)
        {
            self.uploads.remove(&key);
        }
        if let Some(existing) = self.uploads.get(&key) {
            if existing.name != chunk.name
                || existing.mime_type != chunk.mime_type
                || existing.total != chunk.total
            {
                return Err(Error::Conflict);
            }
            if ledger_encoded.saturating_add(self.encoded_bytes()) > MAX_ENCODED_BYTES {
                return Err(Error::Invalid);
            }
            let existing = self.uploads.get_mut(&key).ok_or(Error::Storage)?;
            existing.insert_chunk(chunk.offset, chunk.raw)?;
            let complete = existing.is_complete();
            return Ok(UploadAck {
                received: existing.received,
                total: existing.total,
                chunk_size,
                complete,
            });
        }
        if self.uploads.len() >= MAX_STAGED_FILES {
            return Err(Error::Invalid);
        }
        let req_files: Vec<&StagedUpload> = self
            .uploads
            .iter()
            .filter(|((req, _), _)| req == spec.request_id)
            .map(|(_, u)| u)
            .collect();
        if req_files.len() >= MAX_FILES_PER_REQUEST {
            return Err(Error::Invalid);
        }
        let req_total = req_files
            .iter()
            .map(|u| u.total)
            .fold(0usize, usize::saturating_add)
            .saturating_add(chunk.total);
        if req_total > MAX_UPLOAD_RAW_BYTES {
            return Err(Error::Invalid);
        }
        let reserve = encoded_len(chunk.total)
            .saturating_add(chunk.name.len())
            .saturating_add(chunk.mime_type.len());
        if ledger_encoded
            .saturating_add(self.encoded_bytes())
            .saturating_add(reserve)
            > MAX_ENCODED_BYTES
        {
            return Err(Error::Invalid);
        }
        let until = spec.exchange_until.min(ts.saturating_add(STAGING_TTL_MS));
        if until <= ts {
            return Err(Error::Agent(dotway_agents::Error::Denied));
        }
        let mut upload = StagedUpload {
            binding: spec.binding.to_owned(),
            until,
            name: chunk.name,
            mime_type: chunk.mime_type,
            total: chunk.total,
            received: 0,
            chunks: BTreeMap::new(),
        };
        upload.insert_chunk(chunk.offset, chunk.raw)?;
        let ack = UploadAck {
            received: upload.received,
            total: upload.total,
            chunk_size,
            complete: upload.is_complete(),
        };
        self.uploads.insert(key, upload);
        Ok(ack)
    }

    /// Assembles completed staged uploads without consuming them; call
    /// `finish_reply` only after the encrypted ledger commit succeeds.
    pub(crate) fn assemble_uploaded(
        &mut self,
        request_id: &str,
        binding: &str,
        names: &[String],
        ledger_encoded: usize,
        ts: i64,
    ) -> Result<Vec<Attachment>> {
        self.prune(ts);
        let mut files = Vec::with_capacity(names.len());
        let mut assembled_encoded = 0usize;
        for name in names {
            let key = (request_id.to_owned(), name.to_ascii_lowercase());
            let upload = self.uploads.get(&key).ok_or(Error::Invalid)?;
            if upload.binding != binding || upload.name != *name || !upload.is_complete() {
                return Err(Error::Invalid);
            }
            let att = upload.to_attachment()?;
            assembled_encoded = assembled_encoded.saturating_add(attachment_encoded_bytes(&att));
            files.push(att);
        }
        Attachment::validate(&files).map_err(|_| Error::Invalid)?;
        if ledger_encoded
            .saturating_add(self.encoded_bytes_excluding_request(request_id))
            .saturating_add(assembled_encoded)
            > MAX_ENCODED_BYTES
        {
            return Err(Error::Invalid);
        }
        Ok(files)
    }

    pub(crate) fn finish_reply(&mut self, request_id: &str, until: i64, mode: ReplyMode, ts: i64) {
        self.prune(ts);
        self.uploads.retain(|(req, _), _| req != request_id);
        if self.completed.len() >= MAX_COMPLETED_REPLIES
            && !self.completed.contains_key(request_id)
            && let Some(oldest) = self
                .completed
                .iter()
                .min_by_key(|(_, c)| c.until)
                .map(|(k, _)| k.clone())
        {
            self.completed.remove(&oldest);
        }
        self.completed
            .insert(request_id.to_owned(), CompletedReply { until, mode });
    }

    /// Returns `Ok(true)` when matching a recorded `uploaded_files` reply,
    /// `Ok(false)` when no in-memory record exists (e.g., after restart), or
    /// `Err(Error::Conflict)` when the recorded reply mode or names differ.
    pub(crate) fn check_completed_uploaded(
        &mut self,
        request_id: &str,
        names: &[String],
        ts: i64,
    ) -> Result<bool> {
        self.prune(ts);
        match self.completed.get(request_id).map(|c| &c.mode) {
            Some(ReplyMode::Uploaded(recorded)) if recorded == names => Ok(true),
            Some(_) => Err(Error::Conflict),
            None => Ok(false),
        }
    }

    pub(crate) fn store_result(
        &mut self,
        input: AgentResultInput,
        ledger_encoded: usize,
        ts: i64,
    ) -> Result<String> {
        self.prune(ts);
        if self.results.len() >= MAX_AGENT_RESULTS {
            return Err(Error::Invalid);
        }
        let result = AgentResult {
            profile: input.profile,
            session: input.session,
            renewal_binding: input.renewal_binding,
            sharing_allowed: input.sharing_allowed,
            until: ts.saturating_add(AGENT_RESULT_TTL_MS),
            text: input.text,
            files: input.files,
        };
        if ledger_encoded
            .saturating_add(self.encoded_bytes())
            .saturating_add(result.encoded_bytes())
            > MAX_ENCODED_BYTES
        {
            return Err(Error::Invalid);
        }
        let id = format!("res_{}", random());
        self.results.insert(id.clone(), result);
        Ok(id)
    }

    pub(crate) fn get_result(&mut self, result_id: &str, ts: i64) -> Option<&AgentResult> {
        self.prune(ts);
        self.results.get(result_id)
    }

    #[cfg(test)]
    pub(crate) fn expire_upload(&mut self, request_id: &str, name: &str, ts: i64) {
        if let Some(u) = self
            .uploads
            .get_mut(&(request_id.to_owned(), name.to_ascii_lowercase()))
        {
            u.until = ts;
        }
    }

    #[cfg(test)]
    pub(crate) fn expire_result(&mut self, result_id: &str, ts: i64) {
        if let Some(r) = self.results.get_mut(result_id) {
            r.until = ts;
        }
    }

    #[cfg(test)]
    pub(crate) fn upload_count(&self) -> usize {
        self.uploads.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk_spec<'a>(
        req: &'a str,
        binding: &'a str,
        name: &str,
        mime: &str,
        offset: usize,
        total: usize,
        bytes: &[u8],
        until: i64,
    ) -> UploadSpec<'a> {
        UploadSpec {
            request_id: req,
            binding,
            exchange_until: until,
            chunk: UploadChunk {
                name: name.into(),
                mime_type: mime.into(),
                offset,
                total,
                raw: bytes.to_vec(),
            },
        }
    }

    #[test]
    fn base64_chunk_reads_match_exact_byte_slices() {
        let payload: Vec<u8> = (0..(CHUNK_RAW_BYTES * 2 + 137))
            .map(|i| (i * 37 % 251) as u8)
            .collect();
        let file = Attachment {
            name: "big.bin".into(),
            mime_type: "application/octet-stream".into(),
            data: STANDARD.encode(&payload),
        };
        assert_eq!(decoded_len(&file.data).unwrap(), payload.len());
        assert!(decoded_len("abc").is_err());
        assert!(decoded_len("a=aa").is_err());
        assert!(decoded_len("").is_err());

        let mut reassembled = Vec::new();
        let mut offset = 0usize;
        let mut calls = 0usize;
        loop {
            let (b64, total, chunk_size, next) = read_file_chunk(&file, offset).unwrap();
            assert_eq!(total, payload.len());
            assert!(chunk_size <= CHUNK_RAW_BYTES);
            let decoded = STANDARD.decode(&b64).unwrap();
            assert_eq!(decoded.len(), chunk_size);
            reassembled.extend_from_slice(&decoded);
            calls += 1;
            match next {
                Some(n) => offset = n,
                None => break,
            }
        }
        assert_eq!(calls, 3);
        assert_eq!(reassembled, payload);

        // Non-multiple-of-3 arbitrary offset.
        let (b64, _, chunk_size, next) = read_file_chunk(&file, 1).unwrap();
        assert_eq!(chunk_size, CHUNK_RAW_BYTES);
        assert_eq!(next, Some(1 + CHUNK_RAW_BYTES));
        assert_eq!(
            STANDARD.decode(&b64).unwrap(),
            payload[1..1 + CHUNK_RAW_BYTES]
        );
        assert_eq!(read_file_chunk(&file, payload.len()), Err(Error::Invalid));
        assert_eq!(
            read_file_chunk(&file, payload.len() + 1),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn text_chunk_reads_respect_utf8_boundaries() {
        let unit = "é🦀a";
        let text = unit.repeat(10_000);
        let mut out = String::new();
        let mut offset = 0usize;
        loop {
            let (slice, total, len, next) = read_text_chunk(&text, offset).unwrap();
            assert_eq!(total, text.len());
            assert_eq!(slice.len(), len);
            assert!(len <= CHUNK_TEXT_BYTES);
            out.push_str(slice);
            match next {
                Some(n) => offset = n,
                None => break,
            }
        }
        assert_eq!(out, text);
        // Inside multi-byte char fails closed.
        assert_eq!(read_text_chunk(&text, 1), Err(Error::Invalid));
        assert_eq!(read_text_chunk("", 0), Ok(("", 0, 0, None)));
        assert_eq!(read_text_chunk("", 1), Err(Error::Invalid));
    }

    #[test]
    fn staging_handles_out_of_order_duplicates_overlaps_and_conflicts() {
        let mut st = Staging::default();
        let ts = now();
        let until = ts + 60_000;
        let payload: Vec<u8> = (0..(CHUNK_RAW_BYTES * 2 + 17))
            .map(|i| (i * 19 % 256) as u8)
            .collect();
        let total = payload.len();
        let c0 = &payload[..CHUNK_RAW_BYTES];

        let c2 = &payload[CHUNK_RAW_BYTES * 2..];

        // Out-of-order: upload last, first, then bridge with middle.
        let ack = st
            .stage_chunk(
                chunk_spec(
                    "req1",
                    "sub:1",
                    "out.bin",
                    "application/octet-stream",
                    CHUNK_RAW_BYTES * 2,
                    total,
                    c2,
                    until,
                ),
                0,
                ts,
            )
            .unwrap();
        assert!(!ack.complete);
        assert_eq!(ack.received, c2.len());
        assert_eq!(
            st.assemble_uploaded("req1", "sub:1", &["out.bin".into()], 0, ts),
            Err(Error::Invalid)
        );

        let ack = st
            .stage_chunk(
                chunk_spec(
                    "req1",
                    "sub:1",
                    "out.bin",
                    "application/octet-stream",
                    0,
                    total,
                    c0,
                    until,
                ),
                0,
                ts,
            )
            .unwrap();
        assert!(!ack.complete);

        // Retry c0 idempotently.
        let ack = st
            .stage_chunk(
                chunk_spec(
                    "req1",
                    "sub:1",
                    "out.bin",
                    "application/octet-stream",
                    0,
                    total,
                    c0,
                    until,
                ),
                0,
                ts,
            )
            .unwrap();
        assert_eq!(ack.received, c0.len() + c2.len());

        // Conflicting byte at offset 5 must fail without mutating staged data.
        let mut bad = c0.to_vec();
        bad[5] ^= 0xff;
        assert_eq!(
            st.stage_chunk(
                chunk_spec(
                    "req1",
                    "sub:1",
                    "out.bin",
                    "application/octet-stream",
                    0,
                    total,
                    &bad,
                    until
                ),
                0,
                ts,
            ),
            Err(Error::Conflict)
        );

        // Conflicting case, mimeType, or total.
        assert_eq!(
            st.stage_chunk(
                chunk_spec(
                    "req1",
                    "sub:1",
                    "OUT.BIN",
                    "application/octet-stream",
                    0,
                    total,
                    c0,
                    until
                ),
                0,
                ts,
            ),
            Err(Error::Conflict)
        );
        assert_eq!(
            st.stage_chunk(
                chunk_spec(
                    "req1",
                    "sub:1",
                    "out.bin",
                    "text/plain",
                    0,
                    total,
                    c0,
                    until
                ),
                0,
                ts,
            ),
            Err(Error::Conflict)
        );
        assert_eq!(
            st.stage_chunk(
                chunk_spec(
                    "req1",
                    "sub:1",
                    "out.bin",
                    "application/octet-stream",
                    0,
                    total + 1,
                    c0,
                    until
                ),
                0,
                ts,
            ),
            Err(Error::Conflict)
        );

        // Partial matching overlap bridging both sides.
        let bridge = &payload[CHUNK_RAW_BYTES - 10..CHUNK_RAW_BYTES * 2 + 5];
        let ack = st
            .stage_chunk(
                chunk_spec(
                    "req1",
                    "sub:1",
                    "out.bin",
                    "application/octet-stream",
                    CHUNK_RAW_BYTES - 10,
                    total,
                    bridge,
                    until,
                ),
                0,
                ts,
            )
            .unwrap();
        assert!(ack.complete);
        assert_eq!(ack.received, total);

        // Request isolation: req2 cannot assemble req1's upload.
        assert_eq!(
            st.assemble_uploaded("req2", "sub:1", &["out.bin".into()], 0, ts),
            Err(Error::Invalid)
        );
        // Binding isolation: different subscription binding cannot assemble.
        assert_eq!(
            st.assemble_uploaded("req1", "sub:2", &["out.bin".into()], 0, ts),
            Err(Error::Invalid)
        );

        let files = st
            .assemble_uploaded("req1", "sub:1", &["out.bin".into()], 0, ts)
            .unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(STANDARD.decode(&files[0].data).unwrap(), payload);

        // Finishing clears staged bytes and records mode.
        st.finish_reply(
            "req1",
            until,
            ReplyMode::Uploaded(vec!["out.bin".into()]),
            ts,
        );
        assert_eq!(st.upload_count(), 0);
        assert_eq!(
            st.check_completed_uploaded("req1", &["out.bin".into()], ts),
            Ok(true)
        );
        assert_eq!(
            st.check_completed_uploaded("req1", &["other.bin".into()], ts),
            Err(Error::Conflict)
        );
        assert_eq!(
            st.check_completed_uploaded("req-unknown", &["out.bin".into()], ts),
            Ok(false)
        );
        // Inline completion rejects subsequent uploaded_files retry.
        st.finish_reply("req-inline", until, ReplyMode::Inline, ts);
        assert_eq!(
            st.check_completed_uploaded("req-inline", &["out.bin".into()], ts),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn staging_enforces_per_request_count_and_25mib_total() {
        let mut st = Staging::default();
        let ts = now();
        let until = ts + 60_000;
        for i in 0..4 {
            st.stage_chunk(
                chunk_spec(
                    "req1",
                    "sub:1",
                    &format!("f{i}.bin"),
                    "application/octet-stream",
                    0,
                    1,
                    b"x",
                    until,
                ),
                0,
                ts,
            )
            .unwrap();
        }
        assert_eq!(
            st.stage_chunk(
                chunk_spec(
                    "req1",
                    "sub:1",
                    "f4.bin",
                    "application/octet-stream",
                    0,
                    1,
                    b"x",
                    until
                ),
                0,
                ts,
            ),
            Err(Error::Invalid)
        );
        // Request total across files cannot exceed 25 MiB raw.
        st.stage_chunk(
            chunk_spec(
                "req2",
                "sub:1",
                "big.bin",
                "application/octet-stream",
                0,
                MAX_UPLOAD_RAW_BYTES,
                b"x",
                until,
            ),
            0,
            ts,
        )
        .unwrap();
        assert_eq!(
            st.stage_chunk(
                chunk_spec(
                    "req2",
                    "sub:1",
                    "one-more.bin",
                    "application/octet-stream",
                    0,
                    1,
                    b"x",
                    until
                ),
                0,
                ts,
            ),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn staging_enforces_128mib_aggregate_without_double_counting_finalize() {
        let mut st = Staging::default();
        let ts = now();
        let until = ts + 60_000;
        let data = vec![7u8; 64];
        st.stage_chunk(
            chunk_spec(
                "req1",
                "sub:1",
                "a.bin",
                "application/octet-stream",
                0,
                64,
                &data,
                until,
            ),
            MAX_ENCODED_BYTES - 1024,
            ts,
        )
        .unwrap();
        // Should finalize without double-counting req1's staged reservation.
        let assembled = st
            .assemble_uploaded(
                "req1",
                "sub:1",
                &["a.bin".into()],
                MAX_ENCODED_BYTES - 1024,
                ts,
            )
            .unwrap();
        assert_eq!(assembled.len(), 1);

        // Adding another file that crosses 128 MiB fails.
        assert_eq!(
            st.stage_chunk(
                chunk_spec(
                    "req1",
                    "sub:1",
                    "b.bin",
                    "application/octet-stream",
                    0,
                    2048,
                    &data,
                    until
                ),
                MAX_ENCODED_BYTES - 1024,
                ts,
            ),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn staging_prunes_expired_uploads_and_agent_results() {
        let mut st = Staging::default();
        let ts = now();
        st.stage_chunk(
            chunk_spec(
                "req1",
                "sub:1",
                "a.bin",
                "application/octet-stream",
                0,
                4,
                b"abcd",
                ts + 10_000,
            ),
            0,
            ts,
        )
        .unwrap();
        let rid = st
            .store_result(
                AgentResultInput {
                    profile: "dev".into(),
                    session: "s1".into(),
                    renewal_binding: Some("sub:1".into()),
                    sharing_allowed: true,
                    text: "hello".into(),
                    files: vec![],
                },
                0,
                ts,
            )
            .unwrap();
        assert!(st.get_result(&rid, ts).is_some());
        st.expire_upload("req1", "a.bin", ts - 1);
        st.expire_result(&rid, ts - 1);
        assert!(st.get_result(&rid, ts).is_none());
        assert_eq!(st.upload_count(), 0);
        assert_eq!(st.encoded_bytes(), 0);
    }

    #[test]
    fn upload_and_uploaded_files_parsers_reject_malformed_inputs() {
        assert!(
            parse_upload_chunk(&json!({
                "request_id": "req_1",
                "name": "a.bin",
                "mimeType": "application/octet-stream",
                "offset": 0,
                "total": 4,
                "data": STANDARD.encode(b"abcd"),
            }))
            .is_ok()
        );

        for bad in [
            json!({"request_id":"req_1","name":"../x","mimeType":"text/plain","offset":0,"total":1,"data":"YQ=="}),
            json!({"request_id":"req_1","name":"CON.txt","mimeType":"text/plain","offset":0,"total":1,"data":"YQ=="}),
            json!({"request_id":"req_1","name":"a.txt","mimeType":"text/plain; x=1","offset":0,"total":1,"data":"YQ=="}),
            json!({"request_id":"req_1","name":"a.txt","mimeType":"text/plain","offset":0,"total":0,"data":"YQ=="}),
            json!({"request_id":"req_1","name":"a.txt","mimeType":"text/plain","offset":0,"total":MAX_UPLOAD_RAW_BYTES + 1,"data":"YQ=="}),
            json!({"request_id":"req_1","name":"a.txt","mimeType":"text/plain","offset":1,"total":1,"data":"YQ=="}),
            json!({"request_id":"req_1","name":"a.txt","mimeType":"text/plain","offset":0,"total":1,"data":"YQ"}),
            json!({"request_id":"req_1","name":"a.txt","mimeType":"text/plain","offset":0,"total":CHUNK_RAW_BYTES + 1,"data":STANDARD.encode(vec![0u8; CHUNK_RAW_BYTES + 1])}),
            json!({"request_id":"req_1","name":"a.txt","mimeType":"text/plain","offset":0,"total":1,"data":"YQ==","extra":true}),
        ] {
            assert!(matches!(parse_upload_chunk(&bad), Err(Error::Invalid)));
        }

        assert_eq!(
            parse_uploaded_files(&json!({"uploaded_files":["a.bin","b.png"]})).unwrap(),
            vec!["a.bin", "b.png"]
        );
        for bad in [
            json!({"uploaded_files":[]}),
            json!({"uploaded_files":["a.bin","A.BIN"]}),
            json!({"uploaded_files":["a","b","c","d","e"]}),
            json!({"uploaded_files":["../bad"]}),
            json!({"uploaded_files":["a.bin"],"files":[]}),
            json!({"uploaded_files":["a.bin"],"return_files":[0]}),
        ] {
            assert_eq!(parse_uploaded_files(&bad), Err(Error::Invalid), "{bad}");
        }
    }
}
