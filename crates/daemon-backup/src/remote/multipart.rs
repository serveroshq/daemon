//! Upload large snapshots without buffering a part in memory. Only the
//! completed object is visible to the manifest and retention pass.
use std::fs::Metadata;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;

use daemon_http::{Client, HttpError, Response};
use futures_util::future::join_all;
use sha2::{Digest, Sha256};
use tokio::io::AsyncSeekExt;

use super::{now_stamp, query, sign, storage_error, S3Target};

const MIB: u64 = 1024 * 1024;
pub(super) const THRESHOLD: u64 = 100 * MIB;
const MAX_PARTS: u64 = 10_000;
const PARALLEL: usize = 3;
const RETRIES: u32 = 5;

fn part_size(bytes: u64) -> Result<u64, String> {
    // All but the last part must have the same size on R2. Grow the
    // ranges for large objects without growing the streaming buffers.
    let size = (64 * MIB).max(bytes.div_ceil(MAX_PARTS));
    if size > 5 * 1024 * MIB {
        return Err("backup exceeds S3's multipart limits".into());
    }
    Ok(size)
}

struct Upload<'a> {
    client: &'a Client,
    target: &'a S3Target,
    key: &'a str,
    file: &'a Path,
    pending: Option<String>,
}

// The job runner can drop an upload at its deadline, bypassing normal
// error handling. Ask storage to discard the parts in that case too.
impl Drop for Upload<'_> {
    fn drop(&mut self) {
        if let (Some(query), Ok(runtime)) =
            (self.pending.take(), tokio::runtime::Handle::try_current())
        {
            runtime.spawn(self.abort(&query));
        }
    }
}

pub(super) async fn upload(
    target: &S3Target,
    key: &str,
    file: &Path,
    metadata: Metadata,
    client: &Client,
) -> Result<(), String> {
    let size = part_size(metadata.len())?;
    let mut upload = Upload {
        client,
        target,
        key,
        file,
        pending: None,
    };
    let (init, _) = upload.post("uploads=", "").await?;
    let id = xml_field(&init, "InitiateMultipartUploadResult", "UploadId")?;
    let query = query(&[("uploadId", &id)]);
    upload.pending = Some(query.clone());
    let result = upload.finish(&id, &query, size, metadata).await;
    upload.pending = None;
    if let Err(error) = result {
        // Start cleanup independently so it survives a timeout while waiting.
        if !tokio::spawn(upload.abort(&query)).await.unwrap_or(false) {
            return Err(format!("{error} (could not confirm multipart cleanup)"));
        }
        return Err(error);
    }
    Ok(())
}

impl Upload<'_> {
    fn abort(&self, query: &str) -> impl std::future::Future<Output = bool> + 'static {
        let request = self.signed("DELETE", query, super::EMPTY_SHA256);
        let client = self.client.clone();
        async move {
            let Ok((url, headers)) = request else {
                return false;
            };
            let refs: Vec<_> = headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            client
                .send("DELETE", &url, &refs)
                .await
                .is_ok_and(|r| matches!(r.status, 200..=299 | 404))
        }
    }

    fn signed(
        &self,
        method: &str,
        query: &str,
        hash: &str,
    ) -> Result<(String, Vec<(String, String)>), String> {
        let uri = self.target.canonical_uri(self.key);
        let mut url = format!("https://{}{uri}", self.target.host());
        if !query.is_empty() {
            url.push('?');
            url.push_str(query);
        }
        let headers = sign(self.target, method, &url, &uri, query, hash, &now_stamp()?);
        Ok((url, headers))
    }

    async fn post(&self, query: &str, body: &str) -> Result<(Response, u32), String> {
        let hash = hex::encode(Sha256::digest(body.as_bytes()));
        let mut retry = 0;
        loop {
            let (url, headers) = self.signed("POST", query, &hash)?;
            let mut refs: Vec<_> = headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            if !body.is_empty() {
                refs.push(("Content-Type", "application/xml"));
            }
            let response = self.client.post(&url, &refs, body.as_bytes()).await;
            let embedded = response.as_ref().is_ok_and(|r| {
                r.status == 200
                    && matches!(error_code(r).as_deref(), Some("InternalError" | "SlowDown"))
            });
            if retry < RETRIES && (transient(&response) || embedded) {
                tokio::time::sleep(Duration::from_secs(1 << retry)).await;
                retry += 1;
                continue;
            }
            return response.map(|r| (r, retry)).map_err(|e| e.to_string());
        }
    }

    async fn object_matches(&self, bytes: u64) -> Result<bool, String> {
        let (url, headers) = self.signed("HEAD", "", super::EMPTY_SHA256)?;
        let refs: Vec<_> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let response = self
            .client
            .send("HEAD", &url, &refs)
            .await
            .map_err(|e| e.to_string())?;
        Ok(response.status == 200 && response.content_length == Some(bytes))
    }

    async fn finish(
        &self,
        id: &str,
        query: &str,
        size: u64,
        metadata: Metadata,
    ) -> Result<(), String> {
        let mut xml = String::from("<CompleteMultipartUpload>");
        let count = metadata.len().div_ceil(size);
        for first in (1..=count).step_by(PARALLEL) {
            // Wait for in-flight PUTs before aborting. join_all preserves
            // part order even when a later part finishes first.
            let parts = (first..=count.min(first + PARALLEL as u64 - 1)).map(|number| {
                let offset = (number - 1) * size;
                self.part(id, number, offset, size.min(metadata.len() - offset))
            });
            for (number, tag) in (first..).zip(join_all(parts).await) {
                let tag = tag.map_err(|e| format!("multipart part {number}: {e}"))?;
                let tag = tag
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                xml.push_str(&format!(
                    "<Part><PartNumber>{number}</PartNumber><ETag>{tag}</ETag></Part>"
                ));
            }
        }
        xml.push_str("</CompleteMultipartUpload>");
        let current = tokio::fs::metadata(self.file)
            .await
            .map_err(|e| e.to_string())?;
        if current.len() != metadata.len() || current.modified().ok() != metadata.modified().ok() {
            return Err("backup changed during upload".into());
        }
        let (response, retries) = self.post(query, &xml).await?;
        // A lost success response leaves no upload ID to complete again.
        if retries > 0
            && matches!(response.status, 404 | 200)
            && error_code(&response).as_deref() == Some("NoSuchUpload")
            && self.object_matches(metadata.len()).await?
        {
            return Ok(());
        }
        // Completion can return HTTP 200 and then an Error document.
        xml_field(&response, "CompleteMultipartUploadResult", "ETag")?;
        Ok(())
    }

    async fn part(&self, id: &str, number: u64, offset: u64, len: u64) -> Result<String, String> {
        let query = query(&[("uploadId", id), ("partNumber", &number.to_string())]);
        let (mut file, hash) = hash_range(self.file, offset, len)
            .await
            .map_err(|e| e.to_string())?;
        let mut retry = 0;
        loop {
            file.seek(SeekFrom::Start(offset))
                .await
                .map_err(|e| e.to_string())?;
            let (url, headers) = self.signed("PUT", &query, &hash)?;
            let refs: Vec<_> = headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let response = self.client.put_file_part(&url, &refs, &mut file, len).await;
            if retry < RETRIES && transient(&response) {
                tokio::time::sleep(Duration::from_secs(1 << retry)).await;
                retry += 1;
                continue;
            }
            let response = response.map_err(|e| e.to_string())?;
            if !(200..300).contains(&response.status) {
                return Err(storage_error(response.status, &response.text()));
            }
            return response
                .etag
                .filter(|s| !s.is_empty() && s.len() <= 1024 && !s.contains(char::is_control))
                .ok_or_else(|| "storage returned no usable ETag".into());
        }
    }
}

fn transient(result: &Result<Response, HttpError>) -> bool {
    match result {
        Ok(r) => matches!(r.status, 408 | 429 | 500..=599),
        Err(e) => matches!(
            e,
            HttpError::Io(_)
                | HttpError::Timeout(_)
                | HttpError::Connect { .. }
                | HttpError::Dns { .. }
        ),
    }
}

async fn hash_range(
    path: &Path,
    offset: u64,
    len: u64,
) -> std::io::Result<(tokio::fs::File, String)> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut file = std::fs::File::open(path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut reader = BufReader::with_capacity(crate::HASH_CHUNK, (&mut file).take(len));
        let mut hash = Sha256::new();
        if std::io::copy(&mut reader, &mut hash)? != len {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        Ok((
            tokio::fs::File::from_std(file),
            hex::encode(hash.finalize()),
        ))
    })
    .await
    .map_err(std::io::Error::other)?
}

fn document(body: &str) -> Result<roxmltree::Document<'_>, String> {
    roxmltree::Document::parse_with_options(
        body.trim_start(),
        roxmltree::ParsingOptions {
            nodes_limit: 1024,
            ..Default::default()
        },
    )
    .map_err(|_| "invalid multipart response".to_string())
}

fn error_code(response: &Response) -> Option<String> {
    let body = response.text();
    let doc = document(&body).ok()?;
    let root = doc.root_element();
    if !root.has_tag_name("Error") {
        return None;
    }
    root.children()
        .find(|n| n.has_tag_name("Code"))?
        .text()
        .map(str::to_owned)
}

fn xml_field(response: &Response, root: &str, field: &str) -> Result<String, String> {
    let body = response.text();
    if !(200..300).contains(&response.status) {
        return Err(storage_error(response.status, &body));
    }
    let doc = document(&body)?;
    let node = doc.root_element();
    if node.tag_name().name() == "Error" {
        return Err(storage_error(response.status, &body));
    }
    if node.tag_name().name() != root {
        return Err("unexpected multipart response".into());
    }
    node.children()
        .find(|n| n.has_tag_name(field))
        .and_then(|n| n.text())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("missing {field} in multipart response"))
}

#[cfg(test)]
mod tests;
