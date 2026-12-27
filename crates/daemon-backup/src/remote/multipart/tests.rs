use super::*;
use daemon_http::Trust;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::{rustls, TlsAcceptor};

#[test]
fn fits_large_files_into_at_most_ten_thousand_parts() {
    assert_eq!(part_size(THRESHOLD).unwrap(), 64 * MIB);
    let bytes = 5 * 1024 * 1024 * MIB;
    assert!(bytes.div_ceil(part_size(bytes).unwrap()) <= MAX_PARTS);
    assert!(part_size(u64::MAX).is_err());
}

#[tokio::test]
async fn hashes_only_the_requested_range_and_detects_short_reads() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), b"0123456789").unwrap();
    let (_, hash) = hash_range(file.path(), 3, 5).await.unwrap();
    assert_eq!(hash, hex::encode(Sha256::digest(b"34567")));
    assert!(hash_range(file.path(), 6, 5).await.is_err());
}

struct Storage {
    listener: TcpListener,
    tls: TlsAcceptor,
    client: Client,
    target: S3Target,
}

const INIT: &str = "<InitiateMultipartUploadResult xmlns=\"urn:test\"><UploadId>a+/=&amp;</UploadId></InitiateMultipartUploadResult>";
const START: &str = "POST /bucket/key?uploads=";
const FINISH: &str = "POST /bucket/key?uploadId=a%2B%2F%3D%26";
const DONE: &str =
    "<CompleteMultipartUploadResult><ETag>etag</ETag></CompleteMultipartUploadResult>";
const PART: &str = "PUT /bucket/key?partNumber=1&uploadId=a%2B%2F%3D%26";
const ABORT: &str = "DELETE /bucket/key?uploadId=a%2B%2F%3D%26";

impl Storage {
    async fn new() -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = S3Target {
            endpoint: listener.local_addr().unwrap().to_string(),
            region: "auto".into(),
            bucket: "bucket".into(),
            access_key: "test".into(),
            secret_key: "test".into(),
            path_style: true,
        };
        let client = Client::new(
            Trust::pinned_pem(cert.cert.pem().as_bytes()).unwrap(),
            "test",
        );
        Self {
            listener,
            tls: TlsAcceptor::from(std::sync::Arc::new(server)),
            target,
            client,
        }
    }

    async fn request(&self, expected: &str, status: u16, reply: &str) -> String {
        let (tcp, _) = tokio::time::timeout(Duration::from_secs(5), self.listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut stream = tokio::io::BufReader::new(self.tls.accept(tcp).await.unwrap());
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(stream.read_line(&mut head).await.unwrap(), 0);
        }
        assert_eq!(head.lines().next().unwrap(), format!("{expected} HTTP/1.1"));
        let len = head
            .lines()
            .find_map(|s| s.strip_prefix("Content-Length: "))
            .unwrap_or("0");
        let mut body = vec![0; len.parse().unwrap()];
        stream.read_exact(&mut body).await.unwrap();
        assert!(head.contains(&format!(
            "x-amz-content-sha256: {}",
            hex::encode(Sha256::digest(&body))
        )));
        // A zero status simulates losing the reply after sending the entire request.
        if status == 0 {
            stream.shutdown().await.unwrap();
            return String::from_utf8(body).unwrap();
        }
        let len = reply.len();
        let reply = if expected.starts_with("HEAD ") {
            ""
        } else {
            reply
        };
        let response = format!(
            "HTTP/1.1 {status} test\r\nETag: \"x&y\"\r\nContent-Length: {}\r\n\r\n{reply}",
            len
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        String::from_utf8(body).unwrap()
    }

    async fn send(&self) -> Result<(), String> {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"payload").unwrap();
        upload(
            &self.target,
            "key",
            file.path(),
            file.as_file().metadata().unwrap(),
            &self.client,
        )
        .await
    }
}

#[tokio::test]
async fn retries_the_same_part_then_aborts_an_error_inside_http_200() {
    let s = Storage::new().await;
    let serve = async {
        s.request(START, 200, INIT).await;
        assert_eq!(s.request(PART, 503, "").await, "payload");
        assert_eq!(s.request(PART, 200, "").await, "payload");
        let xml = s
            .request(FINISH, 200, " \n<Error><Code>InvalidPart</Code></Error>")
            .await;
        assert!(xml.contains("<PartNumber>1</PartNumber><ETag>\"x&amp;y\"</ETag>"));
        s.request(ABORT, 204, "").await;
    };
    let (result, _) = tokio::join!(s.send(), serve);
    assert!(result.unwrap_err().contains("InvalidPart"));
}

#[tokio::test]
async fn dropping_a_running_job_aborts_its_upload() {
    let s = Storage::new().await;
    tokio::select! {
        result = s.send() => panic!("unexpected completion: {result:?}"),
        _ = async {
            s.request(START, 200, INIT).await;
            let _part = s.listener.accept().await.unwrap();
        } => {}
    }
    s.request(ABORT, 204, "").await;
}

#[tokio::test]
async fn retries_start_and_finish_without_resending_parts() {
    let s = Storage::new().await;
    let serve = async {
        s.request(START, 503, "").await;
        s.request(START, 200, INIT).await;
        s.request(PART, 200, "").await;
        let xml = s.request(FINISH, 503, "").await;
        assert_eq!(s.request(FINISH, 200, DONE).await, xml);
    };
    let (result, _) = tokio::join!(s.send(), serve);
    result.unwrap();
}

#[tokio::test]
async fn retries_transient_errors_inside_successful_responses() {
    let s = Storage::new().await;
    let serve = async {
        s.request(START, 200, INIT).await;
        s.request(PART, 200, "").await;
        for code in ["InternalError", "SlowDown"] {
            let error = format!(" \n<Error xmlns=\"urn:test\"><Code>{code}</Code></Error>");
            s.request(FINISH, 200, &error).await;
        }
        s.request(FINISH, 200, DONE).await;
    };
    let (result, _) = tokio::join!(s.send(), serve);
    result.unwrap();
}

#[tokio::test]
async fn lost_completion_requires_an_object_of_the_right_size() {
    for (status, object) in [(200, "payload"), (200, "short"), (404, "")] {
        let s = Storage::new().await;
        let serve = async {
            s.request(START, 200, INIT).await;
            s.request(PART, 200, "").await;
            s.request(FINISH, 0, "").await;
            s.request(FINISH, 404, "<Error><Code>NoSuchUpload</Code></Error>")
                .await;
            s.request("HEAD /bucket/key", status, object).await;
            if object != "payload" {
                s.request(ABORT, 404, "").await;
            }
        };
        let (result, _) = tokio::join!(s.send(), serve);
        assert_eq!(result.is_ok(), object == "payload", "{result:?}");
    }
}

#[tokio::test]
async fn access_denied_keeps_the_storage_hint_for_large_backups() {
    let s = Storage::new().await;
    let file = tempfile::NamedTempFile::new().unwrap();
    file.as_file().set_len(THRESHOLD).unwrap();
    let (result, _) = tokio::join!(
        super::super::upload_with_client(&s.target, "key", file.path(), &s.client),
        s.request(START, 403, "<Error><Code>AccessDenied</Code></Error>")
    );
    let failure = result.unwrap_err();
    assert!(failure.message.contains("AccessDenied"));
    assert_eq!(
        failure.next_step.as_deref(),
        Some("Check the bucket name, region, and credentials in the panel.")
    );
}
