//! DLC containers.
//!
//! A DLC file is the container format of `JDownloader`. It ends in a block of
//! 88 base64 characters, the container key, and everything before it is the
//! payload. The key does not decrypt anything by itself: it is handed to
//! `JDownloader`'s web service (`service.jdownloader.org`), which answers with
//! `<rc>…</rc>`, the session key wrapped with a fixed AES key. Unwrapping it
//! gives 16 bytes that serve as AES-128-CBC key and IV for the payload. The
//! plaintext is base64 of an XML document whose package names and URLs are
//! base64 again.
//!
//! This is the one place where cnlman talks to a third party: the 88-character
//! container key leaves the machine, the links never do.

use std::fmt::Write as _;
use std::sync::LazyLock;
use std::time::Duration;

use aes::Aes128;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cbc::cipher::block_padding::{NoPadding, Pkcs7};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use regex::Regex;
use ureq::Agent;
use ureq::http::Uri;

use crate::crypto::LENIENT;
use crate::pyload::is_local_host;

type Decryptor = cbc::Decryptor<Aes128>;
type Encryptor = cbc::Encryptor<Aes128>;

/// The service `JDownloader` itself asks. It answers over HTTPS.
pub const DEFAULT_SERVICE: &str = "https://service.jdownloader.org/dlcrypt/service.php";

/// Fixed key and IV that wrap the session key in the service's answer.
const WRAP_KEY: [u8; 16] = *b"cb99b5cbc24db398";
const WRAP_IV: [u8; 16] = *b"9bc24cb995cb8db3";

/// Length of the container key at the end of the file.
const KEY_CHUNK: usize = 88;
const BLOCK: usize = 16;
/// Largest container accepted, in characters; a real one is a few kilobytes.
const MAX_CONTAINER: usize = 4 * 1024 * 1024;
/// Largest answer accepted from the service.
const MAX_ANSWER: u64 = 64 * 1024;

static RC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<rc>\s*(.+?)\s*</rc>").expect("static regex is valid"));
static CONTENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)<content\b[^>]*>(.*)</content>").expect("static regex is valid")
});
static PACKAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)<package\b([^>]*)>(.*?)</package>").expect("static regex is valid")
});
static NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\bname\s*=\s*"([^"]*)""#).expect("static regex is valid"));
static FILE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<file\b[^>]*>(.*?)</file>").expect("static regex is valid"));
static URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<url>\s*([^<]*?)\s*</url>").expect("static regex is valid"));

/// Errors from reading a DLC container.
#[derive(Debug, thiserror::Error)]
pub enum DlcError {
    /// The container is empty or shorter than its key.
    #[error("not a DLC container: {0} characters, the key alone is {KEY_CHUNK}")]
    TooShort(usize),
    /// The container is larger than any real one.
    #[error("container exceeds {MAX_CONTAINER} characters")]
    TooLarge,
    /// The key block or the payload is not base64.
    #[error("not a DLC container: {0} is not valid base64")]
    NotBase64(&'static str),
    /// The service could not be reached or refused the request.
    #[error("DLC service request failed: {0}")]
    Service(String),
    /// The service answered without `<rc>`.
    #[error("the DLC service answered without a session key (is the container valid?)")]
    NoSessionKey,
    /// The wrapped session key is shorter than one block.
    #[error("the session key from the service is {0} bytes, expected at least {BLOCK}")]
    SessionKeyLength(usize),
    /// The payload length is not a multiple of the block size.
    #[error("payload length {0} is not a multiple of {BLOCK}")]
    BlockLength(usize),
    /// The decrypted payload is not XML text, which means a wrong key.
    #[error("decrypted data is not a DLC document; the container or the key is wrong")]
    NotDocument,
    /// A name or link inside the document is not base64 text.
    #[error("a {0} inside the container is not valid base64 text")]
    Field(&'static str),
    /// The container holds no package with a link.
    #[error("the container holds no links")]
    NoPackages,
    /// The service URL is unusable.
    #[error("{0}")]
    Config(String),
}

/// One package of a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlcPackage {
    /// Package name, if the container gives one.
    pub name: Option<String>,
    /// The links of the package.
    pub links: Vec<String>,
}

/// A configured DLC key service.
#[derive(Debug, Clone)]
pub struct Service {
    url: String,
    host: String,
    agent: Agent,
}

impl Service {
    /// Configures the client.
    ///
    /// The container key travels to this service, so plain HTTP is accepted
    /// only for a host on the local network (the service can be mirrored
    /// there) unless `allow_insecure` is set.
    ///
    /// # Errors
    ///
    /// Returns an error if the URL cannot be parsed, has a query, or would
    /// send the key in clear text over a public network.
    pub fn new(url: &str, allow_insecure: bool) -> Result<Self, DlcError> {
        let url = url.trim().to_owned();
        let uri: Uri = url
            .parse()
            .map_err(|_| DlcError::Config(format!("invalid DLC service URL {url}")))?;
        let host = uri
            .host()
            .ok_or_else(|| DlcError::Config("the DLC service URL has no host".into()))?
            .to_owned();
        if uri.query().is_some() {
            return Err(DlcError::Config(
                "the DLC service URL must not contain a query".into(),
            ));
        }
        match uri.scheme_str().unwrap_or("") {
            "https" => {}
            "http" if allow_insecure || is_local_host(&host) => {}
            "http" => {
                return Err(DlcError::Config(format!(
                    "refusing to send the container key over plain HTTP to {host}; \
                     use https or pass --dlc-insecure"
                )));
            }
            other => {
                return Err(DlcError::Config(format!(
                    "unsupported DLC service URL scheme {other:?}"
                )));
            }
        }
        let agent = Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        Ok(Self { url, host, agent })
    }

    /// The host the container key is sent to.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Decrypts a container with the help of the service.
    ///
    /// # Errors
    ///
    /// Returns an error if the container is malformed, the service fails or
    /// answers nonsense, or the container holds no links.
    pub fn decrypt(&self, container: &str) -> Result<Vec<DlcPackage>, DlcError> {
        decrypt_with(container, |key| self.session_answer(key))
    }

    fn session_answer(&self, key: &str) -> Result<String, DlcError> {
        // The key block is base64 (checked before), so it is safe in a query.
        let url = format!("{}?srcType=dlc&destType=pylo&data={key}", self.url);
        let mut response = self
            .agent
            .get(&url)
            .call()
            .map_err(|e| DlcError::Service(e.to_string()))?;
        response
            .body_mut()
            .with_config()
            .limit(MAX_ANSWER)
            .read_to_string()
            .map_err(|e| DlcError::Service(e.to_string()))
    }
}

/// Decrypts a container; `answer` fetches the service's reply for the
/// container key. Split out so that the format can be tested without a
/// network.
///
/// # Errors
///
/// See [`DlcError`].
pub fn decrypt_with(
    container: &str,
    answer: impl FnOnce(&str) -> Result<String, DlcError>,
) -> Result<Vec<DlcPackage>, DlcError> {
    let mut data: String = container.chars().filter(|c| !c.is_whitespace()).collect();
    if data.len() > MAX_CONTAINER {
        return Err(DlcError::TooLarge);
    }
    // Senders strip the `=` padding now and then; restore it before cutting
    // off the key so that the key block keeps its length.
    while !data.len().is_multiple_of(4) {
        data.push('=');
    }
    if data.len() <= KEY_CHUNK {
        return Err(DlcError::TooShort(data.len()));
    }
    let (payload, key) = data.split_at(data.len() - KEY_CHUNK);
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err(DlcError::NotBase64("the container key"));
    }
    let mut body = LENIENT
        .decode(payload)
        .map_err(|_| DlcError::NotBase64("the payload"))?;

    let reply = answer(key)?;
    let wrapped = RC
        .captures(&reply)
        .and_then(|c| c.get(1))
        .ok_or(DlcError::NoSessionKey)?;
    let wrapped = LENIENT
        .decode(wrapped.as_str().trim())
        .map_err(|_| DlcError::NoSessionKey)?;
    let mut block: [u8; BLOCK] = wrapped
        .get(..BLOCK)
        .and_then(|b| b.try_into().ok())
        .ok_or(DlcError::SessionKeyLength(wrapped.len()))?;
    Decryptor::new(&WRAP_KEY.into(), &WRAP_IV.into())
        .decrypt_padded::<NoPadding>(&mut block)
        .map_err(|_| DlcError::SessionKeyLength(BLOCK))?;

    if body.is_empty() || !body.len().is_multiple_of(BLOCK) {
        return Err(DlcError::BlockLength(body.len()));
    }
    let len = body.len();
    let plain = Decryptor::new(&block.into(), &block.into())
        .decrypt_padded::<NoPadding>(&mut body)
        .map_err(|_| DlcError::BlockLength(len))?;
    // The plaintext is base64 text followed by padding. Anything outside the
    // alphabet, padding bytes included, is dropped, as the other clients do.
    let text: Vec<u8> = plain
        .iter()
        .copied()
        .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        .collect();
    let xml = LENIENT.decode(&text).map_err(|_| DlcError::NotDocument)?;
    let xml = String::from_utf8(xml).map_err(|_| DlcError::NotDocument)?;
    parse(&xml)
}

fn field(value: &str, what: &'static str) -> Result<String, DlcError> {
    let cleaned: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = LENIENT.decode(cleaned).map_err(|_| DlcError::Field(what))?;
    String::from_utf8(bytes).map_err(|_| DlcError::Field(what))
}

fn parse(xml: &str) -> Result<Vec<DlcPackage>, DlcError> {
    if !xml.trim_start().starts_with("<dlc") {
        return Err(DlcError::NotDocument);
    }
    // The header carries a `<url>` of the generator; only the `<content>`
    // block holds links.
    let content = CONTENT
        .captures(xml)
        .and_then(|c| c.get(1))
        .map_or("", |m| m.as_str());
    let mut packages = Vec::new();
    for package in PACKAGE.captures_iter(content) {
        let name = match NAME.captures(&package[1]) {
            Some(c) => Some(field(&c[1], "package name")?).filter(|n| !n.trim().is_empty()),
            None => None,
        };
        let mut links = Vec::new();
        for file in FILE.captures_iter(&package[2]) {
            if let Some(url) = URL.captures(&file[1]) {
                let link = field(&url[1], "link")?;
                if !link.trim().is_empty() {
                    links.push(link.trim().to_owned());
                }
            }
        }
        if !links.is_empty() {
            packages.push(DlcPackage { name, links });
        }
    }
    if packages.is_empty() {
        return Err(DlcError::NoPackages);
    }
    Ok(packages)
}

/// Builds a container and the matching service answer.
///
/// This is the inverse of [`decrypt_with`]; it exists for tests and for
/// feeding the listener in a self-check, like [`crate::crypto::encrypt`]. The
/// 88-character `key` stands in for the real container key and must be base64.
///
/// Returns `(container, service_answer)`.
///
/// # Panics
///
/// Does not panic in practice: every buffer is padded before encryption.
#[must_use]
pub fn encrypt(
    packages: &[(&str, &[&str])],
    session_key: [u8; BLOCK],
    key: &str,
) -> (String, String) {
    let mut xml = String::from(
        "<dlc><header><generator><app>dGVzdA==</app><version>MS4w</version>\
         <url>aHR0cHM6Ly9nZW5lcmF0b3IuZXhhbXBsZS5vcmc=</url></generator></header><content>",
    );
    for (name, links) in packages {
        write!(
            xml,
            "<package name=\"{}\" comment=\"\" category=\"\">",
            STANDARD.encode(name)
        )
        .expect("writing to a String cannot fail");
        for link in *links {
            write!(
                xml,
                "<file><url>{}</url><filename></filename><size>0</size></file>",
                STANDARD.encode(link)
            )
            .expect("writing to a String cannot fail");
        }
        xml.push_str("</package>");
    }
    xml.push_str("</content></dlc>");

    let text = STANDARD.encode(xml);
    let mut buf = text.into_bytes();
    let len = buf.len();
    buf.resize(len + BLOCK, 0);
    let payload = Encryptor::new(&session_key.into(), &session_key.into())
        .encrypt_padded::<Pkcs7>(&mut buf, len)
        .expect("buffer has room for the padding");
    let container = format!("{}{key}", STANDARD.encode(payload));

    let mut wrapped = session_key;
    Encryptor::new(&WRAP_KEY.into(), &WRAP_IV.into())
        .encrypt_padded::<NoPadding>(&mut wrapped, BLOCK)
        .expect("one whole block");
    let answer = format!("<rc>{}</rc>", STANDARD.encode(wrapped));
    (container, answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: [u8; 16] = *b"0123456789abcdef";
    /// A stand-in for the container key: 88 base64 characters.
    const KEY: &str =
        "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODkrLz09";

    fn fixture() -> (String, String) {
        encrypt(
            &[
                (
                    "First.Package",
                    &["https://example.org/a", "https://example.org/b"],
                ),
                ("Second", &["https://example.org/c"]),
            ],
            SESSION,
            KEY,
        )
    }

    fn open(container: &str, answer: &str) -> Result<Vec<DlcPackage>, DlcError> {
        decrypt_with(container, |_| Ok(answer.to_owned()))
    }

    #[test]
    fn key_fixture_is_88_characters() {
        assert_eq!(KEY.len(), KEY_CHUNK);
    }

    #[test]
    fn round_trip_keeps_packages_and_ignores_the_header_url() {
        let (container, answer) = fixture();
        let packages = open(&container, &answer).unwrap();
        assert_eq!(packages.len(), 2);
        assert_eq!(packages[0].name.as_deref(), Some("First.Package"));
        assert_eq!(
            packages[0].links,
            ["https://example.org/a", "https://example.org/b"]
        );
        assert_eq!(packages[1].links, ["https://example.org/c"]);
        // The generator URL in the header must not show up as a link.
        assert!(
            packages
                .iter()
                .all(|p| !p.links.iter().any(|l| l.contains("generator")))
        );
    }

    #[test]
    fn the_service_gets_exactly_the_container_key() {
        let (container, answer) = fixture();
        let mut asked = String::new();
        decrypt_with(&container, |key| {
            key.clone_into(&mut asked);
            Ok(answer)
        })
        .unwrap();
        assert_eq!(asked, KEY);
    }

    #[test]
    fn whitespace_and_missing_padding_are_tolerated() {
        let (container, answer) = fixture();
        let wrapped: String = container
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n");
        assert_eq!(open(&wrapped, &answer).unwrap().len(), 2);
    }

    #[test]
    fn a_longer_wrapped_key_uses_the_first_block() {
        let (container, answer) = fixture();
        let inner = answer.trim_start_matches("<rc>").trim_end_matches("</rc>");
        let mut bytes = STANDARD.decode(inner).unwrap();
        bytes.extend_from_slice(&[0xAA; 16]);
        let longer = format!("<rc>{}</rc>", STANDARD.encode(bytes));
        assert_eq!(open(&container, &longer).unwrap().len(), 2);
    }

    #[test]
    fn empty_and_short_containers_are_rejected() {
        assert!(matches!(open("", ""), Err(DlcError::TooShort(0))));
        assert!(matches!(open(KEY, ""), Err(DlcError::TooShort(88))));
    }

    #[test]
    fn a_key_block_that_is_not_base64_is_rejected_before_the_request() {
        let (container, _) = fixture();
        let broken = format!("{}{}", &container[..container.len() - 1], "&");
        let result = decrypt_with(&broken, |_| panic!("must not ask the service"));
        assert!(matches!(result, Err(DlcError::NotBase64(_))));
    }

    #[test]
    fn a_service_answer_without_rc_is_rejected() {
        let (container, _) = fixture();
        assert!(matches!(
            open(&container, "<html>500</html>"),
            Err(DlcError::NoSessionKey)
        ));
        assert!(matches!(
            open(&container, "<rc></rc>"),
            Err(DlcError::NoSessionKey)
        ));
    }

    #[test]
    fn a_session_key_shorter_than_a_block_is_rejected() {
        let (container, _) = fixture();
        let short = format!("<rc>{}</rc>", STANDARD.encode([1u8; 8]));
        assert!(matches!(
            open(&container, &short),
            Err(DlcError::SessionKeyLength(8))
        ));
    }

    #[test]
    fn a_wrong_session_key_is_rejected_as_not_a_document() {
        let (container, _) = fixture();
        let (_, other) = encrypt(
            &[("x", &["https://example.org/x"])],
            *b"fedcba9876543210",
            KEY,
        );
        assert!(matches!(
            open(&container, &other),
            Err(DlcError::NotDocument)
        ));
    }

    #[test]
    fn a_misaligned_payload_is_rejected() {
        let (_, answer) = fixture();
        let container = format!("{}{KEY}", STANDARD.encode([0u8; 20]));
        assert!(matches!(
            open(&container, &answer),
            Err(DlcError::BlockLength(20))
        ));
    }

    #[test]
    fn a_container_without_links_is_rejected() {
        let (container, answer) = encrypt(&[("Empty", &[])], SESSION, KEY);
        assert!(matches!(
            open(&container, &answer),
            Err(DlcError::NoPackages)
        ));
    }

    #[test]
    fn a_link_that_is_not_base64_text_is_rejected() {
        let xml = "<dlc><content><package name=\"eA==\"><file><url>***</url></file></package></content></dlc>";
        assert!(matches!(parse(xml), Err(DlcError::Field("link"))));
    }

    #[test]
    fn a_document_that_is_not_a_dlc_is_rejected() {
        assert!(matches!(parse("<html></html>"), Err(DlcError::NotDocument)));
    }

    #[test]
    fn the_size_limit_is_enforced() {
        let huge = "A".repeat(MAX_CONTAINER + 4);
        assert!(matches!(open(&huge, ""), Err(DlcError::TooLarge)));
    }

    fn service(url: &str, insecure: bool) -> Result<Service, DlcError> {
        Service::new(url, insecure)
    }

    #[test]
    fn https_and_local_http_are_allowed() {
        for url in [
            DEFAULT_SERVICE,
            "http://127.0.0.1:8080/dlcrypt",
            "http://nas.local/dlcrypt/service.php",
        ] {
            assert!(service(url, false).is_ok(), "{url}");
        }
    }

    #[test]
    fn plain_http_to_a_public_host_needs_the_override() {
        let url = "http://service.example.org/dlcrypt/service.php";
        assert!(matches!(service(url, false), Err(DlcError::Config(_))));
        assert!(service(url, true).is_ok());
    }

    #[test]
    fn odd_urls_are_rejected() {
        for url in [
            "ftp://example.org/x",
            "https://example.org/x?a=b",
            "not a url",
            "",
        ] {
            assert!(
                matches!(service(url, true), Err(DlcError::Config(_))),
                "{url}"
            );
        }
    }
}
