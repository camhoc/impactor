// Implementing the SideStore Anisette v3 protocol

use std::{collections::HashMap, fs, io::Cursor, path::PathBuf};

use crate::adi_proxy::LOOKUP_CLIENT_INFO;
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose;
use chrono::{DateTime, SubsecRound, Utc};
use futures_util::{SinkExt, stream::StreamExt};
use log::{debug, warn};
use plist::{Data, Dictionary};
use reqwest::{Client, ClientBuilder, RequestBuilder};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::{fmt::Write, time::Duration};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use uuid::Uuid;

use crate::{
    AnisetteError, CLIENT_INFO, CLIENT_USER_AGENT,
    anisette_headers_provider::AnisetteHeadersProvider,
};

fn plist_to_string<T: serde::Serialize>(value: &T) -> Result<String, plist::Error> {
    plist_to_buf(value).map(|val| String::from_utf8(val).unwrap())
}

fn plist_to_buf<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, plist::Error> {
    let mut buf: Vec<u8> = Vec::new();
    let writer = Cursor::new(&mut buf);
    plist::to_writer_xml(writer, &value)?;
    Ok(buf)
}

fn bin_serialize<S>(x: &[u8], s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    s.serialize_bytes(x)
}

fn bin_serialize_opt<S>(x: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    x.clone().map(|i| Data::new(i)).serialize(s)
}

fn bin_deserialize_opt<'de, D>(d: D) -> Result<Option<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    let s: Option<Data> = Deserialize::deserialize(d)?;
    Ok(s.map(|i| i.into()))
}

fn bin_deserialize_16<'de, D>(d: D) -> Result<[u8; 16], D::Error>
where
    D: Deserializer<'de>,
{
    let s: Data = Deserialize::deserialize(d)?;
    let s: Vec<u8> = s.into();
    Ok(s.try_into().unwrap())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        write!(&mut s, "{:02x}", b).unwrap();
    }
    s
}
fn base64_encode(data: &[u8]) -> String {
    general_purpose::STANDARD.encode(data)
}

#[derive(Serialize, Deserialize)]
pub struct AnisetteState {
    #[serde(
        serialize_with = "bin_serialize",
        deserialize_with = "bin_deserialize_16"
    )]
    keychain_identifier: [u8; 16],
    #[serde(
        serialize_with = "bin_serialize_opt",
        deserialize_with = "bin_deserialize_opt"
    )]
    adi_pb: Option<Vec<u8>>,
}

impl Default for AnisetteState {
    fn default() -> Self {
        AnisetteState {
            keychain_identifier: rand::random::<[u8; 16]>(),
            adi_pb: None,
        }
    }
}

impl AnisetteState {
    pub fn new() -> AnisetteState {
        AnisetteState::default()
    }

    pub fn is_provisioned(&self) -> bool {
        self.adi_pb.is_some()
    }

    fn md_lu(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&self.keychain_identifier);
        hasher.finalize().into()
    }

    fn device_id(&self) -> String {
        Uuid::from_bytes(self.keychain_identifier).to_string()
    }
}
pub struct AnisetteClient {
    url: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ProvisionBodyData {
    header: Dictionary,
    request: Dictionary,
}

#[derive(Debug)]
pub struct AnisetteData {
    machine_id: String,
    one_time_password: String,
    routing_info: String,
    device_description: String,
    local_user_id: String,
    device_unique_identifier: String,
}

impl AnisetteData {
    pub fn get_headers(&self, serial: String) -> HashMap<String, String> {
        let dt: DateTime<Utc> = Utc::now().round_subsecs(0);

        HashMap::from_iter(
            [
                (
                    "X-Apple-I-Client-Time".to_string(),
                    dt.format("%+").to_string().replace("+00:00", "Z"),
                ),
                ("X-Apple-I-SRL-NO".to_string(), serial),
                ("X-Apple-I-TimeZone".to_string(), "UTC".to_string()),
                ("X-Apple-Locale".to_string(), "en_US".to_string()),
                ("X-Apple-I-MD-RINFO".to_string(), self.routing_info.clone()),
                ("X-Apple-I-MD-LU".to_string(), self.local_user_id.clone()),
                (
                    "X-Mme-Device-Id".to_string(),
                    self.device_unique_identifier.clone(),
                ),
                ("X-Apple-I-MD".to_string(), self.one_time_password.clone()),
                ("X-Apple-I-MD-M".to_string(), self.machine_id.clone()),
                (
                    "X-Mme-Client-Info".to_string(),
                    self.device_description.clone(),
                ),
            ]
            .into_iter(),
        )
    }
}

/// Limits on each server, so that an unreachable one gives way to the next instead of hanging.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const PROVISION_TIMEOUT: Duration = Duration::from_secs(30);

/// Names the server that answered last, which is tried first the next time.
const LAST_SERVER_FILE: &str = "anisette-server";

/// Reads a string from nested dictionaries. An unexpected answer is an error, not a panic, because
/// release builds abort on panic.
fn plist_string(value: &plist::Value, path: &[&str]) -> Result<String, AnisetteError> {
    path.iter()
        .try_fold(value, |value, key| value.as_dictionary()?.get(key))
        .and_then(|value| value.as_string())
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("Missing {} in Apple's answer", path.join(".")).into())
}

fn closed_early() -> AnisetteError {
    anyhow::anyhow!("The anisette server closed the connection early").into()
}

fn make_reqwest() -> Result<Client, AnisetteError> {
    Ok(ClientBuilder::new()
        .http1_title_case_headers()
        .danger_accept_invalid_certs(true) // TODO: pin the apple certificate
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .build()?)
}

impl AnisetteClient {
    pub fn new(url: String) -> AnisetteClient {
        AnisetteClient { url }
    }

    fn build_apple_request(
        &self,
        state: &AnisetteState,
        builder: RequestBuilder,
        client_info: &str,
    ) -> RequestBuilder {
        let dt: DateTime<Utc> = Utc::now().round_subsecs(0);

        builder
            .header("X-Mme-Client-Info", client_info)
            .header("User-Agent", CLIENT_USER_AGENT)
            .header("Content-Type", "text/x-xml-plist")
            .header("X-Apple-I-MD-LU", encode_hex(&state.md_lu()))
            .header("X-Mme-Device-Id", state.device_id())
            .header("X-Apple-I-Client-Time", dt.format("%+").to_string())
            .header("X-Apple-I-TimeZone", "UTC")
            .header("X-Apple-Locale", "en_US")
    }

    pub async fn get_headers(&self, state: &AnisetteState) -> Result<AnisetteData, AnisetteError> {
        let path = format!("{}/v3/get_headers", self.url);
        let http_client = make_reqwest()?;

        #[derive(Serialize)]
        struct GetHeadersBody {
            identifier: String,
            adi_pb: String,
        }
        let body = GetHeadersBody {
            identifier: base64_encode(&state.keychain_identifier),
            adi_pb: base64_encode(
                state
                    .adi_pb
                    .as_ref()
                    .ok_or(AnisetteError::AnisetteNotProvisioned)?,
            ),
        };

        #[derive(Deserialize)]
        #[serde(tag = "result")]
        enum AnisetteHeaders {
            GetHeadersError {
                message: String,
            },
            Headers {
                #[serde(rename = "X-Apple-I-MD-M")]
                machine_id: String,
                #[serde(rename = "X-Apple-I-MD")]
                one_time_password: String,
                #[serde(rename = "X-Apple-I-MD-RINFO")]
                routing_info: String,
            },
        }

        let headers = http_client
            .post(path)
            .json(&body)
            .send()
            .await?
            .json::<AnisetteHeaders>()
            .await?;
        match headers {
            AnisetteHeaders::GetHeadersError { message } => {
                if message.contains("-45061") {
                    Err(AnisetteError::AnisetteNotProvisioned)
                } else {
                    Err(anyhow::anyhow!("Anisette server error: {message}").into())
                }
            }
            AnisetteHeaders::Headers {
                machine_id,
                one_time_password,
                routing_info,
            } => Ok(AnisetteData {
                machine_id,
                one_time_password,
                routing_info,
                device_description: CLIENT_INFO.to_string(),
                local_user_id: encode_hex(&state.md_lu()),
                device_unique_identifier: state.device_id(),
            }),
        }
    }

    pub async fn provision(&self, state: &mut AnisetteState) -> Result<(), AnisetteError> {
        debug!("Provisioning Anisette");
        let http_client = make_reqwest()?;
        let resp = self
            .build_apple_request(
                &state,
                http_client.get("https://gsa.apple.com/grandslam/GsService2/lookup"),
                LOOKUP_CLIENT_INFO,
            )
            .send()
            .await?;
        let text = resp.text().await?;

        let protocol_val = plist::Value::from_reader(Cursor::new(text.as_str()))?;
        let start_provisioning_url =
            plist_string(&protocol_val, &["urls", "midStartProvisioning"])?;
        let end_provisioning_url = plist_string(&protocol_val, &["urls", "midFinishProvisioning"])?;
        debug!(
            "Got provisioning urls: {} and {}",
            start_provisioning_url, end_provisioning_url
        );

        let provision_ws_url =
            format!("{}/v3/provisioning_session", self.url).replace("https://", "wss://");
        let (mut connection, _) = connect_async(&provision_ws_url).await?;

        #[derive(Deserialize)]
        #[serde(tag = "result")]
        enum ProvisionInput {
            GiveIdentifier,
            GiveStartProvisioningData,
            GiveEndProvisioningData {
                #[allow(dead_code)] // it's not even dead, rust just has problems
                cpim: String,
            },
            ProvisioningSuccess {
                #[allow(dead_code)] // it's not even dead, rust just has problems
                adi_pb: String,
            },
        }

        loop {
            let data = connection.next().await.ok_or_else(closed_early)??;
            if data.is_text() {
                let txt = data.to_text().unwrap();
                let msg: ProvisionInput = serde_json::from_str(txt)?;
                match msg {
                    ProvisionInput::GiveIdentifier => {
                        #[derive(Serialize)]
                        struct Identifier {
                            identifier: String, // base64
                        }
                        let identifier = Identifier {
                            identifier: base64_encode(&state.keychain_identifier),
                        };
                        connection
                            .send(Message::Text(serde_json::to_string(&identifier)?.into()))
                            .await?;
                    }
                    ProvisionInput::GiveStartProvisioningData => {
                        let http_client = make_reqwest()?;
                        let body_data = ProvisionBodyData {
                            header: Dictionary::new(),
                            request: Dictionary::new(),
                        };
                        let resp = self
                            .build_apple_request(
                                state,
                                http_client.post(&start_provisioning_url),
                                CLIENT_INFO,
                            )
                            .body(plist_to_string(&body_data)?)
                            .send()
                            .await?;
                        let text = resp.text().await?;

                        let protocol_val = plist::Value::from_reader(Cursor::new(text.as_str()))?;
                        let spim = plist_string(&protocol_val, &["Response", "spim"])?;

                        debug!("GiveStartProvisioningData");
                        #[derive(Serialize)]
                        struct Spim {
                            spim: String, // base64
                        }
                        let spim = Spim { spim };
                        connection
                            .send(Message::Text(serde_json::to_string(&spim)?.into()))
                            .await?;
                    }
                    ProvisionInput::GiveEndProvisioningData { cpim } => {
                        let http_client = make_reqwest()?;
                        let body_data = ProvisionBodyData {
                            header: Dictionary::new(),
                            request: Dictionary::from_iter([("cpim", cpim)].into_iter()),
                        };
                        let resp = self
                            .build_apple_request(
                                state,
                                http_client.post(&end_provisioning_url),
                                CLIENT_INFO,
                            )
                            .body(plist_to_string(&body_data)?)
                            .send()
                            .await?;
                        let text = resp.text().await?;

                        let protocol_val = plist::Value::from_reader(Cursor::new(text.as_str()))?;

                        debug!("GiveEndProvisioningData");

                        #[derive(Serialize)]
                        struct EndProvisioning {
                            ptm: String,
                            tk: String,
                        }
                        let end_provisioning = EndProvisioning {
                            ptm: plist_string(&protocol_val, &["Response", "ptm"])?,
                            tk: plist_string(&protocol_val, &["Response", "tk"])?,
                        };
                        connection
                            .send(Message::Text(
                                serde_json::to_string(&end_provisioning)?.into(),
                            ))
                            .await?;
                    }
                    ProvisionInput::ProvisioningSuccess { adi_pb } => {
                        debug!("ProvisioningSuccess");
                        state.adi_pb = Some(
                            general_purpose::STANDARD
                                .decode(adi_pb.trim())
                                .map_err(anyhow::Error::from)?,
                        );
                        connection.close(None).await?;
                        break;
                    }
                }
            } else if data.is_close() {
                return Err(closed_early());
            }
        }

        Ok(())
    }
}

pub struct RemoteAnisetteProviderV3 {
    /// In order of preference.
    urls: Vec<String>,
    configuration_path: PathBuf,
    serial: String,
}

impl RemoteAnisetteProviderV3 {
    pub fn new(
        urls: Vec<String>,
        configuration_path: PathBuf,
        serial: String,
    ) -> RemoteAnisetteProviderV3 {
        RemoteAnisetteProviderV3 {
            urls,
            configuration_path,
            serial,
        }
    }

    /// The servers to try, starting with the one that answered last. Staying on it keeps the
    /// machine Apple sees unchanged during a sign-in.
    fn urls_to_try(&self) -> Vec<String> {
        let mut urls = self.urls.clone();
        if let Ok(last) = fs::read_to_string(self.configuration_path.join(LAST_SERVER_FILE)) {
            urls.sort_by_key(|url| url != last.trim());
        }
        urls
    }

    /// Provisioning belongs to the server that made it, so each backup keeps its own file.
    fn state_path(&self, url: &str) -> PathBuf {
        if self.urls.first().is_some_and(|first| first == url) {
            return self.configuration_path.join("state.plist");
        }
        let server = url.trim_start_matches("https://").replace(['/', ':'], "_");
        self.configuration_path
            .join("anisette")
            .join(server)
            .join("state.plist")
    }

    /// The saved state for a server. A new one takes over the device ID already in use, so that
    /// changing servers doesn't look like a new computer to Apple.
    fn load_state(&self, url: &str) -> AnisetteState {
        if let Ok(state) = plist::from_file(self.state_path(url)) {
            return state;
        }
        let mut state = AnisetteState::new();
        for other in self.urls_to_try() {
            if let Ok(known) = plist::from_file::<_, AnisetteState>(self.state_path(&other)) {
                state.keychain_identifier = known.keychain_identifier;
                break;
            }
        }
        state
    }

    /// Forgets the saved identity and moves on to the next server.
    pub fn discard_identity(&self) -> Result<(), AnisetteError> {
        let current = self.urls_to_try().into_iter().next();
        for url in &self.urls {
            match fs::remove_file(self.state_path(url)) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err.into()),
                _ => {}
            }
        }
        let next = self.urls.iter().cycle().take(self.urls.len() * 2);
        if let Some(next) = next.skip_while(|url| Some(*url) != current.as_ref()).nth(1) {
            fs::create_dir_all(&self.configuration_path)?;
            fs::write(self.configuration_path.join(LAST_SERVER_FILE), next)?;
        }
        Ok(())
    }

    async fn provision(
        &self,
        client: &AnisetteClient,
        state: &mut AnisetteState,
    ) -> Result<(), AnisetteError> {
        tokio::time::timeout(PROVISION_TIMEOUT, client.provision(state))
            .await
            .map_err(|_| anyhow::anyhow!("The anisette server took too long to answer"))??;

        let path = self.state_path(&client.url);
        if let Some(directory) = path.parent() {
            fs::create_dir_all(directory)?;
        }
        plist::to_file_xml(path, state)?;
        Ok(())
    }

    async fn get_headers_from(&self, url: &str) -> Result<AnisetteData, AnisetteError> {
        let client = AnisetteClient::new(url.to_string());
        let mut state = self.load_state(url);

        if !state.is_provisioned() {
            self.provision(&client, &mut state).await?;
        }
        match client.get_headers(&state).await {
            Err(AnisetteError::AnisetteNotProvisioned) => {
                state.adi_pb = None;
                self.provision(&client, &mut state).await?;
                client.get_headers(&state).await
            }
            result => result,
        }
    }
}

#[async_trait]
impl AnisetteHeadersProvider for RemoteAnisetteProviderV3 {
    async fn get_anisette_headers(
        &mut self,
        _skip_provisioning: bool,
    ) -> Result<HashMap<String, String>, AnisetteError> {
        fs::create_dir_all(&self.configuration_path)?;

        let mut first_error = None;
        for url in self.urls_to_try() {
            match self.get_headers_from(&url).await {
                Ok(data) => {
                    fs::write(self.configuration_path.join(LAST_SERVER_FILE), &url)?;
                    return Ok(data.get_headers(self.serial.clone()));
                }
                Err(err) => {
                    warn!("Anisette server {url} failed: {err}");
                    first_error.get_or_insert(err);
                }
            }
        }
        Err(first_error.unwrap_or(AnisetteError::AnisetteNotProvisioned))
    }
}

#[cfg(test)]
mod tests {
    use crate::anisette_headers_provider::AnisetteHeadersProvider;
    use crate::remote_anisette_v3::{
        AnisetteClient, AnisetteState, RemoteAnisetteProviderV3, make_reqwest,
    };
    use crate::{AnisetteError, CLIENT_INFO, CLIENT_USER_AGENT, DEFAULT_ANISETTE_URL_V3};
    use log::info;
    use uuid::Uuid;

    #[test]
    fn provisioning_presents_the_current_mac() -> Result<(), AnisetteError> {
        let request = AnisetteClient::new(DEFAULT_ANISETTE_URL_V3.to_string())
            .build_apple_request(
                &AnisetteState::new(),
                make_reqwest()?.post("https://gsa.apple.com/"),
                CLIENT_INFO,
            )
            .build()?;

        assert_eq!(request.headers()["X-Mme-Client-Info"], CLIENT_INFO);
        assert_eq!(request.headers()["User-Agent"], CLIENT_USER_AGENT);
        // Apple refuses the login when this is spelled "macOS"
        assert!(CLIENT_INFO.contains("<Mac OS X;"));
        Ok(())
    }

    fn provider(name: &str, urls: &[&str]) -> RemoteAnisetteProviderV3 {
        let directory = std::env::temp_dir().join(format!("omnisette-{name}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        RemoteAnisetteProviderV3::new(
            urls.iter().map(|url| url.to_string()).collect(),
            directory,
            "0".to_string(),
        )
    }

    fn save_state(provider: &RemoteAnisetteProviderV3, url: &str) -> AnisetteState {
        let state = AnisetteState {
            adi_pb: Some(vec![1]),
            ..AnisetteState::new()
        };
        let path = provider.state_path(url);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        plist::to_file_xml(path, &state).unwrap();
        state
    }

    /// Answers every request with this status and body.
    async fn serve(status: &'static str, body: &'static str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.read(&mut [0; 8192]).await;
                let answer = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        url
    }

    #[tokio::test]
    async fn a_failing_server_gives_way_to_the_next() {
        let down = "http://127.0.0.1:1".to_string();
        let broken = serve("502 Bad Gateway", "<html>").await;
        let unhappy = serve("200 OK", r#"{"result":"GetHeadersError","message":"-1"}"#).await;
        let working = serve(
            "200 OK",
            r#"{"result":"Headers","X-Apple-I-MD-M":"m","X-Apple-I-MD":"o","X-Apple-I-MD-RINFO":"r"}"#,
        )
        .await;
        let mut provider = provider("fallback", &[&down, &broken, &unhappy, &working]);
        for url in provider.urls.clone() {
            save_state(&provider, &url);
        }

        let headers = provider.get_anisette_headers(false).await.unwrap();

        assert_eq!(headers["X-Apple-I-MD-M"], "m");
        assert_eq!(provider.urls_to_try()[0], working);
        std::fs::remove_dir_all(&provider.configuration_path).unwrap();
    }

    #[test]
    fn a_new_server_keeps_the_device_id_but_not_the_provisioning() {
        let provider = provider("switch", &["https://a", "https://b"]);
        let saved = save_state(&provider, "https://a");

        let state = provider.load_state("https://b");

        assert_eq!(state.device_id(), saved.device_id());
        assert!(!state.is_provisioned());
        std::fs::remove_dir_all(&provider.configuration_path).unwrap();
    }

    #[test]
    fn a_refused_identity_is_replaced_on_the_next_server() {
        let provider = provider("discard", &["https://a", "https://b"]);
        let refused = save_state(&provider, "https://a");

        provider.discard_identity().unwrap();
        assert_eq!(provider.urls_to_try(), ["https://b", "https://a"]);
        assert_ne!(
            provider.load_state("https://b").device_id(),
            refused.device_id()
        );

        provider.discard_identity().unwrap();
        assert_eq!(provider.urls_to_try()[0], "https://a");
        std::fs::remove_dir_all(&provider.configuration_path).unwrap();
    }

    #[tokio::test]
    async fn fetch_anisette_remote_v3() -> Result<(), AnisetteError> {
        crate::tests::init_logger();

        let mut provider = RemoteAnisetteProviderV3::new(
            vec![DEFAULT_ANISETTE_URL_V3.to_string()],
            "anisette_test".into(),
            "0".to_string(),
        );
        info!(
            "Remote headers: {:?}",
            (&mut provider as &mut dyn AnisetteHeadersProvider)
                .get_authentication_headers()
                .await?
        );
        Ok(())
    }
}
