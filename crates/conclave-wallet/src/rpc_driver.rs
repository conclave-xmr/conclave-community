use std::fmt;
use std::time::Duration;

use md5::{Digest, Md5};
use rand::RngCore;
use rand::rngs::OsRng;
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

use crate::backend::{KexStepOutput, MultisigStatus, WalletError};

/// Default maximum JSON-RPC response body size (16 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_ERROR_MESSAGE_BYTES: usize = 512;

#[derive(Debug, Serialize)]
pub struct PrepareMultisigParams {
    enable_multisig_experimental: bool,
}

impl Default for PrepareMultisigParams {
    fn default() -> Self {
        Self {
            enable_multisig_experimental: true,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct IsMultisigResponse {
    pub(crate) multisig: bool,
    /// Whether to fetch the primary address before calling [`KexResponse::into_step`].
    pub ready: bool,
    pub(crate) threshold: u16,
    pub(crate) total: u16,
}

impl IsMultisigResponse {
    /// Validate the RPC snapshot against the vault, allowing a fresh wallet before setup.
    pub fn into_status(self, threshold: u16, total: u16) -> Result<MultisigStatus, WalletError> {
        if threshold == 0 || threshold > total || total > 16 {
            return Err(WalletError::InvalidState(
                "invalid vault threshold or participant count".into(),
            ));
        }
        if self.multisig {
            if (self.threshold, self.total) != (threshold, total) {
                return Err(WalletError::InvalidResponse(
                    "multisig configuration differs from vault".into(),
                ));
            }
        } else if self.ready || self.threshold != 0 || self.total != 0 {
            return Err(WalletError::InvalidResponse(
                "inconsistent initial wallet status".into(),
            ));
        }
        Ok(MultisigStatus {
            is_multisig: self.multisig,
            // Monero v0.18.5.5 exposes only ready for KEX completion.
            kex_is_done: self.ready,
            ready: self.ready,
            threshold: self.threshold,
            total: self.total,
        })
    }
}

#[derive(Deserialize)]
pub struct KexResponse {
    address: Option<String>,
    multisig_info: Option<String>,
}

impl fmt::Debug for KexResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KexResponse").finish_non_exhaustive()
    }
}

impl KexResponse {
    /// Combine make/exchange output with a fresh is_multisig snapshot.
    /// When ready, supply the primary address fetched independently via get_address.
    pub fn into_step(
        self,
        response: IsMultisigResponse,
        threshold: u16,
        total: u16,
        primary_address: Option<&str>,
    ) -> Result<KexStepOutput, WalletError> {
        let status = response.into_status(threshold, total)?;
        if !status.is_multisig {
            return Err(WalletError::InvalidResponse(
                "wallet is not multisig after KEX step".into(),
            ));
        }
        if status.ready {
            let address = self
                .address
                .filter(|a| !a.trim().is_empty() && Some(a.as_str()) == primary_address)
                .ok_or_else(|| {
                    WalletError::InvalidResponse("missing or mismatched primary address".into())
                })?;
            // The final exchange can still return nonempty multisig_info.
            Ok(KexStepOutput {
                address: Some(address),
                next_multisig_info: None,
                status,
            })
        } else {
            let info = self
                .multisig_info
                .filter(|info| !info.trim().is_empty())
                .ok_or_else(|| {
                    WalletError::InvalidResponse("missing next-round multisig_info".into())
                })?;
            Ok(KexStepOutput {
                address: None,
                next_multisig_info: Some(info),
                status,
            })
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub(crate) struct EmptyParams {}

#[derive(Debug, Deserialize)]
pub(crate) struct EmptyResponse {}

#[derive(Serialize)]
pub(crate) struct CreateWalletParams<'a> {
    pub filename: &'a str,
    pub password: &'a str,
    pub language: &'a str,
}

#[derive(Serialize)]
pub(crate) struct OpenWalletParams<'a> {
    pub filename: &'a str,
    pub password: &'a str,
    pub autosave_current: bool,
}

#[derive(Deserialize)]
pub(crate) struct PrepareMultisigResponse {
    pub multisig_info: String,
}

#[derive(Serialize)]
pub(crate) struct MakeMultisigParams<'a> {
    pub multisig_info: &'a [String],
    pub threshold: u16,
    pub password: &'a str,
}

#[derive(Serialize)]
pub(crate) struct ExchangeMultisigKeysParams<'a> {
    pub multisig_info: &'a [String],
    pub password: &'a str,
    pub force_update_use_with_caution: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct GetAddressParams {
    pub account_index: u32,
    pub address_index: [u32; 1],
}

#[derive(Debug, Deserialize)]
pub(crate) struct GetAddressEntry {
    pub address: String,
    pub address_index: u32,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GetAddressResponse {
    pub address: String,
    #[serde(default)]
    pub addresses: Vec<GetAddressEntry>,
}

#[derive(Debug, Serialize)]
pub(crate) struct GetBalanceParams {
    pub account_index: u32,
    pub all_accounts: bool,
    pub strict: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GetBalanceResponse {
    pub balance: u64,
    pub unlocked_balance: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct RefreshParams {
    pub start_height: u64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RefreshResponse {
    #[allow(dead_code)]
    pub blocks_fetched: u64,
    #[allow(dead_code)]
    pub received_money: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GetHeightResponse {
    pub height: u64,
}

#[derive(Deserialize)]
pub(crate) struct ExportMultisigInfoResponse {
    pub info: String,
}

#[derive(Serialize)]
pub(crate) struct ImportMultisigInfoParams<'a> {
    pub info: &'a [String],
    pub refresh_after_import: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ImportMultisigInfoResponse {
    pub n_outputs: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct IncomingTransfersParams<'a> {
    pub transfer_type: &'a str,
    pub account_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub(crate) struct SubaddressIndex {
    pub major: u32,
    pub minor: u32,
}

#[derive(Debug, Deserialize)]
pub(crate) struct IncomingTransfer {
    pub amount: u64,
    pub global_index: u64,
    pub tx_hash: String,
    pub subaddr_index: SubaddressIndex,
    pub pubkey: String,
    pub block_height: u64,
    pub key_image: Option<String>,
    pub spent: Option<bool>,
    pub frozen: Option<bool>,
}

#[derive(Deserialize)]
pub(crate) struct ExportOutputsResponse {
    pub outputs_data_hex: String,
}

#[derive(Deserialize)]
pub(crate) struct ImportOutputsResponse {
    pub num_imported: u64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct IncomingTransfersResponse {
    #[serde(default)]
    pub transfers: Vec<IncomingTransfer>,
}

#[derive(Serialize)]
pub(crate) struct TransferDestinationParam<'a> {
    pub address: &'a str,
    pub amount: u64,
}

#[derive(Serialize)]
pub(crate) struct TransferParams<'a> {
    pub destinations: Vec<TransferDestinationParam<'a>>,
    pub account_index: u32,
    pub subtract_fee_from_outputs: &'a [u32],
    pub unlock_time: u64,
    pub get_tx_key: bool,
    pub do_not_relay: bool,
    pub get_tx_hex: bool,
    pub get_tx_metadata: bool,
}

#[derive(Deserialize)]
pub(crate) struct TransferResponse {
    pub multisig_txset: String,
    #[serde(default)]
    pub tx_hash: String,
    #[serde(default)]
    pub tx_blob: String,
}

#[derive(Serialize)]
pub(crate) struct SweepAllParams<'a> {
    pub address: &'a str,
    pub account_index: u32,
    pub outputs: u64,
    pub unlock_time: u64,
    pub get_tx_keys: bool,
    pub do_not_relay: bool,
    pub get_tx_hex: bool,
    pub get_tx_metadata: bool,
}

#[derive(Deserialize)]
pub(crate) struct SweepAllResponse {
    pub multisig_txset: String,
    #[serde(default)]
    pub amount_list: Vec<u64>,
    #[serde(default)]
    pub fee_list: Vec<u64>,
    #[serde(default)]
    pub tx_hash_list: Vec<String>,
    #[serde(default)]
    pub tx_blob_list: Vec<String>,
}

#[derive(Serialize)]
pub(crate) struct DescribeTransferParams<'a> {
    pub multisig_txset: &'a str,
}

#[derive(Serialize)]
pub(crate) struct TxDataHexParams<'a> {
    pub tx_data_hex: &'a str,
}

#[derive(Deserialize)]
pub(crate) struct SignMultisigResponse {
    pub tx_data_hex: String,
    #[serde(default)]
    pub tx_hash_list: Vec<String>,
}

#[derive(Deserialize)]
pub(crate) struct SubmitMultisigResponse {
    #[serde(default)]
    pub tx_hash_list: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DigestAlgorithm {
    Md5,
    Md5Sess,
}

impl DigestAlgorithm {
    fn as_header_str(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Md5Sess => "MD5-sess",
        }
    }
}

struct DigestChallenge {
    realm: String,
    nonce: String,
    qop_auth: bool,
    algorithm: DigestAlgorithm,
    opaque: Option<String>,
    nc: u32,
}

impl DigestChallenge {
    fn parse_www_authenticate(header_value: &str) -> Result<Self, WalletError> {
        let trimmed = header_value.trim();
        let prefix = trimmed
            .get(..7)
            .filter(|p| p.eq_ignore_ascii_case("digest "))
            .ok_or_else(|| WalletError::Auth("expected Digest authentication scheme".into()))?;
        let _ = prefix;
        let params = parse_auth_kv_params(&trimmed[7..])?;

        let realm = params
            .iter()
            .find(|(k, _)| k == "realm")
            .map(|(_, v)| v.clone())
            .filter(|v| is_safe_header_value(v))
            .ok_or_else(|| WalletError::Auth("Digest challenge missing valid realm".into()))?;

        let nonce = params
            .iter()
            .find(|(k, _)| k == "nonce")
            .map(|(_, v)| v.clone())
            .filter(|v| !v.is_empty() && is_safe_header_value(v))
            .ok_or_else(|| WalletError::Auth("Digest challenge missing valid nonce".into()))?;

        let algorithm = match params
            .iter()
            .find(|(k, _)| k == "algorithm")
            .map(|(_, v)| v.as_str())
        {
            None => DigestAlgorithm::Md5,
            Some(alg) if alg.eq_ignore_ascii_case("MD5") => DigestAlgorithm::Md5,
            Some(alg) if alg.eq_ignore_ascii_case("MD5-sess") => DigestAlgorithm::Md5Sess,
            Some(_) => {
                return Err(WalletError::Auth(
                    "unsupported Digest challenge algorithm".into(),
                ));
            }
        };

        let qop_auth = match params
            .iter()
            .find(|(k, _)| k == "qop")
            .map(|(_, v)| v.as_str())
        {
            None => false,
            Some(qop) => {
                let supports_auth = qop
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("auth"));
                if !supports_auth {
                    return Err(WalletError::Auth(
                        "Digest challenge qop does not support auth".into(),
                    ));
                }
                true
            }
        };

        let opaque = match params
            .iter()
            .find(|(k, _)| k == "opaque")
            .map(|(_, v)| v.clone())
        {
            Some(val) if is_safe_header_value(&val) => Some(val),
            Some(_) => return Err(WalletError::Auth("invalid Digest opaque attribute".into())),
            None => None,
        };

        Ok(Self {
            realm,
            nonce,
            qop_auth,
            algorithm,
            opaque,
            nc: 0,
        })
    }

    fn build_authorization_header(
        &mut self,
        username: &str,
        password: &str,
        uri: &str,
    ) -> Result<Zeroizing<String>, WalletError> {
        if !is_safe_header_value(username) || !is_safe_header_value(uri) {
            return Err(WalletError::Auth(
                "invalid characters in Digest credentials or URI".into(),
            ));
        }
        let mut cnonce_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut cnonce_bytes);
        let cnonce = hex::encode(cnonce_bytes);

        let base_ha1 = md5_hex_parts(&[username, ":", &self.realm, ":", password]);
        let ha1 = match self.algorithm {
            DigestAlgorithm::Md5 => base_ha1,
            DigestAlgorithm::Md5Sess => {
                md5_hex_parts(&[base_ha1.as_str(), ":", &self.nonce, ":", &cnonce])
            }
        };
        let ha2 = md5_hex_parts(&["POST:", uri]);

        self.nc = self.nc.wrapping_add(1).max(1);
        let nc_hex = format!("{:08x}", self.nc);

        let response = if self.qop_auth {
            md5_hex_parts(&[
                ha1.as_str(),
                ":",
                &self.nonce,
                ":",
                &nc_hex,
                ":",
                &cnonce,
                ":auth:",
                ha2.as_str(),
            ])
        } else {
            md5_hex_parts(&[ha1.as_str(), ":", &self.nonce, ":", ha2.as_str()])
        };

        let mut header = Zeroizing::new(format!(
            "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{}\", algorithm={}",
            escape_quoted(username),
            escape_quoted(&self.realm),
            escape_quoted(&self.nonce),
            escape_quoted(uri),
            response.as_str(),
            self.algorithm.as_header_str(),
        ));
        if self.qop_auth {
            header.push_str(&format!(", qop=auth, nc={nc_hex}, cnonce=\"{cnonce}\""));
        }
        if let Some(ref opaque) = self.opaque {
            header.push_str(&format!(", opaque=\"{}\"", escape_quoted(opaque)));
        }
        Ok(header)
    }
}

fn is_safe_header_value(s: &str) -> bool {
    !s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn escape_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn md5_hex_parts(parts: &[&str]) -> Zeroizing<String> {
    let mut hasher = Md5::new();
    for part in parts {
        hasher.update(part.as_bytes());
    }
    Zeroizing::new(hex::encode(hasher.finalize()))
}

fn parse_auth_kv_params(input: &str) -> Result<Vec<(String, String)>, WalletError> {
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' {
            if bytes[i] == b',' {
                return Err(WalletError::Auth("malformed Digest parameter".into()));
            }
            i += 1;
        }
        if i >= bytes.len() {
            return Err(WalletError::Auth("malformed Digest parameter".into()));
        }
        let key = input[key_start..i].trim().to_ascii_lowercase();
        i += 1; // skip '='
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut buf = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i >= bytes.len() {
                        return Err(WalletError::Auth(
                            "unterminated escape in Digest challenge".into(),
                        ));
                    }
                    buf.push(bytes[i] as char);
                    i += 1;
                } else if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    buf.push(bytes[i] as char);
                    i += 1;
                }
            }
            if !closed {
                return Err(WalletError::Auth(
                    "unterminated quoted value in Digest challenge".into(),
                ));
            }
            buf
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            input[val_start..i].trim().to_string()
        };
        if !key.is_empty() {
            out.push((key, val));
        }
    }

    Ok(out)
}

#[derive(Serialize)]
struct JsonRpcRequest<'a, P> {
    jsonrpc: &'static str,
    id: &'a str,
    method: &'a str,
    params: P,
}

#[derive(Deserialize)]
struct JsonRpcErrorBody {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
struct JsonRpcResponse {
    jsonrpc: Option<String>,
    id: Option<serde_json::Value>,
    result: Option<serde_json::Value>,
    error: Option<JsonRpcErrorBody>,
}

struct RpcClientState {
    next_id: u64,
    digest: Option<DigestChallenge>,
}

/// Serialized JSON-RPC 2.0 HTTP client enforcing RFC 2617 Digest Authentication,
/// no redirects, no implicit proxies, and bounded response sizes.
pub struct RpcClient {
    http: reqwest::Client,
    endpoint: Url,
    request_uri: String,
    username: String,
    password: Zeroizing<String>,
    timeout: Duration,
    max_response_bytes: usize,
    state: Mutex<RpcClientState>,
}

impl fmt::Debug for RpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcClient")
            .field("endpoint", &self.endpoint.as_str())
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("credentials", &"<redacted>")
            .finish()
    }
}

impl RpcClient {
    /// Creates an authenticated JSON-RPC client for a wallet RPC endpoint.
    pub fn new(
        endpoint: Url,
        username: String,
        password: Zeroizing<String>,
        timeout: Duration,
    ) -> Result<Self, WalletError> {
        if timeout.is_zero() {
            return Err(WalletError::InvalidState(
                "RPC client timeout must be nonzero".into(),
            ));
        }
        if endpoint.scheme() != "http" && endpoint.scheme() != "https" {
            return Err(WalletError::InvalidState(
                "RPC endpoint must use http or https".into(),
            ));
        }
        if endpoint.host_str().is_none() {
            return Err(WalletError::InvalidState(
                "RPC endpoint must include a host".into(),
            ));
        }
        if !endpoint.username().is_empty() || endpoint.password().is_some() {
            return Err(WalletError::InvalidState(
                "RPC endpoint must not embed credentials in URL".into(),
            ));
        }
        if username.is_empty() || !is_safe_header_value(&username) {
            return Err(WalletError::Auth("invalid RPC username".into()));
        }

        let request_uri = match endpoint.query() {
            Some(q) => format!("{}?{q}", endpoint.path()),
            None => endpoint.path().to_string(),
        };

        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(timeout)
            .build()
            .map_err(|e| WalletError::Transport(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            http,
            endpoint,
            request_uri,
            username,
            password,
            timeout,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            state: Mutex::new(RpcClientState {
                next_id: 1,
                digest: None,
            }),
        })
    }

    /// Overrides the maximum allowed HTTP response body size in bytes.
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Returns the RPC endpoint URL (never contains credentials).
    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    /// Executes a single serialized JSON-RPC 2.0 call with Digest negotiation.
    ///
    /// Only HTTP `401 Unauthorized` triggers a single Digest renegotiation retry;
    /// timeouts, transport failures, redirects, oversized bodies, malformed JSON,
    /// and mismatched IDs fail immediately without repeating the operation.
    pub async fn call<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: P,
    ) -> Result<R, WalletError> {
        let mut state = self.state.lock().await;
        let request_id = state.next_id.to_string();
        state.next_id = state.next_id.wrapping_add(1).max(1);

        let payload = serde_json::to_vec(&JsonRpcRequest {
            jsonrpc: "2.0",
            id: &request_id,
            method,
            params,
        })
        .map_err(|e| WalletError::InvalidState(format!("failed to serialize RPC request: {e}")))?;

        let deadline = tokio::time::Instant::now() + self.timeout;
        let mut renegotiated = false;

        loop {
            let mut req = self
                .http
                .post(self.endpoint.clone())
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(payload.clone());

            if let Some(ref mut challenge) = state.digest {
                let auth_header = challenge.build_authorization_header(
                    &self.username,
                    &self.password,
                    &self.request_uri,
                )?;
                req = req.header(AUTHORIZATION, auth_header.as_str());
            }

            let remaining = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .ok_or_else(|| WalletError::Transport("wallet RPC request timed out".into()))?;
            if remaining.is_zero() {
                return Err(WalletError::Transport(
                    "wallet RPC request timed out".into(),
                ));
            }

            let response = tokio::time::timeout(remaining, req.send())
                .await
                .map_err(|_| WalletError::Transport("wallet RPC request timed out".into()))?
                .map_err(classify_reqwest_error)?;

            let status = response.status();
            if status == StatusCode::UNAUTHORIZED {
                if renegotiated {
                    return Err(WalletError::Auth(
                        "wallet RPC rejected Digest credentials".into(),
                    ));
                }
                let challenge = extract_digest_challenge(response.headers())?;
                // Monero binds the nonce to this connection. Drain the challenge
                // even when its body follows the headers in a later TCP packet.
                read_body(response, deadline, self.max_response_bytes.min(4096)).await?;
                state.digest = Some(challenge);
                renegotiated = true;
                continue;
            }

            if status.is_redirection() {
                return Err(WalletError::Transport(format!(
                    "wallet RPC returned disallowed redirect HTTP {}",
                    status.as_u16()
                )));
            }

            if status != StatusCode::OK {
                return Err(WalletError::Transport(format!(
                    "wallet RPC returned HTTP {}",
                    status.as_u16()
                )));
            }

            if state.digest.is_none() {
                return Err(WalletError::Auth(
                    "wallet RPC responded 200 OK without requiring Digest authentication".into(),
                ));
            }

            if let Some(auth_info) = response
                .headers()
                .get("authentication-info")
                .and_then(|v| v.to_str().ok())
            {
                if let Ok(params) = parse_auth_kv_params(auth_info) {
                    if let Some((_, next_nonce)) =
                        params.into_iter().find(|(k, _)| k == "nextnonce")
                    {
                        if !next_nonce.is_empty() && is_safe_header_value(&next_nonce) {
                            if let Some(ref mut challenge) = state.digest {
                                challenge.nonce = next_nonce;
                                challenge.nc = 0;
                            }
                        }
                    }
                }
            }

            let body = read_body(response, deadline, self.max_response_bytes).await?;
            return parse_json_rpc_response(&body, &request_id);
        }
    }
}

async fn read_body(
    mut response: reqwest::Response,
    deadline: tokio::time::Instant,
    limit: usize,
) -> Result<Vec<u8>, WalletError> {
    if let Some(content_len) = response.content_length() {
        if content_len > limit as u64 {
            return Err(WalletError::InvalidResponse(
                "wallet RPC response exceeds size limit".into(),
            ));
        }
    }

    let mut body = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .ok_or_else(|| WalletError::Transport("wallet RPC response timed out".into()))?;
        if remaining.is_zero() {
            return Err(WalletError::Transport(
                "wallet RPC response timed out".into(),
            ));
        }
        let chunk_opt = tokio::time::timeout(remaining, response.chunk())
            .await
            .map_err(|_| WalletError::Transport("wallet RPC response timed out".into()))?
            .map_err(classify_reqwest_error)?;
        match chunk_opt {
            Some(chunk) => {
                if body
                    .len()
                    .checked_add(chunk.len())
                    .is_none_or(|total| total > limit)
                {
                    return Err(WalletError::InvalidResponse(
                        "wallet RPC response exceeds size limit".into(),
                    ));
                }
                body.extend_from_slice(&chunk);
            }
            None => break,
        }
    }

    Ok(body)
}

fn extract_digest_challenge(
    headers: &reqwest::header::HeaderMap,
) -> Result<DigestChallenge, WalletError> {
    let mut last_err = WalletError::Auth("missing WWW-Authenticate Digest challenge".into());
    for value in headers.get_all(WWW_AUTHENTICATE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        match DigestChallenge::parse_www_authenticate(raw) {
            Ok(challenge) => return Ok(challenge),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

fn classify_reqwest_error(err: reqwest::Error) -> WalletError {
    if err.is_timeout() {
        WalletError::Transport("wallet RPC request timed out".into())
    } else if err.is_redirect() {
        WalletError::Transport("wallet RPC redirect disallowed".into())
    } else if err.is_connect() {
        WalletError::Transport("failed to connect to wallet RPC".into())
    } else {
        WalletError::Transport("wallet RPC HTTP transport failure".into())
    }
}

fn parse_json_rpc_response<R: DeserializeOwned>(
    body: &[u8],
    expected_id: &str,
) -> Result<R, WalletError> {
    let resp: JsonRpcResponse = serde_json::from_slice(body)
        .map_err(|_| WalletError::InvalidResponse("malformed JSON-RPC response".into()))?;

    if resp.jsonrpc.as_deref() != Some("2.0") {
        return Err(WalletError::InvalidResponse(
            "unexpected JSON-RPC version".into(),
        ));
    }
    if resp.id.as_ref().and_then(|id| id.as_str()) != Some(expected_id) {
        return Err(WalletError::InvalidResponse(
            "mismatched JSON-RPC response id".into(),
        ));
    }

    match (resp.result, resp.error) {
        (Some(result_val), None) => serde_json::from_value(result_val)
            .map_err(|_| WalletError::InvalidResponse("unexpected JSON-RPC result schema".into())),
        (None, Some(err_body)) => Err(WalletError::Rpc {
            code: err_body.code,
            message: truncate_utf8(&err_body.message, MAX_ERROR_MESSAGE_BYTES),
        }),
        (Some(_), Some(_)) => Err(WalletError::InvalidResponse(
            "JSON-RPC response contained both result and error".into(),
        )),
        (None, None) => Err(WalletError::InvalidResponse(
            "JSON-RPC response missing result and error".into(),
        )),
    }
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::{from_value, json, to_value};

    fn status(ready: bool) -> IsMultisigResponse {
        from_value(json!({"multisig":true, "ready":ready, "threshold":2, "total":3})).unwrap()
    }

    #[test]
    fn prepare_enables_experimental_multisig() {
        assert_eq!(
            to_value(PrepareMultisigParams::default()).unwrap(),
            json!({"enable_multisig_experimental":true})
        );
    }

    #[test]
    fn status_requires_ready_and_checks_vault_configuration() {
        assert!(
            from_value::<IsMultisigResponse>(json!({"multisig":true, "threshold":2, "total":3}))
                .is_err()
        );
        assert!(
            IsMultisigResponse {
                threshold: 1,
                total: 2,
                ..status(true)
            }
            .into_status(1, 2)
            .is_ok()
        );
        for (threshold, total) in [(1, 3), (2, 4)] {
            assert!(status(true).into_status(threshold, total).is_err());
            assert!(status(false).into_status(threshold, total).is_err());
        }
        for (threshold, total) in [(0, 3), (3, 2), (2, 17)] {
            assert!(
                IsMultisigResponse {
                    threshold,
                    total,
                    ..status(true)
                }
                .into_status(threshold, total)
                .is_err()
            );
        }
    }

    #[test]
    fn initial_status_is_valid_only_before_kex() {
        let initial = || IsMultisigResponse {
            multisig: false,
            ready: false,
            threshold: 0,
            total: 0,
        };
        let snapshot = initial().into_status(2, 3).unwrap();
        assert!(!snapshot.is_multisig && !snapshot.ready && !snapshot.kex_is_done);
        assert!(
            IsMultisigResponse {
                ready: true,
                ..initial()
            }
            .into_status(2, 3)
            .is_err()
        );
        let step: KexResponse = from_value(json!({"multisig_info":"next"})).unwrap();
        assert!(step.into_step(initial(), 2, 3, None).is_err());
    }

    #[test]
    fn incomplete_step_requires_data_and_ignores_provisional_address() {
        for data in [json!({}), json!({"multisig_info":""})] {
            let step: KexResponse = from_value(data).unwrap();
            assert!(step.into_step(status(false), 2, 3, None).is_err());
        }
        let step: KexResponse =
            from_value(json!({"address":"temporary","multisig_info":"next"})).unwrap();
        let out = step.into_step(status(false), 2, 3, None).unwrap();
        assert!(out.status.is_multisig && !out.status.ready && !out.status.kex_is_done);
        assert_eq!(out.address, None);
        assert_eq!(out.next_multisig_info.as_deref(), Some("next"));
    }

    #[test]
    fn final_step_checks_primary_address_and_suppresses_remaining_data() {
        let step = || {
            from_value::<KexResponse>(json!({"address":"vault","multisig_info":"terminal"}))
                .unwrap()
        };
        for primary in [None, Some("other")] {
            assert!(step().into_step(status(true), 2, 3, primary).is_err());
        }
        let out = step().into_step(status(true), 2, 3, Some("vault")).unwrap();
        assert!(out.status.ready && out.status.kex_is_done);
        assert_eq!(out.address.as_deref(), Some("vault"));
        assert_eq!(out.next_multisig_info, None);
    }

    #[tokio::test]
    async fn rpc_client_serializes_concurrent_calls() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let active_srv = Arc::clone(&active);
        let max_srv = Arc::clone(&max_active);

        let srv = tokio::spawn(async move {
            for i in 0..3 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap();
                let req_str = std::str::from_utf8(&buf[..n]).unwrap();
                if i == 0 {
                    let resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"monero-rpc\", nonce=\"n1\", algorithm=MD5\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    s.write_all(resp.as_bytes()).await.unwrap();
                    continue;
                }
                let cur = active_srv.fetch_add(1, Ordering::SeqCst) + 1;
                max_srv.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(40)).await;
                let id_pos = req_str.find("\"id\":\"").unwrap() + 6;
                let id_end = req_str[id_pos..].find('"').unwrap() + id_pos;
                let id = &req_str[id_pos..id_end];
                let body =
                    format!("{{\"jsonrpc\":\"2.0\",\"id\":\"{id}\",\"result\":{{\"ok\":true}}}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(resp.as_bytes()).await.unwrap();
                active_srv.fetch_sub(1, Ordering::SeqCst);
            }
        });

        let url = Url::parse(&format!("http://{addr}/json_rpc")).unwrap();
        let client = Arc::new(
            RpcClient::new(
                url,
                "conclave".to_string(),
                Zeroizing::new("pw".to_string()),
                Duration::from_secs(2),
            )
            .unwrap(),
        );

        let c1 = Arc::clone(&client);
        let c2 = Arc::clone(&client);
        let (r1, r2) = tokio::join!(
            c1.call::<_, serde_json::Value>("m1", json!({})),
            c2.call::<_, serde_json::Value>("m2", json!({})),
        );
        assert_eq!(r1.unwrap()["ok"], true);
        assert_eq!(r2.unwrap()["ok"], true);
        assert_eq!(max_active.load(Ordering::SeqCst), 1);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn rpc_client_drains_401_body_and_reuses_connection() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::{TcpListener, TcpStream};

        async fn read_request(socket: &mut BufReader<TcpStream>) -> String {
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert!(socket.read_line(&mut request).await.unwrap() > 0);
            }
            let length: usize = request
                .to_ascii_lowercase()
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .unwrap()
                .parse()
                .unwrap();
            let mut body = vec![0; length];
            socket.read_exact(&mut body).await.unwrap();
            request
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut s = BufReader::new(socket);
            read_request(&mut s).await;
            let unauthorized_body = "x".repeat(98);
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"monero-rpc\", nonce=\"n1\", algorithm=MD5, qop=\"auth\"\r\nContent-Length: {}\r\n\r\n",
                unauthorized_body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(25)).await;
            s.write_all(unauthorized_body.as_bytes()).await.unwrap();
            s.flush().await.unwrap();

            // Retry must arrive on the same accepted TCP connection.
            let retry = read_request(&mut s).await;
            assert!(retry.to_ascii_lowercase().contains("authorization: digest"));
            let body = r#"{"jsonrpc":"2.0","id":"1","result":{"ok":true}}"#;
            let ok = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(ok.as_bytes()).await.unwrap();
        });

        let url = Url::parse(&format!("http://{addr}/json_rpc")).unwrap();
        let client = RpcClient::new(
            url,
            "conclave".to_string(),
            Zeroizing::new("pw".to_string()),
            Duration::from_secs(2),
        )
        .unwrap();
        let res: serde_json::Value = client.call("m1", json!({})).await.unwrap();
        assert_eq!(res["ok"], true);
        srv.await.unwrap();
    }
}
