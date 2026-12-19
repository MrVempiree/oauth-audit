//! oauth-audit (Rust edition): offline OAuth 2.0 / OpenID Connect
//! configuration checks — authorization-request URLs and discovery documents.
//! Zero dependencies. Core checks reimplemented from the Python original.

pub mod json;
use json::Json;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity { Info, Low, Medium, High, Critical }

impl Severity {
    pub fn name(&self) -> &'static str {
        match self { Severity::Info => "INFO", Severity::Low => "LOW", Severity::Medium => "MEDIUM", Severity::High => "HIGH", Severity::Critical => "CRITICAL" }
    }
    pub fn parse(s: &str) -> Option<Option<Severity>> {
        // Some(None) = never
        match s.to_ascii_lowercase().as_str() {
            "info" => Some(Some(Severity::Info)),
            "low" => Some(Some(Severity::Low)),
            "medium" => Some(Some(Severity::Medium)),
            "high" => Some(Some(Severity::High)),
            "critical" => Some(Some(Severity::Critical)),
            "never" => Some(None),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub id: &'static str,
    pub severity: Severity,
    pub title: String,
    pub where_: String,
    pub evidence: String,
    pub fix: String,
}

fn f(id: &'static str, severity: Severity, title: &str, where_: &str, evidence: String, fix: &str) -> Finding {
    Finding { id, severity, title: title.to_string(), where_: where_.to_string(), evidence, fix: fix.to_string() }
}

pub fn is_loopback(host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    h == "localhost" || h.ends_with(".localhost") || h == "127.0.0.1" || h == "::1" || h.starts_with("127.")
}

/// Split a URL into (scheme, host, path, query). Minimal, no external crate.
pub fn split_url(url: &str) -> (String, String, String, String) {
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r.to_string()),
        None => (String::new(), url.to_string()),
    };
    let (authority_path, query) = match rest.split_once('?') {
        Some((a, q)) => (a.to_string(), q.split('#').next().unwrap_or("").to_string()),
        None => (rest.split('#').next().unwrap_or("").to_string(), String::new()),
    };
    let (authority, path) = match authority_path.find('/') {
        Some(i) => (authority_path[..i].to_string(), authority_path[i..].to_string()),
        None => (authority_path, String::new()),
    };
    let hostport = authority.rsplit('@').next().unwrap_or("").to_string();
    let host = if hostport.starts_with('[') {
        hostport.split(']').next().unwrap_or("").trim_start_matches('[').to_string()
    } else {
        hostport.split(':').next().unwrap_or("").to_string()
    };
    (scheme, host, path, query)
}

pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => { out.push(b' '); i += 1; }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => { out.push(b); i += 3; }
                    Err(_) => { out.push(bytes[i]); i += 1; }
                }
            }
            b => { out.push(b); i += 1; }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

/// Authorization-request URL checks (OAUTH-AUTH-*), fully offline.
pub fn check_authorize_url(url: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let (scheme, host, path, query) = split_url(url);
    let base = format!("{}://{}{}", scheme, host, path);
    let q = parse_query(&query);
    let get = |k: &str| q.get(k).map(|s| s.as_str()).unwrap_or("");

    if scheme == "http" && !is_loopback(&host) {
        out.push(f("OAUTH-AUTH-001", Severity::High, "Authorization endpoint uses plain HTTP", &base,
            format!("Endpoint '{}' would carry codes/tokens unencrypted.", base),
            "Serve the authorization endpoint over HTTPS only."));
    }
    let response_type = get("response_type");
    let rt_parts: Vec<&str> = response_type.split_whitespace().collect();
    if rt_parts.contains(&"token") || rt_parts.contains(&"id_token") {
        let hybrid = rt_parts.contains(&"code");
        out.push(f("OAUTH-AUTH-003", Severity::High,
            if hybrid { "Hybrid flow returns tokens via front channel" } else { "Implicit flow: access token returned in URL fragment" },
            &base,
            format!("response_type='{}' returns token material via the front channel (URL fragment), where it leaks via browser history, logs and Referer headers.", response_type),
            "Migrate to response_type=code with PKCE; disable the implicit grant on the authorization server (RFC 9700 section 2.1.2)."));
    }
    if response_type.is_empty() {
        out.push(f("OAUTH-AUTH-002", Severity::Medium, "Missing response_type", &base,
            "No response_type parameter; server default behaviour is ambiguous.".into(),
            "Send response_type=code explicitly (RFC 6749 section 4.1.1)."));
    }
    // PKCE
    let challenge = get("code_challenge");
    let method = get("code_challenge_method");
    if rt_parts.contains(&"code") || response_type.is_empty() {
        if challenge.is_empty() {
            out.push(f("OAUTH-AUTH-005", Severity::High, "Missing PKCE code_challenge", &base,
                "Authorization-code flow without PKCE is exposed to code interception/injection.".into(),
                "Send code_challenge with code_challenge_method=S256 (RFC 7636, RFC 9700 section 2.1.1)."));
        } else {
            if method.eq_ignore_ascii_case("plain") {
                out.push(f("OAUTH-AUTH-006", Severity::High, "PKCE plain method", &base,
                    "code_challenge_method=plain exposes the verifier equivalent in the request.".into(),
                    "Use code_challenge_method=S256 (RFC 7636 section 4.2)."));
            } else if method.is_empty() {
                out.push(f("OAUTH-AUTH-007", Severity::Medium, "Missing code_challenge_method (defaults to plain)", &base,
                    "No code_challenge_method; RFC 7636 defaults it to plain.".into(),
                    "Send code_challenge_method=S256 explicitly."));
            }
            if challenge.len() < 43 {
                out.push(f("OAUTH-AUTH-008", Severity::Medium, "Short code_challenge", &base,
                    format!("code_challenge length {} is below the 43-character minimum for an S256 challenge.", challenge.len()),
                    "Use a 43-128 character code_verifier and its S256 hash (RFC 7636 section 4.1)."));
            }
        }
    }
    // state
    let state = get("state");
    if state.is_empty() {
        out.push(f("OAUTH-AUTH-011", Severity::Medium, "Missing state parameter (login CSRF)", &base,
            "No state parameter; the client cannot bind the callback to the browser session that started the flow.".into(),
            "Send an unpredictable, session-bound state value and verify it on the callback (RFC 6749 section 10.12, RFC 9700 2.1)."));
    } else if state.len() < 16 {
        out.push(f("OAUTH-AUTH-012", Severity::Low, "Short state parameter", &base,
            format!("state length {} looks guessable.", state.len()),
            "Use at least 128 bits of randomness for state."));
    }
    // nonce
    let scope = get("scope");
    let scopes: Vec<&str> = scope.split_whitespace().collect();
    if (scopes.contains(&"openid") || rt_parts.contains(&"id_token")) && get("nonce").is_empty() {
        out.push(f("OAUTH-AUTH-013", Severity::Medium, "Missing nonce for OpenID Connect request", &base,
            "scope includes 'openid' (or an ID token is requested) but no nonce is present, so ID-token replay cannot be detected.".into(),
            "Send a random nonce and verify it matches the nonce claim in the ID token (OIDC Core section 3.1.2.1)."));
    }
    // redirect_uri
    let redirect = get("redirect_uri");
    if redirect.is_empty() {
        out.push(f("OAUTH-AUTH-014", Severity::Medium, "Missing redirect_uri", &base,
            "No redirect_uri; the server falls back to a registered default, which may not be the intended one.".into(),
            "Send an exact, pre-registered redirect_uri (RFC 9700 section 2.1)."));
    } else {
        let (rs, rhost, _rp, _rq) = split_url(redirect);
        if redirect.contains('*') {
            out.push(f("OAUTH-AUTH-015", Severity::Critical, "Wildcard redirect_uri", &base,
                format!("redirect_uri='{}' contains a wildcard; codes can be sent to attacker-controlled hosts.", redirect),
                "Register exact redirect URIs only, no wildcards (RFC 9700 section 2.1)."));
        }
        if rs == "http" && !is_loopback(&rhost) {
            out.push(f("OAUTH-AUTH-016", Severity::High, "redirect_uri uses plain HTTP", &base,
                format!("redirect_uri='{}' would receive the code/token over unencrypted HTTP.", redirect),
                "Use an https redirect_uri (http only for loopback during local development)."));
        }
        if redirect.contains('#') {
            out.push(f("OAUTH-AUTH-017", Severity::Medium, "redirect_uri contains a fragment", &base,
                format!("redirect_uri='{}' contains '#', forbidden by RFC 6749 section 3.1.2.", redirect),
                "Remove the fragment from the redirect_uri."));
        }
        if redirect.split("://").nth(1).map(|r| r.split('/').next().unwrap_or("").contains('@')).unwrap_or(false) {
            out.push(f("OAUTH-AUTH-018", Severity::High, "redirect_uri contains userinfo (@)", &base,
                format!("redirect_uri='{}' embeds userinfo, a classic open-redirect confusion trick.", redirect),
                "Remove userinfo from the redirect_uri and match it exactly server-side."));
        }
        if !rs.is_empty() && rs != "http" && rs != "https" {
            out.push(f("OAUTH-AUTH-019", Severity::Low, "Custom-scheme redirect_uri", &base,
                format!("redirect_uri scheme '{}' can be claimed by other apps on the device.", rs),
                "Prefer https app links / universal links; if a custom scheme is required, use PKCE and exact matching."));
        }
    }
    if get("client_id").is_empty() {
        out.push(f("OAUTH-AUTH-020", Severity::Medium, "Missing client_id", &base,
            "No client_id parameter.".into(), "Send the registered client_id."));
    }
    if scopes.iter().any(|s| *s == "*" || s.eq_ignore_ascii_case("admin") || s.eq_ignore_ascii_case("full_access")) {
        out.push(f("OAUTH-AUTH-021", Severity::Medium, "Overly broad scope requested", &base,
            format!("scope='{}' asks for broad/admin access.", scope),
            "Request least-privilege scopes only."));
    }
    if scopes.contains(&"offline_access") {
        out.push(f("OAUTH-AUTH-022", Severity::Info, "offline_access requested (refresh token)", &base,
            "offline_access yields a long-lived refresh token; ensure rotation/revocation is in place.".into(),
            "Use refresh-token rotation with reuse detection (RFC 9700 section 2.2.2)."));
    }
    out
}

/// Discovery-document checks (OAUTH-DISC-*).
pub fn check_discovery(doc: &Json) -> Vec<Finding> {
    let mut out = Vec::new();
    let issuer = doc.get("issuer").and_then(|v| v.as_str()).unwrap_or("");
    let where_ = if issuer.is_empty() { "discovery document" } else { issuer };

    for field in ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"] {
        if doc.get(field).and_then(|v| v.as_str()).unwrap_or("").is_empty() {
            out.push(f("OAUTH-DISC-001", Severity::Medium, "Missing required discovery field", where_,
                format!("Discovery document has no '{}'.", field),
                "Publish the full OIDC discovery document (OIDC Discovery section 3)."));
        }
    }
    // plain-HTTP endpoints
    if let Some(obj) = doc.as_obj() {
        for (key, val) in obj {
            if key.ends_with("_endpoint") || key == "jwks_uri" || key == "issuer" {
                if let Some(u) = val.as_str() {
                    let (scheme, host, _, _) = split_url(u);
                    if scheme == "http" && !is_loopback(&host) {
                        out.push(f("OAUTH-DISC-002", Severity::High, "Discovery endpoint uses plain HTTP", where_,
                            format!("{}='{}' is not TLS-protected.", key, u),
                            "Serve every advertised endpoint over HTTPS."));
                    }
                }
            }
        }
    }
    // PKCE
    let pkce = doc.get("code_challenge_methods_supported").map(|v| v.str_list()).unwrap_or_default();
    if pkce.is_empty() {
        out.push(f("OAUTH-DISC-003", Severity::High, "PKCE not advertised", where_,
            "code_challenge_methods_supported is missing/empty; clients cannot rely on PKCE.".into(),
            "Support and advertise S256 PKCE (RFC 7636)."));
    } else {
        if !pkce.iter().any(|m| m == "S256") {
            out.push(f("OAUTH-DISC-004", Severity::High, "PKCE S256 not supported", where_,
                format!("code_challenge_methods_supported={:?} has no S256.", pkce),
                "Add S256 support (RFC 7636 section 4.2)."));
        }
        if pkce.iter().any(|m| m.eq_ignore_ascii_case("plain")) {
            out.push(f("OAUTH-DISC-005", Severity::Medium, "PKCE plain method allowed", where_,
                "code_challenge_methods_supported includes 'plain'.".into(),
                "Disable the plain PKCE method; S256 only."));
        }
    }
    // signing algs
    let algs = doc.get("id_token_signing_alg_values_supported").map(|v| v.str_list()).unwrap_or_default();
    if algs.is_empty() {
        out.push(f("OAUTH-DISC-006", Severity::Medium, "Signing algorithms not advertised", where_,
            "id_token_signing_alg_values_supported is missing/empty.".into(),
            "Advertise strong asymmetric algorithms (RS256/ES256 or better)."));
    } else {
        if algs.iter().any(|a| a.eq_ignore_ascii_case("none")) {
            out.push(f("OAUTH-DISC-007", Severity::Critical, "alg=none advertised for ID tokens", where_,
                "id_token_signing_alg_values_supported contains 'none' — unsigned ID tokens may be accepted.".into(),
                "Remove 'none'; require signed ID tokens and verify alg server-side."));
        }
        let symmetric = ["HS256", "HS384", "HS512"];
        if algs.iter().all(|a| symmetric.contains(&a.to_ascii_uppercase().as_str()) || a.eq_ignore_ascii_case("none")) {
            out.push(f("OAUTH-DISC-008", Severity::Medium, "Only symmetric signing algorithms", where_,
                format!("id_token_signing_alg_values_supported={:?} is symmetric-only; shared-secret verification widens key exposure.", algs),
                "Prefer asymmetric RS256/ES256 with published JWKS."));
        }
    }
    // response types / grants
    let rts = doc.get("response_types_supported").map(|v| v.str_list()).unwrap_or_default();
    if rts.iter().any(|r| r.split_whitespace().any(|p| p == "token" || p == "id_token")) {
        out.push(f("OAUTH-DISC-009", Severity::High, "Implicit/hybrid response types supported", where_,
            format!("response_types_supported={:?} includes front-channel token delivery.", rts),
            "Disable implicit/hybrid response types; code + PKCE only (RFC 9700 section 2.1.2)."));
    }
    let grants = doc.get("grant_types_supported").map(|v| v.str_list()).unwrap_or_default();
    if grants.iter().any(|g| g == "password") {
        out.push(f("OAUTH-DISC-010", Severity::High, "Resource-owner password grant supported", where_,
            "grant_types_supported includes 'password', which trains users to hand credentials to clients.".into(),
            "Disable the password grant (RFC 9700 section 2.4)."));
    }
    if grants.iter().any(|g| g == "implicit") {
        out.push(f("OAUTH-DISC-011", Severity::High, "Implicit grant supported", where_,
            "grant_types_supported includes 'implicit'.".into(),
            "Disable the implicit grant (RFC 9700 section 2.1.2)."));
    }
    // token endpoint auth
    let auth_methods = doc.get("token_endpoint_auth_methods_supported").map(|v| v.str_list()).unwrap_or_default();
    if auth_methods.is_empty() {
        out.push(f("OAUTH-DISC-012", Severity::Low, "Token-endpoint auth methods not advertised", where_,
            "token_endpoint_auth_methods_supported is missing/empty.".into(),
            "Advertise client authentication methods (private_key_jwt / client_secret_basic)."));
    } else if auth_methods.iter().any(|m| m.eq_ignore_ascii_case("none")) {
        out.push(f("OAUTH-DISC-013", Severity::Medium, "Unauthenticated token-endpoint clients allowed", where_,
            "token_endpoint_auth_methods_supported includes 'none' (public clients). Ensure PKCE is mandatory for them.".into(),
            "Require PKCE for public clients; prefer confidential clients with strong auth."));
    }
    out
}

pub fn summary_counts(findings: &[Finding]) -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    for sev in ["critical", "high", "medium", "low", "info"] { m.insert(sev, 0); }
    for x in findings {
        let k = match x.severity { Severity::Critical => "critical", Severity::High => "high", Severity::Medium => "medium", Severity::Low => "low", Severity::Info => "info" };
        *m.get_mut(k).unwrap() += 1;
    }
    m
}

pub fn render_text(target: &str, findings: &[Finding]) -> String {
    let mut s = String::new();
    s.push_str("oauth-audit report\n============================================================\n");
    s.push_str(&format!("Target: {}\n\n", target));
    if findings.is_empty() {
        s.push_str("No findings. Configuration looks clean for the checks performed.\n");
    }
    for x in findings {
        s.push_str(&format!("[{}] {} {}\n  Where:    {}\n  Evidence: {}\n  Fix:      {}\n\n", x.severity.name(), x.id, x.title, x.where_, x.evidence, x.fix));
    }
    let c = summary_counts(findings);
    s.push_str(&format!("------------------------------------------------------------\nSummary: {} finding(s) - {} critical, {} high, {} medium, {} low, {} info\n",
        findings.len(), c["critical"], c["high"], c["medium"], c["low"], c["info"]));
    s
}

pub fn render_json(target: &str, findings: &[Finding]) -> String {
    let items: Vec<String> = findings.iter().map(|x| format!(
        "{{\"id\":\"{}\",\"severity\":\"{}\",\"title\":\"{}\",\"where\":\"{}\",\"evidence\":\"{}\",\"fix\":\"{}\"}}",
        x.id, x.severity.name().to_ascii_lowercase(), json::escape(&x.title), json::escape(&x.where_), json::escape(&x.evidence), json::escape(&x.fix)
    )).collect();
    let c = summary_counts(findings);
    format!("{{\"target\":\"{}\",\"findings\":[{}],\"summary\":{{\"total\":{},\"critical\":{},\"high\":{},\"medium\":{},\"low\":{},\"info\":{}}}}}",
        json::escape(target), items.join(","), findings.len(), c["critical"], c["high"], c["medium"], c["low"], c["info"])
}

pub fn gate_tripped(findings: &[Finding], fail_on: Option<Severity>) -> bool {
    match fail_on {
        None => false,
        Some(threshold) => findings.iter().any(|x| x.severity >= threshold),
    }
}
