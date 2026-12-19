use oauth_audit::{check_authorize_url, check_discovery, gate_tripped, json, percent_decode, split_url, Severity};

fn ids(findings: &[oauth_audit::Finding]) -> Vec<&str> { findings.iter().map(|f| f.id).collect() }

const GOOD_URL: &str = "https://issuer.example/authorize?response_type=code&client_id=web-app&redirect_uri=https%3A%2F%2Fapp.example%2Fcallback&scope=openid&state=0123456789abcdef0123456789abcdef&nonce=noncevalue123456&code_challenge=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ&code_challenge_method=S256";

#[test]
fn good_authorize_url_is_clean() {
    assert!(check_authorize_url(GOOD_URL).is_empty(), "{:?}", ids(&check_authorize_url(GOOD_URL)));
}

#[test]
fn implicit_flow_and_http_redirect_flagged() {
    let f = check_authorize_url("https://issuer.example/authorize?response_type=token&client_id=web-app&redirect_uri=http://app.example/callback&scope=openid");
    let got = ids(&f);
    assert!(got.contains(&"OAUTH-AUTH-003"));
    assert!(got.contains(&"OAUTH-AUTH-016"));
    assert!(got.contains(&"OAUTH-AUTH-011"));
    assert!(got.contains(&"OAUTH-AUTH-013"));
}

#[test]
fn missing_pkce_flagged_for_code_flow() {
    let f = check_authorize_url("https://i.example/authorize?response_type=code&client_id=a&redirect_uri=https://app.example/cb&state=0123456789abcdef0123");
    assert!(ids(&f).contains(&"OAUTH-AUTH-005"));
}

#[test]
fn plain_pkce_and_short_challenge_flagged() {
    let f = check_authorize_url("https://i.example/authorize?response_type=code&client_id=a&redirect_uri=https://app.example/cb&state=0123456789abcdef0123&code_challenge=short&code_challenge_method=plain");
    let got = ids(&f);
    assert!(got.contains(&"OAUTH-AUTH-006"));
    assert!(got.contains(&"OAUTH-AUTH-008"));
}

#[test]
fn wildcard_redirect_is_critical() {
    let f = check_authorize_url("https://i.example/authorize?response_type=code&client_id=a&redirect_uri=https://*.example/cb&state=0123456789abcdef0123&code_challenge=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ&code_challenge_method=S256");
    assert!(f.iter().any(|x| x.id == "OAUTH-AUTH-015" && x.severity == Severity::Critical));
}

#[test]
fn loopback_http_not_flagged() {
    let f = check_authorize_url("http://localhost:8080/authorize?response_type=code&client_id=a&redirect_uri=http://localhost:3000/cb&state=0123456789abcdef0123&code_challenge=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ&code_challenge_method=S256");
    assert!(!ids(&f).contains(&"OAUTH-AUTH-001"));
    assert!(!ids(&f).contains(&"OAUTH-AUTH-016"));
}

#[test]
fn userinfo_and_fragment_redirect_flagged() {
    let f = check_authorize_url("https://i.example/authorize?response_type=code&client_id=a&redirect_uri=https://app.example@evil.example/cb%23frag&state=0123456789abcdef0123&code_challenge=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ&code_challenge_method=S256");
    let got = ids(&f);
    assert!(got.contains(&"OAUTH-AUTH-018"));
    assert!(got.contains(&"OAUTH-AUTH-017"));
}

#[test]
fn broad_scope_and_offline_access_flagged() {
    let f = check_authorize_url("https://i.example/authorize?response_type=code&client_id=a&redirect_uri=https://app.example/cb&scope=openid%20admin%20offline_access&state=0123456789abcdef0123&nonce=n&code_challenge=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ&code_challenge_method=S256");
    let got = ids(&f);
    assert!(got.contains(&"OAUTH-AUTH-021"));
    assert!(got.contains(&"OAUTH-AUTH-022"));
}

const GOOD_DOC: &str = r#"{"issuer":"https://issuer.example","authorization_endpoint":"https://issuer.example/authorize","token_endpoint":"https://issuer.example/token","jwks_uri":"https://issuer.example/jwks.json","code_challenge_methods_supported":["S256"],"id_token_signing_alg_values_supported":["RS256","ES256"],"response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"token_endpoint_auth_methods_supported":["private_key_jwt"]}"#;

#[test]
fn good_discovery_is_clean() {
    let doc = json::parse(GOOD_DOC).unwrap();
    assert!(check_discovery(&doc).is_empty(), "{:?}", ids(&check_discovery(&doc)));
}

#[test]
fn bad_discovery_flagged() {
    let doc = json::parse(r#"{"issuer":"http://issuer.example","authorization_endpoint":"http://issuer.example/authorize","token_endpoint":"http://issuer.example/token","jwks_uri":"http://issuer.example/jwks.json","code_challenge_methods_supported":["plain"],"id_token_signing_alg_values_supported":["none","HS256"],"response_types_supported":["code","token"],"grant_types_supported":["authorization_code","implicit","password"],"token_endpoint_auth_methods_supported":["none"]}"#).unwrap();
    let f = check_discovery(&doc);
    let got = ids(&f);
    for want in ["OAUTH-DISC-002", "OAUTH-DISC-004", "OAUTH-DISC-005", "OAUTH-DISC-007", "OAUTH-DISC-009", "OAUTH-DISC-010", "OAUTH-DISC-011", "OAUTH-DISC-013"] {
        assert!(got.contains(&want), "missing {}", want);
    }
    assert!(f.iter().any(|x| x.id == "OAUTH-DISC-007" && x.severity == Severity::Critical));
}

#[test]
fn missing_discovery_fields_flagged() {
    let doc = json::parse("{}").unwrap();
    let f = check_discovery(&doc);
    assert_eq!(f.iter().filter(|x| x.id == "OAUTH-DISC-001").count(), 4);
}

#[test]
fn json_parser_roundtrip_and_errors() {
    let v = json::parse(r#"{"a":[1,2.5,true,null,"x\nA"],"b":{"c":"d"}}"#).unwrap();
    assert_eq!(v.get("b").unwrap().get("c").unwrap().as_str(), Some("d"));
    assert!(json::parse("{bad").is_err());
    assert!(json::parse("[1,]").is_err());
}

#[test]
fn percent_decode_and_split_url() {
    assert_eq!(percent_decode("https%3A%2F%2Fapp.example%2Fcb"), "https://app.example/cb");
    let (scheme, host, path, query) = split_url("https://issuer.example:8443/authorize?a=1");
    assert_eq!((scheme.as_str(), host.as_str(), path.as_str(), query.as_str()), ("https", "issuer.example", "/authorize", "a=1"));
}

#[test]
fn fail_on_gate() {
    let f = check_authorize_url("https://i.example/authorize?response_type=token&client_id=a&redirect_uri=https://app.example/cb");
    assert!(gate_tripped(&f, Some(Severity::High)));
    assert!(!gate_tripped(&f, None));
    assert!(!gate_tripped(&[], Some(Severity::Info)));
}
