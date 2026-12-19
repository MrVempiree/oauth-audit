use oauth_audit::{check_authorize_url, check_discovery, gate_tripped, json, render_json, render_text, Finding, Severity};
use std::process::ExitCode;

const HELP: &str = "\
oauth-audit (Rust edition) — offline OAuth 2.0 / OIDC configuration checks

USAGE:
  oauth-audit --authorize-url <URL> [--json] [--fail-on <level>]
  oauth-audit --discovery-file <FILE> [--json] [--fail-on <level>]

OPTIONS:
  --authorize-url <URL>   Check an authorization-request URL (offline)
  --discovery-file <FILE> Check a saved /.well-known/openid-configuration JSON
  --json                  JSON output
  --fail-on <level>       critical|high|medium|low|info|never (default high)
  -h, --help              This help

Exit codes: 0 = clean at threshold, 1 = gate tripped, 2 = usage/IO/parse error.
Authorised use only: test deployments you own or have permission to test.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut authorize_url: Option<String> = None;
    let mut discovery_file: Option<String> = None;
    let mut json_out = false;
    let mut fail_on: Option<Severity> = Some(Severity::High);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => { println!("{}", HELP); return ExitCode::from(0); }
            "--json" => json_out = true,
            "--authorize-url" => { i += 1; authorize_url = args.get(i).cloned(); if authorize_url.is_none() { eprintln!("error: --authorize-url needs a value"); return ExitCode::from(2); } }
            "--discovery-file" => { i += 1; discovery_file = args.get(i).cloned(); if discovery_file.is_none() { eprintln!("error: --discovery-file needs a value"); return ExitCode::from(2); } }
            "--fail-on" => {
                i += 1;
                match args.get(i).map(|s| Severity::parse(s)) {
                    Some(Some(v)) => fail_on = v,
                    _ => { eprintln!("error: --fail-on must be critical|high|medium|low|info|never"); return ExitCode::from(2); }
                }
            }
            other => { eprintln!("error: unknown argument '{}'\n\n{}", other, HELP); return ExitCode::from(2); }
        }
        i += 1;
    }
    if authorize_url.is_none() && discovery_file.is_none() {
        eprintln!("error: nothing to check — pass --authorize-url and/or --discovery-file\n\n{}", HELP);
        return ExitCode::from(2);
    }
    let mut findings: Vec<Finding> = Vec::new();
    let mut targets: Vec<String> = Vec::new();
    if let Some(url) = &authorize_url {
        targets.push(url.clone());
        findings.extend(check_authorize_url(url));
    }
    if let Some(path) = &discovery_file {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => { eprintln!("error: cannot read {}: {}", path, e); return ExitCode::from(2); }
        };
        let doc = match json::parse(&text) {
            Ok(d) => d,
            Err(e) => { eprintln!("error: invalid JSON in {}: {}", path, e); return ExitCode::from(2); }
        };
        targets.push(path.clone());
        findings.extend(check_discovery(&doc));
    }
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(b.id)));
    let target = targets.join(" + ");
    if json_out { println!("{}", render_json(&target, &findings)); } else { print!("{}", render_text(&target, &findings)); }
    if gate_tripped(&findings, fail_on) { ExitCode::from(1) } else { ExitCode::from(0) }
}
