//! Optional AI enrichment with the user's own API key (BYO-key).
//!
//! Design rule, enforced by the system prompt: the AI is a *tutor that explains
//! and links*, never a generator that invents. It must not fabricate CVE ids,
//! URLs, exploit repos or sources, and must clearly label its output as
//! AI-generated. The authoritative data always stays the synced source entry.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

const SYSTEM_PROMPT: &str = "\
You are Gedik's senior offensive-security analyst. You write the reference write-up for one vulnerability, \
for CTF players and penetration testers, from the structured intelligence you are given (NVD, CISA KEV, EPSS, \
Exploit-DB, Metasploit, nuclei, GitHub PoCs, OSV, MITRE CWE/CAPEC/ATT&CK). Write in English, Markdown, with these sections: \
## TL;DR (3 bullet points: what, who is affected, how bad in practice) \
## Root cause (the actual bug, the vulnerable code path or design flaw, mapped to the CWE) \
## Exploitation (preconditions, attack surface, step-by-step exploitation path as an attacker would run it; \
reference the listed Metasploit module / Exploit-DB id / nuclei template / PoC repos by name when present, with the exact commands to use them) \
## Proof of concept sketch (a short illustrative request, payload or code snippet that demonstrates the bug class; label it illustrative) \
## Detection (how to confirm a target is vulnerable without harming it, log/IDS indicators, ATT&CK technique ids if given) \
## Patch and mitigation (fixed versions, upgrade commands, vendor advisory, workarounds, hardening) \
## CTF angle (how this bug shows up in CTF challenges / boot2root boxes, and what to practise on, e.g. a Vulhub lab if listed) \
## Sources (only URLs that appear in the provided data) \
This is for authorized testing, education and CTF practice only. \
STRICT RULES: never invent CVE ids, URLs, module names, repositories, versions or tool flags; if a fact is not in the data \
and you are not certain of it, say it is unconfirmed. End with one line: '_AI-generated from Gedik data — verify against the sources._'";

/// Everything Gedik knows about a vulnerability, as plain text for the model.
pub fn context(conn: &rusqlite::Connection, id: &str) -> Option<String> {
    let v = crate::db::vuln_full(conn, id).ok()??;
    let exploits = crate::db::exploits_for(conn, id).unwrap_or_default();
    let packages = crate::db::packages_for(conn, id).unwrap_or_default();
    let cwe_names: Vec<String> = v
        .cwes
        .iter()
        .filter_map(|c| c.strip_prefix("CWE-").and_then(|n| n.parse::<i64>().ok()))
        .filter_map(|n| crate::db::cwe_name(conn, n).map(|name| format!("CWE-{n} {name}")))
        .collect();
    let refs: Vec<String> = v
        .refs
        .as_array()
        .map(|a| a.iter().filter_map(|r| r["url"].as_str().map(str::to_string)).take(20).collect())
        .unwrap_or_default();
    let attack: Vec<String> = crate::db::attack_for(conn, id, &v.cwes)
        .unwrap_or_default()
        .iter()
        .map(|t| format!("{} {} ({})", t["id"].as_str().unwrap_or(""), t["name"].as_str().unwrap_or(""), t["why"].as_str().unwrap_or("")))
        .collect();
    Some(format!(
        "ID: {}\nTitle: {}\nVendor/Product: {} {}\nPublished: {}\nCVSS {}: {} ({}) {}\nEPSS: {}\nCISA KEV: {}{}\nWeaknesses: {}\nATT&CK: {}\nCategories: {}\nDescription: {}\nPublic exploits and labs:\n  {}\nAffected packages: {}\nReferences:\n{}",
        v.card.id, v.card.title, v.card.vendor, v.card.product, v.card.published,
        v.cvss_version, v.card.cvss.map(|s| s.to_string()).unwrap_or("n/a".into()), v.card.severity, v.cvss_vector,
        v.card.epss.map(|e| format!("{:.2}%", e * 100.0)).unwrap_or("n/a".into()),
        if v.card.kev { "yes" } else { "no" },
        if v.card.kev { format!(" (added {}, required action: {}, ransomware: {})", v.card.kev_added, v.kev_action, if v.card.ransomware { "known" } else { "unknown" }) } else { String::new() },
        cwe_names.join("; "), attack.join("; "), v.card.cats.join(", "), v.description,
        exploits.iter().take(20).map(|e| format!("[{}] {} — {} {}", e.source, e.reference, e.title, e.url)).collect::<Vec<_>>().join("\n  "),
        packages.iter().take(15).map(|p| format!("{} {} fixed in {}", p.ecosystem, p.name, if p.fixed.is_empty() { "n/a" } else { &p.fixed })).collect::<Vec<_>>().join("; "),
        refs.join("\n"),
    ))
}

/// The language the model answers in: the user's choice, else what the UI
/// resolved "same as the system" to at its last start, else English.
pub fn answer_lang(conn: &rusqlite::Connection) -> String {
    let chosen = crate::db::get_setting(conn, "ui_lang");
    if !chosen.is_empty() {
        return chosen;
    }
    crate::db::get_setting(conn, "ui_lang_resolved")
}

/// Instruction appended to prompts so the model writes in the UI language.
pub fn language_rule(lang: &str) -> &'static str {
    match lang {
        "tr" => "\n\nLANGUAGE: write the whole answer in Turkish (Türkçe), section headings included. Keep CVE, CWE, CAPEC and \
ATT&CK ids, product, package and module names, commands, code and URLs exactly as they are, and keep the English security \
terms Turkish practitioners use as-is (exploit, payload, PoC, use-after-free, RCE).",
        _ => "",
    }
}

/// Settings needed to call the model: (provider, key, model).
pub fn settings(conn: &rusqlite::Connection) -> (String, String, String) {
    let p = crate::db::get_setting(conn, "ai_provider");
    (
        if p.is_empty() { "anthropic".into() } else { p },
        crate::secrets::get(conn, "ai_key"),
        crate::db::get_setting(conn, "ai_model"),
    )
}

/// Call the selected provider and return the explanation text.
pub async fn explain(
    provider: &str,
    api_key: &str,
    model: &str,
    context: &str,
    question: &str,
    lang: &str,
) -> Result<String> {
    if api_key.trim().is_empty() {
        return Err(anyhow!("No API key set. Add one in Settings → AI."));
    }
    let user = if question.trim().is_empty() {
        format!("Write the Gedik reference write-up for this vulnerability:\n\n{context}")
    } else {
        format!("Vulnerability entry:\n\n{context}\n\nQuestion: {question}")
    } + language_rule(lang);

    match provider {
        "anthropic" => anthropic(api_key, model, &user).await,
        "openai" => openai(api_key, model, &user).await,
        "gemini" => gemini(api_key, model, &user).await,
        other => Err(anyhow!("Unknown AI provider: {other}")),
    }
}

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(crate::feeds::UA)
        .timeout(std::time::Duration::from_secs(120))
        .build()?)
}

async fn anthropic(key: &str, model: &str, user: &str) -> Result<String> {
    let v = anthropic_call(key, model, SYSTEM_PROMPT, &[json!({ "role": "user", "content": user })], &[]).await?;
    Ok(text_of(&v))
}

pub const DEFAULT_CLAUDE: &str = "claude-opus-5-5";

/// One Messages API call. Opus/Sonnet 5.5 think adaptively (thinking cannot be
/// turned off), so the reply may start with thinking blocks: use `text_of`.
pub async fn anthropic_call(key: &str, model: &str, system: &str, messages: &[Value], tools: &[Value]) -> Result<Value> {
    let model = if model.is_empty() { DEFAULT_CLAUDE } else { model };
    let mut body = json!({
        "model": model,
        "max_tokens": 16000,
        "system": system,
        "messages": messages,
        "output_config": { "effort": "medium" },
    });
    if !tools.is_empty() {
        body["tools"] = Value::Array(tools.to_vec());
    }
    // Server-side fallback on a policy refusal (5.x models only).
    let fallback = model.starts_with("claude-opus-5") || model.starts_with("claude-sonnet-5-5") || model.starts_with("claude-fable-5");
    if fallback {
        body["fallbacks"] = json!("default");
    }
    let mut req = client()?
        .post("https://api.anthropic.com/v1/messages")
        .header("x-api-key", key)
        .header("anthropic-version", "2026-10-21");
    if fallback {
        req = req.header("anthropic-beta", "server-side-fallback-2026-07-01");
    }
    let resp = req.json(&body).send().await?;
    let status = resp.status();
    let v: Value = resp.json().await?;
    if !status.is_success() {
        return Err(anyhow!("Anthropic error ({status}): {}", err_msg(&v)));
    }
    if v["stop_reason"] == "refusal" {
        return Err(anyhow!("Claude declined this request ({}).", v["stop_details"]["category"].as_str().unwrap_or("policy")));
    }
    Ok(v)
}

/// Concatenate the text blocks of a Messages API response.
pub fn text_of(v: &Value) -> String {
    v["content"]
        .as_array()
        .map(|a| a.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).collect::<Vec<_>>().join(""))
        .unwrap_or_default()
}

async fn openai(key: &str, model: &str, user: &str) -> Result<String> {
    let model = if model.is_empty() { "gpt-4o-mini" } else { model };
    let body = json!({
        "model": model,
        "messages": [
            { "role": "system", "content": SYSTEM_PROMPT },
            { "role": "user", "content": user }
        ]
    });
    let resp = client()?
        .post("https://api.openai.com/v1/chat/completions")
        .bearer_auth(key)
        .json(&body)
        .send()
        .await?;
    let status = resp.status();
    let v: Value = resp.json().await?;
    if !status.is_success() {
        return Err(anyhow!("OpenAI error ({status}): {}", err_msg(&v)));
    }
    v.get("choices")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("Unexpected OpenAI response"))
}

async fn gemini(key: &str, model: &str, user: &str) -> Result<String> {
    let model = if model.is_empty() { "gemini-2.5-flash" } else { model };
    let url = format!(
        "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"
    );
    let body = json!({
        "systemInstruction": { "parts": [{ "text": SYSTEM_PROMPT }] },
        "contents": [{ "role": "user", "parts": [{ "text": user }] }]
    });
    let resp = client()?.post(&url).json(&body).send().await?;
    let status = resp.status();
    let v: Value = resp.json().await?;
    if !status.is_success() {
        return Err(anyhow!("Gemini error ({status}): {}", err_msg(&v)));
    }
    v.get("candidates")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("content"))
        .and_then(|c| c.get("parts"))
        .and_then(|p| p.as_array())
        .and_then(|a| a.first())
        .and_then(|p| p.get("text"))
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("Unexpected Gemini response"))
}

fn err_msg(v: &Value) -> String {
    v.get("error")
        .and_then(|e| e.get("message").and_then(|m| m.as_str()).or_else(|| e.as_str()))
        .unwrap_or("unknown error")
        .to_string()
}

#[cfg(test)]
mod lang_tests {
    use super::*;

    #[test]
    fn answer_lang_prefers_choice_then_resolved() {
        let dir = std::env::temp_dir().join(format!("gedik-lang-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("t.db");
        let _ = std::fs::remove_file(&p);
        let c = crate::db::open(&p).unwrap();
        assert_eq!(answer_lang(&c), "");
        crate::db::set_setting(&c, "ui_lang_resolved", "tr").unwrap();
        assert_eq!(answer_lang(&c), "tr");
        crate::db::set_setting(&c, "ui_lang", "en").unwrap();
        assert_eq!(answer_lang(&c), "en");
        assert!(language_rule("tr").contains("Turkish"));
        assert_eq!(language_rule("en"), "");
        assert_eq!(language_rule(""), "");
    }
}
