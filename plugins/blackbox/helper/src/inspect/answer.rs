//! What an inspection answers: one JSON envelope of named sections, each saying whether it is
//! complete and why not (could-not-tell is never "nothing"), bounded in size, with free text
//! redacted. The same sections are what the root helper collects for the engine's incident report.
//!
//! ```json
//! {"schema": "blackbox-inspect/1", "ok": true, "inspection": "processes", "args": [],
//!  "taken_at": 1795219000, "truncated": false,
//!  "sections": {"processes": {"complete": true, "reason": "", "truncated": false, "items": [ … ]}}}
//! {"schema": "blackbox-inspect/1", "ok": false, "error": "<why it was refused>"}
//! ```
//!
//! Pattern: **Builder** — readers fill [`Section`]s; [`envelope`] puts them together and fits the
//! whole under its cap ([`fit`]: the longest item list is halved until it fits, and says so).

use serde_json::{json, Map, Value};

/// The envelope's schema name (bumped only for a change a reader must know about).
pub const SCHEMA: &str = "blackbox-inspect/1";
/// The largest answer (bytes of JSON): the incident report's own bound.
pub const MAX_ANSWER: usize = 2 * 1024 * 1024;
/// The longest free text kept in any one field (a journal message, a key comment).
pub const MAX_TEXT: usize = 300;
const REDACTED: &str = "[redacted]";
/// A run of token characters this long is taken for a secret (an API key, a hash, a session id).
const TOKEN_RUN: usize = 24;
/// Names whose `name=value` / `name:value` value is a secret when the WHOLE name is one of these
/// (`key=`, `session=`): short words that are also ordinary parts of longer names (`publickey`).
const SECRET_NAMES: &[&str] = &["pwd", "key", "cookie", "session", "bearer"];
/// Parts that make any name holding them a secret's name, wherever they sit in it (`DB_PASSWORD`,
/// `PGPASSWORD`, `app_secret_value`, `GITHUB_TOKEN`, `X_APIKEY`) — review round 3, #14: an exact
/// match let every prefixed environment name through.
const SECRET_PARTS: &[&str] = &["password", "passwd", "secret", "token", "apikey", "api_key", "api-key"];
/// Endings that make a name a secret's name (`MYSQL_PWD`, `private_key`).
const SECRET_ENDINGS: &[&str] = &["_pwd", "-pwd", "_key", "-key"];
/// Names after which the WHOLE rest of the text is a secret: an `Authorization:` header's value is
/// a scheme and then the credential (`Basic <base64>`, `Bearer <token>`), so taking only the next
/// word would keep the credential itself.
const SECRET_REST: &str = "authorization";
/// Standalone separators between a secret word and its value (`password = x`, `token : x`): skipped,
/// so the value itself is what is taken.
const SEPARATORS: &[&str] = &["=", ":", ""];

/// One section of an answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub complete: bool,
    /// Why it is not complete ("" when it is).
    pub reason: String,
    pub truncated: bool,
    pub items: Vec<Value>,
    /// The `ssh` section's machine host public keys (`host_keys` in its JSON;
    /// [`crate::inspect::host_keys`]); None for every other section.
    pub host_keys: Option<Vec<Value>>,
}

impl Section {
    /// A complete section of *items*.
    pub fn of(items: Vec<Value>) -> Section {
        Section { complete: true, reason: String::new(), truncated: false, items, host_keys: None }
    }

    /// A section that could not be read at all, with why.
    pub fn unread(reason: &str) -> Section {
        Section { complete: false, reason: reason.to_string(), truncated: false, items: Vec::new(), host_keys: None }
    }

    /// Marks it incomplete with *reason* (the first reason given is kept).
    pub fn incomplete(mut self, reason: &str) -> Section {
        if self.complete || self.reason.is_empty() {
            self.reason = reason.to_string();
        }
        self.complete = false;
        self
    }

    /// At most *most* items; the rest dropped and said so.
    pub fn capped(mut self, most: usize, what: &str) -> Section {
        if self.items.len() > most {
            self.items.truncate(most);
            self.truncated = true;
            return self.incomplete(&format!("more than {most} {what}: only the first are listed"));
        }
        self
    }

    pub fn json(&self) -> Value {
        let mut body = json!({"complete": self.complete, "reason": self.reason, "truncated": self.truncated, "items": self.items});
        if let Some(keys) = &self.host_keys {
            body["host_keys"] = json!(keys);
        }
        body
    }
}

/// The answer to one inspection: *sections* in order, fitted under [`MAX_ANSWER`].
pub fn envelope(inspection: &str, args: &[String], taken_at: u64, sections: Vec<(&str, Section)>) -> Value {
    let mut named = Map::new();
    for (name, section) in sections {
        named.insert(name.to_string(), section.json());
    }
    let mut answer = json!({"schema": SCHEMA, "ok": true, "inspection": inspection, "args": args, "taken_at": taken_at,
                            "truncated": false, "sections": Value::Object(named)});
    fit(&mut answer, MAX_ANSWER);
    answer
}

/// A refusal's answer.
pub fn refusal(why: &str) -> Value {
    json!({"schema": SCHEMA, "ok": false, "error": why})
}

/// The largest body of one collection part the helper posts (the plugin takes at most 256 KiB).
pub const MAX_PART: usize = 180 * 1024;

/// A `report` *answer* cut into posts for the engine (`POST …/incident-collection`), each at most
/// about [`MAX_PART`] bytes: one per section, a long section in several `part`s of `parts`:
/// `{"request_id", "hours", "taken_at", "section", "complete", "reason", "truncated", "part", "parts", "items"}`.
pub fn collection_parts(answer: &Value, request_id: &str, hours: u32) -> Vec<Value> {
    let mut posts = Vec::new();
    let Some(sections) = answer["sections"].as_object() else { return posts };
    for (name, section) in sections {
        let mut groups: Vec<Vec<Value>> = vec![Vec::new()];
        let mut used = 0;
        for item in section["items"].as_array().into_iter().flatten() {
            let cost = size(item) + 1;
            if used + cost > MAX_PART && !groups.last().is_some_and(Vec::is_empty) {
                groups.push(Vec::new());
                used = 0;
            }
            groups.last_mut().expect("one group at least").push(item.clone());
            used += cost;
        }
        let parts = groups.len();
        for (part, items) in groups.into_iter().enumerate() {
            posts.push(json!({"request_id": request_id, "hours": hours, "taken_at": answer["taken_at"], "section": name,
                              "complete": section["complete"], "reason": section["reason"], "truncated": section["truncated"],
                              "part": part, "parts": parts, "items": items}));
        }
    }
    posts
}

fn size(value: &Value) -> usize {
    serde_json::to_vec(value).map(|bytes| bytes.len()).unwrap_or(usize::MAX)
}

/// Halves the longest section's items until *answer* serialises to at most *cap* bytes; every
/// section cut is marked truncated and incomplete, and the envelope `truncated`.
pub fn fit(answer: &mut Value, cap: usize) {
    while size(answer) > cap {
        let Some(sections) = answer["sections"].as_object_mut() else { return };
        let longest = sections.iter().max_by_key(|(_, s)| s["items"].as_array().map_or(0, Vec::len)).map(|(name, _)| name.clone());
        let Some(name) = longest else { return };
        let section = &mut sections[&name];
        let Some(items) = section["items"].as_array_mut().filter(|items| !items.is_empty()) else { return };
        let keep = items.len() / 2;
        items.truncate(keep);
        section["truncated"] = json!(true);
        section["complete"] = json!(false);
        section["reason"] = json!(format!("the answer was over {cap} bytes: only the first {keep} items are listed"));
        answer["truncated"] = json!(true);
    }
}

fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "+/=_-.".contains(c)
}

/// *word* as a name, lower case, without the dashes or punctuation around it (`--password`,
/// `"token"`, `secret:` all read as the bare word).
fn bare_name(word: &str) -> String {
    word.to_ascii_lowercase().trim_matches(|c: char| !c.is_ascii_alphanumeric()).to_string()
}

/// Whether `name=value` / `name:value` with this *name* carries a secret value.
fn secret_name(name: &str) -> bool {
    let name = bare_name(name);
    SECRET_NAMES.contains(&name.as_str()) || name.contains(SECRET_REST)
        || SECRET_PARTS.iter().any(|part| name.contains(part)) || SECRET_ENDINGS.iter().any(|end| name.ends_with(end))
}

/// Whether the word after this standalone *word* is a secret (`--password x`, `Bearer x`).
/// Narrower than [`secret_name`]: `session` or `key` alone are ordinary log words.
fn secret_before(word: &str) -> bool {
    let name = bare_name(word);
    name == "bearer" || SECRET_PARTS.iter().any(|part| name.contains(part))
}

/// *text* safe to report: control characters out, long token-like runs and the value after a
/// secret word (`password=`, `DB_PASSWORD=`, `--password x`, `token : x`, `Bearer`) replaced, the
/// whole rest after `Authorization:` replaced, e-mail addresses replaced, at most [`MAX_TEXT`]
/// characters. Over-redacting a log word is the accepted cost of never showing a credential.
pub fn redact(text: &str) -> String {
    let clean: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let mut out: Vec<String> = Vec::new();
    let mut secret_next = false;
    for word in clean.split(' ') {
        if secret_next && SEPARATORS.contains(&word) {
            out.push(word.to_string());
            continue;
        }
        let name = word.split([':', '=']).next().unwrap_or("");
        if bare_name(name).contains(SECRET_REST) {
            out.push(format!("{name}: {REDACTED}"));
            break;
        }
        let shown = if secret_next {
            secret_next = false;
            REDACTED.to_string()
        } else if let Some((name, value)) = word.split_once(['=', ':']).filter(|(name, _)| secret_name(name)) {
            if value.is_empty() { secret_next = true; word.to_string() } else { format!("{name}={REDACTED}") }
        } else if secret_before(word) {
            secret_next = true;
            word.to_string()
        } else if word.contains('@') && word.contains('.') && !word.starts_with('@') {
            "[email]".to_string()
        } else if word.chars().filter(|c| token_char(*c)).count() >= TOKEN_RUN && word.chars().any(|c| c.is_ascii_digit())
                  && !word.starts_with('/') {
            REDACTED.to_string()
        } else {
            word.to_string()
        };
        out.push(shown);
    }
    out.join(" ").chars().take(MAX_TEXT).collect()
}

/// *text* cut to *most* characters with control characters removed (names, paths, comments).
pub fn plain(text: &str, most: usize) -> String {
    text.chars().filter(|c| !c.is_control()).take(most).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_section_given_host_keys_carries_them() {
        let mut ssh = Section::of(Vec::new());
        ssh.host_keys = Some(vec![json!({"key_type": "ssh-ed25519", "fingerprint": "SHA256:x", "public_key": "ssh-ed25519 AAAA"})]);
        let answer = envelope("ssh", &[], 1, vec![("ssh", ssh), ("processes", Section::of(Vec::new()))]);
        assert_eq!(answer["sections"]["ssh"]["host_keys"][0]["key_type"], "ssh-ed25519");
        assert!(answer["sections"]["processes"].get("host_keys").is_none());
    }

    #[test]
    fn an_answer_over_its_cap_is_cut_and_says_so() {
        let items: Vec<Value> = (0..5000).map(|i| json!({"pid": i, "name": "x".repeat(50)})).collect();
        let small = Section::of(vec![json!({"a": 1})]);
        let mut answer = json!({"sections": {"processes": Section::of(items).json(), "ssh": small.json()}, "truncated": false});
        fit(&mut answer, 64 * 1024);
        assert!(size(&answer) <= 64 * 1024);
        assert_eq!(answer["truncated"], json!(true));
        assert_eq!(answer["sections"]["processes"]["complete"], json!(false));
        assert!(answer["sections"]["processes"]["reason"].as_str().unwrap().contains("only the first"));
        assert_eq!(answer["sections"]["ssh"]["complete"], json!(true), "a small section is left whole");
    }

    #[test]
    fn a_report_is_cut_into_posts_the_engine_takes_and_nothing_is_lost() {
        let items: Vec<Value> = (0..3000).map(|i| json!({"pid": i, "exe": "/usr/bin/".to_string() + &"x".repeat(100)})).collect();
        let answer = envelope("report", &["24".into()], 9, vec![("processes", Section::of(items)), ("ssh", Section::unread("no"))]);
        let posts = collection_parts(&answer, "abcd", 24);
        assert!(posts.iter().all(|post| size(post) < 256 * 1024 - 1024), "each post under the engine's write cap");
        let processes: Vec<&Value> = posts.iter().filter(|post| post["section"] == json!("processes")).collect();
        assert!(processes.len() > 1 && processes.iter().all(|post| post["parts"] == json!(processes.len())));
        assert_eq!(processes.iter().map(|post| post["items"].as_array().unwrap().len()).sum::<usize>(), 3000);
        let ssh: Vec<&Value> = posts.iter().filter(|post| post["section"] == json!("ssh")).collect();
        assert_eq!((ssh.len(), ssh[0]["complete"].clone(), ssh[0]["reason"].clone()), (1, json!(false), json!("no")), "an empty section still says why");
    }

    #[test]
    fn a_complete_answer_under_its_cap_is_untouched() {
        let answer = envelope("ssh", &[], 7, vec![("ssh", Section::of(vec![json!({"user": "ops"})]))]);
        assert_eq!(answer["ok"], json!(true));
        assert_eq!(answer["truncated"], json!(false));
        assert_eq!(answer["sections"]["ssh"]["items"][0]["user"], json!("ops"));
        assert_eq!(answer["schema"], json!(SCHEMA));
    }

    #[test]
    fn secrets_e_mail_addresses_and_tokens_are_redacted_from_free_text() {
        // Fake values, built from pieces so no line here is credential-shaped (the secret scanner reads every line).
        let (password, token, mail) = (["hun", "ter2"].concat(), ["abcd", "EFGH1234"].concat(), ["person", "@example.org"].concat());
        let (key, bearer) = (["AAAAC3NzaC1lZDI1", "NTE5AAAAIL06Hz"].concat(), ["eyJhbG", "ciOi"].concat());
        let text = redact(&format!("login ok password={password} token: {token} user {mail} key {key} session opened Bearer {bearer}"));
        for secret in [&password, &token, &mail, &key, &bearer] {
            assert!(!text.contains(secret.as_str()), "{secret} in {text}");
        }
        assert!(text.starts_with("login ok") && text.contains("session opened"), "{text}");
        assert_eq!(redact("Accepted publickey for ops from 10.0.0.2 port 51234 ssh2"), "Accepted publickey for ops from 10.0.0.2 port 51234 ssh2");
        assert!(redact(&"x".repeat(1000)).chars().count() <= MAX_TEXT);
        assert!(!redact("a\nb\0c").contains(['\n', '\0']));
    }

    /// Review round 3, #14: each line's placeholder value must not survive redaction.
    #[test]
    fn a_secret_named_inside_a_longer_name_after_dashes_or_after_a_spaced_separator_is_redacted() {
        for (line, value) in [("DB_PASSWORD=placeholder1", "placeholder1"), ("PGPASSWORD=placeholder2", "placeholder2"),
                              ("MYSQL_PWD=placeholder3", "placeholder3"), ("app_secret_value=placeholder4", "placeholder4"),
                              ("GITHUB_TOKEN=placeholder5", "placeholder5"), ("X_APIKEY: placeholder6", "placeholder6"),
                              ("--password placeholder7", "placeholder7"), ("--db-password=placeholder8", "placeholder8"),
                              ("password = placeholder9", "placeholder9"), ("token : placeholderA", "placeholderA"),
                              ("connect with secret: placeholderB now", "placeholderB")] {
            let shown = redact(line);
            assert!(!shown.contains(value), "{value} kept in {shown}");
            assert!(shown.contains(REDACTED), "{shown}");
        }
        assert!(redact("connect with secret: placeholderB now").ends_with(" now"), "only the value is taken");
    }

    #[test]
    fn everything_after_an_authorization_header_is_redacted() {
        // Fake credentials, built from pieces so no line here is credential-shaped (the secret scanner reads every line).
        let (basic, bearer) = (["cGxhY2U6", "aG9sZGVy"].concat(), ["placeholder", "-token"].concat());
        let header = ["Author", "ization"].concat();
        for (line, values) in [(format!("GET / {header}: Basic {basic}"), ["Basic", basic.as_str()]),
                               (format!("{header}: Bearer {bearer}"), ["Bearer", bearer.as_str()]),
                               (format!("proxy-{}:Basic {basic}", header.to_lowercase()), ["Basic", basic.as_str()])] {
            let shown = redact(&line);
            for value in values {
                assert!(!shown.contains(value), "{value} kept in {shown}");
            }
        }
        assert!(redact(&format!("GET / {header}: Basic {basic}")).starts_with("GET / "), "what came before is kept");
    }

    #[test]
    fn ordinary_log_words_are_not_taken_for_secrets() {
        for line in ["Accepted publickey for ops from 10.0.0.2 port 51234 ssh2", "Started Session 12 of user ops.",
                     "keyboard layout set", "Reached target Timers."] {
            assert_eq!(redact(line), line);
        }
    }

    #[test]
    fn a_section_capped_or_unread_says_why() {
        let section = Section::of((0..10).map(|i| json!(i)).collect()).capped(3, "processes");
        assert!(!section.complete && section.truncated && section.items.len() == 3 && section.reason.contains("processes"));
        let unread = Section::unread("not readable");
        assert!(!unread.complete && unread.items.is_empty() && unread.reason == "not readable");
    }
}
