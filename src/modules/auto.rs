use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::modules::email::{self, EmailReport};
use crate::modules::osint::{self, OsintInput, OsintReport};
use crate::modules::recon::ReconReport;
use crate::modules::vuln::{self, Finding};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Profile {
    pub names: Vec<String>,
    pub usernames: Vec<String>,
    pub emails: Vec<String>,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub subdomains: Vec<String>,
    pub open_ports: Vec<u16>,
    pub public_profiles: Vec<String>,
    pub phone: Option<String>,
    pub pivots: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub total_findings: usize,
    pub risk_score: u32,
    #[serde(default)]
    pub analysis_performed: Option<bool>,
    #[serde(default = "vuln::notice")]
    pub interpretation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoReport {
    /// Version du format JSON (voir `report::REPORT_SCHEMA_VERSION`). 0 = ancien rapport.
    #[serde(default)]
    pub schema_version: u32,
    pub tool: String,
    pub version: String,
    pub generated_at: String,
    pub input: OsintInput,
    pub profile: Profile,
    pub osint: OsintReport,
    pub emails: Vec<EmailReport>,
    pub recons: Vec<ReconReport>,
    pub findings: Vec<Finding>,
    pub summary: Summary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<Review>,
}

impl Summary {
    pub fn score_label(&self) -> String {
        if self.analysis_performed == Some(false) || self.total_findings == 0 {
            "N/A".into()
        } else {
            format!("{}/100", self.risk_score)
        }
    }
}

/// A report contains validation outcomes, never the supplied contact details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    LocalOnly,
    InvalidEmail,
    MissingKey,
    Declined,
    Unavailable,
    NoMatch,
    Exposure,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::LocalOnly => "Local only. No external check requested.",
            Self::InvalidEmail => "Invalid email format. Nothing sent.",
            Self::MissingKey => "Unavailable. Configure KITTN_HIBP_KEY first. Nothing sent.",
            Self::Declined => "Not checked. Consent was not given. Nothing sent.",
            Self::Unavailable => "Check unavailable. Exposure is unknown.",
            Self::NoMatch => "No matching breach in the available HIBP results.",
            Self::Exposure => "Have I Been Pwned reported matching breaches.",
        }
    }

    pub fn advice(self) -> &'static str {
        match self {
            Self::Exposure=>"Change reused passwords on the affected services, review active sessions and enable MFA. Treat unexpected messages with caution.",
            Self::Unavailable=>"Check the API configuration and service availability before trying again. Never share your API key.",
            Self::InvalidEmail=>"Check the spelling of your address before requesting an external check.",
            Self::NoMatch=>"Coverage is incomplete. Keep using unique passwords and MFA even when there are no matches.",
            _=>"Use a unique password for each account and enable MFA. A local format check cannot establish exposure.",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub service: String,
    pub date: Option<String>,
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Review {
    pub checks: std::collections::BTreeMap<String, bool>,
    pub status: Status,
    pub incidents: Vec<Incident>,
    pub advice: String,
}

impl Review {
    pub fn lines(&self, date: &str) -> Vec<String> {
        let source = match self.status {
            Status::Exposure | Status::NoMatch => "Local format validation and Have I Been Pwned",
            Status::Unavailable => "Local validation. HIBP result unavailable.",
            _ => "Local format validation only",
        };
        let mut lines = vec![
            "PERSONAL EXPOSURE REVIEW".into(),
            format!("Generated (UTC)  {date}"),
            "Scope  •  Supplied fields only, for yourself or a consenting person.".into(),
            format!("Sources  •  {source}"),
            String::new(),
            "LOCAL FORMAT CHECKS".into(),
        ];
        for (field, ok) in &self.checks {
            lines.push(format!(
                "{field}   {}",
                if *ok {
                    "Format accepted"
                } else {
                    "Check input"
                }
            ));
        }
        lines.push("Format checks cannot verify identity or account ownership.".into());
        lines.extend([
            String::new(),
            "BREACH NOTIFICATIONS".into(),
            self.status.label().into(),
        ]);
        for item in &self.incidents {
            let date = item.date.as_deref().unwrap_or("Date unavailable");
            lines.push(format!("{}  |  {date}", item.service));
            if !item.categories.is_empty() {
                lines.push(format!("  {}", item.categories.join(", ")));
            }
        }
        lines.extend([
            String::new(),
            "NEXT STEPS".into(),
            self.status.advice().into(),
            String::new(),
            "LIMITS".into(),
            "Provider coverage can be incomplete. A match does not establish account compromise."
                .into(),
            "No passwords, leaked records or personal contact details are included.".into(),
        ]);
        lines
    }
}

#[derive(Default)]
pub struct Sections {
    pub skip_email: bool,
    pub skip_other: bool,
}

pub const DISCLOSURE:&str="Have I Been Pwned (haveibeenpwned.com) will receive the full email address you entered over HTTPS, the configured API key, your User-Agent and the connection IP. No other form fields are sent. The report omits the address.";

/// Only an eligible address can reach the confirmation stage.
pub fn preflight(input: &OsintInput, cfg: &Config) -> Result<(), Status> {
    if !input
        .email
        .as_deref()
        .is_some_and(|s| email::validate_syntax(s).is_ok())
    {
        return Err(Status::InvalidEmail);
    }
    if !cfg
        .api
        .hibp_api_key
        .as_deref()
        .is_some_and(|key| !key.trim().is_empty())
    {
        return Err(Status::MissingKey);
    }
    if cfg.http_client().is_err() {
        return Err(Status::Unavailable);
    }
    Ok(())
}

pub fn disclosure(cfg: &Config) -> String {
    if cfg
        .net
        .proxy
        .as_deref()
        .is_some_and(|p| !p.trim().is_empty())
    {
        format!(
            "{DISCLOSURE} The configured proxy will relay this request and see the destination."
        )
    } else {
        DISCLOSURE.into()
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Choice {
    Local,
    Decline,
    Confirm,
}

fn valid_domain(d: &str) -> bool {
    d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn validate(input: &OsintInput, sections: &Sections) -> std::collections::BTreeMap<String, bool> {
    let mut checks = std::collections::BTreeMap::new();
    if !sections.skip_email {
        if let Some(address) = &input.email {
            checks.insert("Email".into(), email::validate_syntax(address).is_ok());
        }
    }
    if !sections.skip_other {
        for (label, v) in [
            ("Name", &input.name),
            ("Username", &input.username),
            ("Domain", &input.domain),
            ("IP", &input.ip),
            ("Phone", &input.phone),
            ("Discord ID", &input.discord_id),
        ] {
            let Some(v) = v else { continue };
            let v = v.trim();
            let valid = match label {
                "IP" => v.parse::<std::net::IpAddr>().is_ok(),
                "Domain" => valid_domain(v),
                "Phone" => {
                    let digits = v.strip_prefix('+').unwrap_or(v);
                    (7..=15).contains(&digits.bytes().filter(u8::is_ascii_digit).count())
                        && digits.bytes().all(|c| {
                            c.is_ascii_digit() || matches!(c, b' ' | b'-' | b'(' | b')' | b'.')
                        })
                }
                "Discord ID" => {
                    (17..=20).contains(&v.len())
                        && v.bytes().all(|b| b.is_ascii_digit())
                        && v.parse::<u64>().is_ok_and(|n| n > 0)
                }
                _ => {
                    !v.is_empty()
                        && v.len() <= 128
                        && !v.contains(char::is_control)
                        && (label != "Username" || !v.contains(char::is_whitespace))
                }
            };
            checks.insert(label.into(), valid);
        }
    }
    checks
}

fn safe_label(label: &str) -> bool {
    !label.trim().is_empty()
        && label.len() <= 120
        && label.chars().any(char::is_alphabetic)
        && label
            .chars()
            .all(|c| c.is_alphanumeric() || " .,'&+-_()/".contains(c))
        && !label.contains("//")
}

impl Incident {
    fn clean(&mut self) -> bool {
        self.categories.retain(|s| safe_label(s));
        self.date = self
            .date
            .take()
            .filter(|v| v.parse::<jiff::civil::Date>().is_ok());
        safe_label(&self.service)
    }
}

fn summarize(result: osint::BreachResult) -> (Status, Vec<Incident>) {
    if !result.checked {
        return (Status::Unavailable, vec![]);
    }
    if result.breaches.is_empty() {
        return (Status::NoMatch, vec![]);
    }

    let mut incidents = Vec::new();
    for b in result.breaches {
        let mut item = Incident {
            service: b.name,
            date: b.date,
            categories: b.data_classes,
        };
        if !item.clean() {
            return (Status::Unavailable, vec![]);
        }
        incidents.push(item);
    }
    (Status::Exposure, incidents)
}

pub async fn run(
    input: &OsintInput,
    sections: &Sections,
    cfg: &Config,
    choice: Choice,
) -> anyhow::Result<AutoReport> {
    let checks = validate(input, sections);
    anyhow::ensure!(
        !checks.is_empty(),
        "provide at least one field for the selected local checks"
    );
    let (status, incidents) = if matches!(choice, Choice::Local) || sections.skip_email {
        (Status::LocalOnly, vec![])
    } else if let Err(status) = preflight(input, cfg) {
        (status, vec![])
    } else if matches!(choice, Choice::Confirm) {
        let client = cfg.http_client()?;
        let address = input.email.as_deref().unwrap_or_default().trim();
        summarize(osint::fetch_breaches(&client, cfg, address).await)
    } else {
        (Status::Declined, vec![])
    };
    let review = Review {
        checks,
        status,
        incidents,
        advice: status.advice().into(),
    };
    Ok(personal_report(review, jiff::Timestamp::now()))
}

/// Rebuild personal exports from the minimal schema, including on re-import.
pub fn normalize_report(report: &mut AutoReport) -> anyhow::Result<()> {
    let Some(mut review) = report.review.take() else {
        return Ok(());
    };
    review.checks.retain(|key, _| {
        matches!(
            key.as_str(),
            "Email" | "Name" | "Username" | "Domain" | "IP" | "Phone" | "Discord ID"
        )
    });
    anyhow::ensure!(!review.checks.is_empty(), "Missing local checks");
    if review.status != Status::Exposure {
        review.incidents.clear();
    } else if review.incidents.is_empty() || !review.incidents.iter_mut().all(Incident::clean) {
        review.status = Status::Unavailable;
        review.incidents.clear();
    }
    review.advice = review.status.advice().into();
    *report = personal_report(
        review,
        report
            .generated_at
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid review date"))?,
    );
    Ok(())
}

fn personal_report(review: Review, generated: jiff::Timestamp) -> AutoReport {
    let schema_version = crate::modules::report::REPORT_SCHEMA_VERSION;
    AutoReport {
        schema_version,
        tool: "Kitten Multitools".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        generated_at: generated.to_string(),
        // Keep the schema 3 containers readable without serializing an identity graph.
        input: OsintInput::default(),
        profile: Profile::default(),
        osint: OsintReport {
            schema_version,
            ..Default::default()
        },
        emails: Vec::new(),
        recons: Vec::new(),
        findings: Vec::new(),
        summary: Summary {
            analysis_performed: Some(false),
            interpretation: vuln::notice(),
            ..Default::default()
        },
        review: Some(review),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use osint::{Breach, BreachResult};

    #[test]
    fn distinguish_unmeasured_and_checked_empty_results() {
        assert_eq!(summarize(BreachResult::default()).0, Status::Unavailable);
        assert_eq!(
            summarize(BreachResult {
                checked: true,
                ..Default::default()
            })
            .0,
            Status::NoMatch
        );
        let input = OsintInput {
            email: Some("invalid".into()),
            domain: Some("-bad.invalid".into()),
            phone: Some("++12345678".into()),
            ..Default::default()
        };
        assert_eq!(
            preflight(&input, &Config::default()),
            Err(Status::InvalidEmail)
        );
        assert!(validate(&input, &Sections::default()).values().all(|v| !*v));
    }

    #[test]
    fn exports_keep_only_public_incident_metadata() {
        use crate::modules::report;
        let result = BreachResult {
            checked: true,
            email: "sample@example.invalid".into(),
            note: Some("secret-note".into()),
            breaches: vec![Breach {
                name: "Café Demo".into(),
                title: Some("secret-title".into()),
                pwn_count: Some(982345),
                date: Some("2024-06-01".into()),
                data_classes: vec![
                    "Email addresses".into(),
                    "secret@private.invalid".into(),
                    "token=secret".into(),
                ],
            }],
        };
        let (status, incidents) = summarize(result);
        assert_eq!(status, Status::Exposure);
        let review = Review {
            checks: [("Email".into(), true)].into(),
            status,
            incidents,
            advice: status.advice().into(),
        };
        let mut r = personal_report(review, jiff::Timestamp::now());
        r.review
            .as_mut()
            .unwrap()
            .checks
            .insert("secret-field".into(), true);
        r.review.as_mut().unwrap().advice = "secret-import".into();
        normalize_report(&mut r).unwrap();
        for text in [
            report::render_txt(&r).unwrap(),
            report::render_html(&r),
            report::render_markdown(&r),
            serde_json::to_string(&r).unwrap(),
        ] {
            for keep in ["Café Demo", "2024-06-01", "Email addresses", "enable MFA"] {
                assert!(text.contains(keep));
            }
            for omit in ["secret", "982345", "sample@", "private.invalid"] {
                assert!(!text.contains(omit));
            }
        }
    }
}
