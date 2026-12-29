//! Public Discord tools: snowflake ID utilities, public invite and widget info.
//! No login, no token, no private data. Only public Discord API endpoints.
use anyhow::{bail, ensure, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DISCORD_EPOCH_MS: u64 = 1_420_070_400_000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SnowflakeInfo {
    pub id: String,
    pub valid: bool,
    pub created_at: Option<String>,
    pub worker_id: Option<u64>,
    pub process_id: Option<u64>,
    pub increment: Option<u64>,
    pub profile_url: String,
    /// Account age in days, from the ID timestamp (approximate).
    #[serde(default)]
    pub age_days: Option<i64>,
    pub note: Option<String>,
}

fn clean_id(input: &str) -> String {
    input
        .trim()
        .trim_matches(|c| matches!(c, '<' | '>' | '@' | '!' | '&'))
        .to_string()
}

/// Decode a Discord snowflake into timestamp and worker/process/increment fields.
pub fn decode_snowflake(input: &str) -> Result<SnowflakeInfo> {
    let cleaned = clean_id(input);
    let valid_format = !cleaned.is_empty()
        && cleaned.chars().all(|c| c.is_ascii_digit())
        && (17..=20).contains(&cleaned.len());
    if !valid_format {
        bail!("invalid Discord ID: expected 17 to 20 digits");
    }
    let id: u64 = cleaned
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid Discord ID"))?;
    let ms = (id >> 22) + DISCORD_EPOCH_MS;
    let ts = jiff::Timestamp::from_millisecond(ms as i64)
        .map_err(|_| anyhow::anyhow!("invalid Discord ID timestamp"))?;
    Ok(SnowflakeInfo {
        id: cleaned.clone(),
        valid: true,
        created_at: Some(ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()),
        worker_id: Some((id >> 17) & 0x1F),
        process_id: Some((id >> 12) & 0x1F),
        increment: Some(id & 0xFFF),
        profile_url: format!("https://discord.com/users/{cleaned}"),
        age_days: Some((jiff::Timestamp::now().as_millisecond() - ms as i64) / 86_400_000),
        note: Some(
            "The creation date comes from the ID timestamp. It does not prove who owns the account."
                .into(),
        ),
    })
}

/// Build a snowflake ID from Unix seconds or an ISO 8601 timestamp.
pub fn encode_snowflake(input: &str) -> Result<String> {
    let t = input.trim();
    ensure!(!t.is_empty(), "provide Unix seconds or an ISO 8601 date");
    let ts: jiff::Timestamp = if let Ok(secs) = t.parse::<i64>() {
        jiff::Timestamp::from_second(secs).map_err(|_| anyhow::anyhow!("timestamp out of range"))?
    } else {
        t.parse::<jiff::Timestamp>().map_err(|_| {
            anyhow::anyhow!("invalid time: use Unix seconds or ISO 8601 (2024-01-01T12:00:00Z)")
        })?
    };
    let ms = ts.as_millisecond();
    ensure!(
        ms >= DISCORD_EPOCH_MS as i64,
        "time is before the Discord epoch (2015-01-01)"
    );
    ensure!(ts <= jiff::Timestamp::now(), "time is in the future");
    let shifted = (ms as u64) - DISCORD_EPOCH_MS;
    ensure!(shifted < (1u64 << 42), "time is too far in the future");
    Ok((shifted << 22).to_string())
}

/// Legacy default avatar URL derived from a snowflake (used when no custom avatar).
pub fn default_avatar_url(id: &str) -> Option<String> {
    let id: u64 = id.parse().ok()?;
    let index = (id >> 22) % 6;
    Some(format!(
        "https://cdn.discordapp.com/embed/avatars/{index}.png"
    ))
}

pub fn snowflake_lines(r: &SnowflakeInfo) -> Vec<String> {
    let mut out = vec![
        format!("DISCORD SNOWFLAKE — {}", r.id),
        format!(
            "Created  : {}",
            r.created_at.as_deref().unwrap_or("unknown")
        ),
        format!(
            "Worker   : {}   Process: {}   Increment: {}",
            r.worker_id.unwrap_or(0),
            r.process_id.unwrap_or(0),
            r.increment.unwrap_or(0)
        ),
        format!("Profile  : {}", r.profile_url),
    ];
    if let Some(age) = r.age_days {
        out.push(format!(
            "Age      : {age} day(s) (about {} year(s))",
            age / 365
        ));
    }
    if let Some(avatar) = default_avatar_url(&r.id) {
        out.push(format!(
            "Avatar   : {avatar} (default, if no custom avatar)"
        ));
    }
    out.push(format!("Note     : {}", r.note.as_deref().unwrap_or("")));
    out
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InviteInfo {
    pub code: String,
    pub guild_name: Option<String>,
    pub guild_id: Option<String>,
    pub guild_description: Option<String>,
    pub channel_name: Option<String>,
    pub inviter: Option<String>,
    pub members: Option<u64>,
    pub online: Option<u64>,
    pub expires_at: Option<String>,
    #[serde(default)]
    pub guild_features: Vec<String>,
    pub notes: Vec<String>,
}

pub fn invite_code(input: &str) -> Result<String> {
    let t = input.trim();
    let code = t
        .split(['/', '?', '#'])
        .rfind(|s| !s.is_empty())
        .unwrap_or(t)
        .to_string();
    ensure!(
        (2..=64).contains(&code.len())
            && code
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "invalid invite code"
    );
    Ok(code)
}

pub fn parse_invite(code: &str, value: &Value) -> InviteInfo {
    let text = |v: Option<&Value>| v.and_then(|x| x.as_str()).map(str::to_string);
    let mut notes = Vec::new();
    let guild = value.get("guild");
    let channel = value.get("channel");
    let inviter = value.get("inviter");
    if inviter.is_some() {
        notes.push("Inviter information is provided by the server and can be hidden.".into());
    }
    if value.get("expires_at").is_some_and(|v| v.is_null()) && guild.is_some() {
        notes.push("No expiry shown or invite may never expire.".into());
    }
    notes.push("Public invite endpoint. No login or token was used.".into());
    InviteInfo {
        code: text(value.get("code")).unwrap_or_else(|| code.to_string()),
        guild_name: text(guild.and_then(|g| g.get("name"))),
        guild_id: text(guild.and_then(|g| g.get("id"))),
        guild_description: text(guild.and_then(|g| g.get("description"))),
        channel_name: text(channel.and_then(|c| c.get("name"))),
        inviter: text(inviter.and_then(|i| i.get("global_name").or_else(|| i.get("username")))),
        members: value
            .get("approximate_member_count")
            .and_then(Value::as_u64),
        online: value
            .get("approximate_presence_count")
            .and_then(Value::as_u64),
        expires_at: text(value.get("expires_at")),
        guild_features: guild
            .and_then(|g| g.get("features"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .take(12)
                    .collect()
            })
            .unwrap_or_default(),
        notes,
    }
}

pub fn invite_lines(r: &InviteInfo) -> Vec<String> {
    let mut out = vec![format!("DISCORD INVITE — {}", r.code)];
    if let Some(name) = &r.guild_name {
        out.push(format!("Server   : {name}"));
    }
    if let Some(id) = &r.guild_id {
        out.push(format!("Server ID: {id}"));
    }
    if let Some(desc) = &r.guild_description {
        out.push(format!("About    : {desc}"));
    }
    if let Some(ch) = &r.channel_name {
        out.push(format!("Channel  : #{ch}"));
    }
    if let Some(inv) = &r.inviter {
        out.push(format!("Inviter  : {inv}"));
    }
    if let Some(m) = r.members {
        out.push(format!(
            "Members  : {m} (about {} online)",
            r.online.unwrap_or(0)
        ));
    }
    if let Some(exp) = &r.expires_at {
        out.push(format!("Expires  : {exp}"));
    }
    if !r.guild_features.is_empty() {
        out.push(format!("Features : {}", r.guild_features.join(", ")));
    }
    for n in &r.notes {
        out.push(format!("  {n}"));
    }
    out
}

pub async fn fetch_invite(client: &Client, input: &str) -> Result<InviteInfo> {
    let code = invite_code(input)?;
    let url = format!("https://discord.com/api/v10/invites/{code}?with_counts=true");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("Discord request failed: {e}"))?;
    let status = resp.status().as_u16();
    match status {
        200 => {}
        404 => bail!("unknown or expired Discord invite"),
        429 => bail!("Discord rate limit reached (HTTP 429). Try again later."),
        other => bail!("Discord API returned HTTP {other}"),
    }
    let value = crate::config::read_json(resp)
        .await
        .map_err(|e| anyhow::anyhow!("invalid Discord response: {e}"))?;
    Ok(parse_invite(&code, &value))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WidgetMember {
    pub id: Option<String>,
    pub username: Option<String>,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WidgetInfo {
    pub guild_id: String,
    pub name: Option<String>,
    pub instant_invite: Option<String>,
    pub presence_count: Option<u64>,
    pub members: Vec<WidgetMember>,
    #[serde(default)]
    pub channels: Vec<String>,
    pub notes: Vec<String>,
}

pub async fn fetch_widget(client: &Client, input: &str) -> Result<WidgetInfo> {
    let id = clean_id(input);
    ensure!(
        id.chars().all(|c| c.is_ascii_digit()) && (17..=20).contains(&id.len()),
        "invalid server ID: expected 17 to 20 digits"
    );
    let url = format!("https://discord.com/api/v10/guilds/{id}/widget.json");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("Discord request failed: {e}"))?;
    let status = resp.status().as_u16();
    match status {
        200 => {}
        403 | 404 => bail!("server widget disabled or unknown server"),
        429 => bail!("Discord rate limit reached (HTTP 429). Try again later."),
        other => bail!("Discord API returned HTTP {other}"),
    }
    let value = crate::config::read_json(resp)
        .await
        .map_err(|e| anyhow::anyhow!("invalid Discord response: {e}"))?;
    Ok(parse_widget(&id, &value))
}

pub fn parse_widget(id: &str, value: &Value) -> WidgetInfo {
    let text = |v: Option<&Value>| v.and_then(|x| x.as_str()).map(str::to_string);
    let members: Vec<WidgetMember> = value
        .get("members")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .take(25)
                .map(|m| WidgetMember {
                    id: text(m.get("id")),
                    username: text(m.get("username")),
                    status: text(m.get("status")),
                })
                .collect()
        })
        .unwrap_or_default();
    WidgetInfo {
        guild_id: text(value.get("id")).unwrap_or_else(|| id.to_string()),
        name: text(value.get("name")),
        instant_invite: text(value.get("instant_invite")),
        presence_count: value.get("presence_count").and_then(Value::as_u64),
        members,
        channels: value
            .get("channels")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .take(25)
                    .filter_map(|c| c.get("name").and_then(Value::as_str).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        notes: vec![
            "Widget data is public only when the server enables its widget.".into(),
            "Member list is limited to 25 entries.".into(),
        ],
    }
}

pub fn widget_lines(r: &WidgetInfo) -> Vec<String> {
    let mut out = vec![format!("DISCORD WIDGET — {}", r.guild_id)];
    if let Some(name) = &r.name {
        out.push(format!("Server   : {name}"));
    }
    if let Some(count) = r.presence_count {
        out.push(format!("Online   : {count}"));
    }
    if let Some(inv) = &r.instant_invite {
        out.push(format!("Invite   : {inv}"));
    }
    if !r.channels.is_empty() {
        out.push(format!("Channels : {}", r.channels.join(", ")));
    }
    if !r.members.is_empty() {
        out.push(format!("Members ({})", r.members.len()));
        for m in &r.members {
            out.push(format!(
                "  {}  {}{}",
                m.id.as_deref().unwrap_or("-"),
                m.username.as_deref().unwrap_or("-"),
                m.status
                    .as_ref()
                    .map(|s| format!(" ({s})"))
                    .unwrap_or_default()
            ));
        }
    }
    for n in &r.notes {
        out.push(format!("  {n}"));
    }
    out
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TemplateInfo {
    pub code: String,
    pub name: Option<String>,
    pub description: Option<String>,
    pub usage_count: Option<u64>,
    pub creator: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub source_guild_id: Option<String>,
    pub notes: Vec<String>,
}

pub fn template_code(input: &str) -> Result<String> {
    let t = input.trim();
    let code = t
        .split(['/', '?', '#'])
        .rfind(|s| !s.is_empty())
        .unwrap_or(t)
        .to_string();
    ensure!(
        (2..=64).contains(&code.len())
            && code
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "invalid template code"
    );
    Ok(code)
}

pub fn parse_template(code: &str, value: &Value) -> TemplateInfo {
    let text = |v: Option<&Value>| v.and_then(|x| x.as_str()).map(str::to_string);
    let creator = value
        .get("creator")
        .and_then(|c| c.get("global_name").or_else(|| c.get("username")))
        .and_then(Value::as_str)
        .map(str::to_string);
    TemplateInfo {
        code: text(value.get("code")).unwrap_or_else(|| code.to_string()),
        name: text(value.get("name")),
        description: text(value.get("description")),
        usage_count: value.get("usage_count").and_then(Value::as_u64),
        creator,
        created_at: text(value.get("created_at")),
        updated_at: text(value.get("updated_at")),
        source_guild_id: text(value.get("source_guild_id")),
        notes: vec![
            "Public template endpoint. No login or token was used.".into(),
            "Template content (channels, roles) is not downloaded.".into(),
        ],
    }
}

pub async fn fetch_template(client: &Client, input: &str) -> Result<TemplateInfo> {
    let code = template_code(input)?;
    let url = format!("https://discord.com/api/v10/guilds/templates/{code}");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("Discord request failed: {e}"))?;
    let status = resp.status().as_u16();
    match status {
        200 => {}
        404 => bail!("unknown Discord guild template"),
        429 => bail!("Discord rate limit reached (HTTP 429). Try again later."),
        other => bail!("Discord API returned HTTP {other}"),
    }
    let value = crate::config::read_json(resp)
        .await
        .map_err(|e| anyhow::anyhow!("invalid Discord response: {e}"))?;
    Ok(parse_template(&code, &value))
}

pub fn template_lines(r: &TemplateInfo) -> Vec<String> {
    let mut out = vec![format!("DISCORD TEMPLATE — {}", r.code)];
    if let Some(name) = &r.name {
        out.push(format!("Name     : {name}"));
    }
    if let Some(desc) = &r.description {
        out.push(format!("About    : {desc}"));
    }
    if let Some(uses) = r.usage_count {
        out.push(format!("Uses     : {uses}"));
    }
    if let Some(creator) = &r.creator {
        out.push(format!("Creator  : {creator}"));
    }
    if let Some(id) = &r.source_guild_id {
        out.push(format!("Source ID: {id}"));
    }
    if let Some(created) = &r.created_at {
        out.push(format!("Created  : {created}"));
    }
    if let Some(updated) = &r.updated_at {
        out.push(format!("Updated  : {updated}"));
    }
    for n in &r.notes {
        out.push(format!("  {n}"));
    }
    out
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinkInfo {
    pub kind: String,
    pub guild_id: Option<String>,
    pub channel_id: Option<String>,
    pub message_id: Option<String>,
    pub guild_created: Option<String>,
    pub channel_created: Option<String>,
    pub message_created: Option<String>,
    pub notes: Vec<String>,
}

fn snowflake_time(id: &str) -> Option<String> {
    let id: u64 = id.parse().ok()?;
    let ms = (id >> 22) + DISCORD_EPOCH_MS;
    jiff::Timestamp::from_millisecond(ms as i64)
        .ok()
        .map(|t| t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// Parse a Discord link (https://discord.com/channels/GUILD/CHANNEL[/MESSAGE]) locally.
pub fn parse_discord_link(input: &str) -> Result<LinkInfo> {
    let t = input.trim();
    ensure!(!t.is_empty(), "provide a Discord link");
    if let Some((scheme, rest)) = t.split_once("://") {
        ensure!(
            scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"),
            "only http and https Discord links are supported"
        );
        let host = rest
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        ensure!(
            host == "discord.com"
                || host == "discordapp.com"
                || host.ends_with(".discord.com")
                || host.ends_with(".discordapp.com"),
            "expected a discord.com or discordapp.com link"
        );
    }
    let (_, after) = t.split_once("channels/").ok_or_else(|| {
        anyhow::anyhow!("expected a link like https://discord.com/channels/GUILD/CHANNEL/MESSAGE")
    })?;
    let ids: Vec<&str> = after
        .split(['/', '?', '#'])
        .filter(|s| !s.is_empty())
        .collect();
    ensure!(
        (2..=3).contains(&ids.len())
            && ids.iter().all(|id| {
                id.chars().all(|c| c.is_ascii_digit()) && (17..=20).contains(&id.len())
            }),
        "invalid Discord link: expected guild and channel IDs (17 to 20 digits)"
    );
    let guild = ids[0].to_string();
    let channel = ids[1].to_string();
    let message = ids.get(2).map(|s| s.to_string());
    let kind = if message.is_some() {
        "message"
    } else {
        "channel"
    };
    Ok(LinkInfo {
        kind: kind.to_string(),
        guild_created: snowflake_time(&guild),
        channel_created: snowflake_time(&channel),
        message_created: message.as_deref().and_then(snowflake_time),
        guild_id: Some(guild),
        channel_id: Some(channel),
        message_id: message,
        notes: vec![
            "IDs and dates are decoded locally. No Discord API request was made.".into(),
            "Message content and author need authentication and are not fetched.".into(),
        ],
    })
}

pub fn link_lines(r: &LinkInfo) -> Vec<String> {
    let mut out = vec![format!("DISCORD LINK — {}", r.kind)];
    if let Some(id) = &r.guild_id {
        out.push(format!(
            "Guild    : {}  (created {})",
            id,
            r.guild_created.as_deref().unwrap_or("unknown")
        ));
    }
    if let Some(id) = &r.channel_id {
        out.push(format!(
            "Channel  : {}  (created {})",
            id,
            r.channel_created.as_deref().unwrap_or("unknown")
        ));
    }
    if let Some(id) = &r.message_id {
        out.push(format!(
            "Message  : {}  (sent {})",
            id,
            r.message_created.as_deref().unwrap_or("unknown")
        ));
    }
    for n in &r.notes {
        out.push(format!("  {n}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snowflake_decodes_and_validates() {
        let info = decode_snowflake("<@80351110224678912>").unwrap();
        assert_eq!(info.id, "80351110224678912");
        assert_eq!(info.created_at.as_deref(), Some("2015-08-10T17:26:37Z"));
        assert_eq!(
            info.profile_url,
            "https://discord.com/users/80351110224678912"
        );
        assert!(decode_snowflake("123").is_err());
        assert!(decode_snowflake("not-a-snowflake").is_err());
        assert!(decode_snowflake("99999999999999999999").is_err());
    }

    #[test]
    fn snowflake_encodes_known_timestamps() {
        assert_eq!(encode_snowflake("1420070400").unwrap(), "0");
        // Round trip a known ID timestamp.
        let id = encode_snowflake("1496275200").unwrap();
        let back = decode_snowflake(&id).unwrap();
        assert_eq!(back.created_at.as_deref(), Some("2017-06-01T00:00:00Z"));
        assert!(encode_snowflake("1000").is_err());
        assert!(encode_snowflake("2999-01-01T00:00:00Z").is_err());
        assert!(encode_snowflake("not a date").is_err());
    }

    #[test]
    fn invite_code_accepts_urls_and_rejects_bad_codes() {
        assert_eq!(invite_code("abc123").unwrap(), "abc123");
        assert_eq!(invite_code("https://discord.gg/abc123").unwrap(), "abc123");
        assert_eq!(
            invite_code("https://discord.com/invite/abc-123").unwrap(),
            "abc-123"
        );
        assert!(invite_code("bad code!").is_err());
        assert!(invite_code("x").is_err());
    }

    #[test]
    fn invite_json_parses_public_fields() {
        let value = serde_json::json!({
            "code": "abc123",
            "guild": {"id": "1", "name": "Test Server", "description": "Hello"},
            "channel": {"name": "general"},
            "inviter": {"username": "user", "global_name": "User"},
            "approximate_member_count": 120,
            "approximate_presence_count": 30,
            "expires_at": null
        });
        let info = parse_invite("abc123", &value);
        assert_eq!(info.guild_name.as_deref(), Some("Test Server"));
        assert_eq!(info.channel_name.as_deref(), Some("general"));
        assert_eq!(info.inviter.as_deref(), Some("User"));
        assert_eq!(info.members, Some(120));
        assert_eq!(info.online, Some(30));
        let lines = invite_lines(&info);
        assert!(lines.join("\n").contains("Test Server"));
    }

    #[test]
    fn widget_json_is_capped_and_labelled() {
        let members: Vec<Value> = (0..40)
            .map(|i| serde_json::json!({"id": i.to_string(), "username": format!("u{i}"), "status": "online"}))
            .collect();
        let value = serde_json::json!({
            "id": "12345678901234567",
            "name": "Test",
            "presence_count": 12,
            "instant_invite": "https://discord.gg/abc",
            "members": members
        });
        let info = parse_widget("12345678901234567", &value);
        assert_eq!(info.members.len(), 25);
        assert_eq!(info.presence_count, Some(12));
        assert!(widget_lines(&info).join("\n").contains("Test"));
    }

    #[test]
    fn template_parsing_and_code_validation() {
        assert_eq!(
            template_code("https://discord.new/abc123").unwrap(),
            "abc123"
        );
        assert_eq!(template_code("2TffvPucqHkN").unwrap(), "2TffvPucqHkN");
        assert!(template_code("bad code!").is_err());
        let value = serde_json::json!({
            "code": "2TffvPucqHkN",
            "name": "Blank Server",
            "description": null,
            "usage_count": 48609,
            "creator_id": "1",
            "creator": {"username": "discordapp"},
            "created_at": "2017-01-01T00:00:00+00:00",
            "updated_at": null,
            "source_guild_id": "81384788765712384"
        });
        let info = parse_template("2TffvPucqHkN", &value);
        assert_eq!(info.name.as_deref(), Some("Blank Server"));
        assert_eq!(info.usage_count, Some(48609));
        assert_eq!(info.creator.as_deref(), Some("discordapp"));
        assert_eq!(info.source_guild_id.as_deref(), Some("81384788765712384"));
        let lines = template_lines(&info).join("\n");
        assert!(lines.contains("Blank Server") && lines.contains("Uses     : 48609"));
    }

    #[test]
    fn discord_link_parses_ids_and_decodes_dates() {
        let link = parse_discord_link(
            "https://discord.com/channels/41771983423143937/41771983423143938/41771983423143940",
        )
        .unwrap();
        assert_eq!(link.kind, "message");
        assert_eq!(link.guild_id.as_deref(), Some("41771983423143937"));
        assert_eq!(link.channel_id.as_deref(), Some("41771983423143938"));
        assert_eq!(link.message_id.as_deref(), Some("41771983423143940"));
        assert!(link.guild_created.is_some() && link.message_created.is_some());
        let channel =
            parse_discord_link("https://discord.com/channels/41771983423143937/41771983423143938")
                .unwrap();
        assert_eq!(channel.kind, "channel");
        assert!(channel.message_id.is_none());
        assert!(parse_discord_link("https://discord.com/channels/123/456").is_err());
        assert!(parse_discord_link("not a link").is_err());
        assert!(parse_discord_link(
            "https://example.com/channels/41771983423143937/41771983423143938"
        )
        .is_err());
        assert!(parse_discord_link(
            "https://discordapp.com/channels/41771983423143937/41771983423143938"
        )
        .is_ok());
        let lines = link_lines(&link).join("\n");
        assert!(lines.contains("DISCORD LINK — message"));
        let snow = snowflake_lines(&decode_snowflake("80351110224678912").unwrap()).join("\n");
        assert!(snow.contains("cdn.discordapp.com/embed/avatars/"));
    }
}
