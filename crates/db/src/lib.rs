use std::collections::BTreeMap;

use reqwest::Client;
use rtctl_core::RtError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteGroup {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub domains: Vec<String>,
    pub cidrs: Vec<String>,
    /// Approximate CPU/RAM impact: "low", "medium", or "high".
    pub load_impact: String,
    pub default_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceItem {
    pub id: String,
    pub name: String,
    pub group: String,
    pub source: String,
    pub has_ip: bool,
    pub has_domains: bool,
    pub cidrs: Vec<String>,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogSnapshot {
    pub total_services: usize,
    pub iplist_count: usize,
    pub v2fly_count: usize,
    pub services: Vec<ServiceItem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenCckMode {
    DomainsWildcard,
    Cidr4,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenCckResult {
    pub groups: Vec<String>,
    pub mode: OpenCckMode,
    pub entries: Vec<String>,
    pub source_url: String,
}

/// Returns the built-in offline catalog aligned with all 20 categories on iplist.opencck.org.
pub fn builtin_catalog() -> Vec<RouteGroup> {
    vec![
        group("discord", "Discord", "Общение",
            "Голосовые серверы, чат и медиа Discord (discord.com, discord.gg, discord.media).",
            &["discord.com", "discord.gg", "discord.media", "discordapp.com", "discordcdn.com"],
            &["162.159.128.0/20", "162.159.192.0/21"], "low", true),
        group("ai", "AI-сервисы", "Работа",
            "ChatGPT, Claude, Gemini/AI Studio, Cursor, DeepSeek, Perplexity, Grok, ElevenLabs, Canva.",
            &["chatgpt.com", "openai.com", "claude.ai", "anthropic.com", "aistudio.google.com", "cursor.com", "deepseek.com", "perplexity.ai"],
            &["104.18.0.0/16"], "low", true),
        group("youtube", "YouTube", "Видео",
            "YouTube и видеопотоки ReVanced. На слабых роутерах лучше применять через DNS-маршруты (KeeneticOS 5.x).",
            &["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "revanced.app"],
            &["142.250.0.0/15", "172.217.0.0/16"], "medium", false),
        group("messengers", "Мессенджеры", "Общение",
            "Telegram, WhatsApp, Viber, Signal, Messenger, Zello (Telegram также требует IP-маршрутов!).",
            &["telegram.org", "t.me", "whatsapp.com", "viber.com", "signal.org"],
            &["91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.56.0/22", "149.154.160.0/20"], "low", false),
        group("socials", "Соцсети", "Общение",
            "Instagram, Facebook, X (Twitter), TikTok, LinkedIn, Patreon, 4PDA, Quora.",
            &["instagram.com", "facebook.com", "x.com", "tiktok.com", "patreon.com"],
            &[], "medium", false),
        group("video", "Видео и стриминг", "Видео",
            "Netflix, Stremio, HDRezka, Filmix, LostFilm, TMDB и др. (много CDN, лучше через домены).",
            &["netflix.com", "stremio.com", "themoviedb.org", "lostfilm.tv"],
            &[], "high", false),
        group("games", "Игры и моды", "Игры",
            "NexusMods, Modrinth, itch.io, Chess.com, Arma2, Heroes.",
            &["nexusmods.com", "modrinth.com", "itch.io", "chess.com"],
            &[], "low", false),
        group("jetbrains", "JetBrains", "Работа",
            "JetBrains IDEs, CDN загрузок и Grazie AI.",
            &["jetbrains.com"],
            &[], "low", false),
        group("tools", "Инструменты и сервисы", "Работа",
            "Notion, Miro, Proton, Tuta, Autodesk, AnyDesk, CapCut, Medium, Sentry, Strava, Zapier.",
            &["notion.so", "miro.com", "proton.me", "anydesk.com", "medium.com"],
            &[], "medium", false),
        group("music", "Музыка", "Медиа",
            "Spotify, SoundCloud, Deezer, Tidal, Last.fm, MusicBrainz.",
            &["spotify.com", "soundcloud.com", "deezer.com", "tidal.com"],
            &[], "low", false),
        group("education", "Образование и книги", "Обучение",
            "Duolingo, Flibusta, IEEE, Refactoring Guru, WikiArt.",
            &["duolingo.com", "flibusta.is", "ieee.org", "refactoring.guru"],
            &[], "low", false),
        group("torrent", "Торрент-трекеры", "Загрузки",
            "RuTracker, Rutor, NNM-Club, Kinozal, 1337x, ThePirateBay.",
            &["rutracker.org", "rutor.info", "nnmclub.to", "kinozal.me"],
            &[], "low", false),
        group("anime", "Аниме и манга", "Медиа",
            "Shikimori, AniLibria, AnimeGO, Crunchyroll, Nyaa, MyAnimeList.",
            &["shikimori.one", "anilibria.tv", "crunchyroll.com", "nyaa.si"],
            &[], "medium", false),
        group("art", "Арт и фикшн", "Медиа",
            "Pixiv, DeviantArt, Pixabay, AO3, Ficbook, VNDB.",
            &["pixiv.net", "deviantart.com", "pixabay.com", "archiveofourown.org"],
            &[], "medium", false),
        group("finance", "Финансы", "Финансы",
            "Wise, Aave, Euler, Morpho.",
            &["wise.com", "aave.com"],
            &[], "low", false),
        group("hosting", "Хостинг и облака", "Инфраструктура",
            "Hetzner, GoDaddy, Namecheap, CloudLinux, BitNinja.",
            &["hetzner.com", "godaddy.com", "namecheap.com"],
            &[], "medium", false),
        group("shop", "Магазины и сетевое", "Покупки",
            "Ubiquiti (ui.com), Ralph Lauren, Babook.",
            &["ui.com"],
            &[], "low", false),
        group("news", "Новости и медиа", "Медиа",
            "48 новостных и медиа-порталов (большой объём IP — лучше через домены).",
            &["bbc.com", "euronews.com", "dw.com"],
            &[], "high", false),
        group("casino", "Казино", "Прочее",
            "7k.casino, combotech, vavada.com.",
            &[],
            &[], "low", false),
        group("porn", "18+", "Прочее",
            "14 порталов категории 18+.",
            &[],
            &[], "medium", false),
    ]
}

fn group(
    id: &str,
    name: &str,
    category: &str,
    description: &str,
    domains: &[&str],
    cidrs: &[&str],
    load_impact: &str,
    default_enabled: bool,
) -> RouteGroup {
    RouteGroup {
        id: id.into(),
        name: name.into(),
        category: category.into(),
        description: description.into(),
        domains: domains.iter().map(|s| (*s).into()).collect(),
        cidrs: cidrs.iter().map(|s| (*s).into()).collect(),
        load_impact: load_impact.into(),
        default_enabled,
    }
}

/// Fetches the unified live catalog from Revelix (`iplist` + `v2fly/domain-list-community`).
pub async fn fetch_unified_catalog() -> Result<CatalogSnapshot, RtError> {
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(25))
        .user_agent("rtctl/0.4")
        .build()
        .map_err(|e| RtError::Connection(format!("http client error: {e}")))?;

    let rev_resp = client
        .get("https://revelix.org/api/routes/data")
        .send()
        .await
        .map_err(|e| RtError::Connection(format!("Revelix API request failed: {e}")))?;

    if !rev_resp.status().is_success() {
        return Err(RtError::Connection(format!(
            "Revelix API returned HTTP {}",
            rev_resp.status()
        )));
    }

    let rev_json: Value = rev_resp
        .json()
        .await
        .map_err(|e| RtError::Config(format!("invalid Revelix JSON: {e}")))?;

    let mut by_id: BTreeMap<String, ServiceItem> = BTreeMap::new();
    let mut iplist_count = 0usize;

    if let Some(sites) = rev_json
        .get("catalog")
        .and_then(|c| c.get("sites"))
        .and_then(|s| s.as_array())
    {
        for s in sites {
            let Some(id) = s.get("id").and_then(|v| v.as_str()) else {
                continue;
            };
            let grp = s
                .get("group")
                .and_then(|v| v.as_str())
                .unwrap_or("other")
                .to_string();

            let cidrs = rev_json
                .get("services")
                .and_then(|sv| sv.get(id))
                .and_then(|entry| entry.get("entries"))
                .map(extract_strings_from_json)
                .unwrap_or_default();

            let mut domains = rev_json
                .get("domains")
                .and_then(|d| d.get("sites"))
                .and_then(|sites_map| sites_map.get(id))
                .map(extract_strings_from_json)
                .unwrap_or_default();

            if domains.is_empty() && id.contains('.') {
                domains.push(id.to_string());
            }

            iplist_count += 1;
            by_id.insert(
                id.to_string(),
                ServiceItem {
                    id: id.to_string(),
                    name: id.to_string(),
                    group: grp,
                    source: "iplist".into(),
                    has_ip: !cidrs.is_empty(),
                    has_domains: !domains.is_empty(),
                    cidrs,
                    domains,
                },
            );
        }
    }

    // Supplement with v2fly domain-only catalog
    let mut v2fly_count = 0usize;
    if let Ok(v2_resp) = client.get("https://revelix.org/routes/v2fly.json").send().await {
        if v2_resp.status().is_success() {
            if let Ok(v2_json) = v2_resp.json::<Value>().await {
                if let Some(sites) = v2_json.get("sites").and_then(|s| s.as_array()) {
                    for s in sites {
                        let Some(id) = s.get("id").and_then(|v| v.as_str()) else {
                            continue;
                        };
                        let name = s
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(id)
                            .to_string();
                        let grp = s
                            .get("group")
                            .and_then(|v| v.as_str())
                            .unwrap_or("other")
                            .to_string();
                        let domains = s
                            .get("domains")
                            .map(extract_strings_from_json)
                            .unwrap_or_default();

                        if domains.is_empty() || by_id.contains_key(id) {
                            continue;
                        }
                        v2fly_count += 1;
                        by_id.insert(
                            id.to_string(),
                            ServiceItem {
                                id: id.to_string(),
                                name,
                                group: grp,
                                source: "v2fly".into(),
                                has_ip: false,
                                has_domains: true,
                                cidrs: Vec::new(),
                                domains,
                            },
                        );
                    }
                }
            }
        }
    }

    let services: Vec<ServiceItem> = by_id.into_values().collect();
    Ok(CatalogSnapshot {
        total_services: services.len(),
        iplist_count,
        v2fly_count,
        services,
    })
}

/// Fallback direct fetch from `https://iplist.opencck.org/` for selected groups.
pub async fn fetch_opencck(groups: &[String], mode: OpenCckMode) -> Result<OpenCckResult, RtError> {
    if groups.is_empty() {
        return Err(RtError::Config("Выберите хотя бы одну группу сервисов".into()));
    }

    let group_params: String = groups
        .iter()
        .map(|g| format!("&group={}", g.trim()))
        .collect();

    let source_url = match mode {
        OpenCckMode::DomainsWildcard => {
            format!("https://iplist.opencck.org/?format=wildcard{group_params}")
        }
        OpenCckMode::Cidr4 => {
            format!("https://iplist.opencck.org/?format=json&data=cidr4{group_params}")
        }
    };

    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .user_agent("rtctl/0.4")
        .build()
        .map_err(|e| RtError::Connection(format!("http client error: {e}")))?;

    let resp = client
        .get(&source_url)
        .send()
        .await
        .map_err(|e| RtError::Connection(format!("OpenCCK request failed: {e}")))?;

    if !resp.status().is_success() {
        return Err(RtError::Connection(format!(
            "OpenCCK returned HTTP {}",
            resp.status()
        )));
    }

    let mut entries = match mode {
        OpenCckMode::DomainsWildcard => {
            let text = resp
                .text()
                .await
                .map_err(|e| RtError::Connection(format!("OpenCCK read failed: {e}")))?;
            text.lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect::<Vec<_>>()
        }
        OpenCckMode::Cidr4 => {
            let val = resp
                .json::<Value>()
                .await
                .map_err(|e| RtError::Config(format!("OpenCCK invalid JSON: {e}")))?;
            extract_strings_from_json(&val)
        }
    };

    entries.sort();
    entries.dedup();

    Ok(OpenCckResult {
        groups: groups.to_vec(),
        mode,
        entries,
        source_url,
    })
}

fn extract_strings_from_json(val: &Value) -> Vec<String> {
    let mut out = Vec::new();
    match val {
        Value::String(s) => {
            let s = s.trim();
            if !s.is_empty() {
                out.push(s.to_string());
            }
        }
        Value::Array(arr) => {
            for item in arr {
                out.extend(extract_strings_from_json(item));
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                out.extend(extract_strings_from_json(v));
            }
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_covers_all_20_opencck_groups() {
        let items = builtin_catalog();
        assert_eq!(items.len(), 20);
    }
}
