use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteGroup {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub domains: Vec<String>,
    pub cidrs: Vec<String>,
    /// Approximate CPU load impact: "low", "medium", or "high".
    pub load_impact: String,
    pub default_enabled: bool,
}

/// Returns the built-in transparent catalog of route and DNS groups.
pub fn builtin_catalog() -> Vec<RouteGroup> {
    vec![
        RouteGroup {
            id: "discord".into(),
            name: "Discord".into(),
            category: "Общение".into(),
            description: "Голосовые серверы, чат и медиа Discord (минимальный набор подсетей для снижения нагрузки на CPU).".into(),
            domains: vec![
                "discord.com".into(),
                "discordapp.com".into(),
                "discord.gg".into(),
                "discord.media".into(),
            ],
            cidrs: vec![
                "162.159.128.0/20".into(),
                "162.159.192.0/21".into(),
            ],
            load_impact: "low".into(),
            default_enabled: true,
        },
        RouteGroup {
            id: "youtube".into(),
            name: "YouTube".into(),
            category: "Видео".into(),
            description: "Основной сайт и CDN видеопотоков googlevideo.com. На слабых роутерах лучше использовать политику доступа или доменную маршрутизацию.".into(),
            domains: vec![
                "youtube.com".into(),
                "googlevideo.com".into(),
                "ytimg.com".into(),
                "youtu.be".into(),
            ],
            cidrs: vec![
                "142.250.0.0/15".into(),
                "172.217.0.0/16".into(),
            ],
            load_impact: "medium".into(),
            default_enabled: false,
        },
        RouteGroup {
            id: "telegram".into(),
            name: "Telegram".into(),
            category: "Общение".into(),
            description: "Основные DC Telegram и веб-клиент.".into(),
            domains: vec![
                "telegram.org".into(),
                "t.me".into(),
                "web.telegram.org".into(),
            ],
            cidrs: vec![
                "91.108.4.0/22".into(),
                "91.108.8.0/22".into(),
                "91.108.12.0/22".into(),
                "91.108.16.0/22".into(),
                "91.108.56.0/22".into(),
                "149.154.160.0/20".into(),
            ],
            load_impact: "low".into(),
            default_enabled: false,
        },
        RouteGroup {
            id: "ai".into(),
            name: "AI-сервисы".into(),
            category: "Работа".into(),
            description: "OpenAI / ChatGPT, Claude, Copilot и связанные API-домены.".into(),
            domains: vec![
                "openai.com".into(),
                "chatgpt.com".into(),
                "anthropic.com".into(),
                "claude.ai".into(),
            ],
            cidrs: vec![
                "104.18.0.0/16".into(),
            ],
            load_impact: "low".into(),
            default_enabled: true,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_not_empty() {
        let items = builtin_catalog();
        assert!(items.len() >= 4);
    }
}
