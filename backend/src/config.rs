use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;

/// A secret value that never prints itself.
#[derive(Clone)]
pub struct Secret(pub String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEnv {
    Development,
    Production,
    Test,
}

#[derive(Debug, Clone)]
pub struct IntegrationConfig {
    pub name: &'static str,
    pub configured: bool,
}

/// An external service ARES calls: base URL (no trailing slash) and its API key.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub base_url: String,
    pub key: Secret,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub app_env: AppEnv,
    pub host: IpAddr,
    pub port: u16,
    pub frontend_origin: String,
    pub trusted_proxies: Vec<IpAddr>,
    pub database_url: Secret,
    pub migration_database_url: Secret,
    pub redis_url: Secret,
    pub integrations: Vec<IntegrationConfig>,
    /// Bearer token Wazuh sends with each alert; None = not configured.
    pub wazuh_webhook_token: Option<Secret>,
    /// Threat-intel providers; a provider without a key is not configured.
    pub intel: Vec<IntelProvider>,
    /// base64 of 32 bytes; encrypts API keys stored in ARES. None = keys only from .env.
    pub encryption_key: Option<Secret>,
    /// Claude API key for AI-assisted summaries; None = not configured, nothing is sent.
    pub anthropic_api_key: Option<Secret>,
    /// TheHive: incidents are exported as cases. None = not configured.
    pub thehive: Option<Endpoint>,
    /// Cortex and the analyzer id run on incident IPs. None = not configured.
    pub cortex: Option<(Endpoint, String)>,
    /// Shuffle workflow webhook (the URL is the credential). None = not configured.
    pub shuffle_webhook_url: Option<Secret>,
}

#[derive(Debug, Clone)]
pub struct IntelProvider {
    pub name: &'static str,
    pub key: Option<Secret>,
    pub base_url: String,
    /// False when an admin switched the provider off in ARES; it is then never called.
    pub enabled: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("configuration error: {0}")]
pub struct ConfigError(String);

impl Config {
    pub fn from_env() -> Result<Config, ConfigError> {
        Config::from_map(&std::env::vars().collect())
    }

    pub fn from_map(m: &HashMap<String, String>) -> Result<Config, ConfigError> {
        let get = |k: &str| m.get(k).map(|v| v.trim()).filter(|v| !v.is_empty());
        let req = |k: &str| get(k).ok_or_else(|| ConfigError(format!("{k} is required")));
        fn parse<T: std::str::FromStr>(v: &str, k: &str) -> Result<T, ConfigError> {
            v.parse()
                .map_err(|_| ConfigError(format!("{k} is invalid")))
        }

        let app_env = match req("APP_ENV")? {
            "development" => AppEnv::Development,
            "production" => AppEnv::Production,
            "test" => AppEnv::Test,
            _ => {
                return Err(ConfigError(
                    "APP_ENV must be development, production or test".into(),
                ));
            }
        };
        let trusted_proxies = get("TRUSTED_PROXIES")
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse()
                    .map_err(|_| ConfigError(format!("TRUSTED_PROXIES: bad IP {s}")))
            })
            .collect::<Result<_, _>>()?;

        let wazuh_webhook_token = match get("WAZUH_WEBHOOK_TOKEN") {
            Some(t) if t.len() < 32 => {
                return Err(ConfigError(
                    "WAZUH_WEBHOOK_TOKEN must be at least 32 characters".into(),
                ));
            }
            t => t.map(|t| Secret(t.to_string())),
        };

        let groups: [(&'static str, &[&str]); 8] = [
            ("wazuh", &["WAZUH_WEBHOOK_TOKEN"]),
            ("shuffle", &["SHUFFLE_WEBHOOK_URL"]),
            ("thehive", &["THEHIVE_BASE_URL", "THEHIVE_API_KEY"]),
            (
                "cortex",
                &["CORTEX_BASE_URL", "CORTEX_API_KEY", "CORTEX_ANALYZER_ID"],
            ),
            ("virustotal", &["VIRUSTOTAL_API_KEY"]),
            ("otx", &["OTX_API_KEY"]),
            ("abuseipdb", &["ABUSEIPDB_API_KEY"]),
            ("anthropic", &["ANTHROPIC_API_KEY"]),
        ];
        let integrations = groups
            .iter()
            .map(|(name, keys)| IntegrationConfig {
                name,
                configured: keys.iter().all(|k| get(k).is_some()),
            })
            .collect();

        let intel = [
            ("virustotal", "VIRUSTOTAL", "https://www.virustotal.com"),
            ("otx", "OTX", "https://otx.alienvault.com"),
            ("abuseipdb", "ABUSEIPDB", "https://api.abuseipdb.com"),
        ]
        .into_iter()
        .map(|(name, env, default)| IntelProvider {
            name,
            key: get(&format!("{env}_API_KEY")).map(|k| Secret(k.to_string())),
            base_url: get(&format!("{env}_BASE_URL"))
                .unwrap_or(default)
                .trim_end_matches('/')
                .to_string(),
            enabled: true,
        })
        .collect();

        let encryption_key = match get("ENCRYPTION_KEY") {
            None => None,
            Some(k) => {
                use base64::Engine;
                match base64::engine::general_purpose::STANDARD.decode(k) {
                    Ok(b) if b.len() == 32 => Some(Secret(k.to_string())),
                    _ => {
                        return Err(ConfigError(
                            "ENCRYPTION_KEY must be base64 of 32 bytes (openssl rand -base64 32)"
                                .into(),
                        ));
                    }
                }
            }
        };

        let endpoint = |env: &str| {
            Some(Endpoint {
                base_url: get(&format!("{env}_BASE_URL"))?
                    .trim_end_matches('/')
                    .to_string(),
                key: Secret(get(&format!("{env}_API_KEY"))?.to_string()),
            })
        };

        Ok(Config {
            app_env,
            host: parse(req("APP_HOST")?, "APP_HOST")?,
            port: parse(req("APP_PORT")?, "APP_PORT")?,
            frontend_origin: req("FRONTEND_ORIGIN")?.to_string(),
            trusted_proxies,
            database_url: Secret(req("DATABASE_URL")?.to_string()),
            migration_database_url: Secret(req("MIGRATION_DATABASE_URL")?.to_string()),
            redis_url: Secret(req("REDIS_URL")?.to_string()),
            integrations,
            wazuh_webhook_token,
            intel,
            encryption_key,
            anthropic_api_key: get("ANTHROPIC_API_KEY").map(|k| Secret(k.to_string())),
            thehive: endpoint("THEHIVE"),
            cortex: endpoint("CORTEX").zip(get("CORTEX_ANALYZER_ID").map(str::to_string)),
            shuffle_webhook_url: get("SHUFFLE_WEBHOOK_URL").map(|u| Secret(u.to_string())),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn required() -> HashMap<String, String> {
        [
            ("APP_ENV", "development"),
            ("APP_HOST", "127.0.0.1"),
            ("APP_PORT", "8080"),
            ("FRONTEND_ORIGIN", "http://localhost:5173"),
            ("DATABASE_URL", "postgresql://a@h/d"),
            ("MIGRATION_DATABASE_URL", "postgresql://o@h/d"),
            ("REDIS_URL", "redis://h/0"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    #[test]
    fn missing_app_env_fails() {
        let mut m = required();
        m.remove("APP_ENV");
        let err = Config::from_map(&m).unwrap_err().to_string();
        assert!(err.contains("APP_ENV"), "{err}");
    }

    #[test]
    fn bad_app_env_fails() {
        let mut m = required();
        m.insert("APP_ENV".into(), "staging".into());
        assert!(Config::from_map(&m).is_err());
    }

    #[test]
    fn optional_integrations_not_configured() {
        let c = Config::from_map(&required()).unwrap();
        assert_eq!(c.integrations.len(), 8);
        assert!(c.integrations.iter().all(|i| !i.configured));
    }

    #[test]
    fn wazuh_token_configures_and_must_be_long() {
        let mut m = required();
        m.insert("WAZUH_WEBHOOK_TOKEN".into(), "short".into());
        assert!(Config::from_map(&m).is_err());
        m.insert("WAZUH_WEBHOOK_TOKEN".into(), "x".repeat(32));
        let c = Config::from_map(&m).unwrap();
        assert!(
            c.integrations
                .iter()
                .find(|i| i.name == "wazuh")
                .unwrap()
                .configured
        );
        assert_eq!(c.wazuh_webhook_token.unwrap().expose().len(), 32);
    }

    #[test]
    fn trusted_proxies_parsed() {
        let mut m = required();
        m.insert("TRUSTED_PROXIES".into(), "127.0.0.1, ::1".into());
        let c = Config::from_map(&m).unwrap();
        assert_eq!(c.trusted_proxies.len(), 2);
    }

    #[test]
    fn encryption_key_must_be_32_bytes() {
        let mut m = required();
        assert!(Config::from_map(&m).unwrap().encryption_key.is_none());
        m.insert("ENCRYPTION_KEY".into(), "c2hvcnQ=".into());
        assert!(Config::from_map(&m).is_err());
        m.insert(
            "ENCRYPTION_KEY".into(),
            "YXJlcy10ZXN0LWVuY3J5cHRpb24ta2V5LTMyYnl0ZXM=".into(),
        );
        assert!(Config::from_map(&m).unwrap().encryption_key.is_some());
    }

    #[test]
    fn secret_debug_redacted() {
        assert_eq!(format!("{:?}", Secret("x".into())), "[REDACTED]");
    }
}
