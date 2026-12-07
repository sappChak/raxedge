use std::path::PathBuf;

use config::builder::DefaultState;

use crate::configuration::environment::Environment;

#[derive(Debug, serde::Deserialize)]
pub struct Configuration {
    pub edge: Edge,
    pub interfaces: Interfaces,
    pub xdp: Xdp,
    pub logger: Logger,
}

#[derive(Debug, serde::Deserialize)]
pub struct Edge {
    /// IPv4 subnets (CIDR) whose traffic is offloaded, e.g. `172.22.0.0/24`.
    pub subnets: Vec<String>,
}

/// Interfaces are given by name, or by an IPv4 address assigned to them (handy in containers,
/// where interface names depend on the order networks are attached in).
#[derive(Debug, serde::Deserialize)]
pub struct Interfaces {
    /// Faces the RAN: carries N2 (captured) and N3 (uplink offloaded).
    pub ran: String,
    /// Faces the edge network: downlink offloaded.
    pub edge: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct Xdp {
    pub mode: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct Logger {
    pub name: String,
    pub level: String,
}

fn config_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("APP_CONFIG_DIR") {
        return PathBuf::from(dir);
    }

    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate directory has a parent")
        .join("config")
}

pub fn get_configuration() -> Result<Configuration, config::ConfigError> {
    let config_directory = config_dir();

    let builder = config::ConfigBuilder::<DefaultState>::default()
        .add_source(config::File::from(config_directory.join("base")).required(true));

    let environment: Environment = std::env::var("APP_ENV")
        .unwrap_or_else(|_| "local".into())
        .try_into()
        .expect("Failed to read APP_ENV");

    let config = builder
        .add_source(config::File::from(config_directory.join(environment.as_str())).required(true))
        .add_source(config::Environment::with_prefix("app").separator("__"))
        .build()?;

    config.try_deserialize::<Configuration>()
}
