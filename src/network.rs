use crate::{cheraks_mainnet_id, NetworkId};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkConfig {
    pub network: Network,
    pub name: &'static str,
    pub network_id: NetworkId,
}

impl NetworkConfig {
    pub fn mainnet() -> Self {
        Self {
            network: Network::Mainnet,
            name: "Cheraks Mainnet",
            network_id: cheraks_mainnet_id(),
        }
    }

    pub fn testnet() -> Self {
        Self {
            network: Network::Testnet,
            name: "Cheraks Testnet",
            network_id: Sha256::digest(b"CHERAKS:TESTNET:V1").into(),
        }
    }

    pub fn from_name(name: &str) -> Result<Self, String> {
        match name {
            "mainnet" => Ok(Self::mainnet()),
            "testnet" => Ok(Self::testnet()),
            _ => Err(format!(
                "Unknown network '{name}'. Use 'mainnet' or 'testnet'."
            )),
        }
    }

    pub fn network_id_hex(&self) -> String {
        self.network_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_uses_existing_stable_id() {
        assert_eq!(NetworkConfig::mainnet().network_id, cheraks_mainnet_id());
    }

    #[test]
    fn testnet_has_a_different_id() {
        assert_ne!(
            NetworkConfig::mainnet().network_id,
            NetworkConfig::testnet().network_id
        );
    }

    #[test]
    fn parses_network_names() {
        assert_eq!(
            NetworkConfig::from_name("mainnet").unwrap().network,
            Network::Mainnet
        );
        assert_eq!(
            NetworkConfig::from_name("testnet").unwrap().network,
            Network::Testnet
        );
        assert!(NetworkConfig::from_name("unknown").is_err());
    }
}
