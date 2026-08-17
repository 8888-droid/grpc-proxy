use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessMode {
    LegacyIpOnly,
    ShadowToken,
    TokenOnly,
    TokenAndIp,
}

impl AccessMode {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "legacy_ip_only" => Ok(Self::LegacyIpOnly),
            "shadow_token" => Ok(Self::ShadowToken),
            "token_only" => Ok(Self::TokenOnly),
            "token_and_ip" => Ok(Self::TokenAndIp),
            _ => Err(format!(
                "unsupported access_mode '{value}' (expected legacy_ip_only, shadow_token, token_only, or token_and_ip)"
            )),
        }
    }

    pub fn requires_token(self) -> bool {
        matches!(self, Self::TokenOnly | Self::TokenAndIp)
    }

    pub fn uses_ip_boundary(self) -> bool {
        matches!(
            self,
            Self::LegacyIpOnly | Self::ShadowToken | Self::TokenAndIp
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpNetwork {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl IpNetwork {
    pub fn host(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::V4 {
                network: u32::from(ip),
                prefix: 32,
            },
            IpAddr::V6(ip) => Self::V6 {
                network: u128::from(ip),
                prefix: 128,
            },
        }
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, prefix }, IpAddr::V4(ip)) => {
                mask_v4(u32::from(ip), prefix) == network
            }
            (Self::V6 { network, prefix }, IpAddr::V6(ip)) => {
                mask_v6(u128::from(ip), prefix) == network
            }
            _ => false,
        }
    }
}

impl FromStr for IpNetwork {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        if value.is_empty() {
            return Err("network must not be empty".into());
        }

        let mut parts = value.split('/');
        let address = parts
            .next()
            .ok_or_else(|| "network must contain an IP address".to_string())?;
        let prefix = parts.next();
        if parts.next().is_some() {
            return Err(format!("invalid network '{value}'"));
        }

        let ip = IpAddr::from_str(address)
            .map_err(|e| format!("invalid IP address '{address}': {e}"))?;
        match ip {
            IpAddr::V4(ip) => {
                let prefix = parse_prefix(prefix, 32, value)?;
                Ok(Self::V4 {
                    network: mask_v4(u32::from(ip), prefix),
                    prefix,
                })
            }
            IpAddr::V6(ip) => {
                let prefix = parse_prefix(prefix, 128, value)?;
                Ok(Self::V6 {
                    network: mask_v6(u128::from(ip), prefix),
                    prefix,
                })
            }
        }
    }
}

impl fmt::Display for IpNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 { network, prefix } => write!(f, "{}/{}", Ipv4Addr::from(*network), prefix),
            Self::V6 { network, prefix } => write!(f, "{}/{}", Ipv6Addr::from(*network), prefix),
        }
    }
}

fn parse_prefix(value: Option<&str>, max: u8, original: &str) -> Result<u8, String> {
    let Some(value) = value else {
        return Ok(max);
    };
    let prefix = value
        .parse::<u8>()
        .map_err(|_| format!("invalid CIDR prefix in '{original}'"))?;
    if prefix > max {
        return Err(format!("CIDR prefix in '{original}' exceeds {max}"));
    }
    Ok(prefix)
}

fn mask_v4(value: u32, prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        value & (u32::MAX << (32 - prefix))
    }
}

fn mask_v6(value: u128, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        value & (u128::MAX << (128 - prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_matches_ipv4_cidr() {
        let network = "203.0.113.42/24".parse::<IpNetwork>().unwrap();
        assert_eq!(network.to_string(), "203.0.113.0/24");
        assert!(network.contains("203.0.113.200".parse().unwrap()));
        assert!(!network.contains("203.0.114.1".parse().unwrap()));
    }

    #[test]
    fn normalizes_and_matches_ipv6_cidr() {
        let network = "2001:db8::1234/64".parse::<IpNetwork>().unwrap();
        assert_eq!(network.to_string(), "2001:db8::/64");
        assert!(network.contains("2001:db8::ffff".parse().unwrap()));
        assert!(!network.contains("2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn bare_addresses_become_host_networks() {
        assert_eq!(
            "192.0.2.10".parse::<IpNetwork>().unwrap().to_string(),
            "192.0.2.10/32"
        );
        assert_eq!(
            "2001:db8::10".parse::<IpNetwork>().unwrap().to_string(),
            "2001:db8::10/128"
        );
    }

    #[test]
    fn rejects_invalid_prefixes() {
        assert!("192.0.2.1/33".parse::<IpNetwork>().is_err());
        assert!("2001:db8::1/129".parse::<IpNetwork>().is_err());
    }
}
