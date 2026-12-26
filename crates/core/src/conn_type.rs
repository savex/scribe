//! What a connection is for, as far as its first bytes or its port tell: web, name lookups, SSH…
//! `scribe-enrich` works it out (`classify`); here are the names every component shares.

/// The type of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ConnType {
    Https,
    Http,
    Dns,
    Ssh,
    /// Finding devices and names on the local network: mDNS, LLMNR, NetBIOS names, SSDP.
    Discovery,
    /// Sync and pairing with an iPhone, iPad or another Apple device.
    AppleDevice,
    Mail,
    Ntp,
    AirPlay,
    /// A push service's long-lived connection.
    Push,
    /// Voice and video calls: STUN / TURN, SIP.
    Call,
    Dhcp,
    Vpn,
    /// File sharing and transfer: SMB, NFS, AFP, FTP, rsync.
    Files,
    RemoteDesktop,
    Database,
    BitTorrent,
    /// TLS or QUIC that says nothing about what is inside.
    Encrypted,
    /// Looked at and not recognised.
    Other,
}

impl ConnType {
    /// In the order lists offer them.
    pub const ALL: [ConnType; 19] = [
        ConnType::Https,
        ConnType::Http,
        ConnType::Dns,
        ConnType::Ssh,
        ConnType::Discovery,
        ConnType::AppleDevice,
        ConnType::Mail,
        ConnType::Ntp,
        ConnType::AirPlay,
        ConnType::Push,
        ConnType::Call,
        ConnType::Dhcp,
        ConnType::Vpn,
        ConnType::Files,
        ConnType::RemoteDesktop,
        ConnType::Database,
        ConnType::BitTorrent,
        ConnType::Encrypted,
        ConnType::Other,
    ];

    /// The stored and API name; never changes for a type.
    pub const fn id(self) -> &'static str {
        match self {
            ConnType::Https => "https",
            ConnType::Http => "http",
            ConnType::Dns => "dns",
            ConnType::Ssh => "ssh",
            ConnType::Discovery => "discovery",
            ConnType::AppleDevice => "apple_device",
            ConnType::Mail => "mail",
            ConnType::Ntp => "ntp",
            ConnType::AirPlay => "airplay",
            ConnType::Push => "push",
            ConnType::Call => "call",
            ConnType::Dhcp => "dhcp",
            ConnType::Vpn => "vpn",
            ConnType::Files => "files",
            ConnType::RemoteDesktop => "remote_desktop",
            ConnType::Database => "database",
            ConnType::BitTorrent => "bittorrent",
            ConnType::Encrypted => "encrypted",
            ConnType::Other => "other",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.id() == id)
    }

    /// The name people see.
    pub fn label(self) -> &'static str {
        match self {
            ConnType::Https => "HTTPS",
            ConnType::Http => "HTTP",
            ConnType::Dns => "DNS",
            ConnType::Ssh => "SSH",
            ConnType::Discovery => "Discovery",
            ConnType::AppleDevice => "Apple device",
            ConnType::Mail => "Mail",
            ConnType::Ntp => "NTP",
            ConnType::AirPlay => "AirPlay",
            ConnType::Push => "Push",
            ConnType::Call => "Call",
            ConnType::Dhcp => "DHCP",
            ConnType::Vpn => "VPN",
            ConnType::Files => "Files",
            ConnType::RemoteDesktop => "Remote desktop",
            ConnType::Database => "Database",
            ConnType::BitTorrent => "BitTorrent",
            ConnType::Encrypted => "Encrypted",
            ConnType::Other => "Other",
        }
    }
}

/// A connection's type and whether the content showed it or only the port (or program) suggests it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TypeLabel {
    pub conn_type: ConnType,
    pub guessed: bool,
}

impl TypeLabel {
    pub fn sure(conn_type: ConnType) -> Self {
        Self {
            conn_type,
            guessed: false,
        }
    }

    pub fn guess(conn_type: ConnType) -> Self {
        Self {
            conn_type,
            guessed: true,
        }
    }

    /// `SSH`, or `SSH?` for a guess.
    pub fn text(self) -> String {
        let mark = if self.guessed { "?" } else { "" };
        format!("{}{mark}", self.conn_type.label())
    }
}
