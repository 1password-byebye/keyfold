//! Reserved future migration providers (Apple Passwords, Chrome/Edge, Bitwarden, KeePass).
//! Registered in `MigrationRegistry` so UI and FFI layers automatically discover both active
//! and upcoming providers without changing any API contracts later.

use crate::{
    MigrationError, MigrationPreview, MigrationProviderDescriptor, MigrationProviderStatus,
    MigrationSourceId, VaultImporter,
};

#[derive(Debug)]
pub struct ApplePasswordsPlaceholder;

impl VaultImporter for ApplePasswordsPlaceholder {
    fn descriptor(&self) -> MigrationProviderDescriptor {
        MigrationProviderDescriptor {
            id: MigrationSourceId::ApplePasswords,
            display_name: "Apple Passwords",
            status: MigrationProviderStatus::ComingSoon,
            supported_extensions: &["csv", "cxf"],
            supports_live_cli: false,
            formats_summary: ".csv / Apple CXF (macOS & iOS Passwords.app)",
        }
    }

    fn can_handle(&self, _filename: &str, _bytes: &[u8]) -> bool {
        false
    }

    fn parse_bytes(
        &self,
        _filename: &str,
        _bytes: &[u8],
    ) -> Result<MigrationPreview, MigrationError> {
        Err(MigrationError::ProviderNotYetImplemented(
            MigrationSourceId::ApplePasswords,
        ))
    }
}

#[derive(Debug)]
pub struct ChromeEdgePlaceholder;

impl VaultImporter for ChromeEdgePlaceholder {
    fn descriptor(&self) -> MigrationProviderDescriptor {
        MigrationProviderDescriptor {
            id: MigrationSourceId::ChromeEdge,
            display_name: "Chrome / Edge",
            status: MigrationProviderStatus::ComingSoon,
            supported_extensions: &["csv"],
            supports_live_cli: false,
            formats_summary: "Chrome / Edge Passwords .csv",
        }
    }

    fn can_handle(&self, _filename: &str, _bytes: &[u8]) -> bool {
        false
    }

    fn parse_bytes(
        &self,
        _filename: &str,
        _bytes: &[u8],
    ) -> Result<MigrationPreview, MigrationError> {
        Err(MigrationError::ProviderNotYetImplemented(
            MigrationSourceId::ChromeEdge,
        ))
    }
}

#[derive(Debug)]
pub struct BitwardenPlaceholder;

impl VaultImporter for BitwardenPlaceholder {
    fn descriptor(&self) -> MigrationProviderDescriptor {
        MigrationProviderDescriptor {
            id: MigrationSourceId::Bitwarden,
            display_name: "Bitwarden / Vaultwarden",
            status: MigrationProviderStatus::ComingSoon,
            supported_extensions: &["json", "csv"],
            supports_live_cli: false,
            formats_summary: "Bitwarden .json / .csv",
        }
    }

    fn can_handle(&self, _filename: &str, _bytes: &[u8]) -> bool {
        false
    }

    fn parse_bytes(
        &self,
        _filename: &str,
        _bytes: &[u8],
    ) -> Result<MigrationPreview, MigrationError> {
        Err(MigrationError::ProviderNotYetImplemented(
            MigrationSourceId::Bitwarden,
        ))
    }
}

#[derive(Debug)]
pub struct KeePassPlaceholder;

impl VaultImporter for KeePassPlaceholder {
    fn descriptor(&self) -> MigrationProviderDescriptor {
        MigrationProviderDescriptor {
            id: MigrationSourceId::KeePass,
            display_name: "KeePass / KeePassXC",
            status: MigrationProviderStatus::ComingSoon,
            supported_extensions: &["kdbx", "xml", "csv"],
            supports_live_cli: false,
            formats_summary: "KeePass .kdbx / .xml / .csv",
        }
    }

    fn can_handle(&self, _filename: &str, _bytes: &[u8]) -> bool {
        false
    }

    fn parse_bytes(
        &self,
        _filename: &str,
        _bytes: &[u8],
    ) -> Result<MigrationPreview, MigrationError> {
        Err(MigrationError::ProviderNotYetImplemented(
            MigrationSourceId::KeePass,
        ))
    }
}
