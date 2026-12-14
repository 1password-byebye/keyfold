[keyfold_sync_api]
title="Keyfold Sync API (Protocol v0)"
desc="Keyfold blind ciphertext sync center (recommend DSM HTTPS reverse proxy / LAN / VPN only)"
port_forward="no"
dst.ports="8443/tcp"

[keyfold_sync_admin]
title="Keyfold Sync DSM Console"
desc="Keyfold DSM local administration console (LAN / Loopback only)"
port_forward="no"
dst.ports="18443/tcp"
