# Remote Syslog Collector

This directory contains a Docker Compose stack that runs a syslog-ng receiver
on a **separate machine** (log server or spare host) and accepts TLS-encrypted
syslog streams from the monitored hosts provisioned by this playbook.

```
Monitored host                         Log server
──────────────────────────────────     ──────────────────────────────
syslog-ng (logging role)               syslog-ng :6514
  forwards auth, kern, auditd,           → /var/log/remote/<host>/<date>.log
  daemon.warn+ over TLS
```

Storing logs off-host means an attacker who compromises a monitored server
cannot destroy forensic evidence by deleting or altering local logs.

---

## Prerequisites

### On this log server

- Docker Engine 24+ and the Compose plugin (`docker compose`)
- Port 6514 open inbound from monitored hosts (LAN, or Tailscale for
  encrypted transit — Tailscale is recommended; it adds a WireGuard layer
  on top of the existing TLS)

### On each monitored host (via Ansible)

In `features.yml`:

```yaml
syslog_remote_host: "100.x.x.x"    # Tailscale IP of this log server
syslog_remote_port: 6514            # RFC 5425 default
```

In `vault/secrets.yml`:

```yaml
vault_syslog_ca_cert: |
  -----BEGIN CERTIFICATE-----
  ...CA certificate that signed this server's server.crt...
  -----END CERTIFICATE-----
```

For mutual TLS (optional, stronger), also in `vault/secrets.yml`:

```yaml
vault_syslog_client_cert: |
  -----BEGIN CERTIFICATE-----
  ...client certificate for this monitored host...
  -----END CERTIFICATE-----
vault_syslog_client_key: |
  -----BEGIN OPENSSH PRIVATE KEY-----
  ...
  -----END OPENSSH PRIVATE KEY-----
```

And in `advanced.yml`:

```yaml
syslog_mtls_enabled: true
```

---

## Setup

**1. Generate TLS certificates.**

The log server needs a CA, a server certificate, and optionally client
certificates for each monitored host (if using mTLS).

```bash
mkdir -p tls

# Generate a CA key and self-signed certificate (10-year validity)
openssl genrsa -out tls/ca.key 4096
openssl req -new -x509 -days 3650 -key tls/ca.key -out tls/ca.crt \
  -subj "/CN=Syslog Collector CA"

# Generate the server key and a CSR
openssl genrsa -out tls/server.key 4096
openssl req -new -key tls/server.key -out tls/server.csr \
  -subj "/CN=syslog-collector"

# Sign the server certificate with the CA
openssl x509 -req -days 3650 -in tls/server.csr \
  -CA tls/ca.crt -CAkey tls/ca.key -CAcreateserial \
  -out tls/server.crt

chmod 600 tls/server.key tls/ca.key
```

Copy `tls/ca.crt` to the Ansible controller and add it to `vault/secrets.yml`
as `vault_syslog_ca_cert` so monitored hosts can verify this server.

**For mTLS** — generate one client cert per monitored host and add the key pair
to that host's `vault/secrets.yml` as `vault_syslog_client_cert` /
`vault_syslog_client_key`. Then change `peer-verify` in `syslog-ng.conf` from
`optional-trusted` to `required-trusted` and set `syslog_mtls_enabled: true`
in `advanced.yml` on each monitored host.

**2. Copy this directory into a git repo the log server can run.**

**3. Start the collector:**

```bash
docker compose up -d
```

**4. Deploy the remote syslog configuration on each monitored host:**

```bash
ansible-playbook playbook.yml --tags logging --ask-vault-pass
```

**5. Verify log delivery:**

```bash
# On the log server:
docker exec syslog-collector syslog-ng-ctl stats
# Look for connection counts from monitored host IPs.

# Check for incoming log files:
docker exec syslog-collector ls /var/log/remote/
```

---

## Directory structure

```
docs/syslog-collector/
├── docker-compose.yml    # syslog-ng receiver stack
├── syslog-ng.conf        # TLS source, per-host file destination
└── tls/                  # Created during setup (not committed)
    ├── ca.crt            # CA certificate — copy to vault/secrets.yml
    ├── ca.key            # CA private key — keep secret, not in vault
    ├── server.crt        # Server certificate
    └── server.key        # Server private key
```

---

## Log retention

Logs accumulate in `/var/log/remote/<hostname>/` inside the Docker volume.
Add a host-level cron or logrotate configuration on the log server to prune
files older than your retention requirement. For PCI-DSS compliance, retain
at least 12 months (one year of weekly rotations).

Example cron to delete log files older than 365 days:

```bash
0 3 * * * find /var/lib/docker/volumes/syslog-collector_syslog_data/_data \
  -name "*.log" -mtime +365 -delete
```

---

## Security notes

- Port 6514 should be reachable only from monitored host IPs — add firewall
  rules accordingly (UFW, iptables, or cloud security group).
- Using Tailscale for transport adds WireGuard encryption on top of TLS,
  and restricts access to tailnet members only — no public port needed.
- `tls/ca.key` and `tls/server.key` must never be committed to git.
  Add a `.gitignore` entry: `tls/*.key`
- The syslog-ng container runs with `no-new-privileges:true` and as a
  non-root process internally.
