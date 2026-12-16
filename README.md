# Remote Syslog Collector

This repository holds a Docker Compose stack that runs a syslog-ng receiver
on a **separate machine** (log server or spare host) and accepts TLS-encrypted
syslog streams from the monitored hosts provisioned by TeamHardened.

```
Monitored host                         Log server
──────────────────────────────────     ──────────────────────────────
syslog-ng (logging role)               syslog-ng :6514
  forwards auth, kern, auditd,           → /var/log/remote/<host>/<date>.log
  daemon.warn+, alerts over TLS          → /var/log/remote/host-alerts/<date>.log
                                       alert-mailer (optional)
                                         → one summary email per alert
```

Storing logs off-host means an attacker who compromises a monitored server
cannot destroy forensic evidence by deleting or altering local logs.

---

> **About this repository.** A hardened baseline for a central syslog collector with its alert mailer, usable on its own on any host with Docker or Podman. It is one of the samples of [TeamHardened 🡽](https://codefloe.com/TeamHardened/TeamHardened), which runs it as a rootless project in an account of its own, with firewall rules for that account and updates that roll back on failure; nothing here needs it. Versions are tagged (`v1.0.0`, …) and listed in [CHANGELOG.md](CHANGELOG.md).

## Prerequisites

**Container runtime.** This stack is written for Docker Compose (`docker compose`) on a root Docker daemon. If this machine is provisioned by TeamHardened, it runs Compose projects rootless (on Podman by default, or Docker), so either first adapt the stack as [Writing Compose files for a rootless host 🡽](https://codefloe.com/TeamHardened/TeamHardened/src/branch/master/roles/projects/README.md#writing-compose-files-for-a-rootless-host) describes (ports below 1024, host networking and kernel tuning are what usually need changes), or give the machine `container_platform: docker_root` (in `host_vars/<host>.yml`) and run the stack yourself on the root daemon that mode installs, opening its ports with UFW route rules ([docker 🡽](https://codefloe.com/TeamHardened/TeamHardened/src/branch/master/roles/docker/README.md#published-ports)).

### On this log server

- Docker Engine 24+ and the Compose plugin (`docker compose`)
- Port 6514 open inbound from monitored hosts (LAN, or Tailscale for
  encrypted transit — Tailscale is recommended; it adds a WireGuard layer
  on top of the existing TLS)

### On each monitored host (via Ansible)

In the deployment's `settings.yml`:

```yaml
syslog_remote_host: "100.x.x.x"    # Tailscale IP of this log server
syslog_remote_port: 6514            # RFC 5425 default
```

In `secrets.yml`:

```yaml
vault_syslog_ca_cert: |
  -----BEGIN CERTIFICATE-----
  ...CA certificate that signed this server's server.crt...
  -----END CERTIFICATE-----
```

For mutual TLS (optional, stronger), also in `secrets.yml`:

```yaml
vault_syslog_client_cert: |
  -----BEGIN CERTIFICATE-----
  ...client certificate for this monitored host...
  -----END CERTIFICATE-----
vault_syslog_client_key: |
  -----BEGIN PRIVATE KEY-----
  ...
  -----END PRIVATE KEY-----
```

And in the deployment's `settings.yml`:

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
NAME=syslog.example.com   # exactly what the hosts set as syslog_remote_host
                          # (for an address: use IP:100.x.x.x below instead of DNS:)

# The CA: ECDSA P-384, five years, marked as a CA that may only sign
# certificates (verifiers such as Python 3.13+ refuse a CA without these).
openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout tls/ca.key -out tls/ca.crt -days 1825 -subj "/CN=Syslog Collector CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# The server certificate: one year, for the name the hosts connect to. The
# hosts check that name against the certificate (subjectAltName), so a
# machine that merely intercepts the connection cannot pose as the collector.
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout tls/server.key -out tls/server.csr -subj "/CN=$NAME"
printf 'subjectAltName=DNS:%s\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' "$NAME" > tls/server.ext
openssl x509 -req -days 365 -in tls/server.csr -CA tls/ca.crt -CAkey tls/ca.key \
  -CAcreateserial -extfile tls/server.ext -out tls/server.crt

chmod 600 tls/server.key tls/ca.key
```

Renew `server.crt` (the last three commands) before it expires in a year;
the hosts keep trusting it as long as the CA is the same. See
[PQC_ROADMAP.md 🡽](https://codefloe.com/TeamHardened/TeamHardened/src/branch/master/PQC_ROADMAP.md) for post-quantum certificates.

Copy `tls/ca.crt` to the Ansible controller and add it to `secrets.yml`
as `vault_syslog_ca_cert` so monitored hosts can verify this server.

**For mTLS** — generate one client cert per monitored host and add the key pair
to that host's `secrets.yml` as `vault_syslog_client_cert` /
`vault_syslog_client_key`. Then change `peer-verify` in `syslog-ng.conf` from
`optional-trusted` to `required-trusted` and set `syslog_mtls_enabled: true`
in the deployment's `settings.yml` on each monitored host.

**2. Put this repository on the log server**: clone it there, or run it as a
TeamHardened projects entry.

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

## Emailing alerts from the collector

Each monitored host records the alerts it raises (security findings, failed
updates, backup problems) and forwards them here. By default each host also
emails them itself. With `alert_email_source: collector` in the deployment's `settings.yml`,
the hosts stop doing that and this collector sends them instead: an intruder
with root on a host can then stop alerts that were not yet sent, but not
those that already reached the collector. Alerts about a full disk or a
failed syslog-ng are still mailed directly by the host, since they may never
reach the collector.

The `alert-mailer` service runs the same mailer the hosts use, sending
straight to your SMTP provider over TLS with its certificate verified. Each
email carries a summary of the alert and where to read the full report (on
the host, or here in `host-alerts/`), never the report itself.

1. Copy `alert-mail.conf.example` to `alert-mail.conf` and set the sender,
   the subject prefix, the recipients (the same people as the hosts'
   alert addresses) and `ALERT_TO_ALLOWED`. Alerts addressed to someone by
   name (a project's admins) are sent only to addresses it allows, so a
   compromised host cannot use the collector to mail anyone else.
2. Put the SMTP App Password, on one line, in `smtp-password`
   (`chmod 600`), and the server and account in `.env`:

   ```bash
   ALERT_SMTP=smtp.gmail.com:587      # host:port
   ALERT_SMTP_TLS=starttls             # or ssl for port 465
   ALERT_SMTP_USER=you@gmail.com
   ```

3. Start it: `docker compose --profile alert-mail up -d`, then set
   `alert_email_source: collector` and run the playbook with
   `--tags logging`.

Check it with `docker logs syslog-alert-mailer`: it names the file it follows
and each alert it could not send (it retries every minute). The alert files
follow the same retention as the other logs below.

---

## Directory structure

```
syslog-collector/
├── docker-compose.yml    # syslog-ng receiver stack, optional alert-mailer
├── syslog-ng.conf        # TLS source, per-host files, the daily alert file
├── host-alert-mail.py    # the mailer TeamHardened's hosts run (a copy, kept identical)
├── alert-mail.conf.example   # alert-mailer settings (copy to alert-mail.conf)
└── tls/                  # Created during setup (not committed)
    ├── ca.crt            # CA certificate — copy to secrets.yml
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
