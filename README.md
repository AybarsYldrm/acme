# FITFAK ACME Engine — Advanced Version

An ACME (RFC 8555) client built on top of `@fitfak/ssl` and written in pure Node.js.
Works with Let's Encrypt, Google Trust Services (GTS), and ZeroSSL.

## What has changed compared to the previous version?

| Problem (old `acme.js`) | Solution (new architecture) |
| --- | --- |
| Single global `certs/account.json`, providers overwriting each other | `accounts/<provider-host>/<name>.json` — provider+domain based separation |
| EAB sent on every run even if account existed on disk → "already used" error in GTS | If `kid` exists on disk, `newAccount` request is **never sent** |
| Single domain only, HTTP-01 only | Multi-domain (SAN), wildcard, HTTP-01 / DNS-01 / TLS-ALPN-01 |
| No DNS-01 (wildcard impossible) | DNS-01 + Cloudflare/manual driver + local pre-verification |
| Requests sent to ACME before DNS record added (wasting rate-limits) | TXT record verified via independent resolvers before notifying ACME |
| No automatic renewal | `src/renew.js` (cron/daemon supported) |

## Installation

```bash
npm install @fitfak/acme
   or
npm install -g @fitfak/acme

```

## Usage

```bash
# Basic HTTP-01 (Let's Encrypt, port 80 required)
node index.js --domain fitfak.net

# Wildcard + apex together (automatically uses dns-01, requests manual TXT entry)
node index.js --domain fitfak.net --domain "*.fitfak.net"

# Automated DNS-01 with Cloudflare
node index.js --domain fitfak.net --domain "*.fitfak.net" \
  --challenge dns-01 --dns-driver cloudflare --cf-token $CF_TOKEN

# Google Trust Services (EAB mandatory)
node index.js --domain fitfak.net \
  --acme-url https://dv.acme-v02.api.pki.goog/directory \
  --eab-kid $GTS_KID --eab-hmac $GTS_HMAC

# TLS-ALPN-01 (port 443 must be free)
node index.js --domain fitfak.net --challenge tls-alpn-01

```

For all options: `node index.js --help`

## Automatic Renewal

`certs/<domain>/renewal.json` is automatically created during every certificate issuance
(does NOT contain secrets — secrets like DNS API tokens are read from environment variables).

```bash
# Required environment variables for certificates using Cloudflare:
export FITFAK_DNS_DRIVER=cloudflare
export FITFAK_DNS_CF_API_TOKEN=xxxx

# One-off check (renews those with less than 30 days remaining)
node src/renew.js --once

# Continuously running daemon (checks once a day)
node src/renew.js --daemon

```

System crontab example:

```
0 3 * * * cd /path/to/fitfak-acme && FITFAK_DNS_DRIVER=cloudflare FITFAK_DNS_CF_API_TOKEN=xxxx node src/renew.js --once >> renew.log 2>&1

```

## Directory Structure

```
src/
  acme-client.js        Low-level JWS/HTTP ACME protocol layer
  acme-issue.js         Main orchestrator (account + order + challenge + finalize)
  account.js            Provider+domain based account persistence
  providers.js          Let's Encrypt/GTS/ZeroSSL profile detection, EAB pre-check
  dns-verify.js         Local multi-resolver DNS pre-verification
  dns-driver-env.js     Driver selection from env vars for cron/daemon
  renew.js              Expiry check + automatic renewal
  challenges/
    http01.js           HTTP-01 (port 80)
    dns01.js            DNS-01 (wildcard mandatory, with pre-verification)
    tlsalpn01.js        TLS-ALPN-01 (port 443, RFC 8737)
  dns-drivers/
    cloudflare.js       Cloudflare API driver
    manual.js           Manual (interactive) driver
index.js                CLI entry point

```

## Known Limitations

* For TLS-ALPN-01, port 443 must be directly accessible (not behind a reverse proxy);
if a web server is already using 443, this mode cannot be used — prefer DNS-01.
* For DNS providers other than Cloudflare, a new driver must be added under
`src/dns-drivers/` implementing the same interface (`setTxtRecord`/`removeTxtRecord`)
(No built-in drivers for Route53, DigitalOcean, etc.).
