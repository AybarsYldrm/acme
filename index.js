#!/usr/bin/env node
"use strict";

const path = require("path");
const { issueCertificate } = require("./src/acme-issue");
const { createHttp01Provider } = require("./src/challenges/http01");
const { createTlsAlpn01Provider } = require("./src/challenges/tlsalpn01");
const { createCloudflareDriver } = require("./src/dns-drivers/cloudflare");
const { createManualDriver } = require("./src/dns-drivers/manual");

function printHelp() {
    console.log(`
FITFAK ACME ENGINE — Advanced Version

Usage:
  node index.js --domain example.com [options]
  node index.js --domain example.com --domain "*.example.com" [options]

Required:
  --domain <d>            Domain to be added to the certificate. Can be used multiple times
                          (SAN certificate). For wildcard, write "*.example.com".

General Options:
  --email <e>             Contact email (default: admin@<first-domain>)
  --type <t>              ec-256 | ec-384 | rsa-2048 | rsa-3072 | rsa-4096 (default: ec-256)
  --acme-url <url>        ACME directory URL (default: Let's Encrypt)
  --eab-kid <kid>         External Account Binding KID (mandatory for GTS/ZeroSSL)
  --eab-hmac <hmac>       External Account Binding HMAC key

Challenge Options:
  --challenge <type>      http-01 | dns-01 | tls-alpn-01 (default: http-01)
                          Note: wildcard domains automatically use dns-01.
  --dns-driver <driver>   cloudflare | manual (default: manual, if dns-01/wildcard is needed)
  --cf-token <token>      Cloudflare API token (with --dns-driver cloudflare)
  --cf-zone-id <id>       Cloudflare Zone ID (optional, found automatically)

Examples:
  node index.js --domain fitfak.net
  node index.js --domain fitfak.net --email admin@fitfak.net --type rsa-4096
  node index.js --domain fitfak.net --domain "*.fitfak.net" \\
      --challenge dns-01 --dns-driver cloudflare --cf-token XXXX
  node index.js --domain fitfak.net --acme-url https://dv.acme-v02.api.pki.goog/directory \\
      --eab-kid KID --eab-hmac HMAC

Renewal (automatic, for cron):
  node src/renew.js --once
  node src/renew.js --daemon
`);
}

function parseArgs(argv) {
    const opts = { domains: [] };
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        switch (a) {
            case "--domain":
                opts.domains.push(argv[++i]);
                break;
            case "--email":
                opts.email = argv[++i];
                break;
            case "--type":
                opts.type = argv[++i];
                break;
            case "--acme-url":
                opts.acmeUrl = argv[++i];
                break;
            case "--eab-kid":
                opts.eabKid = argv[++i];
                break;
            case "--eab-hmac":
                opts.eabHmac = argv[++i];
                break;
            case "--challenge":
                opts.challenge = argv[++i];
                break;
            case "--dns-driver":
                opts.dnsDriver = argv[++i];
                break;
            case "--cf-token":
                opts.cfToken = argv[++i];
                break;
            case "--cf-zone-id":
                opts.cfZoneId = argv[++i];
                break;
            default:
                console.error(`\n[ERR] Unknown parameter: ${a}\n`);
                process.exit(1);
        }
    }
    return opts;
}

async function main() {
    const argv = process.argv.slice(2);
    if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
        printHelp();
        process.exit(argv.length === 0 ? 1 : 0);
    }

    const opts = parseArgs(argv);

    if (opts.domains.length === 0) {
        console.error("\n[ERR] At least one --domain must be specified.\n");
        process.exit(1);
    }
    if ((opts.eabKid && !opts.eabHmac) || (!opts.eabKid && opts.eabHmac)) {
        console.error("\n[ERR] EAB credentials missing: both --eab-kid and --eab-hmac must be provided.\n");
        process.exit(1);
    }

    const validTypes = ["ec-256", "ec-384", "rsa-2048", "rsa-3072", "rsa-4096"];
    const type = (opts.type || "ec-256").toLowerCase();
    if (!validTypes.includes(type)) {
        console.error(`\n[ERR] Invalid --type: '${type}'. Allowed: ${validTypes.join(", ")}\n`);
        process.exit(1);
    }

    const challenge = (opts.challenge || "http-01").toLowerCase();
    const hasWildcard = opts.domains.some((d) => d.startsWith("*."));

    // Prepare required providers — only created if needed.
    const needsHttp = challenge === "http-01" && opts.domains.some((d) => !d.startsWith("*."));
    const needsTls = challenge === "tls-alpn-01";
    const needsDns = challenge === "dns-01" || hasWildcard;

    const httpProvider = needsHttp ? createHttp01Provider() : null;
    const tlsProvider = needsTls ? createTlsAlpn01Provider() : null;

    let dnsDriver = null;
    if (needsDns) {
        const driverName = (opts.dnsDriver || "manual").toLowerCase();
        if (driverName === "cloudflare") {
            if (!opts.cfToken) {
                console.error("\n[ERR] --cf-token is mandatory for --dns-driver cloudflare.\n");
                process.exit(1);
            }
            dnsDriver = createCloudflareDriver({ apiToken: opts.cfToken, zoneId: opts.cfZoneId || null });
        } else if (driverName === "manual") {
            dnsDriver = createManualDriver();
        } else {
            console.error(`\n[ERR] Unknown --dns-driver: ${driverName} (cloudflare | manual)\n`);
            process.exit(1);
        }
    }

    const setStatusCb = (status, message) => {
        const prefix = status === "error" ? "[ERR]" : status === "success" ? "[OK]" : "[*]";
        console.log(`[ACME] ${prefix} ${message}`);
    };

    console.log(`\n=== FITFAK ACME ENGINE (Advanced) ===`);
    console.log(` Domain(s)   : ${opts.domains.join(", ")}`);
    console.log(` Type        : ${type.toUpperCase()}`);
    console.log(` Challenge   : ${challenge}${hasWildcard ? " (dns-01 will be enforced for wildcard)" : ""}`);
    console.log(` Provider    : ${opts.acmeUrl || "Let's Encrypt (default)"}`);
    console.log(`========================================\n`);

    try {
        const result = await issueCertificate({
            domains: opts.domains,
            keyType: type,
            acmeDirUrl: opts.acmeUrl || "https://acme-v02.api.letsencrypt.org/directory",
            eabKid: opts.eabKid || null,
            eabHmacKey: opts.eabHmac || null,
            email: opts.email || null,
            preferredChallenge: challenge,
            httpProvider,
            dnsDriver,
            tlsProvider,
            certsBaseDir: path.join(__dirname, "certs"),
            setStatusCb,
        });

        console.log(`\n=== SUCCESS ===`);
        console.log(` Domain(s)   : ${result.domains.join(", ")}`);
        console.log(` Type        : ${result.type.toUpperCase()}`);
        console.log(` Location    : ${result.path}`);
        console.log(`=================\n`);
    } catch (error) {
        console.error(`\n[FATAL] Certificate generation failed:`);
        console.error(` -> ${error.message}\n`);
        process.exitCode = 1;
    }
}

main();