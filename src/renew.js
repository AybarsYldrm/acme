"use strict";

/**
 * src/renew.js — Automatic Renewal Engine
 * ─────────────────────────────────────────────────────────────────────────
 * Using the metadata in certs/<folder>/renewal.json, it automatically
 * regenerates certificates nearing expiration. Secrets (like EAB HMAC
 * key, DNS API token) are NOT WRITTEN to renewal.json — these are read
 * from environment variables (env var), so even if the file is stolen
 * from disk, secrets are not exposed.
 *
 * Usage (one-off, to be added to system cron):
 * node src/renew.js --once
 *
 * Usage (with internal timer, checks once a day):
 * node src/renew.js --daemon
 *
 * System crontab example (check every day at 03:00):
 * 0 3 * * * cd /path/to/fitfak-acme && node src/renew.js --once >> renew.log 2>&1
 */

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const { issueCertificate } = require("./acme-issue");
const { createHttp01Provider } = require("./challenges/http01");
const { createDns01ProviderFromEnv } = require("./dns-driver-env");

const DEFAULT_THRESHOLD_DAYS = 30;

function findAllRenewalConfigs(certsBaseDir) {
    if (!fs.existsSync(certsBaseDir)) return [];
    const results = [];
    for (const entry of fs.readdirSync(certsBaseDir)) {
        const dir = path.join(certsBaseDir, entry);
        const renewalPath = path.join(dir, "renewal.json");
        const certPath = path.join(dir, "cert.pem");
        if (fs.existsSync(renewalPath) && fs.existsSync(certPath)) {
            results.push({ dir, renewalPath, certPath });
        }
    }
    return results;
}

function daysUntilExpiry(certPem) {
    const { X509Certificate } = crypto;
    const x = new X509Certificate(certPem);
    const expiry = new Date(x.validTo);
    return Math.floor((expiry.getTime() - Date.now()) / 86400000);
}

/**
 * Scans all certificates, regenerates those with fewer days left than the threshold.
 * @param {string} certsBaseDir
 * @param {{thresholdDays?: number, setStatusCb?: Function, dryRun?: boolean}} opts
 */
async function checkAndRenewAll(certsBaseDir, opts = {}) {
    const { thresholdDays = DEFAULT_THRESHOLD_DAYS, setStatusCb = () => {}, dryRun = false } = opts;
    const configs = findAllRenewalConfigs(certsBaseDir);
    const report = [];

    for (const { dir, renewalPath, certPath } of configs) {
        const meta = JSON.parse(fs.readFileSync(renewalPath, "utf8"));
        const certPem = fs.readFileSync(certPath, "utf8");
        const daysLeft = daysUntilExpiry(certPem);

        if (daysLeft > thresholdDays) {
            report.push({ dir, domains: meta.domains, daysLeft, action: "skipped" });
            continue;
        }

        setStatusCb("pending", `Renewing: ${meta.domains.join(", ")} (${daysLeft} days left)`);

        if (dryRun) {
            report.push({ dir, domains: meta.domains, daysLeft, action: "would-renew" });
            continue;
        }

        try {
            const httpProvider = meta.preferredChallenge === "http-01" || meta.domains.some((d) => !d.startsWith("*."))
                ? createHttp01Provider()
                : null;
            const dnsProvider = meta.domains.some((d) => d.startsWith("*.")) || meta.preferredChallenge === "dns-01"
                ? createDns01ProviderFromEnv()
                : null;

            // EAB HMAC key is intentionally not stored: since the account is already persistent
            // with kid, EAB is not needed for renewal (ensureAccount completely skips
            // the account creation step if kid exists).
            await issueCertificate({
                domains: meta.domains,
                keyType: meta.keyType,
                acmeDirUrl: meta.acmeDirUrl,
                email: meta.email,
                preferredChallenge: meta.preferredChallenge,
                eabKid: meta.eabKid,
                eabHmacKey: null,
                httpProvider,
                dnsDriver: dnsProvider,
                certsBaseDir,
                setStatusCb,
            });

            report.push({ dir, domains: meta.domains, daysLeft, action: "renewed" });
        } catch (err) {
            setStatusCb("error", `Renewal failed (${meta.domains.join(", ")}): ${err.message}`);
            report.push({ dir, domains: meta.domains, daysLeft, action: "failed", error: err.message });
        }
    }

    return report;
}

// ─────────────────────────────────────────────────────────────────────────────
// CLI entry point
// ─────────────────────────────────────────────────────────────────────────────
if (require.main === module) {
    const certsBaseDir = path.join(__dirname, "..", "certs");
    const args = process.argv.slice(2);
    const isDaemon = args.includes("--daemon");
    const isDryRun = args.includes("--dry-run");
    const thresholdArg = args.find((a) => a.startsWith("--threshold-days="));
    const thresholdDays = thresholdArg ? parseInt(thresholdArg.split("=")[1], 10) : DEFAULT_THRESHOLD_DAYS;

    const log = (status, msg) => console.log(`[RENEW] ${status === "error" ? "[ERR]" : "[*]"} ${msg}`);

    const runOnce = async () => {
        console.log(`\n=== FITFAK ACME RENEWAL CHECK (threshold: ${thresholdDays} days) ===`);
        const report = await checkAndRenewAll(certsBaseDir, { thresholdDays, setStatusCb: log, dryRun: isDryRun });
        console.table(report.map((r) => ({ ...r, domains: r.domains.join(", ") })));
        console.log("=== Check completed ===\n");
    };

    if (isDaemon) {
        console.log("[RENEW] Daemon mode: will check every 24 hours.");
        runOnce();
        setInterval(runOnce, 24 * 60 * 60 * 1000);
    } else {
        runOnce().catch((err) => {
            console.error("[RENEW] Fatal:", err.message);
            process.exitCode = 1;
        });
    }
}

module.exports = { checkAndRenewAll, findAllRenewalConfigs, daysUntilExpiry };