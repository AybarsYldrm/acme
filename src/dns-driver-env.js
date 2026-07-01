"use strict";

/**
 * src/dns-driver-env.js — DNS Driver Selection from Environment Variables
 * ─────────────────────────────────────────────────────────────────────────
 * Automatic renewal (cron/daemon) cannot interactively ask for API secrets
 * (like a Cloudflare token). This module reads which DNS driver to use 
 * and the required secrets from environment variables:
 *
 * FITFAK_DNS_DRIVER=cloudflare
 * FITFAK_DNS_CF_API_TOKEN=xxxxx
 * FITFAK_DNS_CF_ZONE_ID=xxxxx   (optional, found automatically if not provided)
 *
 * If not set, it falls back to the "manual" driver (not suitable for cron, 
 * but provides a fallback for users running the daemon in an interactive terminal).
 */

function createDns01ProviderFromEnv() {
    const driverName = (process.env.FITFAK_DNS_DRIVER || "manual").toLowerCase();

    if (driverName === "cloudflare") {
        const { createCloudflareDriver } = require("./dns-drivers/cloudflare");
        const apiToken = process.env.FITFAK_DNS_CF_API_TOKEN;
        const zoneId = process.env.FITFAK_DNS_CF_ZONE_ID || null;
        if (!apiToken) {
            throw new Error(
                "FITFAK_DNS_DRIVER=cloudflare is set but FITFAK_DNS_CF_API_TOKEN is missing. " +
                "You must define this variable in a cron/daemon environment."
            );
        }
        return createCloudflareDriver({ apiToken, zoneId });
    }

    if (driverName === "manual") {
        const { createManualDriver } = require("./dns-drivers/manual");
        return createManualDriver();
    }

    throw new Error(`Unknown FITFAK_DNS_DRIVER value: ${driverName} (supported: cloudflare, manual)`);
}

module.exports = { createDns01ProviderFromEnv };