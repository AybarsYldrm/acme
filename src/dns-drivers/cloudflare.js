"use strict";

/**
 * src/dns-drivers/cloudflare.js — Cloudflare DNS API driver
 * Automatically manages _acme-challenge TXT records for the DNS-01 challenge.
 *
 * Usage:
 * const { createCloudflareDriver } = require("./src/dns-drivers/cloudflare");
 * const driver = createCloudflareDriver({ apiToken: "...", zoneId: "..." });
 *
 * apiToken: API Token created with "Zone:DNS:Edit" permission in the Cloudflare account.
 * zoneId: If not provided, it is found automatically from the domain name when adding the TXT record
 * (the zone must be accessible with the token in your Cloudflare account).
 */

const https = require("https");

function cfRequest(apiToken, method, urlPath, body) {
    return new Promise((resolve, reject) => {
        const data = body ? JSON.stringify(body) : null;
        const req = https.request(
            {
                hostname: "api.cloudflare.com",
                path: `/client/v4${urlPath}`,
                method,
                headers: {
                    Authorization: `Bearer ${apiToken}`,
                    "Content-Type": "application/json",
                    ...(data ? { "Content-Length": Buffer.byteLength(data) } : {}),
                },
            },
            (res) => {
                const chunks = [];
                res.on("data", (c) => chunks.push(c));
                res.on("end", () => {
                    try {
                        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
                        resolve({ status: res.statusCode, body: parsed });
                    } catch (e) {
                        reject(e);
                    }
                });
            }
        );
        req.on("error", reject);
        if (data) req.write(data);
        req.end();
    });
}

async function findZoneId(apiToken, fqdn) {
    // Tries parts from the left to find the longest matching zone.
    const parts = fqdn.split(".");
    for (let i = 0; i < parts.length - 1; i++) {
        const candidate = parts.slice(i).join(".");
        const res = await cfRequest(apiToken, "GET", `/zones?name=${encodeURIComponent(candidate)}`);
        if (res.status === 200 && res.body.result && res.body.result.length > 0) {
            return res.body.result[0].id;
        }
    }
    throw new Error(`Cloudflare zone not found: ${fqdn}. Specify the zoneId manually.`);
}

function createCloudflareDriver({ apiToken, zoneId = null }) {
    if (!apiToken) throw new Error("apiToken is required for the Cloudflare driver.");

    const recordIds = new Map(); // `${fqdn}|${value}` -> record id

    async function setTxtRecord(fqdn, value) {
        const zone = zoneId || (await findZoneId(apiToken, fqdn));
        const res = await cfRequest(apiToken, "POST", `/zones/${zone}/dns_records`, {
            type: "TXT",
            name: fqdn,
            content: `"${value}"`,
            ttl: 60,
        });
        if (res.status >= 400) {
            throw new Error(`Cloudflare TXT record could not be added: ${JSON.stringify(res.body.errors)}`);
        }
        recordIds.set(`${fqdn}|${value}`, { zone, id: res.body.result.id });
    }

    async function removeTxtRecord(fqdn, value) {
        const entry = recordIds.get(`${fqdn}|${value}`);
        if (!entry) return;
        await cfRequest(apiToken, "DELETE", `/zones/${entry.zone}/dns_records/${entry.id}`);
        recordIds.delete(`${fqdn}|${value}`);
    }

    return { setTxtRecord, removeTxtRecord };
}

module.exports = { createCloudflareDriver };