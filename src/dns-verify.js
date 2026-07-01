"use strict";

/**
 * src/dns-verify.js — Local Pre-flight DNS Check
 * ─────────────────────────────────────────────────────────────────────────
 * PROBLEM: In the DNS-01 challenge, whether the user adds the TXT record or not,
 * the old flow would directly send a "verify" request to the ACME server. If the
 * record hasn't propagated yet, the ACME server returns "invalid", which:
 * - Needlessly consumes rate limits (limited on Let's Encrypt/GTS/ZeroSSL)
 * - Can lock the Authorization to an "invalid" state on some CAs, forcing
 * the creation of a new order.
 *
 * SOLUTION: BEFORE telling ACME we are "ready", we perform the EXACT SAME DNS
 * query that the ACME server will do ourselves (via multiple independent DNS
 * resolvers) and wait. We only notify ACME when ALL resolvers see the expected
 * TXT value.
 *
 * Note: This does NOT REPLACE the ACME server's own verification — ACME
 * will still perform its own query (mandatory per specification and cannot be
 * bypassed for security). We are simply preventing futile attempts.
 */

const dns = require("dns");

// Independent public resolvers that are on different networks / have different visibility.
// All of them returning the same response is a strong indicator that the record
// has truly propagated globally (much more robust than relying on a local resolver cache).
const DEFAULT_RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"];

function resolveTxtVia(resolverIp, fqdn) {
    return new Promise((resolve) => {
        const r = new dns.promises.Resolver();
        r.setServers([resolverIp]);
        r.resolveTxt(fqdn)
            .then((records) => {
                // Each TXT record can be an array of string chunks; concatenate them.
                const flat = records.map((chunks) => chunks.join(""));
                resolve({ ok: true, values: flat });
            })
            .catch((err) => resolve({ ok: false, error: err.code || err.message, values: [] }));
    });
}

/**
 * Waits (polling) until the expectedValue is found as a TXT record on ALL 
 * resolvers for the specified FQDN.
 *
 * @param {string} fqdn - e.g. "_acme-challenge.example.com"
 * @param {string} expectedValue - expected TXT value (dns-01 digest)
 * @param {{resolvers?: string[], maxAttempts?: number, intervalMs?: number, onAttempt?: Function}} opts
 * @returns {Promise<boolean>}
 */
async function verifyDnsTxtPropagated(fqdn, expectedValue, opts = {}) {
    const {
        resolvers = DEFAULT_RESOLVERS,
        maxAttempts = 20,
        intervalMs = 10000,
        onAttempt = () => {},
    } = opts;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        const results = await Promise.all(resolvers.map((ip) => resolveTxtVia(ip, fqdn)));
        const allFound = results.every((r) => r.ok && r.values.includes(expectedValue));

        onAttempt({
            attempt,
            maxAttempts,
            allFound,
            perResolver: resolvers.map((ip, i) => ({ resolver: ip, ...results[i] })),
        });

        if (allFound) return true;
        if (attempt < maxAttempts) await new Promise((r) => setTimeout(r, intervalMs));
    }

    return false;
}

module.exports = { verifyDnsTxtPropagated, DEFAULT_RESOLVERS };