"use strict";

/**
 * src/challenges/dns01.js — DNS-01 Challenge Provider
 * ─────────────────────────────────────────────────────────────────────────
 * DNS-01 does not require port 80 and is MANDATORY for wildcard certificates 
 * (*.example.com) (the ACME specification only allows dns-01 for wildcards).
 *
 * IMPORTANT — Multiple TXT records with the same name:
 * If both "example.com" and "*.example.com" are requested together in a certificate,
 * both correspond to "example.com" as the ACME identifier and BOTH will request a 
 * TXT record named "_acme-challenge.example.com" — but each authorization has its 
 * own unique key-authorization digest. Therefore, two SEPARATE TXT values with the 
 * same name must exist in the DNS simultaneously (DNS already supports this, there 
 * can be multiple TXT records for a single name). For this reason, drivers MUST NOT 
 * DELETE existing records when doing a "set", they MUST ONLY ADD a NEW one.
 *
 * This module is INDEPENDENT of the DNS provider: it expects an object named 
 * `dnsDriver` and requires it to implement these two methods:
 *
 * async setTxtRecord(fqdn, value)  -> ADDS an _acme-challenge.<domain> TXT record (does not delete)
 * async removeTxtRecord(fqdn, value)-> deletes only the record it added itself
 *
 * Ready-to-use drivers: src/dns-drivers/cloudflare.js, src/dns-drivers/manual.js
 */

const crypto = require("crypto");
const { verifyDnsTxtPropagated } = require("../dns-verify");

function b64url(buf) {
    return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** RFC 8555 §8.4 — DNS-01 key authorization digest */
function computeDnsTxtValue(keyAuth) {
    return b64url(crypto.createHash("sha256").update(keyAuth).digest());
}

/**
 * @param {object} dnsDriver - driver implementing setTxtRecord/removeTxtRecord
 * @param {object} opts - { propagationCheck, resolvers, maxAttempts, intervalMs, setStatusCb }
 */
function createDns01Provider(dnsDriver, opts = {}) {
    if (!dnsDriver || typeof dnsDriver.setTxtRecord !== "function") {
        throw new Error(
            "A valid dnsDriver is required for DNS-01 (with setTxtRecord/removeTxtRecord methods). " +
            "See the examples under src/dns-drivers/."
        );
    }

    const {
        propagationCheck = true, // if false, old behavior: no fixed waiting, proceeds directly
        resolvers,
        maxAttempts = 20,
        intervalMs = 10000,
        setStatusCb = () => {},
    } = opts;

    const placed = []; // { fqdn, value } - tracking for cleanup

    /**
     * Adds the TXT record for the domain and (if propagationCheck is on) waits for 
     * verification from local resolvers BEFORE notifying ACME. This way, if the user 
     * hasn't added the DNS record yet, a futile request is not sent to ACME.
     * @returns {{fqdn, value, verified: boolean}}
     */
    async function prepareForDomain(domain, keyAuth) {
        const fqdn = `_acme-challenge.${domain.replace(/^\*\./, "")}`;
        const value = computeDnsTxtValue(keyAuth);

        await dnsDriver.setTxtRecord(fqdn, value);
        placed.push({ fqdn, value });

        let verified = true;
        if (propagationCheck) {
            setStatusCb("pending", `Verifying DNS TXT record locally: ${fqdn}`);
            verified = await verifyDnsTxtPropagated(fqdn, value, {
                resolvers,
                maxAttempts,
                intervalMs,
                onAttempt: ({ attempt, maxAttempts: max, allFound }) => {
                    if (!allFound) {
                        setStatusCb("pending", `DNS has not propagated yet (attempt ${attempt}/${max}). Waiting...`);
                    }
                },
            });

            if (!verified) {
                throw new Error(
                    `DNS TXT record (${fqdn}) did not propagate within the expected time. ` +
                    `No futile request was sent to ACME. Check the record and try again.`
                );
            }
            setStatusCb("pending", `DNS TXT record verified, notifying ACME server: ${fqdn}`);
        }

        return { fqdn, value, verified };
    }

    async function cleanupAll() {
        for (const { fqdn, value } of placed) {
            try {
                await dnsDriver.removeTxtRecord(fqdn, value);
            } catch {
                // Do not let a cleanup error prevent certificate generation, just pass silently.
            }
        }
        placed.length = 0;
    }

    return { prepareForDomain, cleanupAll, type: "dns-01" };
}

module.exports = { createDns01Provider, computeDnsTxtValue };