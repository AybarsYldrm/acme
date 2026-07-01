"use strict";

/**
 * src/acme-client.js — Low-Level ACME (RFC 8555) Protocol Client
 * Handles JWS signing, nonce management, and raw HTTP/HTTPS communication
 * with the ACME server. Independent of the challenge type (http-01/dns-01/tls-alpn-01).
 */

const https = require("https");
const crypto = require("crypto");
const ssl = require("@fitfak/ssl");

function b64url(buf) {
    return (Buffer.isBuffer(buf) ? buf : Buffer.from(buf, "utf8"))
        .toString("base64")
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
}

function getJwk(key) {
    return {
        crv: "P-256",
        kty: "EC",
        x: b64url(ssl._bigIntToFixedBuf(key.publicKey.x, 32)),
        y: b64url(ssl._bigIntToFixedBuf(key.publicKey.y, 32)),
    };
}

function jwkThumbprint(jwk) {
    // RFC 7638: fields in alphabetical order, JSON without spaces.
    const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
    return b64url(crypto.createHash("sha256").update(canonical).digest());
}

/**
 * Creates the EAB (External Account Binding) JWS.
 * IMPORTANT: This must only be sent in the request where an account is created
 * for the FIRST TIME. Sending it a second time with the same kid causes an
 * "already used" error on most CAs (including GTS) — the calling code
 * (acme-issue.js) guarantees this via the account.eabConsumed flag.
 */
function createExternalAccountBinding(eabKid, eabHmacKey, jwk, newAccountUrl) {
    let b64Key = eabHmacKey.replace(/-/g, "+").replace(/_/g, "/");
    const padding = b64Key.length % 4;
    if (padding) b64Key += "=".repeat(4 - padding);
    const macKeyBuffer = Buffer.from(b64Key, "base64");

    const header = { alg: "HS256", kid: eabKid, url: newAccountUrl };
    const encodedHeader = b64url(JSON.stringify(header));
    const encodedPayload = b64url(JSON.stringify(jwk));
    const signInput = `${encodedHeader}.${encodedPayload}`;
    const signature = crypto.createHmac("sha256", macKeyBuffer).update(signInput).digest();

    return { protected: encodedHeader, payload: encodedPayload, signature: b64url(signature) };
}

function parseAcmeError(body) {
    if (!body) return "Unknown ACME error (empty response).";
    if (typeof body === "object") {
        if (body.detail) return body.detail;
        if (Array.isArray(body.challenges)) {
            const failed = body.challenges.find((c) => c.status === "invalid" && c.error);
            if (failed && failed.error.detail) return failed.error.detail;
        }
        return body.type || "ACME verification failed. Check the CA documentation.";
    }
    return String(body);
}

async function acmeRequest(urlStr, payloadObj, nonce, key, kid, methodOverride = null) {
    const isGetOrHead = methodOverride === "HEAD" || methodOverride === "GET";
    const isPostAsGet = !isGetOrHead && (payloadObj === null || payloadObj === undefined);

    let body = "";
    if (!isGetOrHead) {
        const payload64 = isPostAsGet ? "" : b64url(JSON.stringify(payloadObj));
        const header = kid
            ? { alg: "ES256", kid, nonce, url: urlStr }
            : { alg: "ES256", jwk: getJwk(key), nonce, url: urlStr };

        const protected64 = b64url(JSON.stringify(header));
        const signingInput = Buffer.from(protected64 + "." + payload64, "utf8");

        const derSig = ssl.ecdsaSign("P-256", key.privateKey, signingInput, "sha256");
        const { r, s } = ssl._decodeEcdsaDer(derSig);
        const signature64 = b64url(Buffer.concat([ssl._bigIntToFixedBuf(r, 32), ssl._bigIntToFixedBuf(s, 32)]));

        body = JSON.stringify({ protected: protected64, payload: payload64, signature: signature64 });
    }

    return new Promise((resolve, reject) => {
        const parsedUrl = new URL(urlStr);
        const reqOpts = {
            hostname: parsedUrl.hostname,
            port: parsedUrl.port || 443,
            path: parsedUrl.pathname + parsedUrl.search,
            method: methodOverride || "POST",
            headers: { Host: parsedUrl.host },
            servername: parsedUrl.hostname,
            timeout: 15000,
        };

        if (!isGetOrHead) {
            reqOpts.headers["Content-Type"] = "application/jose+json";
            reqOpts.headers["Content-Length"] = Buffer.byteLength(body);
        }

        const req = https.request(reqOpts, (res) => {
            const chunks = [];
            res.on("data", (c) => chunks.push(c));
            res.on("end", () => {
                const raw = Buffer.concat(chunks).toString("utf8");
                let bdy = raw;
                if ((res.headers["content-type"] || "").toLowerCase().includes("json") && raw) {
                    try {
                        bdy = JSON.parse(raw);
                    } catch {
                        bdy = raw;
                    }
                }
                resolve({ status: res.statusCode, headers: res.headers, body: bdy });
            });
        });

        req.on("timeout", () => {
            req.destroy();
            reject(new Error(`Timeout: No response received from ${urlStr}.`));
        });
        req.on("error", reject);

        if (!isGetOrHead) req.write(body);
        req.end();
    });
}

async function acmeGetNonce(nonceUrl) {
    const res = await acmeRequest(nonceUrl, null, null, null, null, "HEAD");
    return res.headers["replay-nonce"] || "";
}

async function acmeGetDir(dirUrl) {
    const res = await acmeRequest(dirUrl, null, null, null, null, "GET");
    if (res.status !== 200) throw new Error("Failed to retrieve ACME directory.");
    return res.body;
}

module.exports = {
    b64url,
    getJwk,
    jwkThumbprint,
    createExternalAccountBinding,
    parseAcmeError,
    acmeRequest,
    acmeGetNonce,
    acmeGetDir,
};