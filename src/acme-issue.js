"use strict";

/**
 * src/acme-issue.js — ACME Certificate Issuance Orchestrator
 * ─────────────────────────────────────────────────────────────────────────
 * This file replaces the old src/acme.js. Differences:
 *
 * 1) EAB SINGLE-USE FIX: If the account is already registered (kid exists on disk),
 * the newAccount request is NEVER SENT. In the old code, even if the account was
 * read from disk, newAccount + EAB were sent again on every run; this caused 
 * an "already used" error with providers that use single-use EAB tokens, like GTS.
 *
 * 2) MULTI-DOMAIN / WILDCARD+APEX SUPPORT: Multiple domains (SAN) can be requested
 * in the same certificate. Wildcard (*.example.com) domains MANDATORILY use the
 * dns-01 challenge as per the ACME specification; other domains can use the
 * preferred challenge type. Requesting both "example.com" and "*.example.com"
 * simultaneously is also supported (both use the same _acme-challenge.example.com
 * TXT name but with different values — dns01.js manages this via add/remove logic).
 *
 * 3) LOCAL DNS PRE-FLIGHT CHECK: For each domain using dns-01, before signaling
 * "ready" to ACME, we verify via local resolvers that the TXT record has actually
 * propagated (see dns-verify.js). This prevents sending futile requests to ACME
 * if the user forgets to add the record.
 *
 * 4) PROVIDER DETECTION: The EAB requirement for known providers like Let's Encrypt /
 * GTS / ZeroSSL is checked in advance (without making requests).
 */

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const ssl = require("@fitfak/ssl");

const account = require("./account");
const { detectProvider, assertEabRequirement } = require("./providers");
const {
    getJwk,
    jwkThumbprint,
    createExternalAccountBinding,
    parseAcmeError,
    acmeRequest,
    acmeGetNonce,
    acmeGetDir,
} = require("./acme-client");

const DOMAIN_LABEL_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/i;

function isValidDomain(domain) {
    if (!domain || typeof domain !== "string") return false;
    const bare = domain.startsWith("*.") ? domain.slice(2) : domain;
    return DOMAIN_LABEL_RE.test(bare) && domain.length <= 253;
}

/**
 * Validates the domain list, normalizes them (lowercase, trim), and removes
 * exact duplicates (logs a warning). "*.example.com" and "example.com" are
 * considered different (one is a wildcard, the other is the apex, both are legitimate).
 */
function normalizeDomains(domains, setStatusCb = () => {}) {
    if (!Array.isArray(domains) || domains.length === 0) {
        throw new Error("At least one domain must be specified.");
    }

    const seen = new Set();
    const result = [];
    for (const raw of domains) {
        const d = String(raw).toLowerCase().trim();
        if (!isValidDomain(d)) throw new Error(`Invalid domain format: ${raw}`);
        if (seen.has(d)) {
            setStatusCb("pending", `Repeated domain registration dropped: ${d}`);
            continue;
        }
        seen.add(d);
        result.push(d);
    }
    return result;
}

/**
 * Pre-determines which challenge type will be used for each domain and
 * checks if the required providers (provider instances) are available.
 * If missing, it throws an early and clear error without connecting to ACME.
 */
function planChallenges(domains, { preferredChallenge, hasHttp, hasDns, hasTlsAlpn }) {
    const plan = new Map(); // domain -> 'http-01' | 'dns-01' | 'tls-alpn-01'
    const wildcards = domains.filter((d) => d.startsWith("*."));

    if (wildcards.length > 0 && !hasDns) {
        throw new Error(
            `Wildcard domain(s) (${wildcards.join(", ")}) can only be verified with the dns-01 challenge, ` +
            `but no DNS driver (dnsDriver) was provided.`
        );
    }

    for (const d of domains) {
        if (d.startsWith("*.")) {
            plan.set(d, "dns-01");
            continue;
        }
        const pref = preferredChallenge || "http-01";
        if (pref === "http-01" && !hasHttp) throw new Error(`http-01 was selected but httpProvider was not provided (${d}).`);
        if (pref === "dns-01" && !hasDns) throw new Error(`dns-01 was selected but dnsDriver was not provided (${d}).`);
        if (pref === "tls-alpn-01" && !hasTlsAlpn) throw new Error(`tls-alpn-01 was selected but tlsProvider was not provided (${d}).`);
        plan.set(d, pref);
    }

    return plan;
}

function accountNameFor(domains) {
    return domains
        .slice()
        .sort()
        .map((d) => d.replace(/^\*\./, "wildcard."))
        .join("+");
}

function certFolderFor(domains) {
    // A safe folder name for the file system: first domain + additional count if any.
    const primary = domains[0].replace(/^\*\./, "wildcard.");
    return domains.length === 1 ? primary : `${primary}+${domains.length - 1}-more`;
}

/**
 * Ensures the ACME account: if kid already exists on disk, it DOES NOT SEND
 * A NEW ACCOUNT REQUEST (this is the critical point that solves the EAB single-use issue).
 */
async function ensureAccount(baseDir, acmeDirUrl, accountName, email, eabKid, eabHmacKey, setStatusCb) {
    const acct = account.loadOrCreateAccount(baseDir, acmeDirUrl, accountName, setStatusCb);

    if (acct.kid) {
        setStatusCb("pending", "Using existing ACME account (new registration request will not be sent).");
        return { key: acct.key, kid: acct.kid };
    }

    setStatusCb("pending", "Fetching ACME directory...");
    const dir = await acmeGetDir(acmeDirUrl);
    let nonce = await acmeGetNonce(dir.newNonce);

    const jwk = getJwk(acct.key);
    const accountPayload = {
        termsOfServiceAgreed: true,
        contact: [`mailto:${email}`],
    };

    const willUseEab = !acct.eabConsumed && eabKid && eabHmacKey;
    if (willUseEab) {
        setStatusCb("pending", "Adding EAB (External Account Binding) credentials (single-use)...");
        accountPayload.externalAccountBinding = createExternalAccountBinding(eabKid, eabHmacKey, jwk, dir.newAccount);
    } else if (eabKid && eabHmacKey && acct.eabConsumed) {
        setStatusCb(
            "pending",
            "WARNING: EAB seems to have been used before for this account; not sending again " +
            "(EAB tokens are usually single-use in a CA)."
        );
    }

    setStatusCb("pending", "Creating ACME account...");
    const res = await acmeRequest(dir.newAccount, accountPayload, nonce, acct.key, null);
    if (res.status >= 400) {
        throw new Error(`Account creation failed [${res.status}]: ${parseAcmeError(res.body)}`);
    }

    const kid = res.headers["location"];
    account.persistAccount(acct, { kid, eabConsumed: willUseEab ? true : acct.eabConsumed });

    return { key: acct.key, kid, _dir: dir, _nonce: res.headers["replay-nonce"] };
}

/**
 * @param {object} params
 * @param {string[]} params.domains - e.g. ["example.com", "*.example.com"]
 * @param {string} params.keyType - 'ec-256'|'ec-384'|'rsa-2048'|'rsa-3072'|'rsa-4096'
 * @param {string} params.acmeDirUrl
 * @param {string} [params.eabKid]
 * @param {string} [params.eabHmacKey]
 * @param {string} [params.email]
 * @param {string} [params.preferredChallenge] - 'http-01'|'dns-01'|'tls-alpn-01' (ignored for wildcards, dns-01 is mandatory)
 * @param {object} [params.httpProvider] - output of createHttp01Provider()
 * @param {object} [params.dnsDriver] - driver implementing setTxtRecord/removeTxtRecord
 * @param {object} [params.tlsProvider] - output of createTlsAlpn01Provider()
 * @param {string} [params.certsBaseDir]
 * @param {Function} [params.setStatusCb]
 */
async function issueCertificate(params) {
    const {
        domains: rawDomains,
        keyType = "ec-256",
        acmeDirUrl = "https://acme-v02.api.letsencrypt.org/directory",
        eabKid = null,
        eabHmacKey = null,
        email = null,
        preferredChallenge = "http-01",
        httpProvider = null,
        dnsDriver = null,
        tlsProvider = null,
        certsBaseDir = path.join(__dirname, "..", "certs"),
        setStatusCb = () => {},
    } = params;

    const domains = normalizeDomains(rawDomains, setStatusCb);
    const provider = detectProvider(acmeDirUrl);
    assertEabRequirement(provider, eabKid, eabHmacKey);
    if (provider.unknown) {
        setStatusCb("pending", `Provider could not be recognized automatically, generic ACME flow will be used (${acmeDirUrl}).`);
    } else {
        setStatusCb("pending", `Provider: ${provider.name}`);
    }

    const { createDns01Provider } = require("./challenges/dns01");
    const dnsProvider = dnsDriver ? createDns01Provider(dnsDriver, { setStatusCb }) : null;

    const plan = planChallenges(domains, {
        preferredChallenge,
        hasHttp: !!httpProvider,
        hasDns: !!dnsProvider,
        hasTlsAlpn: !!tlsProvider,
    });

    const accountName = accountNameFor(domains);
    const effectiveEmail = email || `admin@${domains[0].replace(/^\*\./, "")}`;

    let started = { http: false, tls: false };

    try {
        const { key: accountKey, kid, _dir, _nonce } = await ensureAccount(
            certsBaseDir,
            acmeDirUrl,
            accountName,
            effectiveEmail,
            eabKid,
            eabHmacKey,
            setStatusCb
        );

        const dir = _dir || (await acmeGetDir(acmeDirUrl));
        let nonce = _nonce || (await acmeGetNonce(dir.newNonce));

        // Start providers only if they are genuinely needed.
        if ([...plan.values()].includes("http-01")) {
            setStatusCb("pending", "Starting HTTP-01 temporary server (port 80)...");
            await httpProvider.start();
            started.http = true;
        }
        if ([...plan.values()].includes("tls-alpn-01")) {
            setStatusCb("pending", "Starting TLS-ALPN-01 temporary server (port 443)...");
            await tlsProvider.start();
            started.tls = true;
        }

        setStatusCb("pending", "Creating certificate order...");
        const orderRes = await acmeRequest(
            dir.newOrder,
            { identifiers: domains.map((d) => ({ type: "dns", value: d })) },
            nonce,
            accountKey,
            kid
        );
        if (orderRes.status >= 400) throw new Error(`Order failed [${orderRes.status}]: ${parseAcmeError(orderRes.body)}`);
        nonce = orderRes.headers["replay-nonce"];
        const orderLocation = orderRes.headers["location"];

        const jwk = getJwk(accountKey);
        const thumbprint = jwkThumbprint(jwk);

        for (const authzUrl of orderRes.body.authorizations) {
            const authzRes = await acmeRequest(authzUrl, null, nonce, accountKey, kid);
            if (authzRes.status >= 400) throw new Error(`Authorization failed [${authzRes.status}]: ${parseAcmeError(authzRes.body)}`);
            nonce = authzRes.headers["replay-nonce"];
            const authzLocation = authzRes.headers["location"] || authzUrl;

            const isWildcard = !!authzRes.body.wildcard;
            const baseDomain = authzRes.body.identifier.value;
            const requestedDomain = isWildcard ? `*.${baseDomain}` : baseDomain;
            const challengeType = plan.get(requestedDomain);
            if (!challengeType) throw new Error(`Authorization could not be mapped to a domain: ${requestedDomain}`);

            const challenge = (authzRes.body.challenges || []).find((c) => c.type === challengeType);
            if (!challenge) throw new Error(`${challengeType} challenge for ${requestedDomain} not found on the server.`);

            const keyAuth = `${challenge.token}.${thumbprint}`;

            setStatusCb("pending", `Preparing ${challengeType} for ${requestedDomain}...`);
            if (challengeType === "http-01") {
                httpProvider.addToken(challenge.token, keyAuth);
            } else if (challengeType === "dns-01") {
                await dnsProvider.prepareForDomain(requestedDomain, keyAuth);
            } else if (challengeType === "tls-alpn-01") {
                tlsProvider.prepareForDomain(baseDomain, keyAuth);
            }

            setStatusCb("pending", `Triggering verification for ${requestedDomain}...`);
            const challRes = await acmeRequest(challenge.url, {}, nonce, accountKey, kid);
            if (challRes.status >= 400) throw new Error(`Challenge trigger failed [${challRes.status}]: ${parseAcmeError(challRes.body)}`);
            nonce = challRes.headers["replay-nonce"];

            let valid = false;
            for (let i = 0; i < 15; i++) {
                await new Promise((r) => setTimeout(r, 2000));
                const poll = await acmeRequest(authzLocation, null, nonce, accountKey, kid);
                nonce = poll.headers["replay-nonce"];
                if (poll.body?.status === "valid") {
                    valid = true;
                    break;
                }
                if (poll.body?.status === "invalid") {
                    throw new Error(`Verification failed for ${requestedDomain}: ${parseAcmeError(poll.body)}`);
                }
            }
            if (!valid) throw new Error(`Verification for ${requestedDomain} timed out.`);

            if (challengeType === "http-01") httpProvider.removeToken(challenge.token);
            if (challengeType === "tls-alpn-01") tlsProvider.removeDomain(baseDomain);

            setStatusCb("success", `${requestedDomain} verified.`);
        }

        setStatusCb("pending", `Generating ${keyType.toUpperCase()} key and CSR...`);
        const typeLower = String(keyType).toLowerCase();
        let domainKey, csrKeyInfo, privKeyPem;

        if (typeLower.startsWith("rsa")) {
            const bits = parseInt((typeLower.match(/\d+/) || [2048])[0], 10);
            domainKey = ssl.generateRsaKeyPair(bits);
            csrKeyInfo = { keyType: "rsa", n: domainKey.n, e: domainKey.e, d: domainKey.d };
            privKeyPem = ssl.rsaPrivToPem(domainKey);
        } else {
            let curve = "P-256";
            if (typeLower.includes("384")) curve = "P-384";
            domainKey = ssl.generateEcKeyPair(curve);
            csrKeyInfo = {
                keyType: "ec",
                curveName: curve,
                privateKey: domainKey.privateKey,
                publicKeyBuf: domainKey.publicKeyBuf,
            };
            privKeyPem = ssl.ecPrivToPem(domainKey);
        }

        const cnDomain = domains.find((d) => !d.startsWith("*.")) || domains[0].replace(/^\*\./, "");
        const sans = domains.map((d) => ({ type: "dns", value: d }));
        const csrPem = ssl.generateCSR(csrKeyInfo, [["550403", cnDomain]], sans);
        const csrDerB64 = csrPem
            .replace(/^-+BEGIN[^-]+-+$/gm, "")
            .replace(/^-+END[^-]+-+$/gm, "")
            .replace(/\r?\n/g, "")
            .replace(/\+/g, "-")
            .replace(/\//g, "_")
            .replace(/=+$/, "");

        setStatusCb("pending", "Sending CSR and awaiting signature...");
        const finRes = await acmeRequest(orderRes.body.finalize, { csr: csrDerB64 }, nonce, accountKey, kid);
        if (finRes.status >= 400) throw new Error(`CSR signing failed [${finRes.status}]: ${parseAcmeError(finRes.body)}`);
        nonce = finRes.headers["replay-nonce"];

        let certUrl = typeof finRes.body === "object" ? finRes.body.certificate : null;
        if (!certUrl) {
            for (let i = 0; i < 15; i++) {
                await new Promise((r) => setTimeout(r, 2000));
                const ordPoll = await acmeRequest(orderLocation || dir.newOrder, null, nonce, accountKey, kid);
                nonce = ordPoll.headers["replay-nonce"];
                if (ordPoll.body?.certificate) {
                    certUrl = ordPoll.body.certificate;
                    break;
                }
            }
        }
        if (!certUrl) throw new Error("Failed to retrieve certificate URL, operation timed out.");

        const certRes = await acmeRequest(certUrl, null, nonce, accountKey, kid);
        if (certRes.status >= 400) throw new Error(`Certificate download failed [${certRes.status}]: ${parseAcmeError(certRes.body)}`);
        const certPem = typeof certRes.body === "string" ? certRes.body : "";

        const domainDir = path.join(certsBaseDir, certFolderFor(domains));
        fs.mkdirSync(domainDir, { recursive: true, mode: 0o700 });
        fs.writeFileSync(path.join(domainDir, "cert.pem"), certPem, { encoding: "utf8", mode: 0o644 });
        fs.writeFileSync(path.join(domainDir, "key.pem"), privKeyPem, { encoding: "utf8", mode: 0o600 });

        // Save metadata required for renewal — NOT the secrets,
        // only the parameters needed for regeneration (see src/renew.js).
        const renewalMeta = {
            domains,
            keyType: typeLower,
            acmeDirUrl,
            email: effectiveEmail,
            preferredChallenge,
            eabKid: eabKid || null, // we do not save the hmac KEY; the account is already persistent with kid, EAB is not needed again
            createdAt: new Date().toISOString(),
        };
        fs.writeFileSync(path.join(domainDir, "renewal.json"), JSON.stringify(renewalMeta, null, 2), { mode: 0o600 });

        setStatusCb("success", "Certificate successfully generated and saved.");

        return { cert: certPem, key: privKeyPem, type: typeLower, domains, path: domainDir };
    } finally {
        if (started.http) await httpProvider.stop();
        if (started.tls) await tlsProvider.stop();
        if (dnsProvider) await dnsProvider.cleanupAll();
    }
}

module.exports = { issueCertificate, normalizeDomains, planChallenges, isValidDomain, accountNameFor, certFolderFor };