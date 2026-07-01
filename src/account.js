"use strict";

/**
 * src/account.js — ACME Account Manager
 * ─────────────────────────────────────────────────────────────────────────
 * Keeps a SEPARATE account file for each ACME provider (host) + domain
 * combination. This solves the following error in the old design:
 *
 * OLD BEHAVIOR: There was a single global "certs/account.json" file.
 * - The account created for Let's Encrypt was also being used for GTS
 * (both are different ACME servers, an account key of one CA is
 * INVALID on the other).
 * - EAB (External Account Binding) credentials (kid/hmac) can only
 * be used at the moment an account is FIRST created; they are single-use.
 * The old code read the account from the same file on every run and
 * tried to send the EAB again -> "already used" / "invalid eab" error.
 *
 * NEW BEHAVIOR: accounts/<provider-host>/<domain>.json
 * - Once an account is created, EAB is never sent again;
 * only the existing `kid` (account URL) is used.
 * - Different providers do not affect each other.
 */

const fs = require("fs");
const path = require("path");
const ssl = require("@fitfak/ssl");

function accountsRoot(baseDir) {
    return path.join(baseDir, "accounts");
}

/** Derives a file-system safe folder name from the ACME directory URL. */
function providerSlug(acmeDirUrl) {
    try {
        const u = new URL(acmeDirUrl);
        return u.hostname.replace(/[^a-z0-9.-]/gi, "_");
    } catch {
        return "unknown-provider";
    }
}

function accountPath(baseDir, acmeDirUrl, accountName) {
    const slug = providerSlug(acmeDirUrl);
    return path.join(accountsRoot(baseDir), slug, `${accountName}.json`);
}

const replacer = (key, value) => (typeof value === "bigint" ? value.toString() + "n" : value);
const reviver = (key, value) =>
    typeof value === "string" && /^\d+n$/.test(value) ? BigInt(value.slice(0, -1)) : value;

/**
 * Loads the account from disk or marks it as a "draft" if it doesn't exist.
 * accountName: the domain name itself for single-domain certificates;
 * for multi-SAN (multi-domain / wildcard+apex combined) certificates,
 * the alphabetical sort of domains joined with "+" (see acme-issue.js).
 * Returned object: { key, kid, eabConsumed, isNew }
 * - key: EC key pair (result of ssl.generateEcKeyPair)
 * - kid: Account URL on the ACME server (null if not registered yet)
 * - eabConsumed: true if EAB has been used for this account before
 * - isNew: whether the key was newly generated in this run
 */
function loadOrCreateAccount(baseDir, acmeDirUrl, accountName, setStatusCb = () => {}) {
    const filePath = accountPath(baseDir, acmeDirUrl, accountName);

    if (fs.existsSync(filePath)) {
        setStatusCb("pending", `Loading existing ACME account (${path.basename(path.dirname(filePath))})...`);
        const data = JSON.parse(fs.readFileSync(filePath, "utf8"), reviver);
        return {
            filePath,
            key: data.key,
            kid: data.kid || null,
            eabConsumed: !!data.eabConsumed,
            isNew: false,
        };
    }

    setStatusCb("pending", "Generating new ACME account key for this provider + domain...");
    const key = ssl.generateEcKeyPair("P-256");
    return { filePath, key, kid: null, eabConsumed: false, isNew: true };
}

/**
 * Writes the account to disk. Should be called after the kid is received
 * and EAB (if any) is used, so that EAB is not sent again on the next run.
 */
function persistAccount(account, { kid, eabConsumed }) {
    const dir = path.dirname(account.filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

    const payload = {
        key: account.key,
        kid: kid ?? account.kid,
        eabConsumed: eabConsumed ?? account.eabConsumed,
        savedAt: new Date().toISOString(),
    };

    fs.writeFileSync(account.filePath, JSON.stringify(payload, replacer, 2), { mode: 0o600 });
}

function listAccounts(baseDir) {
    const root = accountsRoot(baseDir);
    if (!fs.existsSync(root)) return [];

    const results = [];
    for (const providerDir of fs.readdirSync(root)) {
        const full = path.join(root, providerDir);
        if (!fs.statSync(full).isDirectory()) continue;
        for (const file of fs.readdirSync(full)) {
            if (!file.endsWith(".json")) continue;
            results.push({
                provider: providerDir,
                domain: file.replace(/\.json$/, ""),
                path: path.join(full, file),
            });
        }
    }
    return results;
}

module.exports = {
    loadOrCreateAccount,
    persistAccount,
    listAccounts,
    providerSlug,
    accountPath,
};