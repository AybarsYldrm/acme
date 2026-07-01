"use strict";

/**
 * src/providers.js — Known ACME Provider Profiles
 * ─────────────────────────────────────────────────────────────────────────
 * Different CAs (Let's Encrypt, Google Trust Services, ZeroSSL) have EAB
 * requirements and some behavioral differences. This module detects which
 * provider is being communicated with from a given ACME directory URL and
 * checks the EAB requirement IN ADVANCE (without making any requests to
 * the ACME server), providing a clear message instead of meaningless/late errors.
 */

const KNOWN_PROVIDERS = [
    {
        name: "Let's Encrypt",
        hostMatch: /(^|\.)letsencrypt\.org$/i,
        requiresEab: false,
        supportsWildcard: true,
        notes: "EAB is not required. Account is created automatically.",
    },
    {
        name: "Google Trust Services (GTS)",
        hostMatch: /(^|\.)pki\.goog$/i,
        requiresEab: true,
        supportsWildcard: true,
        eabInstructions:
            "Google Cloud Console -> Certificate Manager -> Public CA -> " +
            "KID and HMAC key must be obtained from the External Account Binding section.",
    },
    {
        name: "ZeroSSL",
        hostMatch: /(^|\.)zerossl\.com$/i,
        requiresEab: true,
        supportsWildcard: true,
        eabInstructions: "EAB Kid/HMAC can be obtained from the 'Developer' tab of your ZeroSSL account.",
    },
];

function detectProvider(acmeDirUrl) {
    let hostname;
    try {
        hostname = new URL(acmeDirUrl).hostname;
    } catch {
        return { name: "Unknown provider", requiresEab: null, supportsWildcard: true, unknown: true };
    }

    const known = KNOWN_PROVIDERS.find((p) => p.hostMatch.test(hostname));
    if (known) return known;

    return {
        name: `Unknown provider (${hostname})`,
        requiresEab: null, // unknown: use EAB if provided, otherwise attempt without it
        supportsWildcard: true,
        unknown: true,
    };
}

/**
 * Checks the EAB requirement without making any requests to the ACME server.
 * If a known provider mandates EAB and the user hasn't provided it,
 * it stops early with a clear error (otherwise a less descriptive error
 * like "externalAccountRequired" would be returned from the ACME server).
 */
function assertEabRequirement(provider, eabKid, eabHmacKey) {
    const hasEab = !!(eabKid && eabHmacKey);

    if (provider.requiresEab === true && !hasEab) {
        const instructions = provider.eabInstructions ? `\n  -> ${provider.eabInstructions}` : "";
        throw new Error(
            `External Account Binding (EAB) credentials are required for ${provider.name} ` +
            `but were not provided.${instructions}`
        );
    }
}

module.exports = { KNOWN_PROVIDERS, detectProvider, assertEabRequirement };