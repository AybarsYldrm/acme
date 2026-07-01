"use strict";

/**
 * src/challenges/tlsalpn01.js — TLS-ALPN-01 Challenge Provider (RFC 8737)
 * ─────────────────────────────────────────────────────────────────────────
 * Serves a special self-signed certificate on port 443 for TLS connections
 * with the ALPN protocol "acme-tls/1". This certificate contains:
 * - subjectAltName: the domain being verified
 * - id-pe-acmeIdentifier (OID 1.3.6.1.5.5.7.1.31): CRITICAL extension,
 * its content is the SHA-256(keyAuthorization) digest (inside an OCTET STRING).
 *
 * Unlike HTTP-01, port 80 is NOT REQUIRED, but port 443 must be directly
 * accessible (not behind a reverse proxy) — therefore, if a web server is
 * already using 443, this method cannot be used (DNS-01 should be preferred).
 */

const tls = require("tls");
const crypto = require("crypto");
const ssl = require("@fitfak/ssl");
// NOTE: buildCert is not in the main index.js export list (internal package inconsistency),
// so it is imported directly from the submodule.
const { buildCert } = require("@fitfak/ssl/src/pki");
const { ext } = ssl.asn1;

// NOTE: The OID() function in this library does not expect dotted-notation ("1.3.6.1..."),
// but rather the DER-encoded HEX version of the OID components (see asn1.js OIDs
// constants, e.g., serverAuth: '2b06010505070301'). The same encoding for id-pe-acmeIdentifier
// (1.3.6.1.5.5.7.1.31) has been calculated manually:
//   1.3 -> 0x2b, then 6,1,5,5,7,1,31 are added as single-byte varints.
const ACME_TLS_ALPN_OID_HEX = "2b0601050507011f"; // 1.3.6.1.5.5.7.1.31

function buildAcmeIdentifierExtension(keyAuth) {
    const digest = crypto.createHash("sha256").update(keyAuth).digest();
    
    // ÇÖZÜM: RFC 8737 gereği, verinin kendisi de bir OCTET STRING olmalıdır.
    // 0x04 (OCTET STRING tag'i) ve 0x20 (32 byte - SHA256 uzunluğu) byte'larını
    // hash'in başına manuel olarak ekleyerek "double-wrap" (çift sarmalama) yapıyoruz.
    const derEncodedOctetString = Buffer.concat([
        Buffer.from([0x04, 0x20]), 
        digest
    ]);
    
    return ext(ACME_TLS_ALPN_OID_HEX, true, derEncodedOctetString);
}

/** Generates a single-use, self-signed EC certificate (only for this challenge). */
function buildAcmeAlpnCertificate(domain, keyAuth) {
    const key = ssl.generateEcKeyPair("P-256");
    const name = ssl.asn1.buildName([
        [ssl.asn1.OIDs.commonName, domain],
    ]);
    const now = new Date();
    const exp = new Date(now.getTime() + 86400000); // 1 day is enough, temporary certificate

    const spki = ssl.asn1.buildEcSPKI("P-256", key.publicKeyBuf);
    const extensions = [
        ssl.asn1.extBasicConstraints(false),
        ssl.asn1.extSAN([{ type: "dns", value: domain }]),
        buildAcmeIdentifierExtension(keyAuth),
    ];

    const cert = buildCert({
        serialNum: ssl.newSerial(),
        issuerName: name,
        subjectName: name,
        notBefore: now,
        notAfter: exp,
        spki,
        extensions,
        signerKey: { keyType: "ec", curveName: "P-256", hashAlg: "sha256", privateKey: key.privateKey },
    });

    return { certPem: cert.pem, keyPem: ssl.ecPrivToPem(key) };
}

function createTlsAlpn01Provider({ port = 443, bindAddress = "0.0.0.0" } = {}) {
    let server = null;
    const domainCerts = new Map(); // domain -> { certPem, keyPem }

    function start() {
        return new Promise((resolve, reject) => {
            server = tls.createServer(
                {
                    ALPNProtocols: ["acme-tls/1"],
                    SNICallback: (servername, cb) => {
                        const entry = domainCerts.get(servername);
                        if (!entry) return cb(new Error(`TLS-ALPN-01 request for unknown domain: ${servername}`));
                        try {
                            const secureContext = tls.createSecureContext({ cert: entry.certPem, key: entry.keyPem });
                            cb(null, secureContext);
                        } catch (e) {
                            cb(e);
                        }
                    },
                },
                (socket) => socket.end()
            );

            server.listen(port, bindAddress, resolve);
            server.on("error", (err) => {
                if (err.code === "EADDRINUSE") {
                    reject(new Error(`Port ${port} is in use. Port 443 must be free for TLS-ALPN-01; use DNS-01 as an alternative.`));
                } else if (err.code === "EACCES") {
                    reject(new Error(`Permission denied for port ${port}. Run as root/Administrator.`));
                } else {
                    reject(err);
                }
            });
        });
    }

    function prepareForDomain(domain, keyAuth) {
        const { certPem, keyPem } = buildAcmeAlpnCertificate(domain, keyAuth);
        domainCerts.set(domain, { certPem, keyPem });
    }

    function removeDomain(domain) {
        domainCerts.delete(domain);
    }

    function stop() {
        return new Promise((resolve) => {
            if (!server) return resolve();
            server.close(() => resolve());
        });
    }

    return { start, prepareForDomain, removeDomain, stop, type: "tls-alpn-01" };
}

module.exports = { createTlsAlpn01Provider, buildAcmeIdentifierExtension };