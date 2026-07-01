"use strict";

/**
 * src/dns-drivers/manual.js — Manual DNS driver
 * For users without an automated DNS API: displays the TXT record in the terminal,
 * then waits until the user adds it to their DNS panel and presses Enter.
 */

const readline = require("readline");

function ask(question) {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    return new Promise((resolve) => rl.question(question, (answer) => { rl.close(); resolve(answer); }));
}

function createManualDriver() {
    async function setTxtRecord(fqdn, value) {
        console.log(`\n[DNS-01] Please ADD the following TXT record to your DNS provider:\n`);
        console.log(`  Name  : ${fqdn}`);
        console.log(`  Type  : TXT`);
        console.log(`  Value : ${value}\n`);
        console.log(`  NOTE: If there is already another TXT record with the same name (e.g., if a wildcard + apex`);
        console.log(`  certificate is requested together), DO NOT DELETE it — this is a new record,`);
        console.log(`  it does not replace the old one; both must exist together in DNS.\n`);
        await ask("Press Enter after adding the record and waiting for DNS propagation...");
    }

    async function removeTxtRecord(fqdn, value) {
        console.log(`\n[DNS-01] You can delete this TXT record if you wish: ${fqdn} -> ${value}\n`);
    }

    return { setTxtRecord, removeTxtRecord };
}

module.exports = { createManualDriver };