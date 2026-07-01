"use strict";

/**
 * src/challenges/http01.js — HTTP-01 Challenge Provider
 * Starts a temporary server on port 80 and responds to the ACME verification request.
 */

const http = require("http");

/**
 * @returns {{ start(): Promise<void>, addToken(token, keyAuth): void,
 * removeToken(token): void, stop(): Promise<void> }}
 */
function createHttp01Provider({ port = 80, bindAddress = "0.0.0.0" } = {}) {
    const tokens = new Map();
    let server = null;

    function start() {
        return new Promise((resolve, reject) => {
            server = http.createServer((req, res) => {
                if (req.url.startsWith("/.well-known/acme-challenge/")) {
                    const token = req.url.split("/").pop();
                    if (tokens.has(token)) {
                        res.writeHead(200, { "Content-Type": "text/plain" });
                        res.end(tokens.get(token));
                        return;
                    }
                }
                res.writeHead(404);
                res.end("Not Found");
            });

            server.listen(port, bindAddress, resolve);
            server.on("error", (err) => {
                if (err.code === "EADDRINUSE") {
                    reject(new Error(`Port ${port} is in use. Temporarily stop other web servers.`));
                } else if (err.code === "EACCES") {
                    reject(new Error(`Permission denied for port ${port}. Run as root/Administrator.`));
                } else {
                    reject(err);
                }
            });
        });
    }

    function addToken(token, keyAuth) {
        tokens.set(token, keyAuth);
    }

    function removeToken(token) {
        tokens.delete(token);
    }

    function stop() {
        return new Promise((resolve) => {
            if (!server) return resolve();
            server.closeAllConnections && server.closeAllConnections();
            server.close(() => resolve());
        });
    }

    return { start, addToken, removeToken, stop, type: "http-01" };
}

module.exports = { createHttp01Provider };