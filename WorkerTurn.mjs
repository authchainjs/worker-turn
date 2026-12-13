/**
 * @file WorkerTurn.mjs
 * @description Issues short-lived Cloudflare TURN credentials to authenticated AuthChainJS identities.
 * @license MIT
 * @copyright Copyright (c) 2026 Lauro Moraes
 */

import CryptoHandler from "./CryptoHandler.mjs";

const ROUTE = "/credentials";
const TURN_TTL = 86400;
const SIGNATURE_WINDOW = 120;
const MAX_BODY_SIZE = 8192;
const NODE_TIMEOUT = 8000;
const TURN_TIMEOUT = 12000;

const CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400"
};

function jsonResponse(data, status = 200) {
    return new Response(JSON.stringify(data), {
        status,
        headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
            ...CORS_HEADERS
        }
    });
}

function errorResponse(message, status) {
    return jsonResponse({error: message}, status);
}

function decodeBase64Url(value) {
    if (
        typeof value !== "string" ||
        !/^[A-Za-z0-9_-]+$/.test(value)
    ) {
        throw new Error("Invalid Base64URL value");
    }

    const base64 = value
        .replace(/-/g, "+")
        .replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }

    return bytes;
}

function validNodeUrl(value) {
    if (typeof value !== "string" || value.length > 2048) {
        return null;
    }

    try {
        const node = new URL(value);

        if (
            node.protocol !== "https:" ||
            node.username ||
            node.password ||
            node.port ||
            node.pathname !== "/" ||
            node.search ||
            node.hash ||
            !node.hostname ||
            node.hostname === "localhost" ||
            node.hostname.endsWith(".localhost") ||
            node.hostname.endsWith(".local") ||
            node.hostname.endsWith(".internal") ||
            node.hostname.includes(":") ||
            /^\d+(\.\d+){3}$/.test(node.hostname)
        ) {
            return null;
        }

        return node;
    } catch {
        return null;
    }
}

function validPayload(data) {
    return data &&
        typeof data.identity_id === "string" &&
        data.identity_id.trim().length > 0 &&
        data.identity_id.length <= 256 &&
        typeof data.node_url === "string" &&
        typeof data.issued_at === "number" &&
        Number.isSafeInteger(data.issued_at) &&
        typeof data.nonce === "string" &&
        /^[A-Za-z0-9_-]{16,128}$/.test(data.nonce) &&
        typeof data.signature === "string" &&
        typeof data.signed_payload === "string" &&
        data.signed_payload.length <= 4096;
}

async function verifyIdentitySignature(data) {
    let signed;

    try {
        signed = JSON.parse(data.signed_payload);
    } catch {
        return false;
    }

    if (
        !signed ||
        signed.purpose !== "authchain-turn-credentials" ||
        signed.identity_id !== data.identity_id ||
        signed.node_url !== data.node_url ||
        signed.issued_at !== data.issued_at ||
        signed.nonce !== data.nonce
    ) {
        return false;
    }

    const now = Math.floor(Date.now() / 1000);
    if (Math.abs(now - data.issued_at) > SIGNATURE_WINDOW) {
        return false;
    }

    const node = validNodeUrl(data.node_url);
    if (!node) {
        return false;
    }

    try {
        const keyResponse = await fetch(
            new URL(
                "/api/keys/" + encodeURIComponent(data.identity_id),
                node.origin
            ),
            {
                method: "GET",
                redirect: "manual",
                signal: AbortSignal.timeout(NODE_TIMEOUT),
                headers: {
                    "Accept": "application/json"
                }
            }
        );

        if (!keyResponse.ok) {
            return false;
        }

        const keyData = await keyResponse.json();
        const jwk = keyData?.publicKey;

        if (
            keyData?.found !== true ||
            jwk?.kty !== "EC" ||
            jwk?.crv !== "P-256"
        ) {
            return false;
        }

        const publicKey = await CryptoHandler.import(
            jwk,
            {name: "ECDSA", namedCurve: "P-256"},
            false,
            ["verify"],
            "jwk"
        );

        return await CryptoHandler.ecdsa.verify(
            publicKey,
            decodeBase64Url(data.signature),
            new TextEncoder().encode(data.signed_payload),
            "SHA-256"
        );
    } catch {
        return false;
    }
}

async function generateTurnCredentials(env) {
    if (
        typeof env.TURN_KEY_ID !== "string" ||
        !env.TURN_KEY_ID ||
        typeof env.TURN_KEY_API_TOKEN !== "string" ||
        !env.TURN_KEY_API_TOKEN
    ) {
        throw new Error("TURN secrets are not configured");
    }

    const response = await fetch(
        "https://rtc.live.cloudflare.com/v1/turn/keys/" +
        encodeURIComponent(env.TURN_KEY_ID) +
        "/credentials/generate-ice-servers",
        {
            method: "POST",
            headers: {
                "Authorization": "Bearer " + env.TURN_KEY_API_TOKEN,
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ttl: TURN_TTL}),
            signal: AbortSignal.timeout(TURN_TIMEOUT)
        }
    );

    if (!response.ok) {
        throw new Error("Cloudflare TURN credential generation failed");
    }

    const result = await response.json();

    if (
        !result ||
        !Array.isArray(result.iceServers) ||
        result.iceServers.length === 0
    ) {
        throw new Error("Invalid response from Cloudflare TURN API");
    }

    return {
        iceServers: result.iceServers,
        expiresAt: Date.now() + TURN_TTL * 1000
    };
}

async function handleCredentials(request, env) {
    let body;
    try {
        body = await request.text();
    } catch {
        return errorResponse("Invalid request body", 400);
    }

    if (new TextEncoder().encode(body).byteLength > MAX_BODY_SIZE) {
        return errorResponse("Request body too large", 413);
    }

    let data;
    try {
        data = JSON.parse(body);
    } catch {
        return errorResponse("Invalid JSON body", 400);
    }

    if (!validPayload(data)) {
        return errorResponse("Invalid credential request", 400);
    }

    if (!(await verifyIdentitySignature(data))) {
        return errorResponse("Invalid identity signature", 401);
    }

    try {
        return jsonResponse(await generateTurnCredentials(env), 200);
    } catch (error) {
        const message = error?.message === "TURN secrets are not configured"
            ? error.message
            : "Unable to generate TURN credentials";

        return errorResponse(message, 502);
    }
}

async function handleRequest(request, env) {
    const url = new URL(request.url);

    if (url.pathname !== ROUTE) {
        return errorResponse("Not found", 404);
    }

    if (request.method === "OPTIONS") {
        return new Response(null, {
            status: 204,
            headers: CORS_HEADERS
        });
    }

    if (request.method !== "POST") {
        return errorResponse("Method not allowed", 405);
    }

    const contentType = request.headers.get("Content-Type") || "";
    if (!contentType.toLowerCase().includes("application/json")) {
        return errorResponse("Content-Type must be application/json", 415);
    }

    return handleCredentials(request, env);
}

export default {
    async fetch(request, env) {
        return handleRequest(request, env);
    }
};
