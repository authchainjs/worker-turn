/**
 * @file WorkerTurn.mjs
 * @description Issues short-lived Cloudflare TURN credentials to authenticated AuthChainJS identities.
 * @license MIT License (https://github.com/authchainjs/worker-turn/blob/main/LICENSE)
 * @copyright Copyright (c) 2026 Lauro Moraes (https://github.com/subversivo58)
 */

import CryptoHandler from "./CryptoHandler.mjs";

/** @constant {string} Public credential endpoint path. */
const ROUTE = "/credentials";

/** @constant {number} Maximum accepted signature age or clock skew, in seconds. */
const SIGNATURE_WINDOW = 120;

/** @constant {number} Maximum accepted HTTP request body size, in bytes. */
const MAX_BODY_SIZE = 8192;

/** @constant {number} Timeout for requests to the federated identity node, in milliseconds. */
const NODE_TIMEOUT = 8000;

/** @constant {Object<string, string>} CORS headers returned by the public endpoint. */
const CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400"
};

/**
 * Creates a JSON response with the Worker's standard headers.
 *
 * @param {*} data - Value to serialize as JSON.
 * @param {number} [status=200] - HTTP status code.
 * @returns {Response} JSON response with CORS and no-store headers.
 */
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

/**
 * Creates a JSON error response.
 *
 * @param {string} message - Error message returned to the client.
 * @param {number} status - HTTP status code.
 * @returns {Response} JSON error response.
 */
function errorResponse(message, status) {
    return jsonResponse({error: message}, status);
}

/**
 * Decodes a Base64URL-encoded string into bytes.
 *
 * @param {string} value - Base64URL value without padding.
 * @returns {Uint8Array} Decoded bytes.
 * @throws {Error} If the input contains invalid Base64URL characters.
 */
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

/**
 * Validates and parses a federated node URL.
 *
 * Only HTTPS origin URLs are accepted; local, IP-literal, credential-bearing,
 * custom-port, path, query, and fragment URLs are rejected.
 *
 * @param {*} value - Candidate node URL.
 * @returns {URL|null} Parsed URL when valid; otherwise null.
 */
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

/**
 * Checks the required shape and basic limits of a credential request.
 *
 * @param {*} data - Parsed request body.
 * @returns {boolean} True when all required fields have valid basic types and lengths.
 */
function validPayload(data) {
    return data &&
        typeof data.identity_id === "string" &&
        data.identity_id.trim().length > 0 &&
        data.identity_id.length <= 256 &&
        typeof data.node_url === "string" &&
        typeof data.issued_at === "number" &&
        Number.isSafeInteger(data.issued_at) &&
        typeof data.signature === "string" &&
        typeof data.signed_payload === "string" &&
        data.signed_payload.length <= 4096;
}

/**
 * Verifies the identity signature against the public key published by its node.
 *
 * The signed payload must match identity_id, node_url, and issued_at. Its
 * timestamp is checked before any network request is made.
 *
 * @param {{identity_id: string, node_url: string, issued_at: number, signature: string, signed_payload: string}} data - Credential request.
 * @returns {Promise<boolean>} True only when the identity signature is valid.
 */
async function verifyIdentitySignature(data) {
    let signed;

    try {
        signed = JSON.parse(data.signed_payload);
    } catch {
        return false;
    }

    if (
        !signed ||
        signed.identity_id !== data.identity_id ||
        signed.node_url !== data.node_url ||
        signed.issued_at !== data.issued_at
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


/**
 * Processes a credential request after HTTP-level validation.
 *
 * Validates the request body and identity signature before accessing the
 * shared TURN credential Durable Object.
 *
 * @param {Request} request - Incoming HTTP request.
 * @param {Object} env - Worker environment bindings.
 * @param {DurableObjectNamespace} env.TURN_CREDENTIAL_STORE - Shared credential store binding.
 * @returns {Promise<Response>} Credential response or an HTTP error response.
 */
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
        const storeId = env.TURN_CREDENTIAL_STORE.idFromName(
            "authchainjs-shared-turn-credentials"
        );
        const store = env.TURN_CREDENTIAL_STORE.get(storeId);
        const credentialResponse = await store.fetch(
            "https://turn-credential-store/get-or-create",
            {method: "POST"}
        );

        if (!credentialResponse.ok) {
            return errorResponse("Unable to obtain TURN credentials", 502);
        }

        return jsonResponse(await credentialResponse.json(), 200);
    } catch {
        return errorResponse("Unable to obtain TURN credentials", 502);
    }
}

/**
 * Routes incoming requests to the credential endpoint.
 *
 * @param {Request} request - Incoming HTTP request.
 * @param {Object} env - Worker environment bindings.
 * @returns {Promise<Response>} HTTP response for the request.
 */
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

/**
 * Cloudflare Worker entry point.
 *
 * @type {{fetch: (request: Request, env: Object) => Promise<Response>}}
 */
export default {
    /**
     * Handles an incoming Cloudflare Worker request.
     *
     * @param {Request} request - Incoming HTTP request.
     * @param {Object} env - Worker environment bindings.
     * @returns {Promise<Response>} Result of request routing.
     */
    async fetch(request, env) {
        return handleRequest(request, env);
    }
};

export {TurnCredentialStore} from "./TurnCredentialStore.mjs";
