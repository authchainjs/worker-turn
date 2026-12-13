/**
 * @file TurnCredentialStore.mjs
 * @description Durable Object that stores and reuses the shared AuthChainJS TURN credentials.
 * @license MIT License (https://github.com/authchainjs/worker-turn/blob/main/LICENSE)
 * @copyright Copyright (c) 2026 Lauro Moraes (https://github.com/subversivo58)
 */

const TURN_TTL = 172800;
const TURN_TIMEOUT = 12000;
const STORAGE_KEY = "shared-turn-credentials";

/**
 * Stores one system-wide TURN credential set and refreshes it only after expiry.
 *
 * The SQLite-backed Durable Object storage survives Worker instance restarts.
 * The object serializes credential generation so concurrent requests do not
 * trigger multiple Cloudflare TURN API calls.
 *
 * @class TurnCredentialStore
 */
export class TurnCredentialStore {
    /**
     * Creates the Durable Object instance.
     *
     * @param {DurableObjectState} ctx - Durable Object execution context.
     * @param {Object} env - Worker environment bindings and secrets.
     */
    constructor(ctx, env) {
        this.ctx = ctx;
        this.env = env;
    }

    /**
     * Handles an internal request for the shared TURN credentials.
     *
     * Only the Worker binding should call this endpoint. The Durable Object
     * returns the stored credentials while valid or generates and stores a
     * replacement with a 48-hour TTL.
     *
     * @param {Request} request - Internal Durable Object request.
     * @returns {Promise<Response>} JSON response containing ICE servers and expiry.
     */
    async fetch(request) {
        const url = new URL(request.url);

        if (url.pathname !== "/get-or-create") {
            return Response.json({error: "Not found"}, {status: 404});
        }

        if (request.method !== "POST") {
            return Response.json({error: "Method not allowed"}, {status: 405});
        }

        return this.ctx.blockConcurrencyWhile(async () => {
            try {
                const stored = await this.ctx.storage.get(STORAGE_KEY);

                if (
                    stored &&
                    Array.isArray(stored.iceServers) &&
                    stored.iceServers.length > 0 &&
                    Number.isFinite(stored.expiresAt) &&
                    stored.expiresAt > Date.now()
                ) {
                    return Response.json(stored, {
                        headers: {"Cache-Control": "no-store"}
                    });
                }

                const credentials = await this.generateCredentials();
                await this.ctx.storage.put(STORAGE_KEY, credentials);

                return Response.json(credentials, {
                    headers: {"Cache-Control": "no-store"}
                });
            } catch {
                return Response.json(
                    {error: "Unable to obtain TURN credentials"},
                    {status: 502}
                );
            }
        });
    }

    /**
     * Requests a new 48-hour credential set from Cloudflare Realtime TURN.
     *
     * @returns {Promise<{iceServers: Array, expiresAt: number}>} New credentials.
     * @throws {Error} If the TURN secrets are missing or Cloudflare rejects the request.
     */
    async generateCredentials() {
        if (
            typeof this.env.TURN_KEY_ID !== "string" ||
            !this.env.TURN_KEY_ID ||
            typeof this.env.TURN_KEY_API_TOKEN !== "string" ||
            !this.env.TURN_KEY_API_TOKEN
        ) {
            throw new Error("TURN secrets are not configured");
        }

        const response = await fetch(
            "https://rtc.live.cloudflare.com/v1/turn/keys/" +
            encodeURIComponent(this.env.TURN_KEY_ID) +
            "/credentials/generate-ice-servers",
            {
                method: "POST",
                headers: {
                    "Authorization": "Bearer " + this.env.TURN_KEY_API_TOKEN,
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
}
