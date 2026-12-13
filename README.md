# Worker TURN

A Cloudflare Worker that issues temporary Cloudflare Realtime TURN credentials to authenticated AuthChainJS identities.

The Worker is independent of the signaling server. It does not contain a fixed federated node address: each request identifies the node responsible for resolving the identity.

## Repository structure

```text
worker-turn/
├── WorkerTurn.mjs
├── TurnCredentialStore.mjs
├── CryptoHandler.mjs
├── wrangler.toml
├── package.json
├── README.md
└── LICENSE
```

- `WorkerTurn.mjs`: HTTP endpoint, request validation, and identity-signature verification.
- `TurnCredentialStore.mjs`: SQLite-backed Durable Object that stores and reuses the system-wide TURN credentials.
- `CryptoHandler.mjs`: shared WebCrypto utility module.
- `wrangler.toml`: Cloudflare Worker and Durable Object deployment configuration.
- `package.json`: Wrangler dependency and project commands.

## HTTP endpoint

### `POST /credentials`

The endpoint requires a `POST` request with `Content-Type: application/json`. A `GET` request does not issue credentials.

The request body contains:

| Field | Type | Description |
| --- | --- | --- |
| `identity_id` | string | AuthChainJS identity identifier. |
| `node_url` | string | HTTPS URL of the federated node that resolves the identity. |
| `issued_at` | number | Signature creation time as Unix time in seconds. |
| `signed_payload` | string | JSON string containing the exact fields shown below, using the same serialization used to create the signature. |
| `signature` | string | ECDSA P-256/SHA-256 signature encoded as Base64URL. |

The JSON serialized in `signed_payload` contains these three fields:

```json
{
    "identity_id": "IDENTITY_ID",
    "node_url": "https://federated-node.example",
    "issued_at": 1797180000
}
```

The identity's private key signs the UTF-8 bytes of the `signed_payload` string. The Worker compares the externally supplied fields with the signed content before verifying the signature. The signed payload contains only the identity identifier, federated node URL, and issue time.

## Identity verification

The Worker performs the following checks in order:

1. Validates the request fields and the signature time window of 120 seconds.
2. Accepts only HTTPS node URLs without embedded credentials, custom ports, or local addresses.
3. Requests `{node_url}/api/keys/{identity_id}`.
4. Requires a response containing `found: true` and an EC P-256 public JWK.
5. Imports the public key through `CryptoHandler.mjs` and verifies the ECDSA signature.
6. Accesses the Durable Object for shared TURN credentials only after successful identity verification.

The federated node address is never hardcoded in the Worker. The signature binds the identity, node URL, and issue time to the request.

A request whose `issued_at` timestamp differs from the current Unix time by more than 120 seconds is rejected before the Worker contacts the federated node or accesses the Durable Object.

## Successful response

On success, the endpoint returns the ICE servers issued by Cloudflare and the estimated expiration time:

```json
{
    "iceServers": [
        {
            "urls": ["turn:turn.cloudflare.com:3478?transport=udp"],
            "username": "TEMPORARY_USERNAME",
            "credential": "TEMPORARY_CREDENTIAL"
        }
    ],
    "expiresAt": 1797266400000
}
```

The `iceServers` array is returned from the Cloudflare Realtime TURN API response. `expiresAt` is a Unix timestamp in milliseconds.

The requested Cloudflare credential TTL is 172800 seconds (48 hours), the maximum allowed by the service. The `TurnCredentialStore` stores the response in persistent SQLite storage and returns the same credentials to all identities while they remain valid. After expiration, the Durable Object generates and stores a replacement.

The Worker response uses `Cache-Control: no-store`. The SDK may store the response in `localStorage` and reuse it until `expiresAt`, avoiding a Worker request for every connection.

## Cloudflare configuration and deployment

Requirements: Node.js and npm in the development environment.

Install dependencies:

```bash
npm install
```

Deploy the Worker:

```bash
npm run deploy
```

Wrangler deploys the Worker and configures the SQLite Durable Object declared in `wrangler.toml`. The first deployment applies the migration that creates the persistent `TurnCredentialStore` class.

### Cloudflare Secrets

After creating the TURN key in the Cloudflare Realtime dashboard and deploying the Worker, configure these two Secrets in the Worker environment:

```bash
npx wrangler secret put TURN_KEY_ID
npx wrangler secret put TURN_KEY_API_TOKEN
```

- `TURN_KEY_ID`: identifier (UID) of the TURN key created in Cloudflare.
- `TURN_KEY_API_TOKEN`: secret value associated with that TURN key.

These values must never be sent to the browser, committed to the repository, or stored in AuthChainJS client code.

For local development, use the same variable names in a local `.dev.vars` file. Do not commit that file.

## AuthChainJS integration

The SDK creates the signed payload with the identity's private key and sends the request using `POST`:

```js
const response = await fetch(
    "https://YOUR-WORKER.workers.dev/credentials",
    {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify({
            identity_id,
            node_url,
            issued_at,
            signed_payload,
            signature
        })
    }
);

if (!response.ok) {
    throw new Error("Unable to obtain TURN credentials");
}

const { iceServers, expiresAt } = await response.json();

const peerConnection = new RTCPeerConnection({
    iceServers,
    iceTransportPolicy: "all"
});
```

This example assumes that the SDK has already created the signed fields. The private key remains on the client; the Worker receives only the signature and retrieves the public key from the specified node.

## Error responses

| HTTP status | Meaning |
| --- | --- |
| `400` | Invalid JSON or request fields. |
| `401` | Invalid or expired signature, or identity could not be resolved. |
| `404` | Route not found. |
| `405` | Method other than POST or OPTIONS. |
| `413` | Request body exceeds the configured size limit. |
| `415` | Content type is not JSON. |
| `502` | TURN credential retrieval or generation failed, or required Secrets are missing. |

## Local development

Run:

```bash
npm run dev
```

The local endpoint is `http://localhost:8787/credentials`. It also requires a signed POST request and the local Secrets.

---

## License

MIT License

Copyright (c) 2026 Lauro Moraes [[AKA Subversivo58]](https://github.com/subversivo58)

See the [MIT License](https://github.com/authchainjs/worker-turn/blob/main/LICENSE) file for the full license text.
