# Worker TURN

Cloudflare Worker responsável por emitir credenciais temporárias do Cloudflare Realtime TURN para identidades autenticadas do AuthChainJS.

O Worker é independente do servidor de sinalização. Ele não contém endereço fixo de nó federado: cada solicitação informa o nó responsável pela identidade.

## Estrutura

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

- `WorkerTurn.mjs`: rota HTTP e validação da assinatura da identidade.
- `TurnCredentialStore.mjs`: Durable Object com armazenamento SQLite que mantém e reutiliza a credencial TURN compartilhada pelo sistema.
- `CryptoHandler.mjs`: módulo criptográfico compartilhado com o Worker Blog Records.
- `wrangler.toml`: configuração de publicação na Cloudflare.
- `package.json`: dependência e comandos do Wrangler.

## Endpoint

### POST /credentials

A rota exige uma requisição `POST` com `Content-Type: application/json`. Requisições `GET` não emitem credenciais.

O corpo contém:

| Campo | Tipo | Descrição |
| --- | --- | --- |
| `identity_id` | string | Identificador da identidade AuthChainJS. |
| `node_url` | string | URL HTTPS do nó federado que resolve a identidade. |
| `issued_at` | number | Horário de criação da assinatura, em Unix time (segundos). |
| `nonce` | string | Valor aleatório único gerado pelo cliente, em Base64URL. |
| `signed_payload` | string | JSON serializado exatamente com os campos assinados abaixo. |
| `signature` | string | Assinatura ECDSA P-256/SHA-256 em Base64URL. |

O objeto serializado em `signed_payload` deve conter exatamente os campos abaixo, mantendo a mesma serialização usada para gerar a assinatura:

```json
{
    "purpose": "authchain-turn-credentials",
    "identity_id": "IDENTITY_ID",
    "node_url": "https://federated-node.example",
    "issued_at": 1797180000,
    "nonce": "RANDOM_BASE64URL_VALUE"
}
```

A assinatura é produzida com a chave privada da identidade sobre os bytes UTF-8 da string `signed_payload`. O Worker compara os campos recebidos com o conteúdo assinado antes de validar a assinatura.

### Validação da identidade

O Worker:

1. Valida os campos e a janela temporal da assinatura (120 segundos).
2. Aceita somente URL HTTPS de nó, sem credenciais, porta personalizada ou endereço local.
3. Consulta `{node_url}/api/keys/{identity_id}`.
4. Exige uma resposta com `found: true` e uma chave pública JWK EC P-256.
5. Importa a chave pública com `CryptoHandler.mjs` e verifica a assinatura ECDSA.
6. Somente após a validação consulta o Durable Object para obter as credenciais compartilhadas.

O endereço do nó nunca é fixado no Worker. A assinatura vincula a identidade, o nó, o horário, o propósito e o nonce à solicitação.

A janela temporal limita a validade de uma solicitação assinada; o nonce é gerado para individualizar cada solicitação. Esta versão não mantém armazenamento de nonces já utilizados.

## Resposta

Em caso de sucesso, a rota retorna os servidores ICE emitidos pela Cloudflare e o horário estimado de expiração:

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

O array `iceServers` é retornado conforme recebido da API Cloudflare Realtime TURN. O campo `expiresAt` usa Unix time em milissegundos.

O TTL solicitado à Cloudflare é de 172800 segundos (48 horas), o máximo permitido. O `TurnCredentialStore` armazena a resposta em seu SQLite persistente e devolve a mesma credencial a todas as identidades enquanto ela estiver válida. Quando expira, o objeto gera e armazena uma substituta. A resposta HTTP mantém `Cache-Control: no-store`; o SDK pode armazenar a resposta no `localStorage` e reutilizá-la até `expiresAt`, sem consultar o Worker a cada chamada.

## Configuração e publicação

Requisitos: Node.js e npm disponíveis no ambiente de desenvolvimento.

Instale as dependências:

```bash
npm install
```

Publique o Worker:

```bash
npm run deploy
```

O Wrangler publica o Worker e configura o Durable Object SQLite declarado em `wrangler.toml`. A primeira publicação da migração cria a classe persistente `TurnCredentialStore`.

### Secrets da Cloudflare

Depois de publicar o Worker, configure os dois Secrets no ambiente Cloudflare:

```bash
npx wrangler secret put TURN_KEY_ID
npx wrangler secret put TURN_KEY_API_TOKEN
```

- `TURN_KEY_ID`: identificador da chave TURN criada na Cloudflare.
- `TURN_KEY_API_TOKEN`: segredo da chave TURN.

Esses valores nunca devem ser enviados ao navegador, incluídos no repositório ou armazenados no código do AuthChainJS.

Para desenvolvimento local, use os mesmos nomes em um arquivo local `.dev.vars`, que não deve ser commitado.

## Integração no AuthChainJS

O SDK prepara o objeto assinado usando a chave privada da identidade e envia os campos por `POST`:

```js
const response = await fetch(
    "https://SEU-WORKER.workers.dev/credentials",
    {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify({
            identity_id,
            node_url,
            issued_at,
            nonce,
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

O exemplo pressupõe que o SDK já produziu os campos assinados. A chave privada permanece no cliente; o Worker recebe apenas a assinatura e consulta a chave pública no nó informado.

## Respostas de erro

| HTTP | Significado |
| --- | --- |
| `400` | JSON ou campos inválidos. |
| `401` | Assinatura inválida, expirada ou identidade não resolvida. |
| `404` | Rota inexistente. |
| `405` | Método diferente de POST/OPTIONS. |
| `413` | Corpo acima do limite permitido. |
| `415` | Tipo de conteúdo diferente de JSON. |
| `502` | Falha ao obter ou gerar credenciais TURN, ou Secrets ausentes. |

## Desenvolvimento local

Execute:

```bash
npm run dev
```

A rota local será `http://localhost:8787/credentials`. Ela também exige uma solicitação POST assinada e os Secrets locais.

---

## License

MIT License

Copyright (c) 2026 Lauro Moraes [[AKA Subversivo58]](https://github.com/subversivo58)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
