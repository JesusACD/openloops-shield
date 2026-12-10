# openloops-shield

[![npm version](https://img.shields.io/npm/v/openloops-shield)](https://www.npmjs.com/package/openloops-shield)
[![CI](https://github.com/JesusACD/openloops-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/JesusACD/openloops-shield/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

Enterprise DLP, secret detection, prompt-injection defense, and multitenant rate-limiting guardrails for [`openloops`](https://github.com/jbarcosdev/openloops) AI agents.

All guards are native `openloops/guardrails` `Guard<'input'>` instances: they run deterministically before the model is called, cost zero LLM tokens, integrate directly into Openloops chat traces, and support `.withReply(...)`.

## Installation

```bash
npm install openloops-shield openloops nanosaas
```

Requires Node.js `>= 22.0.0`, `openloops >= 0.25.0`, and `nanosaas >= 0.15.0`. Zero runtime dependencies.

## Quick start

```typescript
import { Agent } from 'openloops/core'
import { AgiLoop } from 'openloops/loops'
import { fetchUrlTool } from 'openloops/tools'
import { Actor } from 'nanosaas/common'
import { OrgRole } from 'nanosaas/db'
import { applyShield, presets } from 'openloops-shield'

const actor = Actor.fromClaims({ userId: '507f1f77bcf86cd799439011' }).withOrganization(
    '507f1f77bcf86cd799439021',
    OrgRole.MEMBER,
)

const agent = applyShield(
    new Agent({
        loop: new AgiLoop(),
        tools: [fetchUrlTool],
    }),
    presets.enterprise({
        rateLimit: {
            maxRequests: 30,
            windowMs: 60_000,
            scope: 'organization',
            bypassPermissions: ['agent:rate_limit:bypass'],
        },
    }),
)

const result = await agent.run({
    input: { message: 'Summarize the latest release notes.' },
    actor,
})
```

## Guards

| Guard / Factory | What it blocks | Notes |
| --- | --- | --- |
| `blockSecrets` / `createSecretsGuard` | API keys (Anthropic, OpenAI, Google, AWS, GitHub, Stripe, Slack), database URIs with credentials, PEM private keys, JWTs | Validates JWT base64url JSON header to avoid false positives; trace `reason` records only the category, never the raw secret. |
| `blockPii` / `createPiiGuard` | IBANs, US SSNs, phone numbers, and optional RFC 1918 private IPv4 addresses | Uses ISO 13616 Mod-97 checksum validation for IBANs and SSA prefix validation for SSNs. Complements `openloops`'s built-in `blockEmail` and `blockCard`. |
| `blockPromptInjection` / `createPromptInjectionGuard` | Instruction overrides (EN/ES), system-prompt extraction, role-delimiter spoofing, jailbreak framing, Unicode bidi/zero-width obfuscation | Weighted heuristic scoring with `sensitivity: 'low' \| 'medium' \| 'high'`, custom thresholds, and custom rules. Zero LLM calls. |
| `createActorRateLimitGuard` | Burst/abuse traffic before tokens are spent | Multitenant scoping by `'user'`, `'organization'`, `'chat'`, or custom `keyResolver`. Supports `nanosaas` `actor.can(...)` bypass permissions and pluggable async `RateLimitStore` (Redis, MongoDB, etc.). |
| `composeGuards` | Multiple `Guard<'input'>` instances evaluated as a single policy | Short-circuits on first block and attributes the inner guard name in traces. |

## Presets

Presets compose `openloops`'s built-in `inputGuards` (`blockCard`, `blockEmail`, `blockCode`) with `openloops-shield` guards:

- **`presets.standard(opts?)`**: `blockSecrets`, `blockPromptInjection`, plus optional `rateLimit`.
- **`presets.enterprise(opts?)`**: `blockSecrets`, `blockCard`, `blockEmail`, `blockPii` (including RFC 1918 private IPs), `blockPromptInjection`, plus optional `rateLimit`.
- **`presets.fintech(opts?)`**: `blockSecrets`, `blockCard`, `blockEmail`, `blockPii`, high-sensitivity `blockPromptInjection`, plus optional `rateLimit`.
- **`presets.support(opts?)`**: `blockSecrets`, `blockCard`, `blockCode`, `blockPromptInjection`, plus optional `rateLimit`.

## Individual usage

### Customizing replies and rules

```typescript
import { Agent } from 'openloops/core'
import { AgiLoop } from 'openloops/loops'
import {
    blockSecrets,
    createPiiGuard,
    createPromptInjectionGuard,
    createActorRateLimitGuard,
    composeGuards,
} from 'openloops-shield/guards'

const agent = new Agent({
    loop: new AgiLoop(),
    guards: [
        blockSecrets.withReply('Never paste credentials in chat.'),
        createPiiGuard({ categories: ['iban', 'ssn', 'private_ip'] }),
        createPromptInjectionGuard({
            sensitivity: 'high',
            customRules: [
                { id: 'erp_dump', pattern: /\bdump_erp_tables\b/i, weight: 4 },
            ],
        }),
        createActorRateLimitGuard({
            maxRequests: 20,
            windowMs: 60_000,
            scope: 'organization',
            bypassPermissions: ['agent:rate_limit:bypass'],
        }),
    ],
})

// Or combine multiple guards into one policy guard:
const securityPolicy = composeGuards({
    name: 'acme_security_policy',
    guards: [blockSecrets, createPiiGuard()],
    reply: 'Your message violates company data-handling rules.',
})
```

### Pluggable distributed rate-limit store

`createActorRateLimitGuard` defaults to a bounded `MemoryRateLimitStore`. For multi-instance deployments, pass any async `RateLimitStore`:

```typescript
import { createActorRateLimitGuard, type RateLimitStore } from 'openloops-shield/guards'

const redisStore: RateLimitStore = {
    async increment(key, windowMs) {
        const count = await redis.incr(key)
        if (count === 1) await redis.pexpire(key, windowMs)
        const ttl = await redis.pttl(key)
        return { count, resetAt: Date.now() + Math.max(ttl, 0) }
    },
}

const rateLimitGuard = createActorRateLimitGuard({
    maxRequests: 60,
    windowMs: 60_000,
    scope: 'organization',
    store: redisStore,
})
```

## Subpath exports

| Import path | Exports |
| --- | --- |
| `openloops-shield` | All guards, factories, stores, presets, and `applyShield` |
| `openloops-shield/guards` | `blockSecrets`, `createSecretsGuard`, `blockPii`, `createPiiGuard`, `blockPromptInjection`, `createPromptInjectionGuard`, `analyzePromptInjection`, `createActorRateLimitGuard`, `MemoryRateLimitStore`, `composeGuards` |
| `openloops-shield/presets` | `presets`, `applyShield` |

## Development

```bash
npm install
npm run typecheck
npm run test
npm run test:coverage
npm run build
```

## License

[Apache-2.0](./LICENSE)
