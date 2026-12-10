import { Guard } from 'openloops/guardrails'
import { isLikelyJwt } from '../utils/jwt'

export type SecretCategory =
    | 'openai_api_key'
    | 'anthropic_api_key'
    | 'google_api_key'
    | 'aws_access_key'
    | 'github_token'
    | 'stripe_key'
    | 'slack_token'
    | 'database_uri'
    | 'private_key'
    | 'jwt'

export interface SecretPattern {
    category: string
    pattern: RegExp
    validate?: (match: string) => boolean
}

export interface SecretsGuardOptions {
    /** Guard name recorded in chat traces. Defaults to `'block_secrets'`. */
    name?: string
    /** User-facing reply when a secret is blocked. */
    reply?: string
    /** Optional fixed reference identifier. */
    ref?: string
    /** Subset of built-in secret categories to check. Defaults to all built-in categories. */
    categories?: readonly SecretCategory[]
    /** Additional organization-specific secret matchers. */
    customPatterns?: readonly SecretPattern[]
    /** Regexes whose matching values are ignored (useful for documented placeholder tokens). */
    allowlist?: readonly RegExp[]
}

const DEFAULT_REPLY = 'Please do not share API keys, tokens, passwords, or private keys in this conversation.'

const BUILTIN_PATTERNS: readonly (SecretPattern & { category: SecretCategory })[] = [
    {
        category: 'anthropic_api_key',
        pattern: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g,
    },
    {
        category: 'openai_api_key',
        pattern: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g,
        validate: match => !match.startsWith('sk-ant-'),
    },
    {
        category: 'google_api_key',
        pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    },
    {
        category: 'aws_access_key',
        pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    },
    {
        category: 'github_token',
        pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
    },
    {
        category: 'stripe_key',
        pattern: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,}\b/g,
    },
    {
        category: 'slack_token',
        pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    },
    {
        category: 'database_uri',
        pattern: /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|rediss?):\/\/[^\s:/@]+:[^\s/@]+@[^\s/]+/gi,
    },
    {
        category: 'private_key',
        pattern: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g,
    },
    {
        category: 'jwt',
        pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b/g,
        validate: isLikelyJwt,
    },
]

function isAllowlisted(match: string, allowlist: readonly RegExp[]): boolean {
    return allowlist.some(rule => {
        rule.lastIndex = 0
        return rule.test(match)
    })
}

function findSecretCategory(
    message: string,
    patterns: readonly SecretPattern[],
    allowlist: readonly RegExp[],
): string | undefined {
    for (const rule of patterns) {
        const flags = rule.pattern.flags.includes('g') ? rule.pattern.flags : `${rule.pattern.flags}g`
        const regex = new RegExp(rule.pattern.source, flags)

        for (const match of message.matchAll(regex)) {
            const value = match[0]
            if (!value) continue
            if (isAllowlisted(value, allowlist)) continue
            if (rule.validate && !rule.validate(value)) continue
            return rule.category
        }
    }

    return undefined
}

/**
 * Creates an Openloops input guard that blocks messages containing API keys,
 * cloud credentials, database connection URIs, JWTs, or private keys.
 *
 * The internal trace `reason` records only the matched category — never the secret value itself.
 */
export function createSecretsGuard(options: SecretsGuardOptions = {}): Guard<'input'> {
    const selectedCategories = options.categories ? new Set(options.categories) : undefined
    const activeBuiltins = selectedCategories
        ? BUILTIN_PATTERNS.filter(p => selectedCategories.has(p.category))
        : BUILTIN_PATTERNS
    const patterns: readonly SecretPattern[] = [
        ...activeBuiltins,
        ...(options.customPatterns ?? []),
    ]
    const allowlist = options.allowlist ?? []

    return new Guard({
        name: options.name ?? 'block_secrets',
        description: 'Blocks messages containing API keys, tokens, database credentials, JWTs, or private keys',
        type: 'input',
        reply: options.reply ?? DEFAULT_REPLY,
        ref: options.ref,
        handler: ({ message }) => {
            const category = findSecretCategory(message, patterns, allowlist)
            return category
                ? { passed: false, reason: `Secret detected: ${category}` }
                : { passed: true }
        },
    })
}

/**
 * Ready-made input guard blocking common API keys, cloud tokens, database URIs,
 * JWTs, and PEM private keys before they reach the model or chat history.
 */
export const blockSecrets = createSecretsGuard()
