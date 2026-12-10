import { Guard, type InputGuardContext } from 'openloops/guardrails'

export type RateLimitScope = 'user' | 'organization' | 'chat'

export interface RateLimitDecision {
    count: number
    resetAt: number
}

/**
 * Pluggable counter backend for `createActorRateLimitGuard`.
 * Implement this interface with Redis, MongoDB, or Upstash for multi-instance deployments.
 */
export interface RateLimitStore {
    increment(key: string, windowMs: number): Promise<RateLimitDecision> | RateLimitDecision
}

export interface MemoryRateLimitStoreOptions {
    /** Clock function for deterministic testing. Defaults to `Date.now`. */
    now?: () => number
    /** Maximum tracked keys before evicting expired/oldest entries. Defaults to `10_000`. */
    maxKeys?: number
}

interface Bucket {
    count: number
    resetAt: number
}

/**
 * Bounded in-memory fixed-window store suitable for single-instance services and tests.
 */
export class MemoryRateLimitStore implements RateLimitStore {
    private readonly buckets = new Map<string, Bucket>()
    private readonly now: () => number
    private readonly maxKeys: number

    constructor(options: MemoryRateLimitStoreOptions = {}) {
        this.now = options.now ?? (() => Date.now())
        this.maxKeys = options.maxKeys ?? 10_000
    }

    increment(key: string, windowMs: number): RateLimitDecision {
        const currentTime = this.now()
        const existing = this.buckets.get(key)

        if (existing && existing.resetAt > currentTime) {
            existing.count += 1
            return { count: existing.count, resetAt: existing.resetAt }
        }

        if (this.buckets.size >= this.maxKeys) {
            this.prune(currentTime)
        }

        const bucket: Bucket = { count: 1, resetAt: currentTime + windowMs }
        this.buckets.set(key, bucket)
        return { count: bucket.count, resetAt: bucket.resetAt }
    }

    clear(): void {
        this.buckets.clear()
    }

    get size(): number {
        return this.buckets.size
    }

    private prune(currentTime: number): void {
        for (const [key, bucket] of this.buckets) {
            if (bucket.resetAt <= currentTime) {
                this.buckets.delete(key)
            }
        }

        // If still at capacity after removing expired keys, evict the oldest entry (Map insertion order)
        if (this.buckets.size >= this.maxKeys) {
            const oldestKey = this.buckets.keys().next().value
            if (oldestKey !== undefined) {
                this.buckets.delete(oldestKey)
            }
        }
    }
}

export interface ActorRateLimitOptions {
    /** Maximum allowed messages per window. */
    maxRequests: number
    /** Window duration in milliseconds. */
    windowMs: number
    /**
     * Multitenant key scope:
     * - `'user'`: isolates limits per `actor.userId` (default)
     * - `'organization'`: isolates limits per `actor.activeOrganizationId` (falls back to `chat.organizationId`, then `actor.userId`)
     * - `'chat'`: isolates limits per `chat._id` (falls back to `actor.userId`)
     */
    scope?: RateLimitScope
    /** Custom key extractor overriding `scope`. */
    keyResolver?: (context: InputGuardContext) => string
    /** Counter storage backend. Defaults to an internal `MemoryRateLimitStore`. */
    store?: RateLimitStore
    /**
     * Optional `nanosaas` permission(s) that bypass rate limiting when `actor.can(...)` returns true.
     */
    bypassPermissions?: readonly string[]
    /** Guard name recorded in chat traces. Defaults to `'actor_rate_limit'`. */
    name?: string
    /** User-facing reply when the limit is exceeded. */
    reply?: string
    /** Optional fixed reference identifier. */
    ref?: string
    /** Optional callback invoked whenever a request is throttled (e.g. metrics or alerting). */
    onExceeded?: (info: { key: string; count: number; limit: number; resetAt: number; context: InputGuardContext }) => void | Promise<void>
}

const DEFAULT_REPLY = 'You have reached the message rate limit. Please wait a moment and try again.'

function resolveScopeKey(context: InputGuardContext, scope: RateLimitScope): string {
    const userId = context.actor.userId ?? 'anonymous'

    if (scope === 'organization') {
        const orgId = context.actor.activeOrganizationId ?? context.chat.organizationId?.toString()
        return orgId ? `org:${orgId}` : `user:${userId}`
    }

    if (scope === 'chat') {
        const chatId = context.chat._id?.toString()
        return chatId ? `chat:${chatId}` : `user:${userId}`
    }

    return `user:${userId}`
}

/**
 * Creates a multitenant Openloops input guard that rate-limits incoming messages
 * per user, organization, or chat before any LLM tokens are spent.
 */
export function createActorRateLimitGuard(options: ActorRateLimitOptions): Guard<'input'> {
    if (!Number.isInteger(options.maxRequests) || options.maxRequests <= 0) {
        throw new RangeError('maxRequests must be a positive integer')
    }
    if (!Number.isFinite(options.windowMs) || options.windowMs <= 0) {
        throw new RangeError('windowMs must be a positive number')
    }

    const scope = options.scope ?? 'user'
    const store = options.store ?? new MemoryRateLimitStore()
    const bypassPermissions = options.bypassPermissions ?? []

    return new Guard({
        name: options.name ?? 'actor_rate_limit',
        description: `Limits incoming messages to ${options.maxRequests} per ${options.windowMs}ms scoped by ${scope}`,
        type: 'input',
        reply: options.reply ?? DEFAULT_REPLY,
        ref: options.ref,
        handler: async (context) => {
            if (bypassPermissions.length > 0 && context.actor.can(...bypassPermissions)) {
                return { passed: true }
            }

            const key = options.keyResolver
                ? options.keyResolver(context)
                : resolveScopeKey(context, scope)

            const { count, resetAt } = await store.increment(key, options.windowMs)

            if (count > options.maxRequests) {
                if (options.onExceeded) {
                    await options.onExceeded({
                        key,
                        count,
                        limit: options.maxRequests,
                        resetAt,
                        context,
                    })
                }
                return {
                    passed: false,
                    reason: `Rate limit exceeded for ${key}: ${count}/${options.maxRequests}`,
                }
            }

            return { passed: true }
        },
    })
}
