import { describe, expect, it, vi } from 'vitest'
import {
    createActorRateLimitGuard,
    MemoryRateLimitStore,
    type RateLimitStore,
} from '../src/guards/rate-limit'
import { createTestGuardContext } from './helpers'

describe('createActorRateLimitGuard', () => {
    it('enforces per-user rate limits and resets after window expires', async () => {
        let now = 1_000
        const store = new MemoryRateLimitStore({ now: () => now })
        const guard = createActorRateLimitGuard({
            maxRequests: 2,
            windowMs: 60_000,
            scope: 'user',
            store,
        })

        // User A uses 2 requests, 3rd is blocked
        expect((await guard.run(createTestGuardContext({ message: '1', userId: 'user_a' }))).passed).toBe(true)
        expect((await guard.run(createTestGuardContext({ message: '2', userId: 'user_a' }))).passed).toBe(true)

        const blocked = await guard.run(createTestGuardContext({ message: '3', userId: 'user_a' }))
        expect(blocked.passed).toBe(false)
        expect(blocked.reason).toContain('user:user_a')

        // User B is unaffected (multitenant isolation)
        expect((await guard.run(createTestGuardContext({ message: '1', userId: 'user_b' }))).passed).toBe(true)

        // Advance past window — User A can send again
        now += 60_001
        expect((await guard.run(createTestGuardContext({ message: '4', userId: 'user_a' }))).passed).toBe(true)
    })

    it('shares limits across users in the same organization when scope is organization', async () => {
        const guard = createActorRateLimitGuard({
            maxRequests: 2,
            windowMs: 60_000,
            scope: 'organization',
        })

        const orgOne = '507f1f77bcf86cd799439021'
        const orgTwo = '507f1f77bcf86cd799439022'

        expect((await guard.run(createTestGuardContext({ message: '1', userId: 'u1', organizationId: orgOne }))).passed).toBe(true)
        expect((await guard.run(createTestGuardContext({ message: '2', userId: 'u2', organizationId: orgOne }))).passed).toBe(true)

        const blocked = await guard.run(createTestGuardContext({ message: '3', userId: 'u3', organizationId: orgOne }))
        expect(blocked.passed).toBe(false)
        expect(blocked.reason).toContain(`org:${orgOne}`)

        // Different org passes
        expect((await guard.run(createTestGuardContext({ message: '1', userId: 'u4', organizationId: orgTwo }))).passed).toBe(true)
    })

    it('isolates limits per chat when scope is chat', async () => {
        const guard = createActorRateLimitGuard({
            maxRequests: 1,
            windowMs: 60_000,
            scope: 'chat',
        })

        const chatA = '507f1f77bcf86cd799439011'
        const chatB = '507f1f77bcf86cd799439012'

        expect((await guard.run(createTestGuardContext({ message: '1', userId: 'u1', chatId: chatA }))).passed).toBe(true)
        expect((await guard.run(createTestGuardContext({ message: '2', userId: 'u1', chatId: chatA }))).passed).toBe(false)
        expect((await guard.run(createTestGuardContext({ message: '1', userId: 'u1', chatId: chatB }))).passed).toBe(true)
    })

    it('bypasses rate limit when actor has required nanosaas permissions', async () => {
        const guard = createActorRateLimitGuard({
            maxRequests: 1,
            windowMs: 60_000,
            bypassPermissions: ['agent:rate_limit:bypass'],
        })

        const adminCtx = createTestGuardContext({
            message: 'hi',
            userId: 'admin_1',
            organizationId: '507f1f77bcf86cd799439021',
            permissions: ['agent:rate_limit:bypass'],
        })

        expect((await guard.run(adminCtx)).passed).toBe(true)
        expect((await guard.run(adminCtx)).passed).toBe(true)
        expect((await guard.run(adminCtx)).passed).toBe(true)
    })

    it('supports async external stores and invokes onExceeded callback', async () => {
        const onExceeded = vi.fn()
        const asyncStore: RateLimitStore = {
            increment: vi.fn(async () => ({ count: 5, resetAt: 99_999 })),
        }

        const guard = createActorRateLimitGuard({
            maxRequests: 3,
            windowMs: 10_000,
            store: asyncStore,
            onExceeded,
        })

        const ctx = createTestGuardContext({ message: 'hello', userId: 'u_async' })
        const result = await guard.run(ctx)

        expect(result.passed).toBe(false)
        expect(onExceeded).toHaveBeenCalledOnce()
        expect(onExceeded).toHaveBeenCalledWith({
            key: 'user:u_async',
            count: 5,
            limit: 3,
            resetAt: 99_999,
            context: ctx,
        })
    })

    it('bounds MemoryRateLimitStore capacity via pruning and eviction', () => {
        let now = 0
        const store = new MemoryRateLimitStore({ now: () => now, maxKeys: 2 })

        store.increment('k1', 100)
        store.increment('k2', 100)
        expect(store.size).toBe(2)

        // Adding k3 before expiry evicts oldest (k1)
        store.increment('k3', 100)
        expect(store.size).toBe(2)

        // Advance past expiry and add k4 — expired keys pruned
        now = 200
        store.increment('k4', 100)
        expect(store.size).toBe(1)

        store.clear()
        expect(store.size).toBe(0)
    })

    it('validates maxRequests and windowMs', () => {
        expect(() => createActorRateLimitGuard({ maxRequests: 0, windowMs: 1000 })).toThrow(RangeError)
        expect(() => createActorRateLimitGuard({ maxRequests: 1.5, windowMs: 1000 })).toThrow(RangeError)
        expect(() => createActorRateLimitGuard({ maxRequests: 5, windowMs: 0 })).toThrow(RangeError)
    })
})
