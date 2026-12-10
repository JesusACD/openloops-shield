import { describe, expect, it, vi } from 'vitest'
import { Agent } from 'openloops/core'
import { AgiLoop } from 'openloops/loops'
import { Guard } from 'openloops/guardrails'
import { applyShield, presets } from '../src'

describe('Openloops Agent integration', () => {
    it('registers preset guards onto a real Openloops Agent instance and returns the agent', () => {
        const agent = new Agent({ loop: new AgiLoop() })
        const addGuardSpy = vi.spyOn(agent, 'addGuard')

        const guards = presets.enterprise({
            rateLimit: { maxRequests: 20, windowMs: 60_000, scope: 'organization' },
        })

        const returned = applyShield(agent, guards)

        expect(returned).toBe(agent)
        expect(addGuardSpy).toHaveBeenCalledTimes(guards.length)

        for (const guard of guards) {
            expect(guard).toBeInstanceOf(Guard)
            expect(guard.type).toBe('input')
            expect(guard.ref).toBeTruthy()
            expect(addGuardSpy).toHaveBeenCalledWith(guard)
        }
    })
})
