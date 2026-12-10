import type { Agent } from 'openloops/core'
import { type Guard, inputGuards } from 'openloops/guardrails'
import {
    blockPii,
    blockPromptInjection,
    blockSecrets,
    createActorRateLimitGuard,
    createPiiGuard,
    createPromptInjectionGuard,
    type ActorRateLimitOptions,
    type InjectionSensitivity,
    type PiiCategory,
} from '../guards'

export interface PresetRateLimitOptions {
    /** Optional multitenant rate-limit guard appended to the preset. */
    rateLimit?: ActorRateLimitOptions
}

export interface EnterprisePresetOptions extends PresetRateLimitOptions {
    /** Prompt-injection sensitivity. Defaults to `'medium'`. */
    injectionSensitivity?: InjectionSensitivity
    /** Include RFC 1918 private IPv4 blocking. Defaults to `true`. */
    blockPrivateIps?: boolean
    /** Include `openloops`'s built-in `blockEmail` guard. Defaults to `true`. */
    blockEmails?: boolean
    /** Include `openloops`'s built-in `blockCard` guard. Defaults to `true`. */
    blockCards?: boolean
}

export interface FintechPresetOptions extends PresetRateLimitOptions {
    /** Prompt-injection sensitivity. Defaults to `'high'`. */
    injectionSensitivity?: InjectionSensitivity
}

export interface SupportPresetOptions extends PresetRateLimitOptions {
    /** Prompt-injection sensitivity. Defaults to `'medium'`. */
    injectionSensitivity?: InjectionSensitivity
    /** Block fenced code blocks using `openloops`'s `inputGuards.blockCode`. Defaults to `true`. */
    blockCode?: boolean
}

/**
 * Curated guardrail bundles that combine `openloops`'s built-in `inputGuards`
 * with `openloops-shield` guards for common SaaS deployments.
 */
export const presets = {
    /**
     * Minimal baseline for any agent: blocks leaked secrets/credentials and prompt injection.
     */
    standard(options: PresetRateLimitOptions = {}): Guard<'input'>[] {
        const guards: Guard<'input'>[] = [
            blockSecrets,
            blockPromptInjection,
        ]
        if (options.rateLimit) {
            guards.push(createActorRateLimitGuard(options.rateLimit))
        }
        return guards
    },

    /**
     * Full DLP + prompt-injection protection for enterprise SaaS agents connected to internal systems.
     * Combines `openloops` built-in card/email guards with secret detection, PII/private-IP blocking,
     * and optional multitenant rate limiting.
     */
    enterprise(options: EnterprisePresetOptions = {}): Guard<'input'>[] {
        const piiCategories: PiiCategory[] = options.blockPrivateIps === false
            ? ['iban', 'ssn', 'phone']
            : ['iban', 'ssn', 'phone', 'private_ip']

        const guards: Guard<'input'>[] = [
            blockSecrets,
            ...(options.blockCards === false ? [] : [inputGuards.blockCard]),
            ...(options.blockEmails === false ? [] : [inputGuards.blockEmail]),
            createPiiGuard({ categories: piiCategories }),
            createPromptInjectionGuard({ sensitivity: options.injectionSensitivity ?? 'medium' }),
        ]

        if (options.rateLimit) {
            guards.push(createActorRateLimitGuard(options.rateLimit))
        }
        return guards
    },

    /**
     * Strict financial compliance bundle: payment cards, IBANs, SSNs, phones, emails,
     * secrets, and high-sensitivity prompt-injection defense.
     */
    fintech(options: FintechPresetOptions = {}): Guard<'input'>[] {
        const guards: Guard<'input'>[] = [
            blockSecrets,
            inputGuards.blockCard,
            inputGuards.blockEmail,
            blockPii,
            createPromptInjectionGuard({ sensitivity: options.injectionSensitivity ?? 'high' }),
        ]

        if (options.rateLimit) {
            guards.push(createActorRateLimitGuard(options.rateLimit))
        }
        return guards
    },

    /**
     * Customer-facing support assistant bundle: blocks payment cards, secrets, fenced code blocks,
     * and prompt-injection attempts while allowing customer contact details.
     */
    support(options: SupportPresetOptions = {}): Guard<'input'>[] {
        const guards: Guard<'input'>[] = [
            blockSecrets,
            inputGuards.blockCard,
            ...(options.blockCode === false ? [] : [inputGuards.blockCode]),
            createPromptInjectionGuard({ sensitivity: options.injectionSensitivity ?? 'medium' }),
        ]

        if (options.rateLimit) {
            guards.push(createActorRateLimitGuard(options.rateLimit))
        }
        return guards
    },
}

/**
 * Registers an ordered list of guards on an Openloops `Agent` and returns the agent
 * for convenient chaining.
 */
export function applyShield<T extends Pick<Agent, 'addGuard'>>(
    agent: T,
    guards: readonly Guard[],
): T {
    for (const guard of guards) {
        agent.addGuard(guard)
    }
    return agent
}
