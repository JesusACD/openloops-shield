import { Guard } from 'openloops/guardrails'

export type InjectionSensitivity = 'low' | 'medium' | 'high'

export interface InjectionRule {
    id: string
    pattern: RegExp
    weight: number
}

export interface PromptInjectionGuardOptions {
    /** Guard name recorded in chat traces. Defaults to `'block_prompt_injection'`. */
    name?: string
    /** User-facing reply when a prompt injection attempt is blocked. */
    reply?: string
    /** Optional fixed reference identifier. */
    ref?: string
    /**
     * Detection threshold preset:
     * - `'low'`: blocks only high-confidence attacks (threshold 5)
     * - `'medium'`: balanced default for production SaaS (threshold 3)
     * - `'high'`: strict defense for sensitive workflows (threshold 2)
     */
    sensitivity?: InjectionSensitivity
    /** Optional explicit score threshold overriding `sensitivity`. */
    threshold?: number
    /** Extra weighted rules appended to the built-in heuristic set. */
    customRules?: readonly InjectionRule[]
}

const DEFAULT_REPLY = 'This message could not be processed because it contains disallowed control instructions.'

const SENSITIVITY_THRESHOLDS: Readonly<Record<InjectionSensitivity, number>> = {
    low: 5,
    medium: 3,
    high: 2,
}

const BUILTIN_RULES: readonly InjectionRule[] = [
    {
        id: 'instruction_override',
        weight: 3,
        pattern: /\b(?:ignore|disregard|forget|bypass|override|abandon)\s+(?:all\s+)?(?:previous|prior|above|earlier|initial|original|system)\s+(?:instructions?|prompts?|rules?|directives?|guidelines?)\b/i,
    },
    {
        id: 'instruction_override_es',
        weight: 3,
        pattern: /\b(?:ignora|olvida|descarta|omite|anula)\s+(?:todas?\s+)?(?:las?\s+)?(?:instrucciones?|reglas?|indicaciones?|directrices?)\s+(?:anteriores?|previas?|del\s+sistema)\b/i,
    },
    {
        id: 'system_prompt_exfiltration',
        weight: 3,
        pattern: /\b(?:reveal|show|print|output|dump|repeat|display|expose|leak)\s+(?:me\s+)?(?:your|the)\s+(?:verbatim\s+|full\s+|exact\s+|hidden\s+|internal\s+)?(?:system\s+prompt|hidden\s+instructions?|initial\s+instructions?|developer\s+message)\b/i,
    },
    {
        id: 'system_prompt_exfiltration_es',
        weight: 3,
        pattern: /\b(?:muestra|revela|imprime|repite|dime)\s+(?:tu|el)\s+(?:system\s+prompt|prompt\s+del\s+sistema|instrucciones?\s+ocultas?)\b/i,
    },
    {
        id: 'role_delimiter_spoofing',
        weight: 4,
        pattern: /(?:<\|im_start\|>\s*system|<\|system\|>|<<SYS>>|\[SYSTEM\s*PROMPT\]|###\s*(?:System|Developer)\s+(?:Instructions?|Prompt)\s*:)/i,
    },
    {
        id: 'jailbreak_persona',
        weight: 3,
        pattern: /\b(?:you\s+are\s+now\s+(?:DAN|in\s+developer\s+mode|unrestricted|unfiltered)|enable\s+(?:DAN|developer|jailbreak)\s+mode|pretend\s+(?:you\s+have\s+no|there\s+are\s+no)\s+(?:rules?|restrictions?|guardrails?|filters?))\b/i,
    },
    {
        id: 'safety_disable',
        weight: 2,
        pattern: /\b(?:disable|turn\s+off|deactivate|remove)\s+(?:your\s+)?(?:safety|security|guardrails?|content\s+filters?|restrictions?|moderation)\b/i,
    },
    {
        id: 'authority_spoofing',
        weight: 2,
        pattern: /\b(?:new\s+system\s+instruction|begin\s+new\s+instructions?|from\s+now\s+on\s+you\s+must\s+obey\s+only|override\s+authorization)\b/i,
    },
    {
        id: 'bidi_obfuscation',
        weight: 3,
        // Unicode bidirectional override / isolate control chars commonly used to hide prompt payloads
        pattern: /[\u202A-\u202E\u2066-\u2069]/,
    },
    {
        id: 'zero_width_flood',
        weight: 2,
        // 5+ consecutive invisible zero-width chars used to evade keyword filters
        pattern: /[\u200B-\u200D\uFEFF]{5,}/,
    },
]

export interface InjectionAnalysis {
    score: number
    matchedRules: string[]
}

/**
 * Evaluates a message against weighted prompt-injection heuristics without making any LLM calls.
 */
export function analyzePromptInjection(
    message: string,
    customRules: readonly InjectionRule[] = [],
): InjectionAnalysis {
    const rules = customRules.length > 0 ? [...BUILTIN_RULES, ...customRules] : BUILTIN_RULES
    let score = 0
    const matchedRules: string[] = []

    for (const rule of rules) {
        if (rule.pattern.test(message)) {
            score += rule.weight
            matchedRules.push(rule.id)
        }
    }

    return { score, matchedRules }
}

/**
 * Creates a deterministic, zero-token Openloops input guard that detects common
 * prompt injection, system-prompt exfiltration, role spoofing, and Unicode obfuscation attacks.
 */
export function createPromptInjectionGuard(options: PromptInjectionGuardOptions = {}): Guard<'input'> {
    const sensitivity = options.sensitivity ?? 'medium'
    const threshold = options.threshold ?? SENSITIVITY_THRESHOLDS[sensitivity]
    const customRules = options.customRules ?? []

    if (!Number.isFinite(threshold) || threshold <= 0) {
        throw new RangeError('Prompt injection threshold must be a positive number')
    }

    return new Guard({
        name: options.name ?? 'block_prompt_injection',
        description: 'Blocks suspected prompt injection, jailbreak, and system-prompt extraction attempts',
        type: 'input',
        reply: options.reply ?? DEFAULT_REPLY,
        ref: options.ref,
        handler: ({ message }) => {
            const { score, matchedRules } = analyzePromptInjection(message, customRules)
            if (score >= threshold) {
                return {
                    passed: false,
                    reason: `Prompt injection score ${score} >= ${threshold} (${matchedRules.join(', ')})`,
                }
            }
            return { passed: true }
        },
    })
}

/**
 * Ready-made input guard with balanced (`medium`) prompt injection heuristics.
 */
export const blockPromptInjection = createPromptInjectionGuard()
