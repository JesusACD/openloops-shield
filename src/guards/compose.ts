import { Guard } from 'openloops/guardrails'

export interface ComposeGuardsOptions {
    /** Unique name for the composite guard. */
    name: string
    /** Ordered list of input guards to evaluate; short-circuits on the first block. */
    guards: readonly Guard<'input'>[]
    /** Optional description for traces and documentation. */
    description?: string
    /** User-facing reply when any inner guard blocks. */
    reply?: string
    /** Optional fixed reference identifier. */
    ref?: string
}

const DEFAULT_REPLY = 'This message could not be processed by the security policy.'

/**
 * Combines multiple `Guard<'input'>` instances into a single named policy guard.
 * Guards run in order and short-circuit on the first failure, attributing the
 * internal trace `reason` to the inner guard that triggered the block.
 */
export function composeGuards(options: ComposeGuardsOptions): Guard<'input'> {
    if (options.guards.length === 0) {
        throw new RangeError('composeGuards requires at least one guard')
    }

    const guards = [...options.guards]

    return new Guard({
        name: options.name,
        description: options.description ?? `Composite guard (${guards.map(g => g.name).join(', ')})`,
        type: 'input',
        reply: options.reply ?? DEFAULT_REPLY,
        ref: options.ref,
        handler: async (context) => {
            for (const guard of guards) {
                const result = await guard.run(context)
                if (!result.passed) {
                    const detail = result.reason ? `: ${result.reason}` : ''
                    return {
                        passed: false,
                        reason: `[${guard.name}]${detail}`,
                    }
                }
            }
            return { passed: true }
        },
    })
}
