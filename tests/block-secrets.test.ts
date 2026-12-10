import { describe, expect, it } from 'vitest'
import { blockSecrets, createSecretsGuard } from '../src/guards/block-secrets'
import { createTestGuardContext } from './helpers'

function makeFakeJwt(header: Record<string, unknown>, payload: Record<string, unknown>): string {
    const h = Buffer.from(JSON.stringify(header)).toString('base64url')
    const p = Buffer.from(JSON.stringify(payload)).toString('base64url')
    return `${h}.${p}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c`
}

describe('blockSecrets / createSecretsGuard', () => {
    // Synthetic fixtures are assembled dynamically so static secret scanners do not flag test files.
    const secretSamples: Array<[string, string]> = [
        ['anthropic_api_key', `Use ${['sk', 'ant', 'api03', 'abcdefghijklmnopqrstuvwxyz123456'].join('-')} for staging`],
        ['openai_api_key', `My key is ${['sk', 'proj', 'abcdefghijklmnopqrstuvwxyz123456'].join('-')}`],
        ['google_api_key', `GEMINI_KEY=${'AIza' + 'SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q'}`],
        ['aws_access_key', `AWS_ACCESS_KEY_ID=${'AKIA' + 'IOSFODNN7EXAMPLE'}`],
        ['github_token', `Token: ${'ghp' + '_1234567890abcdef1234567890abcdef1234'}`],
        ['github_token', `PAT: ${'github_pat' + '_11AAAAAA0123456789abcdef_XYZ123456789'}`],
        ['stripe_key', `Stripe secret ${['sk', 'live', '51H8abcdef1234567890abcdef'].join('_')}`],
        ['slack_token', `Bot token ${['xoxb', '123456789012', '123456789012', 'abcdefghijklmnop'].join('-')}`],
        ['database_uri', `Connect to ${'mongodb+srv://'}admin:s3cr3tPass@cluster0.example.mongodb.net/app`],
        ['database_uri', `${'postgresql://'}appuser:topsecret@db.internal:5432/prod`],
        ['private_key', `Here is my cert:\n${'-----BEGIN ' + 'RSA PRIVATE KEY-----'}\nMIIEpAIBAAKCAQEA`],
        ['jwt', `Authorization: Bearer ${makeFakeJwt({ alg: 'HS256', typ: 'JWT' }, { sub: '1234567890' })}`],
    ]

    it.each(secretSamples)('blocks %s without echoing the raw secret in reason', async (category, message) => {
        const result = await blockSecrets.run(createTestGuardContext({ message }))

        expect(result.passed).toBe(false)
        expect(result.reason).toBe(`Secret detected: ${category}`)
        expect(result.reason).not.toContain('s3cr3tPass')
        expect(result.reason).not.toContain('AKIAIOSFODNN7EXAMPLE')
        expect(result.reason).not.toContain('sk-ant-')
    })

    it('allows normal messages, non-credential URLs, and non-JWT dotted tokens', async () => {
        const safeMessages = [
            'What is the status of order #9918231?',
            'Read docs at https://openloopsai.co/docs/guardrails',
            'mongodb://localhost:27017/openloops (no credentials)',
            'Token format is eyJnotjsonhere123.eyJnotjsonhere123.abcdefghijklmnopqr',
            'Our SKU is sk-12345 and release version is 2.4.1',
        ]

        for (const message of safeMessages) {
            const result = await blockSecrets.run(createTestGuardContext({ message }))
            expect(result.passed, `Expected safe message to pass: "${message}"`).toBe(true)
        }
    })

    it('supports category filtering, allowlists, custom patterns, and withReply()', async () => {
        const guard = createSecretsGuard({
            categories: ['aws_access_key'],
            allowlist: [/AKIAIOSFODNN7EXAMPLE/],
            customPatterns: [
                {
                    category: 'acme_internal_token',
                    pattern: /\bacme_tok_[a-z0-9]{16}\b/g,
                },
            ],
        }).withReply('Custom secret policy reply.')

        expect(guard.reply).toBe('Custom secret policy reply.')

        // Allowlisted AWS example key passes
        expect((await guard.run(createTestGuardContext({ message: 'Example: AKIAIOSFODNN7EXAMPLE' }))).passed).toBe(true)

        // Category not enabled passes
        expect((await guard.run(createTestGuardContext({ message: ['sk', 'proj', 'abcdefghijklmnopqrstuvwxyz123456'].join('-') }))).passed).toBe(true)

        // Custom pattern blocks
        const blocked = await guard.run(createTestGuardContext({ message: 'Use acme_tok_abcdef1234567890' }))
        expect(blocked).toEqual({ passed: false, reason: 'Secret detected: acme_internal_token' })
    })
})
