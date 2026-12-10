import { describe, expect, it } from 'vitest'
import { blockPii, createPiiGuard } from '../src/guards/block-pii'
import { isValidIban } from '../src/utils/iban'
import { createTestGuardContext } from './helpers'

describe('isValidIban', () => {
    it('validates real ISO 13616 IBAN checksums across countries', () => {
        expect(isValidIban('DE89 3704 0044 0532 0130 00')).toBe(true)
        expect(isValidIban('ES91 2100 0418 4502 0005 1332')).toBe(true)
        expect(isValidIban('GB29 NWBK 6016 1331 9268 19')).toBe(true)
        expect(isValidIban('NL91ABNA0417164300')).toBe(true)
    })

    it('rejects malformed or wrong-checksum IBAN candidates', () => {
        expect(isValidIban('DE89 3704 0044 0532 0130 01')).toBe(false)
        expect(isValidIban('ES00 2100 0418 4502 0005 1332')).toBe(false)
        expect(isValidIban('XX91 2100 0418 4502 0005 1332')).toBe(false)
        expect(isValidIban('DE8937040044')).toBe(false)
    })
})

describe('blockPii / createPiiGuard', () => {
    it('blocks valid IBANs while ignoring strings with invalid Mod-97 checksums', async () => {
        const blocked = await blockPii.run(createTestGuardContext({
            message: 'Wire funds to ES91 2100 0418 4502 0005 1332 please.',
        }))
        expect(blocked).toEqual({ passed: false, reason: 'PII detected: iban' })

        const invalidChecksum = await blockPii.run(createTestGuardContext({
            message: 'Tracking reference ES91 2100 0418 4502 0005 1333 is pending.',
        }))
        expect(invalidChecksum.passed).toBe(true)
    })

    it('blocks valid US SSNs while ignoring invalid SSA area prefixes', async () => {
        const blocked = await blockPii.run(createTestGuardContext({
            message: 'Applicant SSN is 123-45-6789.',
        }))
        expect(blocked).toEqual({ passed: false, reason: 'PII detected: ssn' })

        const invalidPrefix = await blockPii.run(createTestGuardContext({
            message: 'Part numbers 000-12-3456 and 666-12-3456 and 912-34-5678 are in stock.',
        }))
        expect(invalidPrefix.passed).toBe(true)
    })

    it('blocks phone numbers while leaving dates, IPv4s, and plain numeric IDs alone', async () => {
        const blockedIntl = await blockPii.run(createTestGuardContext({
            message: 'Call me at +1 415-555-0199 tomorrow.',
        }))
        expect(blockedIntl).toEqual({ passed: false, reason: 'PII detected: phone' })

        const blockedLocal = await blockPii.run(createTestGuardContext({
            message: 'Reach support at (415) 555-0199.',
        }))
        expect(blockedLocal).toEqual({ passed: false, reason: 'PII detected: phone' })

        const safeMessages = [
            'Invoice date is 2026-12-10 and due 2027-01-15.',
            'Order number 9876543210 was shipped.',
            'DNS resolver is 8.8.8.8 and gateway 1.1.1.1.',
        ]
        for (const message of safeMessages) {
            expect((await blockPii.run(createTestGuardContext({ message }))).passed).toBe(true)
        }
    })

    it('blocks RFC 1918 private IPs when private_ip category is enabled', async () => {
        const guard = createPiiGuard({ categories: ['private_ip'] })

        for (const ip of ['10.0.4.25', '172.16.0.1', '172.31.255.254', '192.168.1.42']) {
            const res = await guard.run(createTestGuardContext({ message: `Connect to ${ip}:5432` }))
            expect(res).toEqual({ passed: false, reason: 'PII detected: private_ip' })
        }

        for (const publicIp of ['8.8.8.8', '172.32.0.1', '172.15.255.255', '192.169.1.1']) {
            const res = await guard.run(createTestGuardContext({ message: `Public endpoint ${publicIp}` }))
            expect(res.passed).toBe(true)
        }
    })
})
