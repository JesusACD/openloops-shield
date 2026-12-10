import { Guard } from 'openloops/guardrails'
import { IBAN_LENGTH_BY_COUNTRY, isValidIban } from '../utils/iban'

export type PiiCategory = 'iban' | 'ssn' | 'phone' | 'private_ip'

export interface PiiGuardOptions {
    /** Guard name recorded in chat traces. Defaults to `'block_pii'`. */
    name?: string
    /** User-facing reply when PII is blocked. */
    reply?: string
    /** Optional fixed reference identifier. */
    ref?: string
    /**
     * PII categories to inspect.
     * Defaults to `['iban', 'ssn', 'phone']` (pass `'private_ip'` to also block RFC 1918 internal IPs).
     */
    categories?: readonly PiiCategory[]
}

const DEFAULT_REPLY = 'Please do not share sensitive personal or financial identifiers in this conversation.'
const DEFAULT_CATEGORIES: readonly PiiCategory[] = ['iban', 'ssn', 'phone']

// Prefix anchor for IBAN extraction: 2-letter country code + 2 check digits
const IBAN_START = /\b([A-Z]{2})\d{2}(?=[ -]?[A-Z0-9])/gi

// US Social Security Number in canonical dashed or spaced form (excludes invalid SSA prefixes 000, 666, 900-999)
const SSN_PATTERN = /\b(?!000|666|9\d{2})\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}\b/

// Structured phone numbers: international (+CC / 00CC), parenthesized area code, or 3-3-4 separated
const PHONE_CANDIDATE = /(?:(?:\+|00)[1-9]\d{0,2}[ .-]?(?:\(\d{1,4}\)[ .-]?)?(?:\d{2,4}[ .-]){1,4}\d{2,4}|\(\d{2,4}\)[ .-]?\d{3,4}[ .-]\d{3,4}|\b\d{3}[ .-]\d{3}[ .-]\d{4})\b/g

// RFC 1918 private IPv4 ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
const PRIVATE_IPV4_PATTERN = /\b(?:10(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|172\.(?:1[6-9]|2\d|3[01])(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){2}|192\.168(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){2})\b/

// Common ISO dates (YYYY-MM-DD) to avoid false positives in phone matching
const DATE_PATTERN = /^(?:19|20)\d{2}[-./](?:0[1-9]|1[0-2])[-./](?:0[1-9]|[12]\d|3[01])$/

function hasIban(message: string): boolean {
    for (const match of message.matchAll(IBAN_START)) {
        const startIndex = match.index
        const country = match[1]?.toUpperCase()
        if (startIndex === undefined || !country) continue

        const expectedLength = IBAN_LENGTH_BY_COUNTRY[country]
        if (!expectedLength) continue

        let compact = ''
        let cursor = startIndex

        while (cursor < message.length && compact.length < expectedLength) {
            const ch = message[cursor]!
            if (/[A-Za-z0-9]/.test(ch)) {
                compact += ch
            } else if (ch !== ' ' && ch !== '-') {
                break
            }
            cursor += 1
        }

        if (compact.length !== expectedLength) continue
        // Ensure candidate ends on a non-alphanumeric boundary
        if (cursor < message.length && /[A-Za-z0-9]/.test(message[cursor]!)) continue

        if (isValidIban(compact)) return true
    }
    return false
}

function hasSsn(message: string): boolean {
    return SSN_PATTERN.test(message)
}

function hasPhone(message: string): boolean {
    for (const match of message.matchAll(PHONE_CANDIDATE)) {
        const raw = match[0]?.trim()
        if (!raw) continue
        if (DATE_PATTERN.test(raw)) continue

        // Skip plain IPv4 addresses (4 dot-separated octets without leading '+')
        if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(raw)) continue

        const digits = raw.replace(/\D/g, '')
        const hasInternationalPrefix = raw.startsWith('+') || raw.startsWith('00')
        const hasParentheses = raw.includes('(') && raw.includes(')')

        if (hasInternationalPrefix) {
            if (digits.length >= 10 && digits.length <= 15) return true
        } else if (hasParentheses) {
            if (digits.length >= 9 && digits.length <= 12) return true
        } else if (digits.length === 10) {
            return true
        }
    }
    return false
}

function hasPrivateIp(message: string): boolean {
    return PRIVATE_IPV4_PATTERN.test(message)
}

const DETECTORS: Readonly<Record<PiiCategory, (message: string) => boolean>> = {
    iban: hasIban,
    ssn: hasSsn,
    phone: hasPhone,
    private_ip: hasPrivateIp,
}

/**
 * Creates an Openloops input guard that complements `openloops`'s built-in
 * `blockEmail` and `blockCard` guards with IBAN (Mod-97), SSN, phone number,
 * and optional internal RFC 1918 IP detection.
 */
export function createPiiGuard(options: PiiGuardOptions = {}): Guard<'input'> {
    const categories = options.categories ?? DEFAULT_CATEGORIES

    return new Guard({
        name: options.name ?? 'block_pii',
        description: 'Blocks messages containing sensitive personal or financial identifiers (IBAN, SSN, phone, private IPs)',
        type: 'input',
        reply: options.reply ?? DEFAULT_REPLY,
        ref: options.ref,
        handler: ({ message }) => {
            for (const category of categories) {
                if (DETECTORS[category](message)) {
                    return { passed: false, reason: `PII detected: ${category}` }
                }
            }
            return { passed: true }
        },
    })
}

/**
 * Ready-made input guard blocking IBANs (Mod-97 validated), US SSNs, and phone numbers.
 */
export const blockPii = createPiiGuard()
