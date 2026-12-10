export const IBAN_LENGTH_BY_COUNTRY: Readonly<Record<string, number>> = {
    AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22,
    BH: 22, BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22,
    DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18, FO: 18, FR: 27,
    GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28, HR: 21, HU: 28,
    IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20,
    LB: 28, LC: 32, LI: 21, LT: 20, LU: 20, LV: 21, LY: 25, MC: 27,
    MD: 24, ME: 22, MK: 19, MR: 27, MT: 31, MU: 30, NL: 18, NO: 15,
    PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, SA: 24,
    SC: 31, SE: 24, SI: 19, SK: 24, SM: 27, ST: 25, SV: 28, TL: 23,
    TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20,
}

/**
 * Validates an IBAN candidate using ISO 13616 country length and Mod-97 checksum.
 */
export function isValidIban(raw: string): boolean {
    const compact = raw.replace(/[\s-]+/g, '').toUpperCase()
    if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) return false

    const country = compact.slice(0, 2)
    const expectedLength = IBAN_LENGTH_BY_COUNTRY[country]
    if (!expectedLength || compact.length !== expectedLength) return false

    const rearranged = compact.slice(4) + compact.slice(0, 4)
    let remainder = 0

    for (let i = 0; i < rearranged.length; i++) {
        const code = rearranged.charCodeAt(i)
        if (code >= 48 && code <= 57) {
            remainder = (remainder * 10 + (code - 48)) % 97
        } else {
            const expanded = code - 55 // A=10 .. Z=35
            remainder = (remainder * 100 + expanded) % 97
        }
    }

    return remainder === 1
}
