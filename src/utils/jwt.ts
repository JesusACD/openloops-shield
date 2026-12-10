/**
 * Checks whether a dot-separated token is a structurally valid JWT by decoding
 * its base64url header and verifying it parses to a JSON object with an `alg` claim.
 */
export function isLikelyJwt(token: string): boolean {
    const parts = token.split('.')
    if (parts.length !== 3) return false

    const [headerB64, payloadB64, signatureB64] = parts
    if (!headerB64 || !payloadB64 || !signatureB64) return false
    if (signatureB64.length < 16) return false

    try {
        const headerJson = Buffer.from(headerB64, 'base64url').toString('utf8')
        const header: unknown = JSON.parse(headerJson)
        if (typeof header !== 'object' || header === null || Array.isArray(header)) {
            return false
        }
        const record = header as Record<string, unknown>
        return typeof record.alg === 'string' && record.alg.length >= 2 && record.alg.length <= 20
    } catch {
        return false
    }
}
