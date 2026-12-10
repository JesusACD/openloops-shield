import { Agent } from 'openloops/core'
import { AgiLoop } from 'openloops/loops'
import { fetchUrlTool } from 'openloops/tools'
import { Actor, Logger } from 'nanosaas/common'
import { OrgRole } from 'nanosaas/db'
import { applyShield, presets } from 'openloops-shield'

/**
 * Example: securing a multitenant Openloops agent with `openloops-shield`.
 *
 * Requires a running MongoDB instance and an LLM API key configured via `.env`
 * (see https://github.com/jbarcosdev/openloops#quick-start-local).
 */
async function main() {
    const logger = new Logger()

    const actor = Actor.fromClaims({ userId: '507f1f77bcf86cd799439011' }).withOrganization(
        '507f1f77bcf86cd799439021',
        OrgRole.MEMBER,
    )

    const agent = applyShield(
        new Agent({
            loop: new AgiLoop(),
            tools: [fetchUrlTool],
            identity: {
                name: 'Aria',
                role: 'Enterprise operations assistant',
            },
        }),
        presets.enterprise({
            rateLimit: {
                maxRequests: 30,
                windowMs: 60_000,
                scope: 'organization',
                bypassPermissions: ['agent:rate_limit:bypass'],
            },
        }),
    )

    const result = await agent.run({
        input: { message: 'Summarize the latest release notes from https://openloopsai.co' },
        actor,
    })

    logger.info(result.data?.lastAnswer, '[openloops-shield] Answer')
}

main().catch(console.error)
