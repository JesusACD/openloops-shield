import { Actor, Logger, type ActorLike } from 'nanosaas/common'
import { OrgRole } from 'nanosaas/db'
import { Chat } from 'openloops/chats'
import type { InputGuardContext } from 'openloops/guardrails'

export interface TestContextOptions {
    message: string
    userId?: string
    organizationId?: string
    permissions?: string[]
    chatId?: string
    actor?: ActorLike
}

const DEFAULT_ORG_ID = '507f1f77bcf86cd799439099'

export function createTestGuardContext(options: TestContextOptions): InputGuardContext {
    let actor: ActorLike = options.actor ?? Actor.fromClaims({ userId: options.userId ?? 'user_test_1' })

    if (!options.actor && (options.organizationId || options.permissions)) {
        actor = Actor.fromClaims({ userId: options.userId ?? 'user_test_1' }).withOrganization(
            options.organizationId ?? DEFAULT_ORG_ID,
            OrgRole.MEMBER,
            [],
            new Set(options.permissions ?? []),
        )
    }

    const chat = options.chatId
        ? Chat.fromJSON({ _id: options.chatId, organizationId: options.organizationId })
        : Chat.withDefaults('agi', options.organizationId)

    return {
        message: options.message,
        chat,
        actor,
        skillParams: {} as InputGuardContext['skillParams'],
        logger: new Logger(),
    }
}
