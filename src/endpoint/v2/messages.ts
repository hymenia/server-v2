import { Hono } from "hono";
import { sql } from "../../db/client.ts";
import { getAuthUser } from "../../services/auth.ts";
import { attachmentsByMessageIds } from "../../services/attachments.ts";
import { sendToActors } from "../../services/hub.ts";
import { loadAuthors, toMessageDto, type MessageRow } from "../../services/message-dto.ts";
import { hasPermission, PERMISSIONS } from "../../services/permissions.ts";

const app = new Hono();

function isValidUuid(value: string): boolean {
    return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

async function getChatSpace(chatId: string): Promise<string | null> {
    const rows = await sql<{ space_id: string }[]>`
        select space_id from "v2".channels
        where id = ${chatId}::uuid and is_archived = false
        limit 1
    `;
    return rows[0]?.space_id ?? null;
}

async function isSpaceMember(spaceId: string, actorId: string): Promise<boolean> {
    const rows = await sql`
        select 1 from "v2".space_members
        where space_id = ${spaceId}::uuid
          and actor_id = ${actorId}::uuid
          and membership_status = 'active'
        limit 1
    `;
    return rows.length > 0;
}

// POST /v2/messages/chats/:chatId
app.post("/chats/:chatId", async c => {
    try {
        const auth = await getAuthUser(c);
        if (!auth) return c.json({ error: "Not authenticated" }, 401);

        const chatId = c.req.param("chatId");
        if (!isValidUuid(chatId)) return c.json({ error: "Invalid chat id" }, 400);

        const spaceId = await getChatSpace(chatId);
        if (!spaceId || !(await isSpaceMember(spaceId, auth.actor.id))) {
            return c.json({ error: "Chat not found" }, 404);
        }

        let body: unknown;
        try {
            body = await c.req.json();
        } catch {
            return c.json({ error: "Invalid request body" }, 400);
        }

        const content =
            typeof (body as { content?: unknown })?.content === "string"
                ? (body as { content: string }).content.trim()
                : "";
        if (content.length < 1 || content.length > 4000) {
            return c.json({ error: "Invalid content" }, 400);
        }

        const replyToId = (body as { replyToId?: unknown })?.replyToId;
        if (replyToId !== undefined && replyToId !== null) {
            return c.json({ error: "Message replies are not implemented", code: "NOT_IMPLEMENTED" }, 501);
        }

        const accountRows = await sql<{ email_verified_at: string | Date | null; moderation_status: number }[]>`
            SELECT email_verified_at, moderation_status
            FROM users
            WHERE id = ${auth.user.id}::uuid
            LIMIT 1
        `;
        const account = accountRows[0];
        if (!account) return c.json({ error: "Not authenticated" }, 401);
        if (account.moderation_status === 1) {
            return c.json({ error: "Your account is limited. You cannot perform this action." }, 403);
        }
        if (
            Deno.env.get("DISABLE_EMAIL_VERIFICATION")?.trim().toLowerCase() !== "true" &&
            !account.email_verified_at
        ) {
            return c.json({ error: "Email verification required to send messages" }, 403);
        }

        const rows = await sql<MessageRow[]>`
            insert into "v2".messages (id, channel_id, author_actor_id, content)
            values (${crypto.randomUUID()}::uuid, ${chatId}::uuid, ${auth.actor.id}::uuid, ${content})
            returning id, channel_id, author_actor_id, content, created_at, edited_at
        `;
        const message = rows[0];
        if (!message) throw new Error("Message insert failed");

        const authors = await loadAuthors([message.author_actor_id]);
        const dto = toMessageDto(message, authors.get(message.author_actor_id));

        const members = await sql<{ actor_id: string }[]>`
            select actor_id from "v2".space_members
            where space_id = ${spaceId}::uuid and membership_status = 'active'
        `;
        sendToActors(
            members.map(m => m.actor_id),
            "message.created",
            dto,
        );

        c.header("Cache-Control", "no-store");
        return c.json({ message: dto }, 201);
    } catch (error) {
        console.error("Message send failed:", error);
        return c.json({ error: "Message send failed" }, 500);
    }
});

// GET /v2/messages/chats/:chatId?before=<iso timestamp>&limit=50
app.get("/chats/:chatId", async c => {
    try {
        const auth = await getAuthUser(c);
        if (!auth) return c.json({ error: "Not authenticated" }, 401);

        const chatId = c.req.param("chatId");
        if (!isValidUuid(chatId)) return c.json({ error: "Invalid chat id" }, 400);

        const spaceId = await getChatSpace(chatId);
        if (!spaceId || !(await isSpaceMember(spaceId, auth.actor.id))) {
            return c.json({ error: "Chat not found" }, 404);
        }

        const limit = Math.min(Math.max(Number(c.req.query("limit") ?? 50) || 50, 1), 100);
        const beforeRaw = c.req.query("before");
        const before = beforeRaw && !Number.isNaN(Date.parse(beforeRaw)) ? new Date(beforeRaw) : null;
        const beforeIdRaw = c.req.query("beforeId");
        const beforeId = beforeIdRaw && isValidUuid(beforeIdRaw) ? beforeIdRaw : null;

        // the composite cursor keeps rows that share a timestamp from being skipped
        const rows = await sql<MessageRow[]>`
            select id, channel_id, author_actor_id, content, created_at, edited_at
            from "v2".messages
            where channel_id = ${chatId}::uuid
              and deleted_at is null
              and (
                ${before}::timestamptz is null
                or (
                  ${beforeId}::uuid is null
                  and created_at < ${before}::timestamptz
                )
                or (
                  ${beforeId}::uuid is not null
                  and (created_at, id) < (${before}::timestamptz, ${beforeId}::uuid)
                )
              )
            order by created_at desc, id desc
            limit ${limit + 1}
        `;

        const hasMore = rows.length > limit;
        const pageRows = hasMore ? rows.slice(0, limit) : rows;
        c.header("Cache-Control", "no-store");
        const [authors, attachments] = await Promise.all([
            loadAuthors(pageRows.map(row => row.author_actor_id)),
            attachmentsByMessageIds(pageRows.map(row => row.id)),
        ]);
        return c.json({
            messages: pageRows.map(row =>
                toMessageDto(row, authors.get(row.author_actor_id), attachments.get(row.id))
            ),
            hasMore,
        });
    } catch (error) {
        console.error("Message list failed:", error);
        return c.json({ error: "Couldn't load messages" }, 500);
    }
});

// PATCH /v2/messages/:messageId
app.patch("/:messageId", async c => {
    try {
        const auth = await getAuthUser(c);
        if (!auth) return c.json({ error: "Not authenticated" }, 401);

        const messageId = c.req.param("messageId");
        if (!isValidUuid(messageId)) return c.json({ error: "Invalid message id" }, 400);

        let body: unknown;
        try {
            body = await c.req.json();
        } catch {
            return c.json({ error: "Invalid request body" }, 400);
        }

        const content =
            typeof (body as { content?: unknown })?.content === "string"
                ? (body as { content: string }).content.trim()
                : "";
        if (content.length < 1 || content.length > 4000) {
            return c.json({ error: "Invalid content" }, 400);
        }

        const found = await sql<{ channel_id: string; author_actor_id: string }[]>`
            select channel_id, author_actor_id from "v2".messages
            where id = ${messageId}::uuid and deleted_at is null
            limit 1
        `;
        const existing = found[0];
        if (!existing) return c.json({ error: "Message not found" }, 404);

        const spaceId = await getChatSpace(existing.channel_id);
        if (!spaceId || !(await isSpaceMember(spaceId, auth.actor.id))) {
            return c.json({ error: "Message not found" }, 404);
        }

        // only the author may edit their own message
        if (existing.author_actor_id !== auth.actor.id) {
            return c.json({ error: "Not allowed" }, 403);
        }

        const rows = await sql<MessageRow[]>`
            update "v2".messages
            set content = ${content}, edited_at = now()
            where id = ${messageId}::uuid and deleted_at is null
            returning id, channel_id, author_actor_id, content, created_at, edited_at
        `;
        const message = rows[0];
        if (!message) return c.json({ error: "Message not found" }, 404);

        const [authors, attachments] = await Promise.all([
            loadAuthors([message.author_actor_id]),
            attachmentsByMessageIds([message.id]),
        ]);
        const dto = toMessageDto(message, authors.get(message.author_actor_id), attachments.get(message.id));

        const members = await sql<{ actor_id: string }[]>`
            select actor_id from "v2".space_members
            where space_id = ${spaceId}::uuid and membership_status = 'active'
        `;
        sendToActors(
            members.map(m => m.actor_id),
            "message.updated",
            dto,
        );

        c.header("Cache-Control", "no-store");
        return c.json({ message: dto });
    } catch (error) {
        console.error("Message edit failed:", error);
        return c.json({ error: "Message edit failed" }, 500);
    }
});

// DELETE /v2/messages/:messageId
app.delete("/:messageId", async c => {
    try {
        const auth = await getAuthUser(c);
        if (!auth) return c.json({ error: "Not authenticated" }, 401);

        const messageId = c.req.param("messageId");
        if (!isValidUuid(messageId)) return c.json({ error: "Invalid message id" }, 400);

        const found = await sql<{ channel_id: string; author_actor_id: string }[]>`
            select channel_id, author_actor_id from "v2".messages
            where id = ${messageId}::uuid and deleted_at is null
            limit 1
        `;
        const existing = found[0];
        if (!existing) return c.json({ error: "Message not found" }, 404);

        const spaceId = await getChatSpace(existing.channel_id);
        if (!spaceId || !(await isSpaceMember(spaceId, auth.actor.id))) {
            return c.json({ error: "Message not found" }, 404);
        }

        // the author may always delete their own message, otherwise messages.delete is required
        if (existing.author_actor_id !== auth.actor.id) {
            if (!(await hasPermission(spaceId, auth.actor.id, PERMISSIONS.messagesDelete))) {
                return c.json({ error: "Not allowed" }, 403);
            }
        }

        const rows = await sql<{ id: string }[]>`
            update "v2".messages
            set deleted_at = now()
            where id = ${messageId}::uuid and deleted_at is null
            returning id
        `;
        if (rows.length !== 1) return c.json({ error: "Message not found" }, 404);

        const members = await sql<{ actor_id: string }[]>`
            select actor_id from "v2".space_members
            where space_id = ${spaceId}::uuid and membership_status = 'active'
        `;
        sendToActors(
            members.map(m => m.actor_id),
            "message.deleted",
            { id: messageId, chatId: existing.channel_id },
        );

        c.header("Cache-Control", "no-store");
        return c.json({ success: true });
    } catch (error) {
        console.error("Message delete failed:", error);
        return c.json({ error: "Message delete failed" }, 500);
    }
});

export default app;
