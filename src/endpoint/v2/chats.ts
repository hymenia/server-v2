import type { Context } from "hono";
import { Hono } from "hono";
import { SERVER_ORIGIN } from "../../config/server.ts";
import { sql } from "../../db/client.ts";
import { getAuthUser } from "../../services/auth.ts";
import {
    createStorageKey,
    decodeFileName,
    MAX_ATTACHMENT_BYTES,
    normalizeMimeType,
    readLimitedUpload,
    removeAttachmentFile,
    toAttachmentDto,
    writeAttachmentFile,
} from "../../services/attachments.ts";
import { createSignedEvent } from "../../services/federation.ts";
import { sendToActors } from "../../services/hub.ts";
import { loadAuthors, toMessageDto, type MessageRow } from "../../services/message-dto.ts";
import { hasPermission, hasPermissionTx, PERMISSIONS } from "../../services/permissions.ts";

const app = new Hono();

const MAX_BODY_SIZE = 16 * 1024;

type AccessMode = "inherited" | "restricted" | "public";

interface ChatRow {
    id: string;
    space_id: string;
    parent_id: string | null;
    name: string;
    description: string | null;
    position: number;
    access_mode: string;
    created_by_actor_id: string;
    is_archived: boolean;
    created_at: string | Date;
    updated_at: string | Date;
}

interface ChatBody {
    name?: unknown;
    type?: unknown;
    description?: unknown;
    parentId?: unknown;
    position?: unknown;
    accessMode?: unknown;
}

class ForbiddenError extends Error {
    constructor(message = "forbidden") {
        super(message);
        this.name = "ForbiddenError";
    }
}

function toChatDto(row: ChatRow) {
    return {
        id: row.id,
        spaceId: row.space_id,
        type: "text",
        parentId: row.parent_id,
        name: row.name,
        description: row.description,
        position: row.position,
        accessMode: row.access_mode,
        createdByActorId: row.created_by_actor_id,
        isArchived: row.is_archived,
        createdAt: new Date(row.created_at).toISOString(),
        updatedAt: new Date(row.updated_at).toISOString(),
    };
}

function isValidUuid(value: string): boolean {
    return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

function isValidName(value: unknown): value is string {
    return typeof value === "string" && value.trim().length >= 1 && value.trim().length <= 100;
}

function isValidDescription(value: unknown): value is string | null {
    return value === null || (typeof value === "string" && value.length <= 2000);
}

function isValidAccessMode(value: unknown): value is AccessMode {
    return value === "inherited" || value === "restricted" || value === "public";
}

function isValidPosition(value: unknown): value is number {
    return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

async function readBody(c: Context): Promise<ChatBody | null> {
    const raw = await c.req.text();

    if (new TextEncoder().encode(raw).length > MAX_BODY_SIZE) {
        return null;
    }

    try {
        const body: unknown = JSON.parse(raw);
        if (typeof body !== "object" || body === null || Array.isArray(body)) {
            return null;
        }
        return body as ChatBody;
    } catch {
        return null;
    }
}

async function isSpaceMember(spaceId: string, actorId: string, tx?: unknown): Promise<boolean> {
    const db = (tx ?? sql) as (strings: TemplateStringsArray, ...values: unknown[]) => Promise<unknown[]>;

    const rows = await db`
        select 1
        from "v2".space_members
        where space_id = ${spaceId}::uuid
          and actor_id = ${actorId}::uuid
          and membership_status = 'active'
        limit 1
    `;
    return rows.length > 0;
}

async function getChat(chatId: string): Promise<ChatRow | null> {
    const rows = await sql<ChatRow[]>`
        select
            id,
            space_id,
            parent_id,
            name,
            description,
            position,
            access_mode,
            created_by_actor_id,
            is_archived,
            created_at,
            updated_at
        from "v2".channels
        where id = ${chatId}::uuid
          and is_archived = false
        limit 1
    `;
    return rows[0] ?? null;
}

// POST /v2/chats/:chatId/attachments
app.post("/:chatId/attachments", async c => {
    try {
        const auth = await getAuthUser(c);
        if (!auth) return c.json({ error: "Not authenticated" }, 401);

        const chatId = c.req.param("chatId");
        if (!isValidUuid(chatId)) return c.json({ error: "Invalid chat id" }, 400);

        const chat = await getChat(chatId);
        if (!chat) {
            return c.json({ error: "Chat not found" }, 404);
        }
        if (!(await isSpaceMember(chat.space_id, auth.actor.id))) {
            return c.json({ error: "Chat not found" }, 404);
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
            return c.json({ error: "Email verification required to send attachments" }, 403);
        }

        const [authors, members] = await Promise.all([
            loadAuthors([auth.actor.id]),
            sql<{ actor_id: string }[]>`
                SELECT actor_id
                FROM "v2".space_members
                WHERE space_id = ${chat.space_id}::uuid
                  AND membership_status = 'active'
            `,
        ]);

        const contentType = c.req.header("content-type")?.split(";", 1)[0].trim().toLowerCase();
        if (contentType !== "application/octet-stream") {
            return c.json({ error: "Content-Type must be application/octet-stream" }, 415);
        }

        const upload = await readLimitedUpload(c.req.raw);
        if (upload.tooLarge) {
            return c.json({ error: `Attachments are limited to ${MAX_ATTACHMENT_BYTES / 1_000_000} MB` }, 413);
        }
        if (upload.bytes.length === 0) {
            return c.json({ error: "Attachment body is required" }, 400);
        }

        const originalName = decodeFileName(c.req.header("x-file-name"));
        const mimeType = normalizeMimeType(c.req.header("x-file-type"));

        const messageId = crypto.randomUUID();
        const attachmentId = crypto.randomUUID();
        const storageKey = createStorageKey(originalName);

        let message: MessageRow;
        try {
            await writeAttachmentFile(storageKey, upload.bytes);
            const rows = await sql.begin(async tx => {
                const inserted = await tx<MessageRow[]>`
                    INSERT INTO "v2".messages (id, channel_id, author_actor_id, content)
                    VALUES (
                        ${messageId}::uuid,
                        ${chatId}::uuid,
                        ${auth.actor.id}::uuid,
                        ''
                    )
                    RETURNING id, channel_id, author_actor_id, content, created_at, edited_at
                `;
                const created = inserted[0];
                if (!created) throw new Error("Attachment message insert failed");

                await tx`
                    INSERT INTO "v2".attachments (
                        id, message_id, uploader_actor_id, original_name, mime_type, size_bytes, storage_key
                    )
                    VALUES (
                        ${attachmentId}::uuid,
                        ${messageId}::uuid,
                        ${auth.actor.id}::uuid,
                        ${originalName},
                        ${mimeType},
                        ${upload.bytes.length},
                        ${storageKey}
                    )
                `;

                return created;
            });
            message = rows;
        } catch (error) {
            try {
                await removeAttachmentFile(storageKey);
            } catch (cleanupError) {
                console.error("Could not remove failed attachment upload:", cleanupError);
            }
            throw error;
        }

        const attachment = toAttachmentDto({
            id: attachmentId,
            message_id: message.id,
            original_name: originalName,
            mime_type: mimeType,
            size_bytes: upload.bytes.length,
            storage_key: storageKey,
            created_at: message.created_at,
        });
        const dto = toMessageDto(message, authors.get(auth.actor.id), [attachment]);

        sendToActors(
            members.map(member => member.actor_id),
            "message.created",
            dto,
        );

        c.header("Cache-Control", "no-store");
        return c.json({ message: dto }, 201);
    } catch (error) {
        console.error("Attachment upload failed:", error);
        return c.json({ error: "Attachment upload failed" }, 500);
    }
});

// POST /v2/spaces/:spaceId/chats
app.post("/spaces/:spaceId/chats", async c => {
    try {
        const auth = await getAuthUser(c);
        if (!auth) {
            return c.json({ error: "Not authenticated" }, 401);
        }

        const spaceId = c.req.param("spaceId");
        if (!isValidUuid(spaceId)) {
            return c.json({ error: "Invalid space id" }, 400);
        }

        if (!(await isSpaceMember(spaceId, auth.actor.id))) {
            return c.json({ error: "Space not found" }, 404);
        }

        if (!(await hasPermission(spaceId, auth.actor.id, PERMISSIONS.channelsCreate))) {
            return c.json({ error: "Not allowed" }, 403);
        }

        const body = await readBody(c);
        if (!body) {
            return c.json({ error: "Invalid request body" }, 400);
        }

        if (body.type !== undefined && body.type !== "text" && body.type !== "voice") {
            return c.json({ error: "Invalid chat type" }, 400);
        }
        if (body.type === "voice") {
            return c.json({ error: "Voice chats are not implemented", code: "NOT_IMPLEMENTED" }, 501);
        }

        const name = typeof body.name === "string" ? body.name.trim() : "";
        const description = body.description === undefined ? null : body.description;
        const position = body.position === undefined ? 0 : body.position;
        const accessMode = body.accessMode === undefined ? "inherited" : body.accessMode;

        if (!isValidName(name)) {
            return c.json({ error: "Invalid chat name" }, 400);
        }
        if (!isValidDescription(description)) {
            return c.json({ error: "Invalid description" }, 400);
        }

        let parentId: string | null = null;
        if (body.parentId !== undefined && body.parentId !== null) {
            if (typeof body.parentId !== "string" || !isValidUuid(body.parentId)) {
                return c.json({ error: "Invalid parent id" }, 400);
            }
            parentId = body.parentId;
        }

        if (!isValidPosition(position)) {
            return c.json({ error: "Invalid position" }, 400);
        }
        if (!isValidAccessMode(accessMode)) {
            return c.json({ error: "Invalid access mode" }, 400);
        }

        const chatId = crypto.randomUUID();
        const eventId = crypto.randomUUID();
        const federationUri = SERVER_ORIGIN + "/chats/" + chatId;

        const chat = await sql.begin(async tx => {
            if (parentId) {
                const parent = await tx`
                    select id
                    from "v2".channels
                    where id = ${parentId}::uuid
                      and space_id = ${spaceId}::uuid
                      and is_archived = false
                    limit 1
                `;
                if (parent.length === 0) {
                    return null;
                }
            }

            const rows = await tx<ChatRow[]>`
                insert into "v2".channels (
                    id,
                    space_id,
                    parent_id,
                    name,
                    description,
                    position,
                    access_mode,
                    created_by_actor_id
                )
                values (
                    ${chatId}::uuid,
                    ${spaceId}::uuid,
                    ${parentId}::uuid,
                    ${name},
                    ${description},
                    ${position},
                    ${accessMode},
                    ${auth.actor.id}::uuid
                )
                returning *
            `;

            const created = rows[0];
            if (!created) throw new Error("Chat creation failed");

            const signedEvent = await createSignedEvent("chat.created", eventId, federationUri, auth.actor.actor_uri, {
                chat_id: chatId,
                space_id: spaceId,
                parent_id: parentId,
                name,
                description,
                position,
                access_mode: accessMode,
                created_by: auth.actor.actor_uri,
            });

            await tx`
                insert into "v2".federation_outbox (
                    event_id, event_type, object_uri, actor_uri, payload
                )
                values (
                    ${eventId}::uuid,
                    'chat.created',
                    ${federationUri},
                    ${auth.actor.actor_uri},
                    ${tx.json(signedEvent)}
                )
            `;

            return created;
        });

        if (!chat) {
            return c.json({ error: "Parent chat not found" }, 404);
        }

        c.header("Cache-Control", "no-store");
        return c.json({ chat: toChatDto(chat) }, 201);
    } catch (error) {
        console.error("Chat creation failed:", error);
        return c.json({ error: "Chat creation failed" }, 500);
    }
});

// GET /v2/spaces/:spaceId/chats
app.get("/spaces/:spaceId/chats", async c => {
    try {
        const auth = await getAuthUser(c);
        if (!auth) {
            return c.json({ error: "Not authenticated" }, 401);
        }

        const spaceId = c.req.param("spaceId");
        if (!isValidUuid(spaceId)) {
            return c.json({ error: "Invalid space id" }, 400);
        }

        if (!(await isSpaceMember(spaceId, auth.actor.id))) {
            return c.json({ error: "Space not found" }, 404);
        }

        const chats = await sql<ChatRow[]>`
            select
                id,
                space_id,
                parent_id,
                name,
                description,
                position,
                access_mode,
                created_by_actor_id,
                is_archived,
                created_at,
                updated_at
            from "v2".channels
            where space_id = ${spaceId}::uuid
              and is_archived = false
            order by position asc, created_at asc
        `;

        c.header("Cache-Control", "no-store");
        return c.json({ chats: chats.map(toChatDto) });
    } catch (error) {
        console.error("Chat list failed:", error);
        return c.json({ error: "Couldn't load chats" }, 500);
    }
});

// GET /v2/chats/:chatId
app.get("/chats/:chatId", async c => {
    try {
        const auth = await getAuthUser(c);
        if (!auth) {
            return c.json({ error: "Not authenticated" }, 401);
        }

        const chatId = c.req.param("chatId");
        if (!isValidUuid(chatId)) {
            return c.json({ error: "Invalid chat id" }, 400);
        }

        const chat = await getChat(chatId);
        if (!chat) {
            return c.json({ error: "Chat not found" }, 404);
        }

        if (!(await isSpaceMember(chat.space_id, auth.actor.id))) {
            return c.json({ error: "Chat not found" }, 404);
        }

        c.header("Cache-Control", "no-store");
        return c.json({ chat: toChatDto(chat) });
    } catch (error) {
        console.error("chat lookup failed:", error);
        return c.json({ error: "Could not load chat" }, 500);
    }
});

// PATCH /v2/chats/:chatId
app.patch("/chats/:chatId", async c => {
    try {
        const auth = await getAuthUser(c);
        if (!auth) {
            return c.json({ error: "Not authenticated" }, 401);
        }

        const chatId = c.req.param("chatId");
        if (!isValidUuid(chatId)) {
            return c.json({ error: "Invalid chat id" }, 400);
        }

        const body = await readBody(c);
        if (!body) {
            return c.json({ error: "Invalid request body" }, 400);
        }

        if (
            body.name === undefined &&
            body.description === undefined &&
            body.position === undefined &&
            body.accessMode === undefined
        ) {
            return c.json({ error: "No changes provided" }, 400);
        }

        if (body.name !== undefined && !isValidName(body.name)) {
            return c.json({ error: "Invalid chat name" }, 400);
        }
        if (body.description !== undefined && !isValidDescription(body.description)) {
            return c.json({ error: "Invalid description" }, 400);
        }
        if (body.position !== undefined && !isValidPosition(body.position)) {
            return c.json({ error: "Invalid position" }, 400);
        }
        if (body.accessMode !== undefined && !isValidAccessMode(body.accessMode)) {
            return c.json({ error: "Invalid access mode" }, 400);
        }

        const eventId = crypto.randomUUID();

        const chat = await sql.begin(async tx => {
            const rows = await tx<ChatRow[]>`
                select *
                from "v2".channels
                where id = ${chatId}::uuid
                  and is_archived = false
                for update
            `;

            const current = rows[0];
            if (!current) return null;

            if (!(await isSpaceMember(current.space_id, auth.actor.id, tx))) {
                return null;
            }

            if (!(await hasPermissionTx(tx, current.space_id, auth.actor.id, PERMISSIONS.channelsManage))) {
                throw new ForbiddenError("Not allowed to update this chat");
            }

            const space = await tx`
                select owner_actor_id
                from "v2".spaces
                where id = ${current.space_id}::uuid
                limit 1
            `;
            const ownerId = space[0]?.owner_actor_id;

            if (current.created_by_actor_id !== auth.actor.id && ownerId !== auth.actor.id) {
                throw new ForbiddenError("Not allowed to update this chat");
            }

            const name = body.name === undefined ? current.name : (body.name as string).trim();
            const description =
                body.description === undefined ? current.description : (body.description as string | null);
            const position = body.position === undefined ? current.position : (body.position as number);
            const accessMode = body.accessMode === undefined ? current.access_mode : (body.accessMode as string);

            const updatedRows = await tx<ChatRow[]>`
                update "v2".channels
                set
                    name = ${name},
                    description = ${description},
                    position = ${position},
                    access_mode = ${accessMode},
                    updated_at = now()
                where id = ${chatId}::uuid
                returning *
            `;

            const updated = updatedRows[0];
            if (!updated) throw new Error("Chat update failed");

            const federationUri = SERVER_ORIGIN + "/chats/" + chatId;

            const signedEvent = await createSignedEvent("chat.updated", eventId, federationUri, auth.actor.actor_uri, {
                chat_id: chatId,
                space_id: updated.space_id,
                name,
                description,
                position,
                access_mode: accessMode,
            });

            await tx`
                insert into "v2".federation_outbox (
                    event_id, event_type, object_uri, actor_uri, payload
                )
                values (
                    ${eventId}::uuid,
                    'chat.updated',
                    ${federationUri},
                    ${auth.actor.actor_uri},
                    ${tx.json(signedEvent)}
                )
            `;

            return updated;
        });

        if (!chat) {
            return c.json({ error: "Chat not found" }, 404);
        }

        c.header("Cache-Control", "no-store");
        return c.json({ chat: toChatDto(chat) });
    } catch (error) {
        if (error instanceof ForbiddenError) {
            return c.json({ error: error.message }, 403);
        }
        console.error("Chat update failed:", error);
        return c.json({ error: "Chat update failed" }, 500);
    }
});

// DELETE /v2/chats/:chatId
app.delete("/chats/:chatId", async c => {
    try {
        const auth = await getAuthUser(c);
        if (!auth) {
            return c.json({ error: "Not authenticated" }, 401);
        }

        const chatId = c.req.param("chatId");
        if (!isValidUuid(chatId)) {
            return c.json({ error: "Invalid chat id" }, 400);
        }

        const eventId = crypto.randomUUID();

        const deleted = await sql.begin(async tx => {
            const rows = await tx<ChatRow[]>`
                select *
                from "v2".channels
                where id = ${chatId}::uuid
                  and is_archived = false
                for update
            `;

            const chat = rows[0];
            if (!chat) return null;

            if (!(await isSpaceMember(chat.space_id, auth.actor.id, tx))) {
                return null;
            }

            if (!(await hasPermissionTx(tx, chat.space_id, auth.actor.id, PERMISSIONS.channelsManage))) {
                throw new ForbiddenError("Not allowed to delete this chat");
            }

            const space = await tx`
                select owner_actor_id
                from "v2".spaces
                where id = ${chat.space_id}::uuid
                limit 1
            `;
            const ownerId = space[0]?.owner_actor_id;

            if (chat.created_by_actor_id !== auth.actor.id && ownerId !== auth.actor.id) {
                throw new ForbiddenError("Not allowed to delete this chat");
            }

            await tx`
                update "v2".channels
                set
                    is_archived = true,
                    updated_at = now()
                where id = ${chatId}::uuid
            `;

            const federationUri = SERVER_ORIGIN + "/chats/" + chatId;

            const signedEvent = await createSignedEvent("chat.archived", eventId, federationUri, auth.actor.actor_uri, {
                chat_id: chatId,
                space_id: chat.space_id,
            });

            await tx`
                insert into "v2".federation_outbox (
                    event_id, event_type, object_uri, actor_uri, payload
                )
                values (
                    ${eventId}::uuid,
                    'chat.archived',
                    ${federationUri},
                    ${auth.actor.actor_uri},
                    ${tx.json(signedEvent)}
                )
            `;

            return true;
        });

        if (!deleted) {
            return c.json({ error: "Chat not found" }, 404);
        }

        c.header("Cache-Control", "no-store");
        return c.json({ success: true });
    } catch (error) {
        if (error instanceof ForbiddenError) {
            return c.json({ error: error.message }, 403);
        }
        console.error("Chat delete failed:", error);
        return c.json({ error: "Chat delete failed" }, 500);
    }
});

export default app;
