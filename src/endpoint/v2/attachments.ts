import { Hono } from "hono";
import { sql } from "../../db/client.ts";
import { getAuthUser } from "../../services/auth.ts";
import {
    attachmentContentDisposition,
    readAttachmentFile,
} from "../../services/attachments.ts";

const app = new Hono();

function isValidUuid(value: string): boolean {
    return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
        .test(value);
}

app.get("/:attachmentId", async (c) => {
    try {
        const auth = await getAuthUser(c);
        if (!auth) return c.json({ error: "Not authenticated" }, 401);

        const attachmentId = c.req.param("attachmentId");
        if (!isValidUuid(attachmentId)) {
            return c.json({ error: "Invalid attachment id" }, 400);
        }

        const rows = await sql<{
            storage_key: string;
            original_name: string;
            mime_type: string;
            space_id: string;
        }[]>`
            SELECT a.storage_key, a.original_name, a.mime_type, channel.space_id
            FROM "v2".attachments a
            JOIN "v2".messages message ON message.id = a.message_id
            JOIN "v2".channels channel ON channel.id = message.channel_id
            WHERE a.id = ${attachmentId}::uuid
              AND message.deleted_at IS NULL
              AND channel.is_archived = FALSE
            LIMIT 1
        `;

        const attachment = rows[0];
        if (!attachment) return c.json({ error: "Attachment not found" }, 404);

        const memberships = await sql`
            SELECT 1
            FROM "v2".space_members
            WHERE space_id = ${attachment.space_id}::uuid
              AND actor_id = ${auth.actor.id}::uuid
              AND membership_status = 'active'
            LIMIT 1
        `;
        if (memberships.length === 0) {
            return c.json({ error: "Attachment not found" }, 404);
        }

        let file: Uint8Array;
        try {
            file = await readAttachmentFile(attachment.storage_key);
        } catch (error) {
            if (error instanceof Deno.errors.NotFound) {
                return c.json({ error: "Attachment not found" }, 404);
            }
            throw error;
        }

        c.header("Cache-Control", "private, no-store");
        c.header("Content-Type", attachment.mime_type);
        c.header("X-Content-Type-Options", "nosniff");
        c.header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; sandbox",
        );
        c.header(
            "Content-Disposition",
            attachmentContentDisposition(
                attachment.original_name,
                /^image\//i.test(attachment.mime_type),
            ),
        );
        const body = new Uint8Array(file.byteLength);
        body.set(file);
        return c.body(body.buffer);
    } catch (error) {
        console.error("Attachment download failed:", error);
        return c.json({ error: "Attachment download failed" }, 500);
    }
});

export default app;
