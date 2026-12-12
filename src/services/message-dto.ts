import { sql } from "../db/client.ts";
import type { AttachmentDto } from "./attachments.ts";

export interface MessageRow {
    id: string;
    channel_id: string;
    author_actor_id: string;
    content: string;
    created_at: string | Date;
    edited_at: string | Date | null;
}

export interface AuthorInfo {
    username: string | null;
    display_name: string | null;
    host: string | null;
}

export async function loadAuthors(
    actorIds: string[],
): Promise<Map<string, AuthorInfo>> {
    const unique = [...new Set(actorIds)];
    const map = new Map<string, AuthorInfo>();
    if (unique.length === 0) return map;

    const rows = await sql<
        {
            id: string;
            username: string | null;
            display_name: string | null;
            host: string | null;
        }[]
    >`
        SELECT a.id, a.username, a.display_name, a.host
        FROM "v2".actors a
        WHERE a.id IN ${sql(unique)}
    `;

    for (const row of rows) {
        map.set(row.id, {
            username: row.username,
            display_name: row.display_name,
            host: row.host,
        });
    }

    return map;
}

export function toMessageDto(
    row: MessageRow,
    author?: AuthorInfo,
    attachments: AttachmentDto[] = [],
) {
    const address = author?.username
        ? (author.host ? `${author.username}@${author.host}` : author.username)
        : null;

    return {
        id: row.id,
        chatId: row.channel_id,
        authorActorId: row.author_actor_id,
        authorUsername: author?.username ?? null,
        authorDisplayName: author?.display_name ?? null,
        authorAddress: address,
        content: row.content,
        createdAt: new Date(row.created_at).toISOString(),
        editedAt: row.edited_at ? new Date(row.edited_at).toISOString() : null,
        attachments,
    };
}
