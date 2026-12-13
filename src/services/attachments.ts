import { sql } from "../db/client.ts";

export const MAX_ATTACHMENT_BYTES = 20000000; // 20mb

export function decodeFileName(value: string | undefined): string {
    if (!value) return "attachment";

    let decoded: string;
    try {
        decoded = decodeURIComponent(value);
    } catch {
        return "attachment";
    }

    const safeName = decoded
        .split("")
        .filter((character) => {
            const code = character.charCodeAt(0);
            return code >= 0x20 && code !== 0x7f && character !== "/" &&
                character !== "\\";
        })
        .join("");
    return safeName.trim().slice(0, 255) || "attachment";
}

export function normalizeMimeType(value: string | undefined): string {
    const candidate = value?.trim().slice(0, 120) ?? "";
    return /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/i.test(
            candidate,
        )
        ? candidate
        : "application/octet-stream";
}

export function createStorageKey(fileName: string): string {
    const extension =
        fileName.match(/\.([a-z0-9]{1,11})$/i)?.[0].toLowerCase() ?? "";
    return `${crypto.randomUUID()}${extension}`;
}

export async function readLimitedUpload(request: Request): Promise<
    { tooLarge: true } | { tooLarge: false; bytes: Uint8Array }
> {
    const contentLength = Number(request.headers.get("content-length"));
    if (
        Number.isFinite(contentLength) && contentLength > MAX_ATTACHMENT_BYTES
    ) {
        try {
            await request.body?.cancel();
        } catch (error) {
            console.error("Could not cancel oversized upload:", error);
        }
        return { tooLarge: true };
    }

    const reader = request.body?.getReader();
    if (!reader) return { tooLarge: false, bytes: new Uint8Array() };

    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;

            totalBytes += value.byteLength;
            if (totalBytes > MAX_ATTACHMENT_BYTES) {
                try {
                    await reader.cancel();
                } catch (error) {
                    console.error("Could not cancel oversized upload:", error);
                }
                return { tooLarge: true };
            }
            chunks.push(value);
        }
    } finally {
        reader.releaseLock();
    }

    const bytes = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.byteLength;
    }

    return { tooLarge: false, bytes };
}

export function attachmentContentDisposition(
    originalName: string,
    forceDownload = false,
): string {
    const cleaned = originalName.replace(/[\r\n"\\]/g, "").trim() || "file";
    const asciiName =
        cleaned.replace(/[^\x20-\x7e]/g, "_").replace(/;/g, "_") || "file";
    const encodedName = encodeURIComponent(cleaned).replace(
        /['()*]/g,
        (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
    );
    return `${
        forceDownload ? "attachment" : "inline"
    }; filename="${asciiName}"; filename*=UTF-8''${encodedName}`;
}

const attachmentsDirectory = Deno.env.get("ATTACHMENTS_DIR")?.trim() ||
    "./uploads";

export interface AttachmentRow {
    id: string;
    message_id: string;
    original_name: string;
    mime_type: string;
    size_bytes: number | string | bigint;
    storage_key: string;
    created_at: string | Date;
}

export interface AttachmentDto {
    id: string;
    name: string;
    mimeType: string;
    size: number;
    url: string;
}

export function toAttachmentDto(row: AttachmentRow): AttachmentDto {
    return {
        id: row.id,
        name: row.original_name,
        mimeType: row.mime_type,
        size: Number(row.size_bytes),
        url: `/api/v2/attachments/${row.id}`,
    };
}

export async function attachmentsByMessageIds(
    messageIds: string[],
): Promise<Map<string, AttachmentDto[]>> {
    const byMessage = new Map<string, AttachmentDto[]>();
    if (messageIds.length === 0) return byMessage;

    const rows = await sql<AttachmentRow[]>`
        SELECT id, message_id, original_name, mime_type, size_bytes, storage_key, created_at
        FROM "v2".attachments
        WHERE message_id IN ${sql(messageIds)}
        ORDER BY created_at ASC, id ASC
    `;

    for (const row of rows) {
        const attachments = byMessage.get(row.message_id) ?? [];
        attachments.push(toAttachmentDto(row));
        byMessage.set(row.message_id, attachments);
    }

    return byMessage;
}

function attachmentPath(storageKey: string): string {
    if (
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}(?:\.[a-z0-9]{1,11})?$/i
            .test(storageKey)
    ) {
        throw new Error("Invalid attachment storage key");
    }

    const directory = attachmentsDirectory.replace(/[\\/]+$/, "");
    return `${directory}/${storageKey}`;
}

export async function writeAttachmentFile(
    storageKey: string,
    bytes: Uint8Array,
): Promise<void> {
    await Deno.mkdir(attachmentsDirectory, { recursive: true });
    await Deno.writeFile(attachmentPath(storageKey), bytes, {
        createNew: true,
    });
}

export async function removeAttachmentFile(storageKey: string): Promise<void> {
    try {
        await Deno.remove(attachmentPath(storageKey));
    } catch (error) {
        if (!(error instanceof Deno.errors.NotFound)) throw error;
    }
}

export async function readAttachmentFile(
    storageKey: string,
): Promise<Uint8Array> {
    return await Deno.readFile(attachmentPath(storageKey));
}
