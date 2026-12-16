import type { WSContext } from "hono/ws";
import { sql } from "../db/client.ts";
import { getConnectedActorIds, isActorConnected, sendToActors } from "./hub.ts";

export type PresenceStatus = "Online" | "Inactive" | "Offline" | "Focus";

const lastActivityAt = new Map<string, number>();
const focusedActors = new Set<string>();
const loadedPreferences = new Set<string>();

const publishedStatuses = new Map<string, {
    status: PresenceStatus;
    customStatus: string | null;
    customColour: string | null;
}>();


async function loadPreference(actorId: string): Promise<void> {
    if (loadedPreferences.has(actorId)) return;

    const rows = await sql<{ status: string }[]>`
        SELECT status
        FROM "v2".actor_presence_preferences
        WHERE actor_id = ${actorId}::uuid
        LIMIT 1
    `;

    if (rows[0]?.status === "Focus") focusedActors.add(actorId);
    else focusedActors.delete(actorId);
    loadedPreferences.add(actorId);
}

function currentStatus(actorId: string, now = Date.now()): PresenceStatus {
    if (!isActorConnected(actorId)) return "Offline";
    if (focusedActors.has(actorId)) return "Focus";

    const lastActivity = lastActivityAt.get(actorId) ?? now;
    return now - lastActivity >= 10 * 60 * 1000 ? "Inactive" : "Online";
}

async function sharedLocalActors(actorId: string): Promise<string[]> {
    const rows = await sql<{ actor_id: string }[]>`
        SELECT actor_id
        FROM (
            SELECT ${actorId}::uuid AS actor_id
            UNION
            SELECT peer.actor_id
            FROM "v2".space_members self
            JOIN "v2".space_members peer
              ON peer.space_id = self.space_id
             AND peer.membership_status = 'active'
            JOIN "v2".actors actor ON actor.id = peer.actor_id
            WHERE self.actor_id = ${actorId}::uuid
              AND self.membership_status = 'active'
              AND actor.local_user_id IS NOT NULL
        ) visible_actors
    `;
    return rows.map(row => row.actor_id);
}


async function getCustomPresence(actorId: string) {
    const rows = await sql<{ status_text: string; colour: string }[]>`
        SELECT status_text, colour
        FROM "v2".actor_presence_custom
        WHERE actor_id = ${actorId}::uuid
        LIMIT 1
    `;
    return rows[0] ?? null;
}



async function publishStatus(actorId: string): Promise<void> {
    while (true) {
        const status = currentStatus(actorId);
        const recipients = await sharedLocalActors(actorId);

        if (currentStatus(actorId) !== status) continue;

        const customPresence = await getCustomPresence(actorId);

        const newPresence = {
            status,
            customStatus: customPresence?.status_text ?? null,
            customColour: customPresence?.colour ?? null
        };

        const previous = publishedStatuses.get(actorId);

        if (
            previous?.status === newPresence.status &&
            previous?.customStatus === newPresence.customStatus &&
            previous?.customColour === newPresence.customColour
        ) return;

        publishedStatuses.set(actorId, newPresence);

        sendToActors(recipients, "presence.updated", {
            actorId,
            ...newPresence
        });

        if (status === "Offline") publishedStatuses.delete(actorId);
        return;
    }
}



async function snapshotFor(actorId: string): Promise<{
    actorId: string;
    status: PresenceStatus;
    customStatus: string | null;
    customColour: string | null;
}[]> {
    const actors = await sharedLocalActors(actorId);

    await Promise.all(actors.filter(isActorConnected).map(loadPreference));

    return await Promise.all(actors.map(async id => {
        const customPresence = await getCustomPresence(id);

        return {
            actorId: id,
            status: currentStatus(id),
            customStatus: customPresence?.status_text ?? null,
            customColour: customPresence?.colour ?? null
        };
    }));
}


export async function actorConnected(actorId: string, socket: WSContext): Promise<void> {
    if (!isActorConnected(actorId)) return;

    await loadPreference(actorId);
    if (!isActorConnected(actorId)) {
        focusedActors.delete(actorId);
        loadedPreferences.delete(actorId);
        return;
    }

    if (!lastActivityAt.has(actorId)) lastActivityAt.set(actorId, Date.now());

    const presences = await snapshotFor(actorId);
    if (!isActorConnected(actorId)) return;
    socket.send(JSON.stringify({ type: "presence.snapshot", data: { actorId, presences } }));
    await publishStatus(actorId);
}

export async function actorDisconnected(actorId: string): Promise<void> {
    if (isActorConnected(actorId)) return;

    lastActivityAt.delete(actorId);
    await publishStatus(actorId);
    if (isActorConnected(actorId)) return;
    focusedActors.delete(actorId);
    loadedPreferences.delete(actorId);
}

export async function recordActivity(actorId: string): Promise<void> {
    if (!isActorConnected(actorId)) return;

    lastActivityAt.set(actorId, Date.now());
    await publishStatus(actorId);
}

export async function setPresencePreference(actorId: string, status: "Online" | "Focus"): Promise<void> {
    if (status === "Focus") {
        await sql`
            INSERT INTO "v2".actor_presence_preferences (actor_id, status)
            VALUES (${actorId}::uuid, 'Focus')
            ON CONFLICT (actor_id) DO UPDATE
            SET status = EXCLUDED.status,
                updated_at = NOW()
        `;
    } else {
        await sql`
            DELETE FROM "v2".actor_presence_preferences
            WHERE actor_id = ${actorId}::uuid
        `;
    }

    if (isActorConnected(actorId)) {
        if (status === "Focus") focusedActors.add(actorId);
        else focusedActors.delete(actorId);
        loadedPreferences.add(actorId);
        await publishStatus(actorId);
    } else {
        focusedActors.delete(actorId);
        loadedPreferences.delete(actorId);
    }
}


export async function getVisiblePresences(actorId: string): Promise<{
    actorId: string;
    status: PresenceStatus;
    customStatus: string | null;
    customColour: string | null;
}[]> {
    return await snapshotFor(actorId);
}


export async function setCustomPresence(actorId: string, text: string, colour: string) {
  await sql`
    INSERT INTO "v2".actor_presence_custom (actor_id, status_text, colour)
    VALUES (${actorId}::uuid, ${text}, ${colour})
    ON CONFLICT (actor_id) DO UPDATE
    SET status_text = EXCLUDED.status_text,
    colour = EXCLUDED.colour,
    updated_at = NOW()
  `;
  await publishStatus(actorId);
}

setInterval(() => {
    void (async () => {
        for (const actorId of getConnectedActorIds()) {
            await loadPreference(actorId);
            await publishStatus(actorId);
        }
    })().catch(error => console.error("Presence refresh failed:", error));
}, 30 * 1000);
