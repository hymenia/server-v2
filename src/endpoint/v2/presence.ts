import { Hono } from "hono";
import { getAuthUser } from "../../services/auth.ts";
import { getVisiblePresences, setPresencePreference } from "../../services/presence.ts";

const app = new Hono();

app.get("/", async c => {
    try {
        const auth = await getAuthUser(c);
        if (!auth) return c.json({ error: "Not authenticated" }, 401);

        const presences = await getVisiblePresences(auth.actor.id);
        c.header("Cache-Control", "no-store");
        return c.json({ actorId: auth.actor.id, presences });
    } catch (error) {
        console.error("Presence lookup failed:", error);
        return c.json({ error: "Could not load presence" }, 500);
    }
});

app.patch("/", async c => {
    try {
        const auth = await getAuthUser(c);
        if (!auth) return c.json({ error: "Not authenticated" }, 401);

        let body: unknown;
        try {
            body = await c.req.json();
        } catch {
            return c.json({ error: "Invalid request body" }, 400);
        }

        const status = (body as { status?: unknown } | null)?.status;
        if (status !== "Online" && status !== "Focus") {
            return c.json({ error: "Status must be Online or Focus" }, 400);
        }

        await setPresencePreference(auth.actor.id, status);
        const presences = await getVisiblePresences(auth.actor.id);
        const current = presences.find(presence => presence.actorId === auth.actor.id);

        c.header("Cache-Control", "no-store");
        return c.json({ actorId: auth.actor.id, status: current?.status ?? "Offline" });
    } catch (error) {
        console.error("Presence update failed:", error);
        return c.json({ error: "Could not update presence" }, 500);
    }
});

export default app;
