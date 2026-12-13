import { serveStatic, upgradeWebSocket } from "@hono/deno";
import { Hono } from "hono";
import { type AuthUser, getAuthUser } from "./services/auth.ts";
import { addSocket, removeSocket } from "./services/hub.ts";
import { actorConnected, actorDisconnected, recordActivity } from "./services/presence.ts";

const app = new Hono();

const ALLOWED_ORIGINS = (Deno.env.get("ALLOWED_ORIGINS") ?? "http://localhost:5173")
    .split(",")
    .map(origin => origin.trim())
    .filter(Boolean);

// the client is served from another origin, so cookies need credentials cors
app.use("*", async (c, next) => {
    const origin = c.req.header("Origin");

    if (origin && ALLOWED_ORIGINS.includes(origin)) {
        c.header("Access-Control-Allow-Origin", origin);
        c.header("Access-Control-Allow-Credentials", "true");
        c.header("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS");
        c.header(
            "Access-Control-Allow-Headers",
            "Authorization, Content-Type, X-Hymenia-Signature, X-File-Name, X-File-Type",
        );
        c.header("Access-Control-Max-Age", "600");
        c.header("Vary", "Origin");
    }

    if (c.req.method === "OPTIONS") {
        return c.body(null, 204);
    }

    await next();
});

async function routeEndpoints(app: Hono, dir: URL, base = ""): Promise<void> {
    const entries = [];

    for await (const entry of Deno.readDir(dir)) {
        entries.push(entry);
    }

    // keep it deterministic for testing and debugging
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
        const path = new URL(entry.name + (entry.isDirectory ? "/" : ""), dir);

        if (entry.isDirectory) {
            await routeEndpoints(app, path, `${base}/${entry.name}`);
            continue;
        }

        if (!entry.isFile || !entry.name.endsWith(".ts")) continue;

        const name = entry.name.replace(/\.ts$/, "");
        const route = name === "index" ? base || "/" : `${base}/${name}`;
        const mod = await import(path.href);

        if (!(mod.default instanceof Hono)) {
            throw new Error(`Endpoint ${path.href} must default-export a Hono instance`);
        }

        app.route(route, mod.default);
        console.log(`Registered ${route} -> ${path.href}`);
    }
}

await routeEndpoints(app, new URL("./endpoint/", import.meta.url));
await routeEndpoints(app, new URL("./endpoint/v2/", import.meta.url), "/api");
await routeEndpoints(app, new URL("./endpoint/v2/", import.meta.url), "/api/v2");
await routeEndpoints(app, new URL("./endpoint/v2/", import.meta.url));

const ws = new Hono<{ Variables: { auth: AuthUser } }>();

ws.get(
    "/ws",
    async (c, next) => {
        const origin = c.req.header("Origin");
        if (!origin || !ALLOWED_ORIGINS.includes(origin)) {
            return c.text("forbidden", 403);
        }

        const auth = await getAuthUser(c);
        if (!auth) return c.text("unauthorized", 401);

        c.set("auth", auth);
        await next();
    },
    upgradeWebSocket(c => {
        const auth = c.get("auth");
        return {
            onOpen(_event, socket) {
                addSocket(auth.actor.id, socket);
                void actorConnected(auth.actor.id, socket)
                    .catch(error => console.error("Presence connection update failed:", error));
            },
            onClose(_event, socket) {
                if (removeSocket(auth.actor.id, socket)) {
                    void actorDisconnected(auth.actor.id)
                        .catch(error => console.error("Presence disconnection update failed:", error));
                }
            },
            onMessage(event, socket) {
                if (event.data === "ping") {
                    socket.send("pong");
                    return;
                }

                if (typeof event.data !== "string") return;
                let message: unknown;
                try {
                    message = JSON.parse(event.data);
                } catch {
                    return;
                }

                if (
                    typeof message === "object" &&
                    message !== null &&
                    (message as { type?: unknown }).type === "activity"
                ) {
                    void recordActivity(auth.actor.id)
                        .catch(error => console.error("Presence activity update failed:", error));
                }
            },
        };
    }),
);

app.route("/", ws);

app.get("/static/*", serveStatic({ root: "./" }));

app.notFound(c => {
    if (c.req.path === "/api" || c.req.path.startsWith("/api/")) {
        return c.json({ error: "Not implemented", code: "NOT_IMPLEMENTED" }, 501);
    }
    return c.text("Not Found", 404);
});

const port = Number(Deno.env.get("PORT") ?? "9070");

if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port: ${port}`);
}

Deno.serve({ hostname: "127.0.0.1", port }, app.fetch);

console.log(`Hymenia Server v2 listening on http://127.0.0.1:${port}`);
