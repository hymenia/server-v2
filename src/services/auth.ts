import type { Context } from "hono";
import { sql } from "../db/client.ts";

// __Host- requires the secure flag, so a plain http deployment uses the bare name
const SECURE = (Deno.env.get("PUBLIC_BASE_URL") ?? "").startsWith("https://");

export const COOKIE = SECURE ? "__Host-hymenia_session" : "hymenia_session";

// both names are read so a cookie set before a scheme change still resolves
const COOKIE_NAMES = ["__Host-hymenia_session", "hymenia_session"];

export function cookieHeader(token: string, maxAge: number): string {
    const secure = SECURE ? "; Secure" : "";
    return `${COOKIE}=${token}; Path=/; HttpOnly${secure}; SameSite=Lax; Max-Age=${maxAge}`;
}

export interface PublicUser {
    id: string;
    username: string;
    email: string;
}

export interface ActorRow {
    id: string;
    actor_uri: string;
}

export interface AuthUser {
    user: PublicUser;
    actor: ActorRow;
}

export function readToken(c: Context): string | null {
    const cookie = c.req.header("Cookie") ?? "";

    const pairs = cookie
        .split(";")
        .map(v => v.trim())
        .filter(Boolean);

    for (const name of COOKIE_NAMES) {
        const prefix = name + "=";
        const item = pairs.find(v => v.startsWith(prefix));
        const token = item?.slice(prefix.length);

        if (token && /^[0-9a-f]{64}$/.test(token)) return token;
    }

    const authorization = c.req.header("Authorization") ?? "";
    const bearer = authorization.match(/^Bearer ([0-9a-f]{64})$/i)?.[1];
    if (bearer) return bearer;

    const websocketProtocols = c.req.header("Sec-WebSocket-Protocol") ?? "";
    const websocketToken = websocketProtocols
        .split(",")
        .map(protocol => protocol.trim())
        .find(protocol => /^[0-9a-f]{64}$/i.test(protocol));
    if (websocketToken) return websocketToken;

    return null;
}

export async function hash(value: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}

export async function findUser(c: Context): Promise<PublicUser | null> {
    const token = readToken(c);
    if (!token) return null;

    const rows = await sql<PublicUser[]>`
        select u.id, u.username, u.email
        from public.sessions s
        join public.users u on u.id = s.user_id
        where s.token_hash = ${await hash(token)}
          and s.expires_at > now()
        limit 1
    `;
    return rows[0] ?? null;
}

export async function getAuthUser(c: Context): Promise<AuthUser | null> {
    const user = await findUser(c);
    if (!user) return null;

    const actors = await sql<ActorRow[]>`
        select id, actor_uri
        from "v2".actors
        where local_user_id = ${user.id}
          and is_active = true
        limit 1
    `;

    const actor = actors[0];
    return actor ? { user, actor } : null;
}
