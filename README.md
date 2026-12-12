# hyele

The second version of the backend for Hymenia, written in Typescript and utilising Deno, Hono and Zod.

## Development

Make sure you have Deno, Git and PostgreSQL installed.
You'll also need a mail server.

Create the database:

```bash
createdb hymenia_dev
```

Run the migrator:

```bash
deno run --env-file=.env --allow-read --allow-env=DATABASE_URL --allow-net src/db/migrate.ts
```
Copy the .env.example to .env:

```bash
cp .env.example .env
```

Then fill it in. Afterwards,
start the development server:

```bash
deno task dev
```

Go to `https://[PUBLIC_BASE_URL]/v2/` in a web browser to check it's online.

Check types:

```bash
deno task check
```

## Notes on v1

Implemented v2 endpoints are also mounted under `/api` for v1.
Requests to unimplemented `/api` routes return JSON with HTTP 501 and code
`NOT_IMPLEMENTED`. The native `/v2` routes remain available.

## Presence

`GET /v2/presence` returns presence for local users who share a space with the
authenticated user. `PATCH /v2/presence` accepts `{"status":"Focus"}` to enable
Focus, or `{"status":"Online"}` to return to automatic presence.

Online and Offline are derived from Websocket connections. Connected users
become Inactive after 10 minutes without client activity, while Focus overrides
Online/Inactive while connected and is retained for the next connection.
WebSocket clients receive `presence.snapshot` and `presence.updated` events and
should send `{"type":"activity"}` when the user interacts with the app.

I figured I might start documenting what I add that's new / different from v1
