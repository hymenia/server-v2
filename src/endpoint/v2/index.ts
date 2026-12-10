import { Hono } from "hono";

const app = new Hono();

app.get("/", (c) => {
  return c.json({ type: 'hmsv2', url: c.env.PUBLIC_URL || 'https://api.hymenia.com/v2' });
});

export default app;