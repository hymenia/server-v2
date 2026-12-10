CREATE TABLE IF NOT EXISTS "v2".actor_presence_preferences (
    actor_id UUID PRIMARY KEY
        REFERENCES "v2".actors(id)
        ON DELETE CASCADE,
    status TEXT NOT NULL
        CHECK (status IN ('Focus')),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
