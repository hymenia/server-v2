CREATE TABLE IF NOT EXISTS "v2".attachments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    message_id UUID NOT NULL
        REFERENCES "v2".messages(id)
        ON DELETE CASCADE,
    uploader_actor_id UUID NOT NULL
        REFERENCES "v2".actors(id)
        ON DELETE CASCADE,
    original_name TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes > 0),
    storage_key TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS attachments_message_lookup
    ON "v2".attachments (message_id, created_at, id);
