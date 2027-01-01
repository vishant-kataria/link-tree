-- Additive migration for Link Tree Phase 6.2 Hub integration (Stage 2).
-- Preserves existing public.settings, public.sessions, and public.attempts intact for native login fallback.
-- Safe to apply repeatedly (idempotent) before enabling LINKS_HUB_TRUST_ENABLED=true.

ALTER TABLE public.sessions
  ADD COLUMN IF NOT EXISTS hub_session_id UUID,
  ADD COLUMN IF NOT EXISTS hub_session_epoch INTEGER;

CREATE INDEX IF NOT EXISTS sessions_hub_session_idx
  ON public.sessions (hub_session_id)
  WHERE hub_session_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.consumed_write_grants (
  jti UUID PRIMARY KEY,
  audience TEXT NOT NULL CHECK (audience = 'links'),
  session_id UUID NOT NULL,
  consumed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS consumed_write_grants_expires_idx
  ON public.consumed_write_grants (expires_at);

ALTER TABLE public.consumed_write_grants ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    REVOKE ALL ON public.consumed_write_grants FROM anon;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    REVOKE ALL ON public.consumed_write_grants FROM authenticated;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
    GRANT ALL ON public.consumed_write_grants TO service_role;
  END IF;
END $$;
