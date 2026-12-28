-- Shipper Advice SLA event log
-- One row per advice request; repeated requests for a tracking ID are allowed.
-- SLA defaults to 24 hours and is stored per event for historical accuracy.

CREATE TABLE IF NOT EXISTS public.courier_shipper_advice_logs (
  id bigserial PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES neon_auth."user"(id) ON DELETE CASCADE,
  account_name text NOT NULL,
  courier text NOT NULL CHECK (courier IN ('DEX', 'POSTEX')),
  tracking_id text NOT NULL,
  advice_requested_at timestamptz NOT NULL,
  advice_resolved_at timestamptz,
  target_sla_hours numeric(6,2) NOT NULL DEFAULT 24 CHECK (target_sla_hours > 0),
  requested_by text,
  resolution_note text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT shipper_advice_resolution_after_request
    CHECK (advice_resolved_at IS NULL OR advice_resolved_at >= advice_requested_at)
);

CREATE INDEX IF NOT EXISTS idx_shipper_advice_user_requested
  ON public.courier_shipper_advice_logs (user_id, advice_requested_at DESC);

CREATE INDEX IF NOT EXISTS idx_shipper_advice_tracking
  ON public.courier_shipper_advice_logs (user_id, courier, tracking_id);

CREATE INDEX IF NOT EXISTS idx_shipper_advice_open
  ON public.courier_shipper_advice_logs (user_id, advice_requested_at)
  WHERE advice_resolved_at IS NULL;
