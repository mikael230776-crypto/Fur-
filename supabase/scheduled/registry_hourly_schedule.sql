-- Hourly F.U.R Registry anchoring, free, using Supabase's own scheduler.
-- NOT a migration: run this once, at switch-on (step 5), after the code is
-- live and ENABLE_REGISTRY_ANCHORING=true. Vercel's daily job stays as a
-- backup; a run with nothing new does nothing.
--
-- Before running, replace <CRON_SECRET> with the value saved in Vercel.
-- It is stored encrypted in Supabase Vault, never in plain text.

create extension if not exists pg_cron;
create extension if not exists pg_net;

select vault.create_secret('<CRON_SECRET>', 'registry_cron_secret', 'Calls /api/registry-anchor');

select cron.schedule(
  'fur-registry-hourly',
  '17 * * * *',
  $$
  select net.http_post(
    url := 'https://verify.furfreedomunityrespect.com/api/registry-anchor',
    headers := jsonb_build_object(
      'Authorization', 'Bearer ' || (
        select decrypted_secret from vault.decrypted_secrets where name = 'registry_cron_secret'
      ),
      'Content-Type', 'application/json'
    ),
    body := '{}'::jsonb,
    timeout_milliseconds := 30000
  );
  $$
);

-- To stop hourly running later:
--   select cron.unschedule('fur-registry-hourly');
