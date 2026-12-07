-- Independent RFC 3161 timestamps for F.U.R Registry roots. Append-only.
-- A root can be timestamped more than once (for example by a second service).

create table if not exists public.registry_root_timestamps (
  id bigint generated always as identity primary key,
  batch_number bigint not null references public.registry_roots(batch_number) on delete restrict,
  tsa_url text not null,
  digest_hex text not null,
  gen_time text,
  token_base64 text not null,
  created_at timestamptz not null default now(),

  constraint registry_root_timestamps_digest_format check (digest_hex ~ '^[0-9a-f]{64}$'),
  constraint registry_root_timestamps_token_size check (length(token_base64) between 16 and 65536)
);

create index if not exists idx_registry_root_timestamps_batch
  on public.registry_root_timestamps (batch_number);

drop trigger if exists registry_root_timestamps_append_only on public.registry_root_timestamps;
create trigger registry_root_timestamps_append_only
  before update or delete on public.registry_root_timestamps
  for each row execute function public.registry_block_mutation();

drop trigger if exists registry_root_timestamps_no_truncate on public.registry_root_timestamps;
create trigger registry_root_timestamps_no_truncate
  before truncate on public.registry_root_timestamps
  for each statement execute function public.registry_block_mutation();

alter table public.registry_root_timestamps enable row level security;
revoke all on table public.registry_root_timestamps from anon, authenticated;
grant select, insert on table public.registry_root_timestamps to service_role;

-- For the daily audit: every leaf of a batch with the record as it is now.
create or replace function public.registry_batch_payloads(p_batch_number bigint)
returns table (leaf_index integer, source_table text, source_id text, leaf_hash text, payload jsonb)
language sql
stable
set search_path = ''
as $$
  select l.leaf_index, l.source_table, l.source_id, l.leaf_hash,
         public.registry_canonical_payload(l.source_table, l.source_id)
  from public.registry_leaves l
  where l.batch_number = p_batch_number
  order by l.leaf_index;
$$;

revoke execute on function public.registry_batch_payloads(bigint) from public, anon, authenticated;
grant execute on function public.registry_batch_payloads(bigint) to service_role;
