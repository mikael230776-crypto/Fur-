-- F.U.R Registry Merkle anchoring.
-- Adds two append-only tables and four functions. Existing tables are not changed.
-- Leaves cover verification_records and dpp_passport_history. Raw scans
-- (verification_scans) are never anchored: they hold network data and are
-- deleted after 12 months.

create table if not exists public.registry_roots (
  batch_number bigint primary key,
  tree_size integer not null,
  root_hash text not null,
  previous_root_hash text,
  issued_at text not null,
  algorithm text not null default 'sha256-rfc9162',
  signature text not null,
  public_key_id text not null,
  created_at timestamptz not null default now(),

  constraint registry_roots_batch_positive check (batch_number >= 1),
  constraint registry_roots_size_positive check (tree_size >= 1),
  constraint registry_roots_hash_format check (root_hash ~ '^[0-9a-f]{64}$'),
  constraint registry_roots_previous_format
    check (previous_root_hash is null or previous_root_hash ~ '^[0-9a-f]{64}$'),
  constraint registry_roots_chain_start
    check ((batch_number = 1) = (previous_root_hash is null)),
  constraint registry_roots_issued_format
    check (issued_at ~ '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$')
);

create table if not exists public.registry_leaves (
  batch_number bigint not null references public.registry_roots(batch_number) on delete restrict,
  leaf_index integer not null,
  source_table text not null,
  source_id text not null,
  leaf_hash text not null,
  created_at timestamptz not null default now(),

  primary key (batch_number, leaf_index),
  constraint registry_leaves_source_unique unique (source_table, source_id),
  constraint registry_leaves_index_positive check (leaf_index >= 0),
  constraint registry_leaves_hash_format check (leaf_hash ~ '^[0-9a-f]{64}$'),
  constraint registry_leaves_source_valid
    check (source_table in ('verification_records', 'dpp_passport_history'))
);

-- Append-only: no updates or deletes, ever.
create or replace function public.registry_block_mutation()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'F.U.R Registry anchors are append-only (% on %)', tg_op, tg_table_name;
end;
$$;

drop trigger if exists registry_roots_append_only on public.registry_roots;
create trigger registry_roots_append_only
  before update or delete on public.registry_roots
  for each row execute function public.registry_block_mutation();

drop trigger if exists registry_leaves_append_only on public.registry_leaves;
create trigger registry_leaves_append_only
  before update or delete on public.registry_leaves
  for each row execute function public.registry_block_mutation();

drop trigger if exists registry_roots_no_truncate on public.registry_roots;
create trigger registry_roots_no_truncate
  before truncate on public.registry_roots
  for each statement execute function public.registry_block_mutation();

drop trigger if exists registry_leaves_no_truncate on public.registry_leaves;
create trigger registry_leaves_no_truncate
  before truncate on public.registry_leaves
  for each statement execute function public.registry_block_mutation();

-- One fixed timestamp format so a record always hashes the same way.
create or replace function public.registry_ts(value timestamptz)
returns text
language sql
immutable
set search_path = ''
as $$
  select case when value is null then null
    else to_char(value at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') end;
$$;

-- The exact fields that are hashed for each record. No personal data:
-- the person's name (actor) and free-text reason are left out.
create or replace function public.registry_canonical_payload(p_source_table text, p_source_id text)
returns jsonb
language plpgsql
stable
set search_path = ''
as $$
declare
  result jsonb;
begin
  if p_source_table = 'verification_records' then
    select jsonb_build_object(
      'type', 'verification_record',
      'verification_id', r.verification_id,
      'tag_id', r.tag_id,
      'status', r.status,
      'product', r.product,
      'brand', r.brand,
      'verified_at', public.registry_ts(r.verified_at),
      'created_at', public.registry_ts(r.created_at)
    ) into result
    from public.verification_records r
    where r.id::text = p_source_id;
  elsif p_source_table = 'dpp_passport_history' then
    select jsonb_build_object(
      'type', 'dpp_passport_version',
      'history_id', h.id::text,
      'passport_id', h.passport_id::text,
      'old_version', h.old_version,
      'new_version', h.new_version,
      'lifecycle_status', h.lifecycle_status,
      'changed_fields', h.changed_fields,
      'actor_role', h.actor_role,
      'approved_at', public.registry_ts(h.approved_at),
      'evidence_reference', h.evidence_reference,
      'snapshot', h.snapshot
    ) into result
    from public.dpp_passport_history h
    where h.id::text = p_source_id;
  else
    raise exception 'Unknown registry source table %', p_source_table;
  end if;

  return result;
end;
$$;

-- Records not yet in any batch, oldest first.
create or replace function public.registry_pending_records(p_limit integer default 1000)
returns table (source_table text, source_id text, payload jsonb)
language sql
stable
set search_path = ''
as $$
  select p.source_table, p.source_id,
         public.registry_canonical_payload(p.source_table, p.source_id)
  from (
    select 'verification_records'::text as source_table, r.id::text as source_id,
           coalesce(r.created_at, r.verified_at) as sort_at
    from public.verification_records r
    union all
    select 'dpp_passport_history'::text, h.id::text, h.approved_at
    from public.dpp_passport_history h
  ) p
  where not exists (
    select 1 from public.registry_leaves l
    where l.source_table = p.source_table and l.source_id = p.source_id
  )
  order by p.sort_at nulls last, p.source_table, p.source_id
  limit greatest(1, least(coalesce(p_limit, 1000), 1000));
$$;

-- Writes a root and all its leaves in one transaction. Refuses a batch that
-- does not continue the chain from the latest root.
create or replace function public.registry_commit_batch(p_root jsonb, p_leaves jsonb)
returns bigint
language plpgsql
set search_path = ''
as $$
declare
  latest public.registry_roots%rowtype;
  new_batch bigint := (p_root->>'batch_number')::bigint;
  leaf_count integer := jsonb_array_length(p_leaves);
begin
  perform pg_advisory_xact_lock(hashtext('fur_registry_commit_batch'));

  select * into latest from public.registry_roots order by batch_number desc limit 1;

  if latest.batch_number is null then
    if new_batch <> 1 or p_root->>'previous_root_hash' is not null then
      raise exception 'The first batch must be number 1 with no previous root';
    end if;
  elsif new_batch <> latest.batch_number + 1
     or p_root->>'previous_root_hash' is distinct from latest.root_hash then
    raise exception 'Batch % does not continue the chain from batch %', new_batch, latest.batch_number;
  end if;

  if leaf_count <> (p_root->>'tree_size')::integer then
    raise exception 'Leaf count % does not match tree size %', leaf_count, p_root->>'tree_size';
  end if;

  insert into public.registry_roots
    (batch_number, tree_size, root_hash, previous_root_hash, issued_at, algorithm, signature, public_key_id)
  values (
    new_batch,
    (p_root->>'tree_size')::integer,
    p_root->>'root_hash',
    p_root->>'previous_root_hash',
    p_root->>'issued_at',
    coalesce(p_root->>'algorithm', 'sha256-rfc9162'),
    p_root->>'signature',
    p_root->>'public_key_id'
  );

  insert into public.registry_leaves (batch_number, leaf_index, source_table, source_id, leaf_hash)
  select new_batch, (leaf->>'leaf_index')::integer, leaf->>'source_table', leaf->>'source_id', leaf->>'leaf_hash'
  from jsonb_array_elements(p_leaves) as leaf;

  return new_batch;
end;
$$;

-- Server-only access, matching the rest of the registry.
alter table public.registry_roots enable row level security;
alter table public.registry_leaves enable row level security;

revoke all on table public.registry_roots, public.registry_leaves from anon, authenticated;
revoke execute on function public.registry_block_mutation() from public, anon, authenticated;
revoke execute on function public.registry_ts(timestamptz) from public, anon, authenticated;
revoke execute on function public.registry_canonical_payload(text, text) from public, anon, authenticated;
revoke execute on function public.registry_pending_records(integer) from public, anon, authenticated;
revoke execute on function public.registry_commit_batch(jsonb, jsonb) from public, anon, authenticated;

grant select, insert on table public.registry_roots, public.registry_leaves to service_role;
grant execute on function public.registry_ts(timestamptz) to service_role;
grant execute on function public.registry_canonical_payload(text, text) to service_role;
grant execute on function public.registry_pending_records(integer) to service_role;
grant execute on function public.registry_commit_batch(jsonb, jsonb) to service_role;
