-- Trip planner database setup.
-- Paste this whole file into Supabase → SQL Editor → New query → Run.
-- Safe to run again: it only creates what is missing.

create extension if not exists pgcrypto with schema extensions;

-- 1. Tables ---------------------------------------------------------------

-- Everything in the plan: cards, expenses and shared settings (kind = 'card' | 'expense' | 'meta').
create table if not exists public.trip_items (
  kind        text not null,
  id          text not null,
  data        jsonb not null,
  updated_at  timestamptz not null default now(),
  updated_by  uuid default auth.uid(),
  primary key (kind, id)
);

-- Devices that entered the group code, and which traveler each one is.
create table if not exists public.trip_members (
  user_id    uuid primary key,
  traveler   int,
  joined_at  timestamptz not null default now()
);

-- Every change, so mistakes can be undone.
create table if not exists public.trip_log (
  n        bigserial primary key,
  at       timestamptz not null default now(),
  user_id  uuid,
  op       text not null,
  kind     text not null,
  id       text not null,
  before   jsonb,
  after    jsonb
);

-- The group code (stored only as a hash) and the record of wrong attempts.
create table if not exists public.trip_secret (
  id        int primary key default 1 check (id = 1),
  pin_hash  text not null
);
create table if not exists public.trip_join_attempts (
  n        bigserial primary key,
  at       timestamptz not null default now(),
  user_id  uuid,
  ok       boolean not null
);

-- 2. Helpers --------------------------------------------------------------

create or replace function public.is_trip_member()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.trip_members where user_id = auth.uid());
$$;

-- Enter the group code. Returns 'ok', 'wrong' or 'locked'.
-- Locks after 5 wrong tries per device, or 20 wrong tries across everyone, within an hour.
create or replace function public.join_trip(p_pin text)
returns text language plpgsql volatile security definer set search_path = public, extensions as $$
declare
  v_hash text;
  v_ok   boolean;
begin
  if auth.uid() is null then return 'wrong'; end if;
  if public.is_trip_member() then return 'ok'; end if;
  if (select count(*) from public.trip_join_attempts where not ok and at > now() - interval '1 hour') >= 20
     or (select count(*) from public.trip_join_attempts where not ok and user_id = auth.uid() and at > now() - interval '1 hour') >= 5
  then return 'locked'; end if;
  select pin_hash into v_hash from public.trip_secret where id = 1;
  v_ok := v_hash is not null and v_hash = extensions.crypt(coalesce(p_pin, ''), v_hash);
  insert into public.trip_join_attempts (user_id, ok) values (auth.uid(), v_ok);
  if v_ok then
    insert into public.trip_members (user_id) values (auth.uid()) on conflict do nothing;
    return 'ok';
  end if;
  return 'wrong';
end $$;

-- Record every change to trip_items in trip_log.
create or replace function public.trip_log_change()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'DELETE' then
    insert into public.trip_log (user_id, op, kind, id, before, after) values (auth.uid(), 'delete', old.kind, old.id, old.data, null);
    return old;
  elsif tg_op = 'UPDATE' then
    if old.data is distinct from new.data then
      insert into public.trip_log (user_id, op, kind, id, before, after) values (auth.uid(), 'update', new.kind, new.id, old.data, new.data);
    end if;
    return new;
  else
    insert into public.trip_log (user_id, op, kind, id, before, after) values (auth.uid(), 'insert', new.kind, new.id, null, new.data);
    return new;
  end if;
end $$;

drop trigger if exists trip_items_log on public.trip_items;
create trigger trip_items_log after insert or update or delete on public.trip_items
  for each row execute function public.trip_log_change();

create or replace function public.trip_touch()
returns trigger language plpgsql as $$
begin new.updated_at := now(); new.updated_by := auth.uid(); return new; end $$;
drop trigger if exists trip_items_touch on public.trip_items;
create trigger trip_items_touch before insert or update on public.trip_items
  for each row execute function public.trip_touch();

-- 3. Access rules: only devices that entered the group code can read or change anything.

alter table public.trip_items          enable row level security;
alter table public.trip_members        enable row level security;
alter table public.trip_log            enable row level security;
alter table public.trip_secret         enable row level security;
alter table public.trip_join_attempts  enable row level security;

drop policy if exists items_all on public.trip_items;
create policy items_all on public.trip_items for all to authenticated
  using (public.is_trip_member()) with check (public.is_trip_member());

drop policy if exists members_read on public.trip_members;
create policy members_read on public.trip_members for select to authenticated using (public.is_trip_member());
drop policy if exists members_set_me on public.trip_members;
create policy members_set_me on public.trip_members for update to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());

drop policy if exists log_read on public.trip_log;
create policy log_read on public.trip_log for select to authenticated using (public.is_trip_member());
-- trip_secret and trip_join_attempts have no policies, so nobody can read them through the app.

grant usage on schema public to authenticated;
grant select, insert, update, delete on public.trip_items to authenticated;
grant select, update on public.trip_members to authenticated;
grant select on public.trip_log to authenticated;
revoke all on public.trip_secret, public.trip_join_attempts from anon, authenticated;
revoke all on public.trip_items, public.trip_members, public.trip_log from anon;
revoke execute on function public.join_trip(text) from public, anon;
grant execute on function public.join_trip(text) to authenticated;
revoke execute on function public.trip_log_change(), public.trip_touch() from public, anon, authenticated;
revoke execute on function public.is_trip_member() from public, anon;
grant execute on function public.is_trip_member() to authenticated;

-- 4. Live updates on everyone's screen.
do $$ begin
  if not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and tablename = 'trip_items') then
    alter publication supabase_realtime add table public.trip_items;
  end if;
end $$;

-- 5. Set the group code. Change 000000 to your code before you run this file.
--    To change the code later, run only this line again with the new code.
insert into public.trip_secret (id, pin_hash) values (1, extensions.crypt('000000', extensions.gen_salt('bf')))
  on conflict (id) do update set pin_hash = excluded.pin_hash;
