-- Неделя: database schema for Supabase.
-- Run once in Supabase → SQL Editor → New query → paste → Run.
-- Safe to run again: everything is "if not exists" / "or replace".

-- 1. Who may use the app. Only these emails get access to any data.
create table if not exists public.members (
  email        text primary key check (email = lower(email)),
  user_id      uuid unique references auth.users(id) on delete set null,
  display_name text,
  created_at   timestamptz not null default now()
);

-- 2. App data. Each row is one document: {id, data jsonb}.
create table if not exists public.tasks  (id text primary key, data jsonb not null default '{}'::jsonb, updated_at timestamptz not null default now(), updated_by uuid default auth.uid());
create table if not exists public.blocks (id text primary key, data jsonb not null default '{}'::jsonb, updated_at timestamptz not null default now(), updated_by uuid default auth.uid());
create table if not exists public.meta   (id text primary key, data jsonb not null default '{}'::jsonb, updated_at timestamptz not null default now(), updated_by uuid default auth.uid());

-- 3. Access check: the signed-in user has claimed a members row.
create or replace function public.is_member() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.members where user_id = auth.uid());
$$;

-- Called by the app right after sign-in: links the account to its members row
-- (matched by email). Returns false if the email was not added by the owner.
create or replace function public.claim_membership(name text default '') returns boolean
language plpgsql security definer set search_path = public as $$
declare my_email text := lower(coalesce(auth.jwt() ->> 'email', ''));
begin
  if auth.uid() is null or my_email = '' then return false; end if;
  update public.members
     set user_id = auth.uid(),
         display_name = coalesce(nullif(display_name, ''), nullif(trim(name), ''), split_part(my_email, '@', 1))
   where email = my_email;
  return found;
end $$;

-- Shallow-merges a patch into a document (creates it if missing).
create or replace function public.patch_doc(t text, doc_id text, patch jsonb) returns void
language plpgsql security invoker set search_path = public as $$
begin
  if t not in ('tasks', 'blocks', 'meta') then raise exception 'unknown table %', t; end if;
  execute format(
    'insert into public.%I as d (id, data, updated_at, updated_by) values ($1, $2, now(), auth.uid())
     on conflict (id) do update set data = d.data || excluded.data, updated_at = now(), updated_by = auth.uid()', t)
  using doc_id, patch;
end $$;

-- 4. Row Level Security.
alter table public.members enable row level security;
alter table public.tasks   enable row level security;
alter table public.blocks  enable row level security;
alter table public.meta    enable row level security;

drop policy if exists members_read on public.members;
create policy members_read on public.members for select to authenticated using (public.is_member());
drop policy if exists members_rename_self on public.members;
create policy members_rename_self on public.members for update to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());
revoke update on public.members from authenticated, anon;
grant update (display_name) on public.members to authenticated;

do $$
declare t text;
begin
  foreach t in array array['tasks', 'blocks', 'meta'] loop
    execute format('drop policy if exists %1$s_all on public.%1$I', t);
    execute format('create policy %1$s_all on public.%1$I for all to authenticated using (public.is_member()) with check (public.is_member())', t);
  end loop;
end $$;

grant execute on function public.claim_membership(text) to authenticated;
grant execute on function public.patch_doc(text, text, jsonb) to authenticated;
grant execute on function public.is_member() to authenticated;

-- 5. Live sync between devices.
do $$
declare t text;
begin
  foreach t in array array['tasks', 'blocks', 'meta', 'members'] loop
    if not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = t) then
      execute format('alter publication supabase_realtime add table public.%I', t);
    end if;
  end loop;
end $$;

-- 6. Add the people who may sign in (lower-case emails). Edit and run again to add someone later.
insert into public.members (email, display_name) values
  ('maxoi666@gmail.com', 'Макс'),
  ('julia.sudakova@yandex.ru', NULL)
on conflict (email) do nothing;
