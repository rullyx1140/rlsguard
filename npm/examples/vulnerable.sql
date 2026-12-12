-- DEMO ONLY: intentionally vulnerable vibe-coded schema. Fake data, fake keys.
create table public.profiles (
  id uuid primary key,
  email text,
  password text
);
-- (RLS never enabled on profiles)

create table public.orders (
  id uuid primary key,
  user_id uuid,
  total numeric
);
alter table public.orders enable row level security;
create policy "anyone can do anything" on public.orders
  for all to anon using (true) with check (true);

create table public.posts (
  id uuid primary key,
  author_id uuid,
  body text
);
alter table public.posts enable row level security;
create policy "logged in users see everything" on public.posts
  for select to authenticated using (auth.uid() is not null);

grant all on public.orders to anon;

create or replace function public.get_all_users()
returns setof public.profiles
language sql security definer
as $$ select * from public.profiles $$;

create view public.profile_emails as select id, email from public.profiles;

insert into storage.buckets (id, name, public) values ('receipts', 'receipts', true);
