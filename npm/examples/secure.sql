-- DEMO: the same app, done right.
create table public.profiles (
  id uuid primary key references auth.users (id),
  display_name text
);
alter table public.profiles enable row level security;
create policy "owner reads own profile" on public.profiles
  for select to authenticated using (auth.uid() = id);
create policy "owner updates own profile" on public.profiles
  for update to authenticated
  using (auth.uid() = id) with check (auth.uid() = id);

create table public.orders (
  id uuid primary key,
  user_id uuid not null references auth.users (id),
  total numeric
);
alter table public.orders enable row level security;
create policy "owner reads own orders" on public.orders
  for select to authenticated using (auth.uid() = user_id);
create policy "owner creates own orders" on public.orders
  for insert to authenticated with check (auth.uid() = user_id);

create table public.posts (
  id uuid primary key,
  author_id uuid not null,
  body text,
  published boolean default false
);
alter table public.posts enable row level security;
create policy "anyone reads published posts" on public.posts
  for select to anon, authenticated using (published = true);

create or replace function public.my_order_count()
returns bigint
language sql security definer set search_path = ''
as $$ select count(*) from public.orders where user_id = auth.uid() $$;

create view public.published_posts with (security_invoker = true) as
  select id, body from public.posts where published = true;

insert into storage.buckets (id, name, public) values ('receipts', 'receipts', false);
