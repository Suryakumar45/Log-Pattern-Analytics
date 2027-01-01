-- README Generator demo-site auth setup (optional).
-- Run once in Supabase SQL Editor for the project configured in
-- demo-site/html/js/supabase-config.js. The CYBER TRACE lab itself
-- works without this; only demo-site register/login needs it.
create extension if not exists pgcrypto;

create table if not exists public.users (
  id uuid primary key default gen_random_uuid(),
  email text not null unique,
  password_hash text not null,
  created_at timestamptz not null default now()
);

alter table public.users enable row level security;
-- No direct anon table access: only the two functions below.
revoke all on public.users from anon, authenticated;

create or replace function public.register_user(p_email text, p_password text)
returns table (user_id uuid, user_email text)
language plpgsql security definer set search_path = public, extensions
as $$
begin
  if p_email is null or position('@' in p_email) = 0 then
    raise exception 'invalid email';
  end if;
  if p_password is null or length(p_password) < 6 then
    raise exception 'password must be at least 6 characters';
  end if;
  return query
    insert into public.users (email, password_hash)
    values (lower(trim(p_email)), crypt(p_password, gen_salt('bf')))
    returning id, email;
end;
$$;

create or replace function public.login_user(p_email text, p_password text)
returns table (user_id uuid, user_email text)
language sql security definer set search_path = public, extensions
as $$
  select id, email from public.users
  where email = lower(trim(p_email))
    and password_hash = crypt(p_password, password_hash);
$$;

revoke all on function public.register_user(text, text) from public;
revoke all on function public.login_user(text, text) from public;
grant execute on function public.register_user(text, text) to anon;
grant execute on function public.login_user(text, text) to anon;
