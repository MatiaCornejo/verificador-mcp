create table public.patients (
  id bigint primary key,
  email text not null,
  full_name text not null,
  owner_id uuid references auth.users(id) on delete set null
);
grant select on public.patients to anon;
