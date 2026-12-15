create table public.patients (
  id bigint primary key,
  email text not null,
  full_name text not null,
  owner_id uuid not null references auth.users(id) on delete cascade
);
alter table public.patients enable row level security;
create policy patients_owner on public.patients for select using (owner_id = auth.uid());
grant select on public.patients to authenticated;
