create table patients (
  id integer primary key,
  email text not null,
  owner_id integer references users(id) on delete set null
);
