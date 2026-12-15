create table patients (
  id integer primary key,
  email text not null,
  owner_id integer not null references users(id) on delete cascade
);
