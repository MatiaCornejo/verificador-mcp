create table patients (
  id bigint primary key,
  email varchar(255) not null,
  owner_id bigint not null,
  foreign key (owner_id) references users(id) on delete cascade
);
