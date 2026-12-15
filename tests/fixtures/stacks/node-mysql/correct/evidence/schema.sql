create table patients (
  id bigint primary key,
  email varchar(255) not null,
  full_name varchar(255),
  owner_id bigint not null,
  foreign key (owner_id) references users(id) on delete cascade
);
