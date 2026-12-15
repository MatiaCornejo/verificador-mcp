create table dbo.patients (
  id bigint primary key,
  email nvarchar(255) not null,
  owner_id bigint not null,
  constraint fk_owner foreign key (owner_id) references dbo.users(id) on delete cascade
);
