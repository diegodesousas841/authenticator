-- Papel com que os entrypoints conectam, exceto o cmd/migrate, que usa o papel
-- dono das tabelas. Sem SUPERUSER nem BYPASSRLS, para que o Row-Level Security
-- valha (veja docs/adr/0005-multitenancy-rls.md). Roda só quando o volume do
-- banco é criado.
CREATE ROLE authenticator_app LOGIN PASSWORD 'authenticator_app'
  NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
