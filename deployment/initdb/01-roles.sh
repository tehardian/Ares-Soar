#!/bin/sh
# Runs once, on first start of an empty data volume.
set -eu
: "${ARES_OWNER_PASSWORD:?set ARES_OWNER_PASSWORD in .env}"
: "${ARES_APP_PASSWORD:?set ARES_APP_PASSWORD in .env}"

psql -v ON_ERROR_STOP=1 -U postgres \
  -v owner_pw="$ARES_OWNER_PASSWORD" -v app_pw="$ARES_APP_PASSWORD" <<SQL
CREATE ROLE ares_owner LOGIN PASSWORD :'owner_pw';
CREATE ROLE ares_app LOGIN PASSWORD :'app_pw';
CREATE DATABASE ares OWNER ares_owner;
CREATE DATABASE ares_test OWNER ares_owner;
GRANT CONNECT ON DATABASE ares, ares_test TO ares_app;
SQL

for db in ares ares_test; do
  psql -v ON_ERROR_STOP=1 -U postgres -d "$db" <<SQL
ALTER SCHEMA public OWNER TO ares_owner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO ares_app;
SQL
done
