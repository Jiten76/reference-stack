#!/bin/sh
# One Postgres server of the lab. $1 is "first" or "standby". Certificates are copied
# because Postgres wants its key to be its own; the lab makes them per run.
set -e
mkdir -p /certs && cp /pg/$(hostname).pem /certs/cert.pem && cp /pg/$(hostname).key /certs/key.pem
chown -R postgres /certs && chmod 600 /certs/key.pem
export PGPASSFILE=/certs/pass; echo '*:*:*:repl:lab-only-secret' > $PGPASSFILE; chown postgres $PGPASSFILE; chmod 600 $PGPASSFILE
FROM="host=pg1,pg2,pg3 user=repl application_name=$(hostname) target_session_attrs=read-write sslmode=verify-full sslrootcert=/pg/ca.pem connect_timeout=2 passfile=/certs/pass"
if [ "$1" = standby ] && [ ! -s "$PGDATA/PG_VERSION" ]; then
  mkdir -p "$PGDATA" && chown postgres "$PGDATA" && chmod 700 "$PGDATA"
  until gosu postgres pg_basebackup -d "$FROM" -D "$PGDATA" -X stream -R 2>/dev/null; do sleep 0.5; done
fi
[ "$1" = first ] && cat > /docker-entrypoint-initdb.d/lab.sh <<'S'
psql -v ON_ERROR_STOP=1 -U postgres -d yukti -c "CREATE ROLE repl LOGIN REPLICATION PASSWORD 'lab-only-secret'" \
  -c "CREATE ROLE yukti LOGIN PASSWORD 'lab-only-secret'" -c "CREATE SCHEMA yukti AUTHORIZATION yukti"
printf 'local all all trust\nhostssl all yukti all scram-sha-256\nhostssl replication repl all scram-sha-256\n' > "$PGDATA/pg_hba.conf"
# from the next start: during this one there is no standby yet to wait for
echo "synchronous_standby_names = 'ANY 1 (pg1,pg2,pg3)'" >> "$PGDATA/postgresql.conf"
S
# a commit waits until any one standby has it on disk
exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/certs/cert.pem -c ssl_key_file=/certs/key.pem \
  -c wal_keep_size=512MB -c max_connections=60 -c shared_buffers=128MB
