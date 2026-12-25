#!/bin/sh
# One Postgres server under Patroni. PGNAME is pg1, pg2 or pg3. A commit waits for
# both standbys. When one is gone Patroni takes it off the list within seconds; "strict" keeps
# commits waiting when both are, where Patroni would otherwise go on with a single copy of the
# data. Only a standby on the list is promoted, the one furthest ahead, so the other need not
# rewind first. With "quorum" either may confirm: when Patroni hangs on the primary
# and one standby takes over, the other could go on confirming for the old primary until it is
# told to follow the new one, and what it confirmed would be lost.
set -e
umask 077
mkdir -p /certs /pgdata/data
cp /pg/$PGNAME.pem /certs/cert.pem; cp /pg/$PGNAME.key /certs/key.pem
cat > /certs/schema.sh <<'S'
#!/bin/sh
set -e
export PGOPTIONS="-c synchronous_commit=local"  # there is no standby yet to wait for
psql -v ON_ERROR_STOP=1 "$1" -c "CREATE ROLE yukti LOGIN PASSWORD '$YUKTI_PW'" -c "CREATE DATABASE yukti"
psql -v ON_ERROR_STOP=1 -U postgres -d yukti -c "CREATE SCHEMA yukti AUTHORIZATION yukti"
S
cat > /certs/patroni.yml <<Y
scope: lab
name: $PGNAME
restapi:
  listen: 0.0.0.0:8008
  connect_address: $PGNAME:8008
  authentication: {username: patroni, password: "$PATRONI_REST"}
etcd3: {hosts: ["etcd1:2379", "etcd2:2379", "etcd3:2379"]}
bootstrap:
  dcs:
    ttl: 20  # the least Patroni accepts
    loop_wait: 3
    retry_timeout: 5
    maximum_lag_on_failover: 1048576
    synchronous_mode: on
    synchronous_mode_strict: true
    synchronous_node_count: 2
    postgresql:
      use_pg_rewind: true
      parameters: {max_connections: 100, wal_log_hints: "on", wal_sender_timeout: 5s, wal_receiver_timeout: 5s, wal_keep_size: ${PG_WAL_KEEP:-256MB}, max_wal_size: ${PG_WAL_MAX:-512MB}, shared_buffers: ${PG_BUFFERS:-128MB}}
  initdb: [encoding: UTF8, data-checksums]
  post_bootstrap: sh /certs/schema.sh
postgresql:
  listen: 0.0.0.0:5432
  connect_address: $PGNAME:5432
  data_dir: /pgdata/data
  basebackup: [checkpoint: fast]  # a lost server is replaced in seconds, not minutes
  use_unix_socket: true
  use_unix_socket_repl: true
  pgpass: /certs/pgpass
  parameters: {ssl: "on", ssl_cert_file: /certs/cert.pem, ssl_key_file: /certs/key.pem, unix_socket_directories: /var/run/postgresql}
  pg_hba:
    - local all all trust
    - local replication all trust
    - hostssl replication repl 0.0.0.0/0 scram-sha-256
    - hostssl all yukti 0.0.0.0/0 scram-sha-256
    - hostssl all postgres 0.0.0.0/0 scram-sha-256
  authentication:
    replication: {username: repl, password: "$REPL_PW", sslmode: verify-full, sslrootcert: /lab/.run/pg/ca.pem}
    superuser: {username: postgres, password: "$POSTGRES_PASSWORD", sslmode: verify-full, sslrootcert: /lab/.run/pg/ca.pem}
watchdog: {mode: "off"}  # neither the containers nor the rented machines have one
Y
chown -R postgres /certs /pgdata
exec gosu postgres patroni /certs/patroni.yml
