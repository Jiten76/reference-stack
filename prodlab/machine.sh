#!/bin/sh
# What a rehearsal machine does when it is switched on, before its Docker starts anything.
set -e
sysctl -qw net.ipv4.ip_unprivileged_port_start=0
case "$(hostname)" in host-*)
    # a disk of its own for the database, small enough to be filled in a test
    disk=/var/lib/docker/pgdisk
    [ -f $disk ] || { truncate -s 3G $disk; mkfs.ext4 -q $disk; }
    mkdir -p /pgdata
    mount -o loop $disk /pgdata
esac
exec dockerd-entrypoint.sh dockerd --host=unix:///var/run/docker.sock
