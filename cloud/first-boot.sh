#!/bin/bash
# First boot of a test machine. The timer comes first, so that a failure further down
# cannot leave a machine running: powering off deletes it. It looks at a time on disk every
# minute, so it survives the restarts of the failure tests.
echo $(( $(date +%s) + ${minutes} * 60 )) > /etc/end-at
cat > /etc/systemd/system/end.service <<'S'
[Service]
Type=oneshot
ExecStart=/bin/sh -c '[ $(date +%%s) -lt $(cat /etc/end-at) ] || systemctl poweroff'
S
cat > /etc/systemd/system/end.timer <<'S'
[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
[Install]
WantedBy=timers.target
S
systemctl daemon-reload && systemctl enable --now end.timer || shutdown -P +${minutes}

set -e
hostnamectl set-hostname ${name}
echo "${hosts}" >> /etc/hosts
echo 'net.ipv4.ip_unprivileged_port_start=0' > /etc/sysctl.d/90-lab.conf && sysctl -q --system
export DEBIAN_FRONTEND=noninteractive
# the image runs its own updates at first boot
wait_for="-o DPkg::Lock::Timeout=300 -o Acquire::Retries=5"
apt-get $wait_for update -qq
# linux-modules-extra has what tc needs for delay and loss
apt-get $wait_for install -y -qq "linux-modules-extra-$(uname -r)" docker.io docker-compose-v2 chrony iptables iproute2 python3-httpx python3-cryptography
mkdir -p /lab/.run /src /pgdata
case ${name} in host-*)
    # the one disk that holds nothing yet is the database's
    for _ in $(seq 60); do
        disk=$(lsblk -dnpo NAME,TYPE | awk '$2 == "disk" {print $1}' | while read -r d; do
            [ "$(lsblk -no NAME "$d" | wc -l)" = 1 ] && [ -z "$(blkid "$d")" ] && echo "$d"; done | head -1 || true)
        [ -n "$disk" ] && break || sleep 2
    done
    mkfs.ext4 -q "$disk"
    echo "UUID=$(blkid -s UUID -o value "$disk") /pgdata ext4 defaults 0 2" >> /etc/fstab
    systemctl daemon-reload && mount /pgdata
    # Docker must not start a database on an empty folder when the disk is missing
    mkdir -p /etc/systemd/system/docker.service.d
    printf '[Unit]\nRequiresMountsFor=/pgdata\n' > /etc/systemd/system/docker.service.d/disk.conf
    systemctl daemon-reload
esac
touch /etc/lab-ready
