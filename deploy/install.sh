#!/bin/sh
# Install or update the CrossCrease ID service on the shared server (run as root from an unpacked
# release folder that holds crosscrease_id/ and deploy/). Keeps /var/lib/crosscrease-id (keys,
# discord.json, database) untouched. The first install also needs the certificate: see DEPLOY.md.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)

getent passwd crosscrease-id >/dev/null || \
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin crosscrease-id
command -v python3 >/dev/null && python3 -c 'import bcrypt' || apt-get install -y python3-bcrypt

stamp=$(date +%s)
if [ -d /opt/crosscrease/id ]; then
    mkdir -p /opt/crosscrease/backups
    cp -a /opt/crosscrease/id "/opt/crosscrease/backups/id-code-$stamp"
fi
mkdir -p /opt/crosscrease/id.new
cp -a "$here/crosscrease_id" "$here/VERSION" /opt/crosscrease/id.new/
find /opt/crosscrease/id.new -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root /opt/crosscrease/id.new
chmod -R a+rX,go-w /opt/crosscrease/id.new
rm -rf /opt/crosscrease/id.old
[ -d /opt/crosscrease/id ] && mv /opt/crosscrease/id /opt/crosscrease/id.old
mv /opt/crosscrease/id.new /opt/crosscrease/id

install -m 0644 "$here/deploy/crosscrease-id.service" /etc/systemd/system/crosscrease-id.service
systemctl daemon-reload
systemctl enable crosscrease-id.service >/dev/null
systemctl restart crosscrease-id.service

if [ -f /etc/letsencrypt/live/net.crosscrease.com/fullchain.pem ]; then
    install -m 0644 "$here/deploy/net.crosscrease.com.conf" /etc/nginx/sites-enabled/zz-crosscrease-net.conf
    nginx -t && systemctl reload nginx
else
    echo "No certificate for net.crosscrease.com yet: see DEPLOY.md, First install."
fi
sleep 1
systemctl is-active crosscrease-id.service
