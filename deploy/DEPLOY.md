# Hosting the service

These files install the service on an Ubuntu or Debian server with systemd and nginx. They are the ones used
for `net.crosscrease.com`; to host it elsewhere, change the host name in `net.crosscrease.com.conf` and
`install.sh` first.

| What | Where |
| --- | --- |
| Code | `/opt/crosscrease/id`, owned by root; older versions in `/opt/crosscrease/backups/id-code-<time>` |
| Keys and database | `/var/lib/crosscrease-id`, readable only by the user `crosscrease-id` |
| Service | `crosscrease-id.service`, sandboxed, listening on `127.0.0.1:8718` only |
| nginx site | `/etc/nginx/sites-enabled/zz-crosscrease-net.conf` |

The server needs Python 3.10 or newer and `python3-bcrypt`; `install.sh` installs the package if it is missing.

## Update

```sh
tar --exclude=__pycache__ -czf crosscrease-id.tgz crosscrease_id tests deploy LICENSE NOTICE VERSION requirements.txt
scp crosscrease-id.tgz root@<server>:/root/
ssh root@<server> 'rm -rf /root/crosscrease-id-release && mkdir /root/crosscrease-id-release &&
  tar -xzf /root/crosscrease-id.tgz -C /root/crosscrease-id-release &&
  cd /root/crosscrease-id-release && PYTHONPATH=tests python3 -m unittest discover -s tests -t . &&
  sh deploy/install.sh'
curl https://net.crosscrease.com/v1/health      # {"ok":true}
```

`install.sh` backs up the old code, never touches the keys or the database, and restarts the service.

## First install

1. Run `sh deploy/install.sh`. It creates the user, the service and the state folder. It skips nginx, because
   there is no certificate yet.
2. For Discord sign-in, put `discord.json` in `/var/lib/crosscrease-id/config`, owned by `crosscrease-id` with
   mode 0600, and restart the service. The redirect address is
   `https://net.crosscrease.com/v1/discord/callback`.
3. Set up a temporary HTTP site that serves `/.well-known/acme-challenge/` from `/var/www/crosscrease-acme`,
   then get the certificate:

   ```sh
   certbot certonly --webroot -w /var/www/crosscrease-acme -d net.crosscrease.com --deploy-hook "systemctl reload nginx"
   ```

4. Run `sh deploy/install.sh` again to install the HTTPS site.
5. Create a key for each game server, put it in that server's configuration, and restart this service:

   ```sh
   cd /opt/crosscrease/id
   sudo -u crosscrease-id python3 -m crosscrease_id --root /var/lib/crosscrease-id add-server <game>
   ```

## Notes

- nginx passes on only `/v1`, `/v1/health` and `/v1/discord/callback`. `/v1/public/looking` is read over
  loopback by the website on the same server.
- nginx must replace `X-Real-IP` with the client's address. The per-address limits depend on it.
- On nginx versions before 1.25.1, `http2` on a `listen` line applies to every site on that address and port, so
  the site leaves it out.
- The service needs outgoing HTTPS to `discord.com` for Discord sign-in.
