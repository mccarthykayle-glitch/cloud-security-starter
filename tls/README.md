# TLS (HTTPS)

| File | What it does |
| --- | --- |
| `nginx-tls.conf` | Sends HTTP visitors to HTTPS and allows only TLS 1.2 and 1.3 |
| `check-tls.sh` | Checks a site's certificate, expiry date and TLS versions |

## Set up nginx

1. Point your domain at the server and get a certificate. [Let's Encrypt](https://letsencrypt.org/getting-started/) is free.
2. Copy `nginx-tls.conf` to `/etc/nginx/conf.d/`. Replace every `example.com` and check the certificate paths.
3. Test, and reload only if the test passes:

   ```bash
   sudo nginx -t && sudo systemctl reload nginx
   ```

4. Once HTTPS has worked for a while, raise `max-age` in the `Strict-Transport-Security` line. Browsers refuse plain HTTP for that long, so a mistake is hard to take back.

## Check a site

Use it only on sites you run or have permission to test.

```bash
./check-tls.sh example.com
```

It ends with exit code 0 when all is well, 1 when it finds a problem and 2 when it can't connect. That makes it easy to run on a schedule.

"Not accepted" for old versions means this computer couldn't connect with them. Some builds of OpenSSL can't try TLS 1.0 or 1.1 at all.

**Never commit a private key.** If one ever reaches GitHub, replace the certificate. Deleting the file is not enough.
