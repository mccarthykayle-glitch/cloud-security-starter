# SSH

| File | What it does |
| --- | --- |
| `10-hardening.conf` | Server settings: keys only, no root sign-in, fewer guesses |
| `client-config.example` | Safer settings for your own computer |

## Use it without locking yourself out

1. On your computer, make a key and give it a passphrase:

   ```bash
   ssh-keygen -t ed25519
   ```

2. Copy the **public** key to the server, then check that it works:

   ```bash
   ssh-copy-id deploy@203.0.113.10
   ssh -o PasswordAuthentication=no deploy@203.0.113.10
   ```

3. Check that this user can run `sudo`, because root sign-in is about to stop.
4. **Keep that session open.** On the server, install the file and test it:

   ```bash
   sudo cp 10-hardening.conf /etc/ssh/sshd_config.d/
   sudo sshd -t
   ```

   No output from `sshd -t` means the settings are valid.

5. Reload SSH. The service is `ssh` on Ubuntu and Debian, and `sshd` on Fedora, RHEL and Amazon Linux:

   ```bash
   sudo systemctl reload ssh
   ```

6. Open a **second** terminal and sign in. Close the first session only when that works.

To undo it, delete `/etc/ssh/sshd_config.d/10-hardening.conf` and reload again.

## Check what is really in force

```bash
sudo sshd -T | grep -E 'passwordauthentication|permitrootlogin|maxauthtries'
```

If a value differs from the file, another file loaded first, or
`/etc/ssh/sshd_config` has no `Include /etc/ssh/sshd_config.d/*.conf` line near the top.
