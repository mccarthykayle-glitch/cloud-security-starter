# Account security checklist

Eight steps for anyone with a GitHub account and an email address. Start at the top: the first two matter most.

- [ ] **Turn on two-factor login for your email.** Other sites send password resets there.
- [ ] **Turn on two-factor login for GitHub**, under Settings, then Password and authentication. An authenticator app, a passkey or a security key is safer than text messages.
- [ ] **Save your recovery codes** on paper, away from your phone. Never put them in a repository.
- [ ] **Use a different password for every site.** A password manager remembers them for you.
- [ ] **Hide your email address** in GitHub's email settings, and block pushes that expose it. Older commits still show it.
- [ ] **Turn on secret scanning and push protection** in each repository's security settings. Both are free for public repositories.
- [ ] **Protect your main branch** with a ruleset that blocks deletion and force pushes. If an automated job pushes straight to that branch, a rule that requires pull requests will stop it.
- [ ] **Remove old access.** Review the apps, tokens and SSH keys on your account, and delete any you don't recognise or use.

Nobody from a real support team needs your password, a 6-digit code or a recovery code.

## If a secret leaks

1. **Cancel it first.** Revoke or replace the key at the service that issued it.
2. Check that service's activity log for anything you didn't do.
3. Then remove it from the code. Deleting the file does not remove it from the history, and copies may already exist.
