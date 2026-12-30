# Cloud security starter

A free security checker and tested starter files for safer servers, websites and AWS accounts. They are small enough to read in one sitting, and every setting says why it is there.

| Folder | What you get |
| --- | --- |
| [`app`](app) | A checker that reads your SSH, TLS, IAM and VPC settings and lists the risky ones |
| [`ssh`](ssh) | Server settings that allow keys only, and safer settings for your computer |
| [`tls`](tls) | HTTPS settings for nginx, and a script that checks a site's certificate |
| [`aws`](aws) | A private network (VPC) and least-privilege access (IAM) as CloudFormation templates |
| [`docs`](docs) | An account security checklist, and a check to run before you publish code |

## How to use it

Pick one folder and follow its README. Each one says how to test the change. Read a file before you run it, and try it somewhere that doesn't matter first.

These files are a starting point. They don't make a system secure on their own, and they haven't had an outside security audit.

## What is tested

`tests/run.sh` runs on every change:

- **Checker app:** it is given safe and unsafe examples and must tell them apart. The IAM and VPC examples are made up, not from a live AWS account.
- **SSH:** a real `sshd` loads the settings, and a later file can't turn passwords back on.
- **TLS:** a real nginx serves HTTPS, sends HTTP visitors to it, and refuses a weak cipher. The checker spots an untrusted certificate and an old TLS version.
- **AWS:** `cfn-lint` checks the templates. They have not been deployed to a live AWS account.
- **All files:** a scan looks for passwords, keys, email addresses and ID numbers.

## Licence and credits

[MIT](LICENSE): use, change and share the files, including at work, as long as you keep the copyright notice. There is no warranty.

Everything here was written for this repository by Kayle McCarthy with help from Claude, an AI assistant. No files were copied from other projects. The MFA policy in `aws/iam.yaml` follows the method in the AWS guide below, which is the standard way to do it. These public guides informed the settings:

- [OpenSSH manual pages](https://www.openssh.org/manual.html) and [release notes](https://www.openssh.org/releasenotes.html)
- [nginx: configuring HTTPS servers](https://nginx.org/en/docs/http/configuring_https_servers.html)
- [AWS: letting users manage their own MFA device](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_examples_iam_mfa-selfmanage.html)
- [AWS: gateway endpoints for S3](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-s3.html)

AWS, nginx, OpenSSH, GitHub and other names belong to their owners. They appear only to say what the files work with. This project is not connected to those companies or approved by them.
