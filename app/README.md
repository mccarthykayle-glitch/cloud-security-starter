# Security checker

Reads your settings and lists the risky ones in plain English. It never changes anything. You need Python 3 and nothing else, except for the TLS check, which also needs bash, `timeout` and OpenSSL.

Use it only on systems you own or have permission to check.

## SSH server

On the server:

    sudo sshd -T > ssh-settings.txt
    python3 app/security_check.py ssh ssh-settings.txt

## Website (TLS)

    python3 app/security_check.py tls example.com

## AWS access (IAM)

Save one policy's JSON from the IAM console as `policy.json`, then:

    python3 app/security_check.py iam policy.json

## AWS network (VPC security groups)

    aws ec2 describe-security-groups --output json > groups.json
    python3 app/security_check.py vpc groups.json

## Reading the result

| Exit code | Meaning |
| --- | --- |
| 0 | None of the problems it looks for were found |
| 1 | At least one problem was found |
| 2 | The check could not run |

A clean result does not prove a system is secure. The checker looks for a short list of common mistakes. For example, it doesn't work out what several IAM policies allow together, or look at network ACLs or IPv4 ranges other than `0.0.0.0/0`.

The saved files describe your systems, so don't publish them. The SSH, IAM and VPC checks send nothing over the internet. The TLS check connects only to the site you name.
