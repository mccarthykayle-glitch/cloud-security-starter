# AWS network and access

| File | What it builds |
| --- | --- |
| `vpc.yaml` | A network across two zones, with public web servers and private app servers |
| `iam.yaml` | A group that must use MFA, read-only access to one S3 bucket, and a server role for Session Manager |

```text
Internet ── 80, 443 ──> web security group ── app port ──> app security group
                        (public subnets)                   (private subnets, no internet)
                                                                   │
                                                                   └──> S3 gateway endpoint
```

These are CloudFormation templates. They build the network and the permissions only, not the servers.

## Before you start

- **Cost:** the network itself has no NAT gateway, because AWS charges for those by the hour. Flow logs can add a small CloudWatch charge, and public IPv4 addresses are charged. Check [VPC pricing](https://aws.amazon.com/vpc/pricing/) and [CloudWatch pricing](https://aws.amazon.com/cloudwatch/pricing/), and set a budget alert.
- **Account:** use a test account, never the root user.

## Create the stacks

```bash
aws cloudformation deploy --template-file vpc.yaml \
  --stack-name demo-network --capabilities CAPABILITY_IAM

aws cloudformation deploy --template-file iam.yaml \
  --stack-name demo-access --capabilities CAPABILITY_IAM \
  --parameter-overrides BucketName=your-bucket-name
```

To see what will change before anything is created, add `--no-execute-changeset`.

## Delete them

Remove any servers and group members you added first, then:

```bash
aws cloudformation delete-stack --stack-name demo-network
aws cloudformation delete-stack --stack-name demo-access
```

## Good to know

- **No SSH port is open.** Give a server in a public subnet the instance profile from `iam.yaml`, and open its shell with Session Manager. The server needs a public address and the SSM Agent.
- **Private servers can't use Session Manager yet.** They have no internet route, so they need VPC interface endpoints, which AWS charges for.
- **MFA also applies to access keys.** People in the group need temporary credentials from `aws sts get-session-token` to use the command line.
- **Set up MFA before adding someone who must change their password at first sign-in.** Without MFA, the policy blocks the password change too.
- **The network's default security group is left as AWS makes it.** Don't put servers in it.
