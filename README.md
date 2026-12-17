# AWS Security Group Dynamic IP Updater (PHP)

Small PHP utility that detects your current external IPv4 and updates specified AWS Security Group inbound rule(s) to match it. Useful when your home IP is dynamic and you gate SSH/RDP or admin ports by IP.

## Download

- [Download ZIP](https://github.com/TheoGibbons/aws-security-dynamic-ip/archive/refs/heads/main.zip) — the latest code, or clone the repo
- [Install](#install) and [Usage](#usage) — set it up with Composer and your AWS credentials, then run it

## Repo

https://github.com/TheoGibbons/aws-security-dynamic-ip

## Features

- Detects your current public IPv4
- Updates existing Security Group Rule IDs (does not add new rules)
- Safe batching
- Multi-account: update rules in several AWS accounts in one run, each with its own credentials
- Multi-region: group each account's rule IDs by AWS region
- Account check: confirms each account's credentials belong to the expected AWS account before changing anything
- Dry run: see what would change without changing it

Note: Rules that are IPv6, prefix list references, or security group references are skipped; only IPv4 CIDR rules (CidrIpv4) are updated.

## Prerequisites
- PHP 8.0+ (PHP 8.x recommended)
  - Recommended extensions: curl and openssl
- Composer
- AWS IAM credentials for each account, with permissions:
  - ec2:DescribeSecurityGroupRules
  - ec2:ModifySecurityGroupRules
  - (The account check uses sts:GetCallerIdentity, which needs no permission.)

## Install
```cmd
cd C:\inetpub\wwwroot\Testwebsite\aws-security-dynamic-ip
composer install
copy .env.example.php .env.php
```
Edit `.env.php` and fill in:
- RULE_DESCRIPTION_PREFIX: text put at the start of each updated rule's description
- ACCOUNTS: one entry per AWS account, keyed by a name of your choosing, each with:
  - ACCOUNT_ID (recommended): the 12-digit AWS account ID, in quotes
  - Credentials: AWS_ID and AWS_SECRET, or PROFILE (a named profile in `~/.aws/credentials`)
  - REGION_RULES: map of region => list of Security Group Rule IDs (sgr-xxxxxxxxxxxxxxx)
  - RULE_DESCRIPTION_PREFIX (optional): overrides the top-level one for this account

Example configuration:
```php
return [
    'RULE_DESCRIPTION_PREFIX' => 'Joe',
    'ACCOUNTS' => [
        'production' => [
            'ACCOUNT_ID'   => '111111111111',
            'AWS_ID'       => 'AKIA...REPLACE_ME',
            'AWS_SECRET'   => 'REPLACE_ME',
            'REGION_RULES' => [
                'us-east-1' => [
                    'sgr-0123456789abcdef0',
                    'sgr-11111111111111111',
                ],
                'ap-southeast-2' => [
                    'sgr-22222222222222222',
                ],
            ],
        ],
        'staging' => [
            'ACCOUNT_ID'   => '222222222222',
            'PROFILE'      => 'staging',
            'REGION_RULES' => [
                'eu-west-2' => ['sgr-33333333333333333'],
            ],
        ],
    ],
];
```
Tip: In the AWS Console go to EC2 > Security Groups > select your SG > Inbound rules. Enable the Rule ID column (gear icon) and copy the IDs of rules you want pinned to your current IP.

### Single-account format
The original format, with `AWS_ID`, `AWS_SECRET` and `REGION_RULES` at the top level and no `ACCOUNTS`, still works. It runs as one account named `default`. To add more accounts, move those settings into an entry under `ACCOUNTS`.

## Usage
Run the updater:
```cmd
php update-aws-sg-ip.php
```
Preview what would change, without changing anything:
```cmd
php update-aws-sg-ip.php --dry-run
```
In a browser, add `?dry-run=1` to the URL for a dry run.

For each account, the output shows which AWS account the credentials belong to, then what was updated/skipped per region, and ends with a summary per account and in total.

## Account check
Before touching an account's rules, the script asks AWS (STS GetCallerIdentity) which account its credentials belong to.
- If `ACCOUNT_ID` is set and does not match, that account is skipped and none of its rules are changed.
- If `ACCOUNT_ID` is not set, the detected account ID is printed with a reminder to set it.

If one account fails (wrong account, bad credentials, network error), the other accounts are still updated.

## Exit code
The script exits with 1 if any account failed its check or could not connect, if any AWS call failed, or if no rules were processed at all; otherwise 0. This lets a scheduled task flag a partial failure.

## Notes
- The script updates only the CIDR of existing inbound IPv4 rules. It won’t change protocol/ports or convert IPv6 rules. Non-IPv4 rules are skipped.
- If your rule is IPv4 (CidrIpv4), the script uses your IPv4 /32.
- Egress rules and non-CIDR references (prefix lists, SG references) are skipped.
- For reliability, enabling the curl extension is recommended for IP detection.
- `PROFILE` reads static keys from the AWS credentials file of the user running PHP. When run under IIS, that is the app pool's user, not yours, so AWS_ID/AWS_SECRET is usually simpler there.

## License
MIT
