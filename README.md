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
- Multi-region: group your rule IDs by AWS region

Note: Rules that are IPv6, prefix list references, or security group references are skipped; only IPv4 CIDR rules (CidrIpv4) are updated.

## Prerequisites
- PHP 8.0+ (PHP 8.x recommended)
  - Recommended extensions: curl and openssl
- Composer
- AWS IAM credentials with permissions:
  - ec2:DescribeSecurityGroupRules
  - ec2:ModifySecurityGroupRules

## Install
```cmd
cd C:\inetpub\wwwroot\Testwebsite\aws-security-dynamic-ip
composer install
copy .env.example.php .env.php
```
Edit `.env.php` and fill in:
- AWS_ID, AWS_SECRET
- REGION_RULES: map of region => list of Security Group Rule IDs (sgr-xxxxxxxxxxxxxxx)

Example configuration:
```php
return [
    'AWS_ID' => 'AKIA...REPLACE_ME',
    'AWS_SECRET' => 'REPLACE_ME',
    'REGION_RULES' => [
        'us-east-1' => [
            'sgr-0123456789abcdef0',
            'sgr-11111111111111111',
        ],
        'ap-southeast-2' => [
            'sgr-22222222222222222',
        ],
    ],
];
```
Tip: In the AWS Console go to EC2 > Security Groups > select your SG > Inbound rules. Enable the Rule ID column (gear icon) and copy the IDs of rules you want pinned to your current IP.

## Usage
Run the updater:
```cmd
php update-aws-sg-ip.php
```
Or via Composer script:
```cmd
composer run update-ip
```

Output shows detected IP and what was updated/skipped per region.

## Notes
- The script updates only the CIDR of existing inbound IPv4 rules. It won’t change protocol/ports or convert IPv6 rules. Non-IPv4 rules are skipped.
- If your rule is IPv4 (CidrIpv4), the script uses your IPv4 /32.
- Egress rules and non-CIDR references (prefix lists, SG references) are skipped.
- For reliability, enabling the curl extension is recommended for IP detection.

## License
MIT
