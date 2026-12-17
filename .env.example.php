<?php
// Copy this file to .env.php and fill in your values.

return [
    // Cosmetic rule description
    // This will be prefixed to all rules updated
    // EG: Use your name "Joe"
    // An account can override it with its own RULE_DESCRIPTION_PREFIX.
    'RULE_DESCRIPTION_PREFIX' => 'REPLACE_ME',

    // One entry per AWS account, keyed by a name of your choosing. Every account is updated on each run.
    //
    // Each account needs:
    //   - Credentials for an IAM user with EC2 permissions to describe/modify security group rules. Either:
    //       'AWS_ID' => 'AKIA...', 'AWS_SECRET' => '...'
    //     or a named profile from your AWS credentials file (~/.aws/credentials):
    //       'PROFILE' => 'my-profile'
    //   - REGION_RULES: map of AWS region => list of inbound Security Group Rule IDs
    //     to pin to your current IPv4 (/32).
    //     You can find rule IDs in the AWS Console (EC2 > Security Groups > Inbound rules, enable Rule ID column)
    //
    // Recommended:
    //   - ACCOUNT_ID: the 12-digit AWS account ID, in quotes. Before changing anything, the script checks
    //     which account the credentials belong to, and skips the account if it does not match.
    //     This stops keys pasted into the wrong entry from changing rules in the wrong account.
    'ACCOUNTS' => [
        'personal' => [		// 'personal' can be anything, it is just a label that is printed
            'ACCOUNT_ID'   => '111111111111',
            'AWS_ID'       => 'AKIA...REPLACE_ME',
            'AWS_SECRET'   => 'REPLACE_ME',
            'REGION_RULES' => [
                'us-east-1' => [
                    'sgr-REPLACE_ME_1',
                    'sgr-REPLACE_ME_2',
                ],
                // 'ap-southeast-2' => ['sgr-REPLACE_ME_3'],
            ],
        ],
        'company' => [
            'ACCOUNT_ID'   => '222222222222',
            'PROFILE'      => 'staging',
            'REGION_RULES' => [
                'eu-west-2' => [
                    'sgr-REPLACE_ME_4',
                ],
            ],
        ],
    ],
];
