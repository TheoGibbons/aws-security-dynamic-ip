<?php
// Copy this file to .env.php and fill in your values.

return [
    // AWS credentials for an IAM user or role with EC2 permissions to describe/modify security group rules
    'AWS_ID'     => 'AKIA...REPLACE_ME',
    'AWS_SECRET' => 'REPLACE_ME',

    // Cosmetic rule description
    // This will be prefixed to all rules updated
    // EG: Use your name "Joe"
    'RULE_DESCRIPTION_PREFIX' => 'REPLACE_ME',

    // Map of AWS region => list of inbound Security Group Rule IDs to pin to your current IPv4 (/32)
    // You can find rule IDs in the AWS Console (EC2 > Security Groups > Inbound rules, enable Rule ID column)
    // Example:
    // 'REGION_RULES' => [
    //     'us-east-1' => [
    //         'sgr-0123456789abcdef0',
    //         'sgr-11111111111111111',
    //     ],
    //     'ap-southeast-2' => [
    //         'sgr-22222222222222222',
    //     ],
    // ],
    'REGION_RULES' => [
        'us-east-1' => [
            'sgr-REPLACE_ME_1',
        ],
        // 'ap-southeast-2' => ['sgr-REPLACE_ME_2'],
    ],
];
