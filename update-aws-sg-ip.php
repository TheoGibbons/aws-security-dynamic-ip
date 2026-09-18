<?php
// Update AWS Security Group rules to current external IP
// Usage: php update-aws-sg-ip.php

// Ensure browser requests get plain text output
$isCli = (PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg');
if (!$isCli) {
    header('Content-Type: text/plain; charset=utf-8');
}

// Configure SSL/TLS certificate verification
// The AWS SDK uses cURL which needs a CA bundle to verify HTTPS certificates
$caBundle = null;

// Try to find the CA bundle in common locations
$possiblePaths = [
    // OpenSSL default locations (common on Linux)
    '/etc/ssl/certs/ca-certificates.crt',
    '/etc/ssl/certs/ca-bundle.crt',
    '/etc/pki/tls/certs/ca-bundle.crt',
    '/etc/ssl/ca-bundle.pem',
    // Windows and packaged PHP (curl uses this)
    __DIR__ . '/vendor/guzzlehttp/guzzle/src/cacert.pem',
    __DIR__ . '/cacert.pem',
    // PHP built-in (if openssl.cafile is configured)
    ini_get('openssl.cafile'),
    ini_get('curl.cainfo'),
];

foreach ($possiblePaths as $path) {
    if ($path && file_exists($path)) {
        $caBundle = $path;
        break;
    }
}

// If no CA bundle found, we need to get one
if (!$caBundle) {
    echo "WARNING: No SSL CA certificate bundle found in common locations." . PHP_EOL;
    echo "Attempting to download cacert.pem from Mozilla..." . PHP_EOL;

    $cacertPath = __DIR__ . '/cacert.pem';
    $cacertUrl = 'https://curl.se/ca/cacert.pem';

    // Try to download the certificate bundle
    $certData = @file_get_contents($cacertUrl, false, stream_context_create([
        'ssl' => [
            'verify_peer'      => false,
            'verify_peer_name' => false,
        ]
    ]));

    if ($certData && file_put_contents($cacertPath, $certData)) {
        $caBundle = $cacertPath;
        echo "Successfully downloaded and saved cacert.pem" . PHP_EOL;
    } else {
        echo "ERROR: Could not download CA certificate bundle." . PHP_EOL;
        echo "Please install a CA certificate bundle on your system." . PHP_EOL;
        echo "For Windows with PHP, download from: https://curl.se/ca/cacert.pem" . PHP_EOL;
        echo "and place it in: " . __DIR__ . "/cacert.pem" . PHP_EOL;
        exit(1);
    }
}

echo "Using CA bundle: {$caBundle}" . PHP_EOL;

require __DIR__ . '/vendor/autoload.php';

use \Aws\Ec2\Ec2Client;
use \Aws\Exception\AwsException;

$config = require(__DIR__ . DIRECTORY_SEPARATOR . '.env.php');

$requiredBase = ['AWS_ID', 'AWS_SECRET', 'RULE_DESCRIPTION_PREFIX'];
foreach ($requiredBase as $key) {
    if (!array_key_exists($key, $config) || !$config[$key]) {
        echo "Missing or empty config value: {$key}" . PHP_EOL;
        exit(1);
    }
}

// Debug: Show that credentials are loaded
echo "AWS Credentials loaded: AWS_ID=" . (substr($config['AWS_ID'], 0, 4) . '...') . PHP_EOL;

// Resolve current public IPs
require_once __DIR__ . '/src/IpResolver.php';
$ipv4 = \IpResolver::getPublicIpv4();

if (!$ipv4) {
    echo "Could not determine current public IPv4. Check your internet connection." . PHP_EOL;
    exit(1);
}

$ipv4Cidr = $ipv4 . '/32';

echo "Detected IPs:" . PHP_EOL;
echo "  IPv4: {$ipv4Cidr}" . PHP_EOL;

// Determine region -> rule IDs mapping (REGION_RULES required)
$regionsMap = [];
if (!isset($config['REGION_RULES']) || !is_array($config['REGION_RULES']) || empty($config['REGION_RULES'])) {
    echo "Missing or empty REGION_RULES in configuration." . PHP_EOL;
    exit(1);
}
foreach ($config['REGION_RULES'] as $region => $ids) {
    if (!is_string($region) || $region === '') continue;
    if (!is_array($ids) || empty($ids)) continue;
    $ids = array_values(array_unique(array_map('strval', $ids)));
    if ($ids) $regionsMap[$region] = $ids;
}

if (!$regionsMap) {
    echo "No valid region/rule mappings found in REGION_RULES." . PHP_EOL;
    exit(1);
}

$totals = [
    'updated'   => 0,
    'unchanged' => 0,
    'skipped'   => 0,
    'missing'   => 0,
];
$allSkipped = [];
$allUnchanged = [];
$allUpdated = [];
$allMissingByRegion = [];

$now = (new DateTimeImmutable('now'));
$nowStr = $now->format('Y-m-d H:i');

// Test connection with first region to catch credentials/network issues early
$testRegion = key($regionsMap);
echo "Testing AWS connectivity with {$testRegion}..." . PHP_EOL;
try {
    $testEc2 = new Ec2Client([
        'version'     => 'latest',
        'region'      => $testRegion,
        'credentials' => [
            'key'    => $config['AWS_ID'],
            'secret' => $config['AWS_SECRET'],
        ],
        'http' => [
            'timeout'         => 30,
            'connect_timeout' => 10,
            'verify'          => $caBundle,
        ],
    ]);
    // Try a simple test call
    $testEc2->describeRegions(['MaxResults' => 1]);
    echo "Successfully connected to AWS API." . PHP_EOL;
} catch (AwsException $e) {
    $errorMsg = $e->getAwsErrorMessage();
    $errorCode = $e->getAwsErrorCode();
    $exceptionMsg = $e->getMessage();
    echo "FATAL: Failed to connect to AWS API:" . PHP_EOL;
    echo "  Code: " . ($errorCode ?: 'unknown') . PHP_EOL;
    echo "  Message: " . ($errorMsg ?: 'unknown') . PHP_EOL;
    echo "  Exception: " . $exceptionMsg . PHP_EOL;
    echo "Please check your AWS credentials and network connectivity." . PHP_EOL;
    exit(1);
} catch (Exception $e) {
    echo "FATAL: Unexpected error connecting to AWS API: " . $e->getMessage() . PHP_EOL;
    exit(1);
}

foreach ($regionsMap as $region => $ruleIds) {
    echo PHP_EOL . "== Region {$region} ==" . PHP_EOL;

    // Init EC2 client for this region
    $ec2 = new Ec2Client([
        'version'     => 'latest',
        'region'      => $region,
        'credentials' => [
            'key'    => $config['AWS_ID'],
            'secret' => $config['AWS_SECRET'],
        ],
        'http' => [
            'timeout'         => 30,
            'connect_timeout' => 10,
            'verify'          => $caBundle,
        ],
    ]);

    // 1) Describe the rules to know which GroupId and whether IPv4
    $described = [];
    $missing = [];
    try {
        foreach (array_chunk($ruleIds, 100) as $part) {
            $resp = $ec2->describeSecurityGroupRules([
                'SecurityGroupRuleIds' => $part,
            ]);
            foreach ($resp->get('SecurityGroupRules') as $r) {
                $described[$r['SecurityGroupRuleId']] = $r;
            }
        }
    } catch (AwsException $e) {
        $errorMsg = $e->getAwsErrorMessage();
        $errorCode = $e->getAwsErrorCode();
        $exceptionMsg = $e->getMessage();
        echo "Error describing security group rules in {$region}:" . PHP_EOL;
        echo "  Code: " . ($errorCode ?: 'unknown') . PHP_EOL;
        echo "  Message: " . ($errorMsg ?: 'unknown') . PHP_EOL;
        echo "  Exception: " . $exceptionMsg . PHP_EOL;
        // Can't proceed in this region
        $allMissingByRegion[$region] = $ruleIds;
        $totals['missing'] += count($ruleIds);
        continue;
    } catch (Exception $e) {
        echo "Unexpected error describing security group rules in {$region}: " . $e->getMessage() . PHP_EOL;
        $allMissingByRegion[$region] = $ruleIds;
        $totals['missing'] += count($ruleIds);
        continue;
    }

    foreach ($ruleIds as $rid) {
        if (!isset($described[$rid])) $missing[] = $rid;
    }
    if ($missing) {
        echo "Warning: Some rule IDs were not found in {$region}: " . implode(', ', $missing) . PHP_EOL;
        $allMissingByRegion[$region] = ($allMissingByRegion[$region] ?? []);
        $allMissingByRegion[$region] = array_values(array_unique(array_merge($allMissingByRegion[$region], $missing)));
        $totals['missing'] += count($missing);
    }

    // 2) Build updates grouped by GroupId
    $updatesByGroup = [];
    $skipped = [];
    $unchanged = [];

    foreach ($described as $rid => $r) {
        $groupId = $r['GroupId'];
        $isEgress = $r['IsEgress'] ?? false;
        if ($isEgress) {
            $skipped[$rid] = 'egress rule (skipped)';
            continue;
        }

        $useIpv4 = isset($r['CidrIpv4']) && $r['CidrIpv4'] !== '';
        if (!$useIpv4) {
            $skipped[$rid] = 'not an IPv4 CIDR rule (likely IPv6 or reference)';
            continue;
        }

        $currentCidr = $r['CidrIpv4'];

        if ($ipv4Cidr === $currentCidr) {
            $unchanged[] = $rid;
            continue;
        }

        $newDesc = "{$config['RULE_DESCRIPTION_PREFIX']} (updated {$nowStr})";

        $sgRule = [
            'SecurityGroupRuleId' => $rid,
            'SecurityGroupRule'   => array_filter([
                'IpProtocol'  => $r['IpProtocol'] ?? null,
                'FromPort'    => $r['FromPort'] ?? null,
                'ToPort'      => $r['ToPort'] ?? null,
                'CidrIpv4'    => $ipv4Cidr,
                'Description' => $newDesc,
            ], fn($v) => $v !== null)
        ];

        $updatesByGroup[$groupId][] = $sgRule;
    }

    if (!$updatesByGroup) {
        echo "No rules require updating. " . (count($unchanged) ? "(" . count($unchanged) . " unchanged)" : '') . PHP_EOL;
        if ($skipped) {
            echo "Skipped " . count($skipped) . " rule(s):" . PHP_EOL;
            foreach ($skipped as $rid => $reason) {
                echo "  {$rid}: {$reason}" . PHP_EOL;
            }
        }
        $totals['unchanged'] += count($unchanged);
        $totals['skipped'] += count($skipped);
        $allUnchanged = array_merge($allUnchanged, $unchanged);
        foreach ($skipped as $rid => $reason) {
            $allSkipped[$rid] = $reason;
        }
        // Move on to next region
        continue;
    }

    // Show plan derived from $updatesByGroup
    $totalPlanned = 0;
    foreach ($updatesByGroup as $groupId => $updates) {
        $totalPlanned += count($updates);
    }
    echo "Planned updates: " . $totalPlanned . PHP_EOL;
    foreach ($updatesByGroup as $groupId => $updates) {
        foreach ($updates as $u) {
            $rid = $u['SecurityGroupRuleId'];
            $from = $described[$rid]['CidrIpv4'] ?? '';
            $to = $u['SecurityGroupRule']['CidrIpv4'] ?? '';
            $ports = isset($described[$rid]['FromPort'], $described[$rid]['ToPort'])
                ? ($described[$rid]['FromPort'] . '-' . $described[$rid]['ToPort'])
                : '';
            echo "  {$rid} (group {$groupId}): {$from} => {$to}" . ($ports ? " ports {$ports}" : '') . PHP_EOL;
        }
    }

    // 3) Apply updates per group in small batches
    $updated = [];
    try {
        foreach ($updatesByGroup as $groupId => $updates) {
            foreach (array_chunk($updates, 20) as $batch) { // safe batch size
                $ec2->modifySecurityGroupRules([
                    'GroupId'            => $groupId,
                    'SecurityGroupRules' => $batch,
                ]);
                foreach ($batch as $u) {
                    $updated[] = $u['SecurityGroupRuleId'];
                }
            }
        }
    } catch (AwsException $e) {
        $errorMsg = $e->getAwsErrorMessage();
        $errorCode = $e->getAwsErrorCode();
        $exceptionMsg = $e->getMessage();
        echo "Failed to update one or more rules in {$region}:" . PHP_EOL;
        echo "  Code: " . ($errorCode ?: 'unknown') . PHP_EOL;
        echo "  Message: " . ($errorMsg ?: 'unknown') . PHP_EOL;
        echo "  Exception: " . $exceptionMsg . PHP_EOL;
        // continue to next region
    }

    echo "Updated " . count($updated) . " rule(s)." . PHP_EOL;
    if ($updated) {
        echo "  " . implode(', ', $updated) . PHP_EOL;
    }
    if ($skipped) {
        echo "Skipped " . count($skipped) . " rule(s):" . PHP_EOL;
        foreach ($skipped as $rid => $reason) {
            echo "  {$rid}: {$reason}" . PHP_EOL;
        }
    }
    if ($unchanged) {
        echo "Unchanged " . count($unchanged) . " rule(s) already on current IP:" . PHP_EOL;
        echo "  " . implode(', ', $unchanged) . PHP_EOL;
    }

    $totals['updated'] += count($updated);
    $totals['unchanged'] += count($unchanged);
    $totals['skipped'] += count($skipped);
    $allUpdated = array_merge($allUpdated, $updated);
    $allUnchanged = array_merge($allUnchanged, $unchanged);
    foreach ($skipped as $rid => $reason) {
        $allSkipped[$rid] = $reason;
    }
}

// Final summary

echo PHP_EOL . "== Summary ==" . PHP_EOL;
echo "Updated:   {$totals['updated']}" . PHP_EOL;
echo "Unchanged: {$totals['unchanged']}" . PHP_EOL;
echo "Skipped:   {$totals['skipped']}" . PHP_EOL;
echo "Missing:   {$totals['missing']}" . PHP_EOL;

if ($totals['updated'] === 0 && $totals['unchanged'] === 0 && $totals['skipped'] === 0) {
    // If everything failed or nothing processed, signal failure
    if (!empty($allMissingByRegion)) {
        foreach ($allMissingByRegion as $region => $ids) {
            echo "No rules processed in {$region}. Missing or errors for: " . implode(', ', $ids) . PHP_EOL;
        }
    }
    exit(1);
}

exit(0);
