<?php
// Update AWS Security Group rules to current external IP, across one or more AWS accounts
// Usage: php update-aws-sg-ip.php [--dry-run]
//   --dry-run   Check every account and show what would change, without changing anything.
//               In a browser, add ?dry-run=1 to the URL.

// Ensure browser requests get plain text output
$isCli = (PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg');
if (!$isCli) {
    header('Content-Type: text/plain; charset=utf-8');
}

// Options. Unknown CLI arguments stop the run, so a typo like --dryrun cannot make real changes.
$dryRun = false;
if ($isCli) {
    foreach (array_slice($argv ?? [], 1) as $arg) {
        if ($arg === '--dry-run') {
            $dryRun = true;
        } else {
            echo "Unknown argument: {$arg}" . PHP_EOL;
            echo "Usage: php update-aws-sg-ip.php [--dry-run]" . PHP_EOL;
            exit(1);
        }
    }
} else {
    $dryRun = isset($_GET['dry-run']) && $_GET['dry-run'] !== '0';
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

$config = require(__DIR__ . DIRECTORY_SEPARATOR . '.env.php');

try {
    $accounts = \AccountConfig::load(is_array($config) ? $config : []);
} catch (\InvalidArgumentException $e) {
    echo "Configuration error in .env.php:" . PHP_EOL;
    foreach (explode(PHP_EOL, $e->getMessage()) as $line) {
        echo "  {$line}" . PHP_EOL;
    }
    exit(1);
}

echo "Accounts configured: " . implode(', ', array_column($accounts, 'name')) . PHP_EOL;
if ($dryRun) {
    echo "DRY RUN: rules will be checked but not changed." . PHP_EOL;
}

// Resolve current public IPs
$ipv4 = \IpResolver::getPublicIpv4();

if (!$ipv4) {
    echo "Could not determine current public IPv4. Check your internet connection." . PHP_EOL;
    exit(1);
}

$ipv4Cidr = $ipv4 . '/32';

echo "Detected IPs:" . PHP_EOL;
echo "  IPv4: {$ipv4Cidr}" . PHP_EOL;

// Each account gets its own credentials: a named profile, or its access key pair
$clientFactory = function (string $clientClass, array $account, string $region) use ($caBundle) {
    $args = [
        'version' => 'latest',
        'region'  => $region,
        'http'    => [
            'timeout'         => 30,
            'connect_timeout' => 10,
            'verify'          => $caBundle,
        ],
    ];
    if ($account['profile'] !== null) {
        $args['profile'] = $account['profile'];
    } else {
        $args['credentials'] = [
            'key'    => $account['key'],
            'secret' => $account['secret'],
        ];
    }
    return new $clientClass($args);
};

$nowStr = (new DateTimeImmutable('now'))->format('Y-m-d H:i');
$updater = new \SecurityGroupUpdater($clientFactory, $ipv4Cidr, $nowStr, $dryRun);

$results = [];
foreach ($accounts as $account) {
    $results[] = $updater->updateAccount($account);
}

// Final summary
$totals = ['updated' => 0, 'unchanged' => 0, 'skipped' => 0, 'missing' => 0];
$failedAccounts = 0;
$errors = 0;

echo PHP_EOL . "== Summary ==" . PHP_EOL;
foreach ($results as $r) {
    $label = $r['name'] . ($r['aws_account_id'] ? " ({$r['aws_account_id']})" : '');
    if ($r['failed'] !== null) {
        $failedAccounts++;
        echo "{$label}: FAILED, {$r['failed']}. No rules changed." . PHP_EOL;
        continue;
    }
    $missing = array_sum(array_map('count', $r['missing']));
    $counts = [
        'updated'   => count($r['updated']),
        'unchanged' => count($r['unchanged']),
        'skipped'   => count($r['skipped']),
        'missing'   => $missing,
    ];
    foreach ($counts as $k => $n) {
        $totals[$k] += $n;
    }
    $errors += $r['errors'];
    echo "{$label}: " . ($dryRun ? 'would update' : 'updated') . " {$counts['updated']}, unchanged {$counts['unchanged']}, skipped {$counts['skipped']}, missing {$counts['missing']}"
        . ($r['errors'] ? ", errors {$r['errors']}" : '') . PHP_EOL;
}

echo PHP_EOL;
echo ($dryRun ? "Would update: " : "Updated:   ") . $totals['updated'] . PHP_EOL;
echo "Unchanged: {$totals['unchanged']}" . PHP_EOL;
echo "Skipped:   {$totals['skipped']}" . PHP_EOL;
echo "Missing:   {$totals['missing']}" . PHP_EOL;
if ($failedAccounts) {
    echo "Failed accounts: {$failedAccounts} of " . count($results) . PHP_EOL;
}

foreach ($results as $r) {
    foreach ($r['missing'] as $region => $ids) {
        echo "Not processed in {$r['name']} / {$region}: " . implode(', ', $ids) . PHP_EOL;
    }
}

// Fail if any account could not be checked, any AWS call failed, or nothing was processed at all
$processed = $totals['updated'] + $totals['unchanged'] + $totals['skipped'];
exit(($failedAccounts || $errors || $processed === 0) ? 1 : 0);
