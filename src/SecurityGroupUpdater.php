<?php

use Aws\Ec2\Ec2Client;
use Aws\Exception\AwsException;
use Aws\Sts\StsClient;

/**
 * Pins the configured Security Group rules of one AWS account to the current IPv4.
 */
final class SecurityGroupUpdater
{
    /** @var callable(string $clientClass, array $account, string $region): \Aws\AwsClientInterface */
    private $clientFactory;
    private string $ipv4Cidr;
    private string $updatedAt;
    private bool $dryRun;

    public function __construct(callable $clientFactory, string $ipv4Cidr, string $updatedAt, bool $dryRun = false)
    {
        $this->clientFactory = $clientFactory;
        $this->ipv4Cidr = $ipv4Cidr;
        $this->updatedAt = $updatedAt;
        $this->dryRun = $dryRun;
    }

    /**
     * Update every configured region of one account.
     *
     * The account's identity is checked with STS first. If the credentials fail, or belong to a
     * different AWS account than ACCOUNT_ID, no rules in this account are touched.
     *
     * @return array{name: string, aws_account_id: ?string, failed: ?string, errors: int,
     *               updated: string[], unchanged: string[], skipped: array<string, string>,
     *               missing: array<string, string[]>}
     */
    public function updateAccount(array $account): array
    {
        $result = [
            'name'           => $account['name'],
            'aws_account_id' => null,
            'failed'         => null,
            'errors'         => 0,
            'updated'        => [],
            'unchanged'      => [],
            'skipped'        => [],
            'missing'        => [],
        ];

        echo PHP_EOL . "=== Account {$account['name']} ===" . PHP_EOL;
        echo "Credentials: " . self::describeCredentials($account) . PHP_EOL;

        // Confirm which AWS account these credentials belong to before changing anything
        $firstRegion = array_key_first($account['regions']);
        try {
            $sts = ($this->clientFactory)(StsClient::class, $account, $firstRegion);
            $actualId = (string)$sts->getCallerIdentity()['Account'];
        } catch (\Exception $e) {
            self::printError("Could not connect to AWS for account '{$account['name']}'", $e);
            echo "Check this account's credentials and your network connectivity. No rules were changed in this account." . PHP_EOL;
            $result['failed'] = 'could not connect to AWS';
            return $result;
        }
        $result['aws_account_id'] = $actualId;

        if ($account['account_id'] !== null && $actualId !== $account['account_id']) {
            echo "STOPPED: these credentials belong to AWS account {$actualId}, but ACCOUNT_ID for '{$account['name']}' is {$account['account_id']}." . PHP_EOL;
            echo "No rules were changed in this account. Fix the credentials or ACCOUNT_ID in .env.php." . PHP_EOL;
            $result['failed'] = "wrong AWS account ({$actualId}, expected {$account['account_id']})";
            return $result;
        }

        if ($account['account_id'] !== null) {
            echo "AWS account: {$actualId} (matches ACCOUNT_ID)" . PHP_EOL;
        } else {
            echo "AWS account: {$actualId} (not verified: set ACCOUNT_ID => '{$actualId}' for this account to guard against wrong credentials)" . PHP_EOL;
        }

        foreach ($account['regions'] as $region => $ruleIds) {
            $this->updateRegion($account, $region, $ruleIds, $result);
        }

        return $result;
    }

    private function updateRegion(array $account, string $region, array $ruleIds, array &$result): void
    {
        echo PHP_EOL . "== Region {$region} ==" . PHP_EOL;

        try {
            $ec2 = ($this->clientFactory)(Ec2Client::class, $account, $region);
        } catch (\Exception $e) {
            self::printError("Could not create EC2 client for {$region}", $e);
            $result['missing'][$region] = $ruleIds;
            $result['errors']++;
            return;
        }

        // 1) Describe the rules to know which GroupId and whether IPv4
        $described = [];
        try {
            foreach (array_chunk($ruleIds, 100) as $part) {
                $resp = $ec2->describeSecurityGroupRules([
                    'SecurityGroupRuleIds' => $part,
                ]);
                foreach ($resp->get('SecurityGroupRules') as $r) {
                    $described[$r['SecurityGroupRuleId']] = $r;
                }
            }
        } catch (\Exception $e) {
            self::printError("Error describing security group rules in {$region}", $e);
            // Can't proceed in this region
            $result['missing'][$region] = $ruleIds;
            $result['errors']++;
            return;
        }

        $missing = [];
        foreach ($ruleIds as $rid) {
            if (!isset($described[$rid])) $missing[] = $rid;
        }
        if ($missing) {
            echo "Warning: Some rule IDs were not found in {$region}: " . implode(', ', $missing) . PHP_EOL;
            $result['missing'][$region] = $missing;
        }

        // 2) Build updates grouped by GroupId
        $updatesByGroup = [];
        $skipped = [];
        $unchanged = [];
        $newDesc = "{$account['description_prefix']} (updated {$this->updatedAt})";

        foreach ($described as $rid => $r) {
            $groupId = $r['GroupId'];
            if ($r['IsEgress'] ?? false) {
                $skipped[$rid] = 'egress rule (skipped)';
                continue;
            }

            $currentCidr = $r['CidrIpv4'] ?? '';
            if ($currentCidr === '') {
                $skipped[$rid] = 'not an IPv4 CIDR rule (likely IPv6 or reference)';
                continue;
            }

            if ($this->ipv4Cidr === $currentCidr) {
                $unchanged[] = $rid;
                continue;
            }

            $updatesByGroup[$groupId][] = [
                'SecurityGroupRuleId' => $rid,
                'SecurityGroupRule'   => array_filter([
                    'IpProtocol'  => $r['IpProtocol'] ?? null,
                    'FromPort'    => $r['FromPort'] ?? null,
                    'ToPort'      => $r['ToPort'] ?? null,
                    'CidrIpv4'    => $this->ipv4Cidr,
                    'Description' => $newDesc,
                ], fn($v) => $v !== null),
            ];
        }

        $updated = [];
        if (!$updatesByGroup) {
            echo "No rules require updating. " . (count($unchanged) ? "(" . count($unchanged) . " unchanged)" : '') . PHP_EOL;
        } else {
            // Show plan derived from $updatesByGroup
            $totalPlanned = 0;
            foreach ($updatesByGroup as $updates) {
                $totalPlanned += count($updates);
            }
            echo ($this->dryRun ? "Planned updates (dry run, not applied): " : "Planned updates: ") . $totalPlanned . PHP_EOL;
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

            if ($this->dryRun) {
                foreach ($updatesByGroup as $updates) {
                    foreach ($updates as $u) {
                        $updated[] = $u['SecurityGroupRuleId'];
                    }
                }
                echo "Would update " . count($updated) . " rule(s)." . PHP_EOL;
            } else {
                // 3) Apply updates per group in small batches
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
                } catch (\Exception $e) {
                    self::printError("Failed to update one or more rules in {$region}", $e);
                    $result['errors']++;
                    // continue to next region
                }
                echo "Updated " . count($updated) . " rule(s)." . PHP_EOL;
            }
            if ($updated) {
                echo "  " . implode(', ', $updated) . PHP_EOL;
            }
        }

        if ($skipped) {
            echo "Skipped " . count($skipped) . " rule(s):" . PHP_EOL;
            foreach ($skipped as $rid => $reason) {
                echo "  {$rid}: {$reason}" . PHP_EOL;
            }
        }
        if ($unchanged && $updatesByGroup) {
            echo "Unchanged " . count($unchanged) . " rule(s) already on current IP:" . PHP_EOL;
            echo "  " . implode(', ', $unchanged) . PHP_EOL;
        }

        $result['updated'] = array_merge($result['updated'], $updated);
        $result['unchanged'] = array_merge($result['unchanged'], $unchanged);
        $result['skipped'] += $skipped;
    }

    private static function describeCredentials(array $account): string
    {
        if ($account['profile'] !== null) {
            return "profile '{$account['profile']}'";
        }
        $key = $account['key'];
        return 'access key ' . (strlen($key) > 8 ? substr($key, 0, 4) . '...' . substr($key, -4) : '****');
    }

    private static function printError(string $context, \Exception $e): void
    {
        echo "{$context}:" . PHP_EOL;
        if ($e instanceof AwsException) {
            echo "  Code: " . ($e->getAwsErrorCode() ?: 'unknown') . PHP_EOL;
            echo "  Message: " . ($e->getAwsErrorMessage() ?: 'unknown') . PHP_EOL;
        }
        echo "  Exception: " . $e->getMessage() . PHP_EOL;
    }
}
