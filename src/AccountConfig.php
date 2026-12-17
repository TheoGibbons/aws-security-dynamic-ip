<?php

/**
 * Turns .env.php into a list of accounts to update.
 *
 * Two formats are accepted:
 *  - Multi-account: an 'ACCOUNTS' map of name => account settings.
 *  - Single-account (original format): AWS_ID, AWS_SECRET and REGION_RULES at the top level.
 *
 * Each account comes back as:
 *  [
 *    'name'               => string,
 *    'account_id'         => ?string  (expected 12-digit AWS account ID, checked before any change),
 *    'profile'            => ?string  (named profile in ~/.aws/credentials),
 *    'key'                => ?string,
 *    'secret'             => ?string,
 *    'description_prefix' => string,
 *    'regions'            => [region => [rule IDs]],
 *  ]
 */
final class AccountConfig
{
    /** Settings that belong inside an account when ACCOUNTS is used. */
    private const ACCOUNT_KEYS = ['ACCOUNT_ID', 'AWS_ID', 'AWS_SECRET', 'PROFILE', 'REGION_RULES'];

    /**
     * @return array<int, array<string, mixed>>
     * @throws InvalidArgumentException listing every problem found
     */
    public static function load(array $config): array
    {
        $errors = [];
        $defaultPrefix = $config['RULE_DESCRIPTION_PREFIX'] ?? null;

        if (array_key_exists('ACCOUNTS', $config)) {
            $misplaced = array_values(array_intersect(self::ACCOUNT_KEYS, array_keys($config)));
            if ($misplaced) {
                $errors[] = 'ACCOUNTS is set, so ' . implode(', ', $misplaced)
                    . ' must go inside an account, not at the top level.';
            }
            if (!is_array($config['ACCOUNTS']) || !$config['ACCOUNTS']) {
                $errors[] = 'ACCOUNTS must be a non-empty map of account name => settings.';
                throw new InvalidArgumentException(implode(PHP_EOL, $errors));
            }
            $entries = $config['ACCOUNTS'];
        } else {
            // Original single-account format
            $entries = ['default' => $config];
        }

        $accounts = [];
        foreach ($entries as $name => $entry) {
            if (!is_string($name) || trim($name) === '') {
                $errors[] = 'ACCOUNTS must be keyed by account name, e.g. \'production\' => [ ... ].';
                continue;
            }
            if (!is_array($entry)) {
                $errors[] = "Account '{$name}': settings must be an array.";
                continue;
            }
            $account = self::loadAccount($name, $entry, $defaultPrefix, $errors);
            if ($account) {
                $accounts[] = $account;
            }
        }

        if ($errors) {
            throw new InvalidArgumentException(implode(PHP_EOL, $errors));
        }
        return $accounts;
    }

    private static function loadAccount(string $name, array $entry, $defaultPrefix, array &$errors): ?array
    {
        $before = count($errors);
        $label = "Account '{$name}'";

        // Credentials: either a named profile, or an access key pair
        $profile = self::optionalString($entry, 'PROFILE');
        $key = self::optionalString($entry, 'AWS_ID');
        $secret = self::optionalString($entry, 'AWS_SECRET');
        if ($profile !== null && ($key !== null || $secret !== null)) {
            $errors[] = "{$label}: set either PROFILE or AWS_ID/AWS_SECRET, not both.";
        } elseif ($profile === null && ($key === null || $secret === null)) {
            $errors[] = "{$label}: missing or empty AWS_ID/AWS_SECRET (or set PROFILE instead).";
        }

        // Expected AWS account ID (optional, strongly recommended)
        $accountId = null;
        if (array_key_exists('ACCOUNT_ID', $entry) && $entry['ACCOUNT_ID'] !== null && $entry['ACCOUNT_ID'] !== '') {
            if (!is_string($entry['ACCOUNT_ID'])) {
                // Unquoted numbers lose leading zeros, so insist on a string
                $errors[] = "{$label}: ACCOUNT_ID must be a quoted string, e.g. '012345678901'.";
            } elseif (!preg_match('/^\d{12}$/', $entry['ACCOUNT_ID'])) {
                $errors[] = "{$label}: ACCOUNT_ID must be the 12-digit AWS account ID.";
            } else {
                $accountId = $entry['ACCOUNT_ID'];
            }
        }

        $prefix = $entry['RULE_DESCRIPTION_PREFIX'] ?? $defaultPrefix;
        if (!is_string($prefix) || trim($prefix) === '') {
            $errors[] = "{$label}: missing or empty RULE_DESCRIPTION_PREFIX (set it at the top level or in the account).";
        }

        // Region => rule IDs. Invalid entries are ignored, as before, but at least one must remain.
        $regions = [];
        $regionRules = $entry['REGION_RULES'] ?? null;
        if (!is_array($regionRules) || !$regionRules) {
            $errors[] = "{$label}: missing or empty REGION_RULES.";
        } else {
            foreach ($regionRules as $region => $ids) {
                if (!is_string($region) || $region === '') continue;
                if (!is_array($ids) || empty($ids)) continue;
                $ids = array_values(array_unique(array_map('strval', $ids)));
                if ($ids) $regions[$region] = $ids;
            }
            if (!$regions) {
                $errors[] = "{$label}: no valid region/rule mappings found in REGION_RULES.";
            }
        }

        if (count($errors) > $before) {
            return null;
        }

        return [
            'name'               => $name,
            'account_id'         => $accountId,
            'profile'            => $profile,
            'key'                => $profile === null ? $key : null,
            'secret'             => $profile === null ? $secret : null,
            'description_prefix' => $prefix,
            'regions'            => $regions,
        ];
    }

    private static function optionalString(array $entry, string $key): ?string
    {
        if (!isset($entry[$key]) || !is_string($entry[$key])) {
            return null;
        }
        $value = trim($entry[$key]);
        return $value === '' ? null : $value;
    }
}
