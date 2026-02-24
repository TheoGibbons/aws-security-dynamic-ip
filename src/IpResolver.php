<?php

final class IpResolver
{
    /** Try to get public IPv4; returns string like "203.0.113.4" or null */
    public static function getPublicIpv4(?int $timeoutMs = 2000): ?string
    {
        $urls = [
            'https://checkip.amazonaws.com/',
            'https://api.ipify.org',
            'https://ipv4.icanhazip.com',
            'https://ifconfig.me/ip',
        ];
        foreach ($urls as $url) {
            $ip = self::fetch($url, $timeoutMs);
            if ($ip && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                return $ip;
            }
        }
        return null;
    }

    /** Try to get public IPv6; returns string like "2001:db8::1" or null */
    public static function getPublicIpv6(?int $timeoutMs = 2000): ?string
    {
        $urls = [
            'https://api6.ipify.org',
            'https://ifconfig.co/ip',
            'https://ipv6.icanhazip.com',
        ];
        foreach ($urls as $url) {
            $ip = self::fetch($url, $timeoutMs, true);
            if ($ip && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                return $ip;
            }
        }
        return null;
    }

    private static function fetch(string $url, ?int $timeoutMs = 2000, bool $preferIpv6 = false): ?string
    {
        $timeoutMs = $timeoutMs ?? 2000;
        // Prefer cURL if available for better timeout handling
        if (function_exists('curl_init')) {
            $ch = curl_init();
            curl_setopt_array($ch, [
                CURLOPT_URL               => $url,
                CURLOPT_RETURNTRANSFER    => true,
                CURLOPT_CONNECTTIMEOUT_MS => $timeoutMs,
                CURLOPT_TIMEOUT_MS        => $timeoutMs + 1000,
                CURLOPT_USERAGENT         => 'aws-sg-dynamic-ip/1.0',
                CURLOPT_IPRESOLVE         => $preferIpv6 ? CURL_IPRESOLVE_V6 : CURL_IPRESOLVE_V4,
                CURLOPT_SSL_VERIFYPEER    => false,
                CURLOPT_SSL_VERIFYHOST    => false,
            ]);
            $resp = curl_exec($ch);
            $err = curl_error($ch);
            curl_close($ch);
            if ($resp !== false && $resp !== null) {
                $trim = trim($resp);
                if ($trim !== '') return $trim;
            }
            return null;
        }
        // Fallback to file_get_contents
        $ctx = stream_context_create([
            'http' => [
                'method'  => 'GET',
                'timeout' => max(1.0, ($timeoutMs + 500) / 1000.0),
                'header'  => "User-Agent: aws-sg-dynamic-ip/1.0\r\n",
            ],
            'ssl'  => [
                'verify_peer'      => true,
                'verify_peer_name' => true,
            ],
        ]);
        try {
            $resp = @file_get_contents($url, false, $ctx);
            if ($resp !== false) {
                $trim = trim($resp);
                if ($trim !== '') return $trim;
            }
        } catch (\Throwable $e) {
            // ignore
        }
        return null;
    }
}

