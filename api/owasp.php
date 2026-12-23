<?php
/**
 * OWASP Top 10 one-click scanner API — Infrizo Tools
 * Safe, non-destructive, black-box checks only. No brute force, no exploitation,
 * no credential use, no destructive payloads. Sensitive file probes record
 * HTTP status only; bodies are discarded and never returned.
 * Authorized use only: caller must confirm ownership/permission.
 */
header('Content-Type: application/json');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

$START = microtime(true);

function out($data, $code = 200) {
    http_response_code($code);
    echo json_encode($data);
    exit;
}
function has($hay, $needle) { return $needle !== '' && stripos($hay, $needle) !== false; }

/* ---------- rate limit: 12 scans / 10 min / IP (file based, best effort) ---------- */
$ipHash = hash('sha256', $_SERVER['REMOTE_ADDR'] ?? 'cli');
$rlFile = sys_get_temp_dir() . '/infrizo_owasp_rl_' . $ipHash . '.json';
$now = time(); $hits = [];
if (is_readable($rlFile)) { $hits = json_decode(@file_get_contents($rlFile), true) ?: []; }
$hits = array_values(array_filter($hits, function ($t) use ($now) { return $t > $now - 600; }));
if (count($hits) >= 12) out(['error' => 'Rate limit reached. Please wait a few minutes and try again.'], 429);
$hits[] = $now; @file_put_contents($rlFile, json_encode($hits), LOCK_EX);

/* ---------- input ---------- */
$in = json_decode(file_get_contents('php://input'), true);
if (!is_array($in)) $in = $_GET;
$raw = trim($in['url'] ?? '');
$authorized = !empty($in['authorized']);
if (!$authorized) out(['error' => 'Please confirm you own this site or have permission to scan it.'], 422);
if ($raw === '') out(['error' => 'Enter a website URL, e.g. https://example.com'], 422);
if (!preg_match('#^https?://#i', $raw)) $raw = 'https://' . $raw;

/* ---------- SSRF guard ---------- */
function resolve_public_ips($host) {
    $host = strtolower(trim($host, "[] \t."));
    if ($host === '' || $host === 'localhost' || substr($host, -6) === '.local' || substr($host, -9) === '.internal') return null;
    $ips = [];
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        $ips = [$host];
    } else {
        if (!preg_match('/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/', $host)) return null;
        $v4 = gethostbynamel($host); if ($v4) $ips = array_merge($ips, $v4);
        $aaaa = @dns_get_record($host, DNS_AAAA);
        if ($aaaa) foreach ($aaaa as $r) if (!empty($r['ipv6'])) $ips[] = $r['ipv6'];
    }
    if (!$ips) return null;
    foreach ($ips as $ip) {
        $flags = FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE;
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) $flags |= FILTER_FLAG_IPV6;
        if (!filter_var($ip, FILTER_VALIDATE_IP, $flags)) return null; // any private/reserved answer blocks the scan
    }
    return array_values(array_unique($ips));
}
function validate_url($url) {
    $p = parse_url($url);
    if (!$p || empty($p['host']) || !in_array(strtolower($p['scheme'] ?? ''), ['http', 'https'], true)) return null;
    if (!empty($p['user']) || !empty($p['pass'])) return null;
    $port = $p['port'] ?? (($p['scheme'] === 'https') ? 443 : 80);
    if (!in_array($port, [80, 443], true)) return null;
    $ips = resolve_public_ips($p['host']);
    if (!$ips) return null;
    return ['parts' => $p, 'port' => $port, 'ips' => $ips];
}

/* ---------- fetch with manual, re-validated redirects + IP pinning ---------- */
function fetch_url($url, $maxBytes = 524288, $timeout = 8) {
    $chain = [];
    for ($hop = 0; $hop <= 5; $hop++) {
        $v = validate_url($url);
        if (!$v) return ['ok' => false, 'error' => 'Blocked or unresolvable URL (private/reserved addresses are never scanned).', 'status' => 0, 'headers' => [], 'cookies' => [], 'body' => '', 'final_url' => $url, 'chain' => $chain, 'ms' => 0, 'tls_error' => null, 'cert' => null];
        $p = $v['parts']; $host = strtolower(trim($p['host'], '[]'));
        $pinIp = $v['ips'][0];
        foreach ($v['ips'] as $ip) if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { $pinIp = $ip; break; }
        $headers = []; $cookies = []; $body = '';
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_USERAGENT => 'Infrizo OWASP Scanner/1.0 (+https://tools.infrizo.com/owasp-scanner/)',
            CURLOPT_HTTPHEADER => ['Accept: text/html,application/xhtml+xml,*/*;q=0.8'],
            CURLOPT_RESOLVE => [$host . ':' . $v['port'] . ':' . $pinIp],
            CURLOPT_CERTINFO => true,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$headers, &$cookies) {
                $len = strlen($line);
                if (strpos($line, ':') !== false) {
                    list($k, $val) = explode(':', $line, 2);
                    $k = strtolower(trim($k)); $val = trim($val);
                    if ($k === 'set-cookie') $cookies[] = $val; else $headers[$k] = $val;
                }
                return $len;
            },
            CURLOPT_WRITEFUNCTION => function ($ch, $data) use (&$body, $maxBytes) {
                if (strlen($body) < $maxBytes) $body .= substr($data, 0, $maxBytes - strlen($body));
                return strlen($data); // keep draining, store only the cap
            },
        ]);
        $t0 = microtime(true);
        $ok = curl_exec($ch);
        $ms = round((microtime(true) - $t0) * 1000);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch); $err = curl_error($ch);
        $cert = null;
        $ci = curl_getinfo($ch, CURLINFO_CERTINFO);
        if (!empty($ci[0]['Expire date'])) $cert = ['expires' => $ci[0]['Expire date'], 'subject' => $ci[0]['Subject'] ?? null, 'issuer' => $ci[0]['Issuer'] ?? null];
        curl_close($ch);
        $tlsError = null;
        if ($ok === false && in_array($errno, [35, 51, 58, 59, 60, 64, 66, 77, 83, 90, 91], true)) {
            $tlsError = $err ?: 'TLS verification failed';
            // Retry once without verification ONLY to inspect the public page;
            // the TLS failure itself is reported as a finding.
            $headers = []; $cookies = []; $body = '';
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => false, CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_TIMEOUT => $timeout, CURLOPT_CONNECTTIMEOUT => 5,
                CURLOPT_USERAGENT => 'Infrizo OWASP Scanner/1.0 (+https://tools.infrizo.com/owasp-scanner/)',
                CURLOPT_RESOLVE => [$host . ':' . $v['port'] . ':' . $pinIp],
                CURLOPT_CERTINFO => true, CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0,
                CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$headers, &$cookies) {
                    $len = strlen($line);
                    if (strpos($line, ':') !== false) { list($k, $val) = explode(':', $line, 2); $k = strtolower(trim($k)); $val = trim($val); if ($k === 'set-cookie') $cookies[] = $val; else $headers[$k] = $val; }
                    return $len;
                },
                CURLOPT_WRITEFUNCTION => function ($ch, $data) use (&$body, $maxBytes) {
                    if (strlen($body) < $maxBytes) $body .= substr($data, 0, $maxBytes - strlen($body));
                    return strlen($data);
                },
            ]);
            $ok = curl_exec($ch); $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $ci = curl_getinfo($ch, CURLINFO_CERTINFO);
            if (!empty($ci[0]['Expire date'])) $cert = ['expires' => $ci[0]['Expire date'], 'subject' => $ci[0]['Subject'] ?? null, 'issuer' => $ci[0]['Issuer'] ?? null];
            curl_close($ch);
        }
        $chain[] = ['url' => $url, 'status' => $status];
        if (in_array($status, [301, 302, 303, 307, 308], true) && !empty($headers['location']) && $hop < 5) {
            $loc = $headers['location'];
            if (preg_match('#^https?://#i', $loc)) $url = $loc;
            elseif (strpos($loc, '//') === 0) $url = $p['scheme'] . ':' . $loc;
            elseif (strpos($loc, '/') === 0) $url = $p['scheme'] . '://' . $p['host'] . $loc;
            else $url = $p['scheme'] . '://' . $p['host'] . '/' . $loc;
            continue;
        }
        return ['ok' => $ok !== false, 'error' => $ok === false ? ($err ?: 'Request failed') : null,
            'status' => $status, 'headers' => $headers, 'cookies' => $cookies, 'body' => $body,
            'final_url' => $url, 'chain' => $chain, 'ms' => $ms, 'tls_error' => $tlsError, 'cert' => $cert];
    }
    return ['ok' => false, 'error' => 'Too many redirects.', 'status' => 0, 'headers' => [], 'cookies' => [], 'body' => '', 'final_url' => $url, 'chain' => $chain, 'ms' => 0, 'tls_error' => null, 'cert' => null];
}

/* ---------- findings ---------- */
$findings = [];
function add($owasp, $id, $title, $status, $severity, $evidence, $fix, $weight) {
    global $findings;
    $earned = $status === 'pass' ? $weight : ($status === 'warn' ? round($weight / 2, 1) : 0);
    $findings[] = ['owasp' => $owasp, 'id' => $id, 'title' => $title, 'status' => $status,
        'severity' => $severity, 'evidence' => $evidence, 'fix' => $fix,
        'weight' => $weight, 'earned' => $status === 'not_verified' ? null : $earned];
}

$v0 = validate_url($raw);
if (!$v0) out(['error' => 'That URL cannot be scanned. Use a public http/https site on port 80/443; private, reserved and local addresses are blocked.'], 422);
$base = $v0['parts']['scheme'] . '://' . $v0['parts']['host'];
$path = $v0['parts']['path'] ?? '/'; if ($path === '') $path = '/';
$query = isset($v0['parts']['query']) ? '?' . $v0['parts']['query'] : '';

$main = fetch_url($raw);
if (!$main['ok'] && $main['status'] === 0) out(['error' => 'Could not reach that site: ' . ($main['error'] ?? 'request failed')], 502);
$final = $main['final_url']; $fp = parse_url($final);
$finalBase = ($fp['scheme'] ?? 'https') . '://' . ($fp['host'] ?? $v0['parts']['host']);
$isHttps = strtolower($fp['scheme'] ?? '') === 'https';
$h = $main['headers']; $html = $main['body'];
$requests = 1;

/* probes (status-only where sensitive) */
$httpProbe = fetch_url('http://' . $v0['parts']['host'] . $path, 65536, 6); $requests++;
$envProbe = fetch_url($finalBase . '/.env', 1024, 6); $requests++;           // body discarded, never returned
$gitProbe = fetch_url($finalBase . '/.git/HEAD', 1024, 6); $requests++;     // body discarded, never returned
$secTxt = fetch_url($finalBase . '/.well-known/security.txt', 16384, 6); $requests++;
if ($secTxt['status'] !== 200) { $secTxt = fetch_url($finalBase . '/security.txt', 16384, 6); $requests++; }
$notFound = fetch_url($finalBase . '/infrizo-owasp-probe-not-found-404', 65536, 6); $requests++;
$marker = 'owaspprobe"\'><x';
$sep = strpos($final, '?') === false ? '?' : '&';
$reflect = fetch_url($final . $sep . 'owasp_probe=' . urlencode($marker), 262144, 6); $requests++;
$redirectProbe = fetch_url($final . $sep . 'next=' . urlencode('https://example.com/'), 16384, 6); $requests++;

$isWp = has($html, 'wp-content') || has($html, 'wp-includes') || has($html, 'WordPress');
$wpUsers = null;
if ($isWp) { $wpUsers = fetch_url($finalBase . '/wp-json/wp/v2/users', 65536, 6); $requests++; }

/* A01 Broken Access Control */
add('A01', 'env-exposed', 'Environment file (.env) not publicly exposed',
    $envProbe['status'] === 200 ? 'fail' : 'pass', 'critical',
    '/.env returned HTTP ' . $envProbe['status'] . ($envProbe['status'] === 200 ? ' — file is downloadable. Contents were not read or stored.' : ''),
    'Block /.env at the web server, move secrets outside the web root, and rotate every credential in it — treat them as leaked.', 10);
add('A01', 'git-exposed', 'Git repository (.git) not publicly exposed',
    $gitProbe['status'] === 200 ? 'fail' : 'pass', 'critical',
    '/.git/HEAD returned HTTP ' . $gitProbe['status'],
    'Block /.git at the web server and deploy without the .git directory.', 8);
if ($wpUsers !== null) {
    $count = 0;
    if ($wpUsers['status'] === 200) { $d = json_decode($wpUsers['body'], true); if (is_array($d)) $count = count($d); }
    add('A01', 'wp-user-enum', 'WordPress user enumeration blocked',
        ($wpUsers['status'] === 200 && $count > 0) ? 'fail' : 'pass', 'medium',
        '/wp-json/wp/v2/users returned HTTP ' . $wpUsers['status'] . ($count ? " listing $count account(s) (names not stored)" : ''),
        'Require authentication for /wp-json/wp/v2/users and block ?author=N enumeration.', 5);
}
$locHost = isset($redirectProbe['chain'][0]) ? null : null;
$openRedirect = false;
foreach ($redirectProbe['chain'] as $c) { $ch2 = parse_url($c['url'], PHP_URL_HOST); if ($ch2 === 'example.com') $openRedirect = true; }
add('A01', 'open-redirect', 'No open redirect via common parameters',
    $openRedirect ? 'fail' : 'pass', 'medium',
    $openRedirect ? 'A ?next=https://example.com/ probe redirected off-site.' : 'Redirect probe stayed on-site (HTTP ' . $redirectProbe['status'] . ').',
    'Allow-list redirect targets to local paths only.', 4);
add('A01', 'dir-listing', 'Directory listing disabled',
    preg_match('/<title>\s*Index of \//i', $html) ? 'fail' : 'pass', 'high',
    preg_match('/<title>\s*Index of \//i', $html) ? 'Homepage looks like a directory index.' : 'No directory index detected on the homepage.',
    'Disable autoindex / directory browsing on the web server.', 5);

/* A02 Cryptographic Failures */
add('A02', 'https', 'Site served over HTTPS', $isHttps ? 'pass' : 'fail', 'high',
    'Final URL: ' . $final, 'Install a valid certificate and force HTTPS everywhere.', 8);
$httpFinal = parse_url($httpProbe['final_url'], PHP_URL_SCHEME);
add('A02', 'http-redirect', 'HTTP redirects to HTTPS',
    ($httpProbe['status'] >= 200 && $httpProbe['status'] < 400 && $httpFinal === 'https') ? 'pass' : 'fail', 'medium',
    'http:// probe ended at ' . $httpProbe['final_url'] . ' (HTTP ' . $httpProbe['status'] . ')',
    'Redirect all HTTP traffic to HTTPS with a 301.', 5);
$hsts = $h['strict-transport-security'] ?? '';
add('A02', 'hsts', 'HSTS header present',
    ($isHttps && has($hsts, 'max-age')) ? (preg_match('/max-age=(\d+)/', $hsts, $m) && (int)$m[1] >= 15552000 ? 'pass' : 'warn') : 'fail', 'medium',
    $hsts !== '' ? 'Strict-Transport-Security: ' . $hsts : 'No Strict-Transport-Security header.',
    'Send Strict-Transport-Security: max-age=31536000; includeSubDomains (after HTTPS works everywhere).', 5);
if ($isHttps) {
    $exp = $main['cert']['expires'] ?? null; $days = $exp ? floor((strtotime($exp) - time()) / 86400) : null;
    add('A02', 'tls-cert', 'TLS certificate valid and not expiring soon',
        $main['tls_error'] ? 'fail' : ($days !== null && $days < 14 ? 'warn' : 'pass'), 'high',
        $main['tls_error'] ? 'TLS verification failed: ' . $main['tls_error'] : ('Certificate expires ' . ($exp ?: 'unknown') . ($days !== null ? " ($days days)" : '')),
        'Renew/replace the certificate and enable auto-renewal.', 6);
}
preg_match_all('/(?:src|href)\s*=\s*["\']http:\/\//i', $html, $mm);
add('A02', 'mixed-content', 'No mixed (HTTP) content on HTTPS page',
    !$isHttps ? 'warn' : (count($mm[0]) ? 'fail' : 'pass'), 'medium',
    count($mm[0]) . ' http:// resource reference(s) found in HTML.',
    'Load every script, style, image and font over HTTPS.', 4);

/* cookies (names + flags only, never values) */
$cookieNames = []; $cSecure = 0; $cHttpOnly = 0; $cSameSite = 0;
foreach ($main['cookies'] as $c) {
    $cookieNames[] = trim(explode('=', $c)[0]);
    if (preg_match('/;\s*Secure/i', $c)) $cSecure++;
    if (preg_match('/;\s*HttpOnly/i', $c)) $cHttpOnly++;
    if (preg_match('/;\s*SameSite=/i', $c)) $cSameSite++;
}
$nCookies = count($main['cookies']);
add('A02', 'cookie-secure', 'Cookies use the Secure flag',
    $nCookies === 0 ? 'pass' : ($cSecure === $nCookies ? 'pass' : 'warn'), 'medium',
    $nCookies === 0 ? 'No cookies set on the homepage.' : "$cSecure/$nCookies cookie(s) Secure (" . implode(', ', array_slice($cookieNames, 0, 6)) . ')',
    'Set Secure on every cookie so it is never sent over HTTP.', 3);

/* A03 Injection */
$reflectedRaw = strpos($reflect['body'], $marker) !== false;
add('A03', 'reflected-xss', 'Probe input is not reflected unescaped (reflected XSS signal)',
    $reflectedRaw ? 'fail' : 'pass', 'high',
    $reflectedRaw ? 'A benign probe string came back unescaped in the HTML.' : 'Probe string was absent or safely encoded in the response.',
    'Context-encode all user input on output and add a strict Content-Security-Policy.', 8);
add('A03', 'sqli', 'SQL / command injection resistance', 'not_verified', 'high',
    'Not tested: this scanner never sends injection payloads. A clean result here would be a false claim.',
    'Use parameterized queries everywhere; verify with a full authorized audit (e.g. OWASP ZAP active scan on staging).', 0);

/* A04 Insecure Design */
$secOk = $secTxt['status'] === 200 && has($secTxt['body'], 'Contact:');
add('A04', 'security-txt', 'security.txt published with a contact',
    $secOk ? 'pass' : 'warn', 'low',
    $secOk ? 'Found at ' . $secTxt['final_url'] : 'No valid /.well-known/security.txt with a Contact field.',
    'Publish /.well-known/security.txt so researchers can report issues to you.', 2);
$verbose = preg_match('/(SQLSTATE|Fatal error|Stack trace|Traceback|ORA-\d+|mysql_fetch|PDOException)/i', $notFound['body']);
add('A04', 'verbose-errors', 'Error pages do not leak stack traces / SQL errors',
    $verbose ? 'fail' : 'pass', 'medium',
    'A not-found probe returned HTTP ' . $notFound['status'] . ($verbose ? ' with verbose error text.' : ' with no stack trace or SQL error text.'),
    'Show generic error pages in production; log details server-side only.', 4);
add('A04', 'rate-limit', 'Login / form rate limiting', 'not_verified', 'medium',
    'Not tested: verifying rate limits needs repeated login attempts, which this scanner does not do.',
    'Rate-limit and lock out repeated login, password-reset and form submissions.', 0);

/* A05 Security Misconfiguration */
$csp = $h['content-security-policy'] ?? ''; $cspRO = $h['content-security-policy-report-only'] ?? '';
add('A05', 'csp', 'Content-Security-Policy present',
    $csp !== '' ? (has($csp, "'unsafe-inline'") && has($csp, 'script-src') ? 'warn' : 'pass') : ($cspRO !== '' ? 'warn' : 'fail'), 'medium',
    $csp !== '' ? 'CSP: ' . substr($csp, 0, 180) : ($cspRO !== '' ? 'Report-Only CSP only — it reports but does not block.' : 'No Content-Security-Policy header.'),
    'Add an enforcing CSP, starting Report-Only, then tighten script-src.', 6);
$xfo = $h['x-frame-options'] ?? '';
add('A05', 'clickjacking', 'Clickjacking protection (X-Frame-Options / frame-ancestors)',
    ($xfo !== '' || has($csp, 'frame-ancestors')) ? 'pass' : 'fail', 'medium',
    $xfo !== '' ? 'X-Frame-Options: ' . $xfo : (has($csp, 'frame-ancestors') ? 'CSP frame-ancestors set.' : 'Neither header present.'),
    'Send X-Frame-Options: SAMEORIGIN or CSP frame-ancestors \'self\'.', 4);
add('A05', 'nosniff', 'X-Content-Type-Options: nosniff',
    strtolower($h['x-content-type-options'] ?? '') === 'nosniff' ? 'pass' : 'fail', 'low',
    'Header: ' . ($h['x-content-type-options'] ?? 'missing'),
    'Send X-Content-Type-Options: nosniff.', 3);
add('A05', 'referrer', 'Referrer-Policy present',
    !empty($h['referrer-policy']) ? 'pass' : 'warn', 'low',
    'Header: ' . ($h['referrer-policy'] ?? 'missing'),
    'Send Referrer-Policy: strict-origin-when-cross-origin.', 2);
add('A05', 'permissions', 'Permissions-Policy present',
    !empty($h['permissions-policy']) ? 'pass' : 'warn', 'low',
    'Header: ' . ($h['permissions-policy'] ?? 'missing'),
    'Send a Permissions-Policy disabling camera/microphone/geolocation you do not use.', 2);
$server = $h['server'] ?? ''; $powered = $h['x-powered-by'] ?? '';
$discloses = preg_match('/\d+\.\d+/', $server) || $powered !== '';
add('A05', 'version-disclosure', 'Server / framework version not disclosed',
    $discloses ? 'warn' : 'pass', 'low',
    trim('Server: ' . ($server ?: 'hidden') . ($powered ? ' · X-Powered-By: ' . $powered : '')),
    'Hide version banners (Server, X-Powered-By) so attackers cannot fingerprint exact versions.', 2);

/* A06 Vulnerable and Outdated Components */
$jq = null;
if (preg_match('/jquery[-.\/](\d+\.\d+\.\d+)/i', $html, $m)) $jq = $m[1];
elseif (has($html, 'jquery')) $jq = 'unknown';
add('A06', 'jquery', 'jQuery is not an end-of-life version',
    $jq === null ? 'pass' : ($jq === 'unknown' ? 'warn' : (version_compare($jq, '3.5.0', '<') ? 'fail' : (version_compare($jq, '3.7.0', '<') ? 'warn' : 'pass'))), 'high',
    $jq === null ? 'No jQuery detected.' : 'jQuery ' . $jq . ' detected.',
    'Upgrade jQuery to the latest 3.7+ (pre-3.5 has known XSS CVEs) or remove it.', 6);
$gen = '';
if (preg_match('/<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)/i', $html, $m)) $gen = $m[1];
add('A06', 'generator', 'CMS / generator version not advertised',
    ($gen !== '' && preg_match('/\d/', $gen)) ? 'warn' : 'pass', 'low',
    $gen !== '' ? 'Generator meta: ' . $gen : 'No generator meta tag.',
    'Remove the generator meta tag and keep the CMS, themes and plugins updated.', 2);

/* A07 Identification and Authentication Failures */
add('A07', 'cookie-httponly', 'Cookies use HttpOnly',
    $nCookies === 0 ? 'pass' : ($cHttpOnly === $nCookies ? 'pass' : 'warn'), 'medium',
    $nCookies === 0 ? 'No cookies set on the homepage.' : "$cHttpOnly/$nCookies cookie(s) HttpOnly.",
    'Set HttpOnly on session cookies so JavaScript cannot read them.', 3);
add('A07', 'cookie-samesite', 'Cookies use SameSite',
    $nCookies === 0 ? 'pass' : ($cSameSite === $nCookies ? 'pass' : 'warn'), 'medium',
    $nCookies === 0 ? 'No cookies set on the homepage.' : "$cSameSite/$nCookies cookie(s) have SameSite.",
    'Set SameSite=Lax (or Strict) on cookies to reduce CSRF risk.', 3);
$hasPw = preg_match('/<input[^>]+type=["\']password["\']/i', $html);
add('A07', 'password-form', 'Password forms only over HTTPS',
    !$hasPw ? 'pass' : ($isHttps ? 'pass' : 'fail'), 'high',
    $hasPw ? 'Password field found on a ' . ($isHttps ? 'HTTPS' : 'HTTP') . ' page.' : 'No password field on the homepage.',
    'Never serve or submit a password form over HTTP.', 4);
add('A07', 'mfa', 'Multi-factor authentication available', 'not_verified', 'medium',
    'Cannot be verified from outside without an account.',
    'Offer MFA (authenticator app) for admin and user accounts.', 0);

/* A08 Software and Data Integrity Failures */
preg_match_all('/<script[^>]+src=["\'](https?:\/\/[^"\']+)["\'][^>]*>/i', $html, $scripts, PREG_SET_ORDER);
$extNoSri = 0; $extTotal = 0; $selfHost = parse_url($final, PHP_URL_HOST);
foreach ($scripts as $s) {
    if (parse_url($s[1], PHP_URL_HOST) !== $selfHost) { $extTotal++; if (!has($s[0], 'integrity=')) $extNoSri++; }
}
add('A08', 'sri', 'External scripts protected with Subresource Integrity',
    $extTotal === 0 ? 'pass' : ($extNoSri === 0 ? 'pass' : 'warn'), 'medium',
    $extTotal === 0 ? 'No external scripts.' : "$extNoSri of $extTotal external script(s) have no integrity hash.",
    'Add integrity + crossorigin attributes to CDN scripts, or self-host them.', 4);

/* A09 Security Logging and Monitoring Failures */
add('A09', 'logging', 'Security logging, alerting and monitoring', 'not_verified', 'medium',
    'Cannot be verified from outside. ' . ($secOk ? 'security.txt contact exists, which helps reports reach you.' : 'No security.txt contact was found either.'),
    'Log logins, admin actions and errors centrally; alert on failures and file changes.', 0);

/* A10 Server-Side Request Forgery */
add('A10', 'ssrf', 'SSRF resistance of URL-fetching features', 'not_verified', 'high',
    'Not tested: probing SSRF needs an authorized feature-level test. This scanner itself blocks private/reserved targets.',
    'Allow-list outbound URLs, block private/reserved IPs, and re-validate every redirect.', 0);

/* ---------- score ---------- */
$max = 0; $earned = 0; $counts = ['pass' => 0, 'warn' => 0, 'fail' => 0, 'not_verified' => 0];
$sevFail = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0];
foreach ($findings as $f) {
    $counts[$f['status']]++;
    if ($f['status'] !== 'not_verified') { $max += $f['weight']; $earned += $f['earned']; }
    if ($f['status'] === 'fail' && isset($sevFail[$f['severity']])) $sevFail[$f['severity']]++;
}
$score = $max > 0 ? (int) round($earned / $max * 100) : 0;
if ($sevFail['critical'] > 0) $score = min($score, 39);
elseif ($sevFail['high'] >= 2) $score = min($score, 59);
$grade = $score >= 90 ? 'A' : ($score >= 80 ? 'B' : ($score >= 70 ? 'C' : ($score >= 55 ? 'D' : ($score >= 40 ? 'E' : 'F'))));
$verdict = $sevFail['critical'] > 0 ? 'Critical exposure found — fix it today.'
    : ($score >= 85 ? 'Strong baseline. Fix the warnings and keep it patched.'
    : ($score >= 65 ? 'Decent baseline, but real gaps remain.'
    : 'Weak baseline — several OWASP Top 10 controls are missing.'));

$owaspNames = [
    'A01' => 'Broken Access Control', 'A02' => 'Cryptographic Failures', 'A03' => 'Injection',
    'A04' => 'Insecure Design', 'A05' => 'Security Misconfiguration',
    'A06' => 'Vulnerable and Outdated Components', 'A07' => 'Identification and Authentication Failures',
    'A08' => 'Software and Data Integrity Failures', 'A09' => 'Security Logging and Monitoring Failures',
    'A10' => 'Server-Side Request Forgery',
];
$categories = [];
foreach ($owaspNames as $code => $name) {
    $items = array_values(array_filter($findings, function ($f) use ($code) { return $f['owasp'] === $code; }));
    $worst = 'pass';
    foreach ($items as $i) {
        if ($i['status'] === 'fail') { $worst = 'fail'; break; }
        if ($i['status'] === 'warn') $worst = 'warn';
        elseif ($i['status'] === 'not_verified' && $worst === 'pass') $worst = 'not_verified';
    }
    $categories[] = ['code' => $code, 'name' => $name, 'status' => $worst, 'checks' => count($items)];
}

out([
    'url' => $raw, 'final_url' => $final, 'status' => $main['status'],
    'score' => $score, 'grade' => $grade, 'verdict' => $verdict,
    'counts' => $counts, 'failed_by_severity' => $sevFail,
    'categories' => $categories, 'findings' => $findings,
    'meta' => [
        'scanned_at' => gmdate('c'), 'elapsed_ms' => round((microtime(true) - $START) * 1000),
        'requests' => $requests, 'wordpress' => $isWp,
        'method' => 'Safe black-box checks mapped to OWASP Top 10 (2021). No brute force, exploitation or destructive payloads. NOT VERIFIED items are excluded from the score, never counted as safe.',
        'disclaimer' => 'A one-click external scan cannot prove a site is secure. Authenticated, injection and business-logic testing need a full authorized audit.',
    ],
]);
