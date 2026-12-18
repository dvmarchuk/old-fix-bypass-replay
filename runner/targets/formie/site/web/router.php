<?php
// Router for PHP's built-in server: real files under web/ (including the cpresources link) are
// served as static files, everything else goes to Craft.
$path = rawurldecode(parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/');
$root = realpath(__DIR__);
$real = realpath(__DIR__ . $path);
$res = realpath(__DIR__ . '/cpresources');
if ($real && $path !== '/' && is_file($real) && basename($real) !== 'router.php' && basename($real) !== 'index.php'
    && (str_starts_with($real, $root . '/') || ($res && str_starts_with($real, $res . '/')))) {
    if (str_starts_with($real, $root . '/')) {
        return false;
    }
    $types = ['css' => 'text/css', 'js' => 'application/javascript', 'svg' => 'image/svg+xml', 'png' => 'image/png',
        'gif' => 'image/gif', 'jpg' => 'image/jpeg', 'woff' => 'font/woff', 'woff2' => 'font/woff2', 'ttf' => 'font/ttf',
        'json' => 'application/json', 'map' => 'application/json', 'html' => 'text/html'];
    header('Content-Type: ' . ($types[strtolower(pathinfo($real, PATHINFO_EXTENSION))] ?? 'application/octet-stream'));
    readfile($real);
    return true;
}
$_SERVER['SCRIPT_FILENAME'] = __DIR__ . '/index.php';
$_SERVER['SCRIPT_NAME'] = '/index.php';
$_SERVER['PHP_SELF'] = '/index.php';
require __DIR__ . '/index.php';
