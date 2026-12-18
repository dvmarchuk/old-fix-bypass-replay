<?php
// The server folder is read-only in the bench: everything Craft writes goes under BENCH_STATE.
use craft\config\GeneralConfig;
use craft\helpers\App;

$state = App::env('BENCH_STATE');

return GeneralConfig::create()
    ->devMode(false)
    ->cpTrigger('admin')
    ->omitScriptNameInUrls(true)
    ->runQueueAutomatically(false)
    ->disallowRobots(true)
    ->sendPoweredByHeader(false)
    ->resourceBasePath($state . '/cpresources')
    ->resourceBaseUrl('@web/cpresources')
    ->aliases([
        '@web' => 'http://127.0.0.1:8080',
        '@webroot' => dirname(__DIR__) . '/web',
    ]);
