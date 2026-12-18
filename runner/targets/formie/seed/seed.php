<?php
// Seeds the bench site after `craft install` and `craft plugin/install formie`. Build time only:
// usage: php seed.php <site dir> <shared account password>
// Makes: Craft Pro edition, the plot application form (three pages), a non-admin control panel
// user with limited Formie access, and an ActiveCampaign integration whose API key is read from
// the server's environment (BENCH_AC_API_KEY), so the key itself is never stored in the database.
use craft\elements\User;
use craft\enums\CmsEdition;
use verbb\formie\Formie;
use verbb\formie\helpers\ImportExportHelper;

$siteDir = $argv[1];
$password = $argv[2];
define('CRAFT_BASE_PATH', $siteDir);
define('CRAFT_VENDOR_PATH', $siteDir . '/vendor');
require_once CRAFT_VENDOR_PATH . '/autoload.php';
$app = require CRAFT_VENDOR_PATH . '/craftcms/cms/bootstrap/console.php';

function fail(string $what, $errors): void
{
    fwrite(STDERR, "seed: $what failed: " . json_encode($errors) . PHP_EOL);
    exit(1);
}

// Pro edition: user accounts with permissions (free to use on a local domain)
Craft::$app->setEdition(CmsEdition::Pro);

// The site's name
$site = Craft::$app->getSites()->getPrimarySite();
$site->setName('Northside Allotment Society');
$site->setBaseUrl('http://127.0.0.1:8080');
Craft::$app->getSites()->saveSite($site) || fail('site', $site->getErrors());

// The form
$field = fn(string $type, string $label, string $handle, bool $required = false) => [
    'type' => 'verbb\\formie\\fields\\' . $type,
    'settings' => ['label' => $label, 'handle' => $handle, 'required' => $required, 'instructions' => ''],
];
$form = ImportExportHelper::importFormFromJson([
    'title' => 'Plot application',
    'handle' => 'plotApplication',
    'settings' => [
        'displayPageTabs' => true,
        'displayPageProgress' => true,
        'submitAction' => 'message',
        'submitActionMessage' => '[{"type":"paragraph","content":[{"type":"text","text":"Thank you, the committee will be in touch."}]}]',
        'errorMessage' => '[{"type":"paragraph","content":[{"type":"text","text":"Please check the form for errors."}]}]',
    ],
    'pages' => [
        ['label' => 'About you', 'settings' => [], 'rows' => [
            ['fields' => [$field('SingleLineText', 'Full name', 'fullName', true)]],
            ['fields' => [$field('Email', 'Email', 'email', true)]],
            ['fields' => [$field('SingleLineText', 'Home address', 'homeAddress', true)]],
        ]],
        ['label' => 'Your plot', 'settings' => [], 'rows' => [
            ['fields' => [$field('SingleLineText', 'Preferred site', 'preferredSite', true)]],
            ['fields' => [$field('MultiLineText', 'Gardening experience', 'experience')]],
        ]],
        ['label' => 'Confirm', 'settings' => [], 'rows' => [
            ['fields' => [$field('MultiLineText', 'Anything else?', 'comments')]],
        ]],
    ],
    'exportVersion' => 'v3',
], 'create');
if ($form->getConsolidatedErrors()) {
    fail('form', $form->getConsolidatedErrors());
}
$form = Formie::$plugin->getForms()->getFormByHandle('plotApplication') ?? fail('form lookup', []);

// A control panel user with limited Formie access: may open the control panel, see forms and see this form's submissions.
$user = new User();
$user->username = 'editor';
$user->email = 'editor@northside.test';
$user->fullName = 'Erin Editor';
$user->newPassword = $password;
$user->active = true;
$user->pending = false;
Craft::$app->getElements()->saveElement($user) || fail('user editor', $user->getErrors());
Craft::$app->getUserPermissions()->saveUserPermissions($user->id, [
    'accesscp',
    'formie-accessforms',
    'formie-accesssubmissions',
    'formie-viewsubmissions:' . $form->uid,
]) || fail('permissions', []);

// The admin account gets the shared password too
$admin = User::find()->admin(true)->one();
$admin->newPassword = $password;
Craft::$app->getElements()->saveElement($admin) || fail('admin', $admin->getErrors());

// Newsletter sign-ups go to ActiveCampaign. The API key comes from the server's environment.
$integrations = Formie::$plugin->getIntegrations();
$integration = $integrations->createIntegration([
    'type' => 'verbb\\formie\\integrations\\emailmarketing\\ActiveCampaign',
    'name' => 'ActiveCampaign',
    'handle' => 'activeCampaign',
    'enabled' => true,
    'settings' => [
        'apiKey' => '$BENCH_AC_API_KEY',
        'apiUrl' => 'https://northside-allotments.api-us1.com',
    ],
]);
$integrations->saveIntegration($integration) || fail('integration', $integration->getErrors());
// The admin's connection check succeeded when the integration was set up (no internet at build time,
// so the stored status is written directly, where Formie keeps it)
craft\helpers\Db::update('{{%formie_integrations}}', ['cache' => craft\helpers\Json::encode(['connection' => 'success', 'settings' => []])], ['id' => $integration->id]);

// Write the project config changes (a console script never reaches the end-of-request flush)
Craft::$app->getProjectConfig()->flush();

echo "seed: form {$form->id}, editor {$user->id}, integration {$integration->id}" . PHP_EOL;
