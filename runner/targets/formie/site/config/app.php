<?php
// Project config lives only in the database (no YAML files in the read-only server folder).
use craft\helpers\App;

return [
    'id' => 'bench-formie',
    'components' => [
        'projectConfig' => function() {
            $config = App::projectConfigConfig();
            $config['writeYamlAutomatically'] = false;
            return Craft::createObject($config);
        },
    ],
];
