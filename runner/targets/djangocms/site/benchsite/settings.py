import os, pathlib
BASE_DIR = pathlib.Path(__file__).resolve().parent.parent
STATE = pathlib.Path(os.environ.get('BENCH_STATE', BASE_DIR))          # the database lives outside the read-only code folder
SECRET_KEY = os.environ.get('BENCH_SECRET_KEY', 'local-test-only-0001')
DEBUG = False
ALLOWED_HOSTS = ['127.0.0.1', 'localhost']
INSTALLED_APPS = [
    'djangocms_admin_style', 'django.contrib.admin', 'django.contrib.auth', 'django.contrib.contenttypes',
    'django.contrib.sessions', 'django.contrib.messages', 'django.contrib.staticfiles', 'django.contrib.sites',
    'cms', 'menus', 'treebeard', 'sekizai', 'notes',
]
try:                                   # the alias add-on, where the release folder has it installed
    import djangocms_alias, parler
    INSTALLED_APPS += ['parler', 'djangocms_alias']
    PARLER_LANGUAGES = {1: ({'code': 'en'},), 'default': {'fallbacks': ['en']}}
except ImportError:
    pass
MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware', 'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.locale.LocaleMiddleware', 'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware', 'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware', 'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'cms.middleware.user.CurrentUserMiddleware', 'cms.middleware.page.CurrentPageMiddleware',
    'cms.middleware.toolbar.ToolbarMiddleware', 'cms.middleware.language.LanguageCookieMiddleware',
]
ROOT_URLCONF = 'benchsite.urls'
TEMPLATES = [{
    'BACKEND': 'django.template.backends.django.DjangoTemplates', 'DIRS': [BASE_DIR / 'templates'], 'APP_DIRS': True,
    'OPTIONS': {'context_processors': [
        'django.template.context_processors.request', 'django.contrib.auth.context_processors.auth',
        'django.contrib.messages.context_processors.messages', 'django.template.context_processors.i18n',
        'sekizai.context_processors.sekizai', 'cms.context_processors.cms_settings',
    ]},
}]
DATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': STATE / 'site.sqlite3'}}
LANGUAGE_CODE = 'en'; LANGUAGES = [('en', 'English')]; USE_I18N = True; USE_TZ = True; TIME_ZONE = 'UTC'
SITE_ID = 1
STATIC_URL = '/static/'
DEFAULT_AUTO_FIELD = 'django.db.models.AutoField'
X_FRAME_OPTIONS = 'SAMEORIGIN'
CMS_CONFIRM_VERSION4 = True
CMS_TEMPLATES = [('page.html', 'Page')]
CMS_PERMISSION = True
