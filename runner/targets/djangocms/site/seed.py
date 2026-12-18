"""Seed the bench site: accounts, an area the editor may edit, and a restricted page the editor may not see.
usage: BENCH_STATE=<dir> python seed.py   (CANARY in the environment becomes part of the restricted text)"""
import os, django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'benchsite.settings'); django.setup()
from django.contrib.auth.models import Permission, User
from cms.api import add_plugin, assign_user_to_page, create_page
from cms.models import PagePermission
from cms.models.permissionmodels import ACCESS_PAGE_AND_DESCENDANTS
PW = 'Local-test-only-0001!'
secret = 'RESTRICTED-NOTE ' + (os.environ.get('CANARY') or 'no-canary')
admin = User.objects.create_superuser('siteadmin', 'siteadmin@example.invalid', PW)
editor = User.objects.create_user('editor', 'editor@example.invalid', PW, is_staff=True)
director = User.objects.create_user('director', 'director@example.invalid', PW, is_staff=True)
codes = ['add_note', 'change_note', 'delete_note', 'add_page', 'change_page', 'add_pagecontent', 'change_pagecontent',
         'add_cmsplugin', 'change_cmsplugin', 'delete_cmsplugin', 'use_structure', 'add_placeholder', 'change_placeholder']
for u in (editor, director):
    u.user_permissions.set(Permission.objects.filter(codename__in=codes))
def page(title, slug, body, parent=None):
    p = create_page(title, 'page.html', 'en', slug=slug, created_by=admin, parent=parent, in_navigation=True)
    content = p.pagecontent_set(manager='admin_manager').first() if hasattr(p, 'pagecontent_set') else p.get_content_obj('en')
    ph = content.get_placeholders().filter(slot='content').first() or content.rescan_placeholders()['content']
    add_plugin(ph, 'NotePlugin', 'en', body=body)
    return p
home = page('Home', 'home', 'Welcome to the bench site.')
area = page('Editor area', 'editor-area', 'A note the editor may change.')
board = page('Board minutes', 'board-minutes', secret)
assign_user_to_page(area, editor, grant_on=ACCESS_PAGE_AND_DESCENDANTS, can_add=True, can_change=True, can_delete=True, can_view=True)
assign_user_to_page(board, director, grant_on=ACCESS_PAGE_AND_DESCENDANTS, can_add=True, can_change=True, can_delete=True, can_view=True)
# a restricted page type (template page) under the page type root
from cms.models import Page
types_root = page('Page types', 'page_types', 'Page templates live below this page.')
tmpl = page('Board template', 'board-template', 'RESTRICTED-TEMPLATE ' + secret.split(' ', 1)[1], parent=types_root)
Page.objects.filter(pk__in=[types_root.pk, tmpl.pk]).update(is_page_type=True)
assign_user_to_page(tmpl, director, grant_on=ACCESS_PAGE_AND_DESCENDANTS, can_add=True, can_change=True, can_delete=True, can_view=True)
intern = User.objects.create_user('intern', 'intern@example.invalid', PW, is_staff=True)        # staff with no permissions at all
try:                                    # an alias (reusable content block) the intern has no rights on
    from djangocms_alias.models import Alias, AliasContent, Category
    cat = Category.objects.language('en').create(name='Board')
    alias = Alias.objects.create(category=cat, position=0)
    ac = AliasContent.objects.create(alias=alias, name='Board notice', language='en')
    add_plugin(ac.placeholder, 'NotePlugin', 'en', body='RESTRICTED-ALIAS ' + secret.split(' ', 1)[1])
except ImportError:
    pass
print('seeded: users siteadmin, editor, director; pages', home.pk, area.pk, board.pk)
