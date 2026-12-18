from cms.plugin_base import CMSPluginBase
from cms.plugin_pool import plugin_pool
from .models import Note
@plugin_pool.register_plugin
class NotePlugin(CMSPluginBase):
    model = Note
    name = 'Note'
    render_template = 'note.html'
    def render(self, context, instance, placeholder):
        context['instance'] = instance
        return context
