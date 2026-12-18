from cms.models import CMSPlugin
from django.db import models
class Note(CMSPlugin):
    body = models.TextField()
    def __str__(self): return self.body[:40]
