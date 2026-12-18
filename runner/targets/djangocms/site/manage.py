#!/usr/bin/env python
"""Bench site for the django CMS replay cases: a plain django CMS install with one plugin type (Note)."""
import os, sys
if __name__ == '__main__':
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'benchsite.settings')
    from django.core.management import execute_from_command_line
    execute_from_command_line(sys.argv)
