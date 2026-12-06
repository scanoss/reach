// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

// checkNotEntries fails for each name that is an entry point.
func checkNotEntries(t *testing.T, graph *CallGraph, names ...string) {
	t.Helper()
	got := frameworksByName(graph)
	for _, name := range names {
		if framework, ok := got[name]; ok {
			t.Errorf("%s is an entry point of %q, want none", name, framework)
		}
	}
}

// Django runs a management command's handle, template tags and filters a
// Library registers, system checks, admin actions and list filters, form
// clean methods and AppConfig.ready: no call in the project leads to any of
// them.
func TestEntryFramework_DjangoHooks(t *testing.T) {
	t.Parallel()
	graph := parseInlinePythonFiles(t, map[string]string{
		"management/commands/sync.py": `from django.core.management.base import BaseCommand

class Command(BaseCommand):
    def add_arguments(self, parser):
        pass

    def handle(self, *args, **options):
        pass

class Helper:
    def handle(self):
        pass
`,
		"templatetags/extras.py": `from django import template

register = template.Library()

@register.filter
def shout(value):
    pass

@register.simple_tag
def now_tag():
    pass

@register.inclusion_tag("x.html")
def card():
    pass
`,
		"checks.py": `from django.core.checks import register

@register()
def db_check(app_configs, **kwargs):
    pass
`,
		"admin.py": `from django.contrib import admin

class OwnerFilter(admin.SimpleListFilter):
    def lookups(self, request, model_admin):
        pass

    def queryset(self, request, queryset):
        pass

class ShopAdmin(admin.ModelAdmin):
    @admin.display(description="n")
    def count(self, obj):
        pass

    @admin.action(description="go")
    def publish(self, request, queryset):
        pass
`,
		"forms.py": `from django import forms

class SignupForm(forms.Form):
    def clean_email(self):
        pass

    def clean(self):
        pass

    def helper(self):
        pass
`,
		"apps.py": `from django.apps import AppConfig

class ShopConfig(AppConfig):
    def ready(self):
        pass
`,
	})
	checkRoutes(t, frameworksByName(graph), map[string]string{
		"handle": "django", "add_arguments": "django",
		"shout": "django", "now_tag": "django", "card": "django",
		"db_check": "django", "lookups": "django", "queryset": "django",
		"count": "django", "publish": "django",
		"clean_email": "django", "clean": "django", "ready": "django",
	})
	checkNotEntries(t, graph, "helper")
	if fn := graph.Functions["management.commands.sync.(Helper).handle"]; fn != nil && fn.EntryKind != "" {
		t.Errorf("Helper.handle is an entry point, want none: Helper is no BaseCommand")
	}
}

// aiohttp routes are mostly registered in a setup_routes(app) whose app is a
// parameter, so the receiver has no origin; add_get and its siblings belong to
// no other framework, so the call still names a route when its first argument
// is a path. RouteTableDef decorators and web.View methods count too.
func TestEntryFramework_AiohttpRoutes(t *testing.T) {
	t.Parallel()
	graph := parseInlinePythonFiles(t, map[string]string{
		"routes.py": `def setup_routes(app):
    app.router.add_get("/", index, name="index")
    app.router.add_post("/login", login)
    app.router.add_route("GET", "/poll/{id}", poll)

def index(request):
    pass

def login(request):
    pass

def poll(request):
    pass

def unused(request):
    pass
`,
		"table.py": `from aiohttp import web

routes = web.RouteTableDef()

@routes.get("/table")
async def table(request):
    pass

class Items(web.View):
    async def get(self):
        pass

def setup(app):
    app.add_routes([web.post("/items", create)])

async def create(request):
    pass
`,
		"other.py": `def setup(registry):
    registry.add_get(handler)

def handler():
    pass
`,
	})
	checkRoutes(t, frameworksByName(graph), map[string]string{
		"index": "aiohttp", "login": "aiohttp", "poll": "aiohttp",
		"table": "aiohttp", "get": "aiohttp", "create": "aiohttp",
	})
	checkNotEntries(t, graph, "unused", "handler")
}

// Graphene calls resolve_<field> and a mutation's mutate by name; pydantic
// runs validators, SQLAlchemy event listeners and @validates methods.
func TestEntryFramework_ModelHooks(t *testing.T) {
	t.Parallel()
	graph := parseInlinePythonFiles(t, map[string]string{
		"schema.py": `import graphene

class Query(graphene.ObjectType):
    def resolve_rooms(self, info):
        pass

    def rooms_helper(self):
        pass

class AddMessage(graphene.Mutation):
    def mutate(self, info):
        pass
`,
		"models.py": `from pydantic import BaseModel, field_validator, model_validator
from sqlalchemy import event
from sqlalchemy.orm import validates

class User(BaseModel):
    @field_validator("name")
    def check_name(cls, v):
        pass

    @model_validator(mode="after")
    def check_all(self):
        pass

class Row:
    @validates("email")
    def check_email(self, key, value):
        pass

@event.listens_for(Row, "before_insert")
def before_insert(mapper, connection, target):
    pass
`,
	})
	checkRoutes(t, frameworksByName(graph), map[string]string{
		"resolve_rooms": "graphene", "mutate": "graphene",
		"check_name": "pydantic", "check_all": "pydantic",
		"check_email": "sqlalchemy", "before_insert": "sqlalchemy",
	})
	checkNotEntries(t, graph, "rooms_helper")
}
