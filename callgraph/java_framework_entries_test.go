// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

// javaEntryFramework returns the framework the tracer roots a Java method
// under, "" when it is no entry point.
func javaEntryFramework(t *testing.T, src, name string) string {
	t.Helper()
	graph := parseInlineJavaFiles(t, map[string]string{"src/Main.java": src})
	var decl *FunctionDecl
	for _, fn := range graph.Functions {
		if BaseFunctionName(fn.ID.Name) == name {
			decl = fn
		}
	}
	if decl == nil {
		t.Fatalf("no function %s", name)
	}
	mark, ok := NewTracer(graph, ".").EntryPoint(decl, nil)
	if !ok {
		return ""
	}
	return mark.Framework
}

// GraphQL data fetchers (Netflix DGS, Spring for GraphQL) and Android
// component lifecycle callbacks are called by the framework; a helper beside
// them is not.
func TestEntryFramework_JavaGraphQLAndAndroid(t *testing.T) {
	t.Parallel()
	dgs := `package io.spring.graphql;

import com.netflix.graphql.dgs.DgsComponent;
import com.netflix.graphql.dgs.DgsData;
import com.netflix.graphql.dgs.DgsMutation;
import com.netflix.graphql.dgs.DgsQuery;

@DgsComponent
class ArticleDatafetcher {
    @DgsQuery
    Article findArticleBySlug(String slug) { return null; }

    @DgsData(parentType = "Profile", field = "articles")
    Article getArticle() { return null; }

    @DgsMutation
    Article createArticle() { return null; }

    Article helper() { return null; }
}
`
	spring := `package com.example;

import org.springframework.graphql.data.method.annotation.QueryMapping;
import org.springframework.graphql.data.method.annotation.SchemaMapping;
import org.springframework.stereotype.Controller;

@Controller
class BookController {
    @QueryMapping
    Book bookById(String id) { return null; }

    @SchemaMapping
    Author author(Book book) { return null; }
}
`
	android := `package org.example.app;

import android.os.Bundle;
import androidx.appcompat.app.AppCompatActivity;
import android.content.BroadcastReceiver;

public class MainActivity extends AppCompatActivity {
    protected void onCreate(Bundle state) {}
    void refresh() {}
}

class BootReceiver extends BroadcastReceiver {
    public void onReceive(android.content.Context c, android.content.Intent i) {}
}
`
	for _, tc := range []struct{ src, name, want string }{
		{dgs, "findArticleBySlug", "dgs"}, {dgs, "getArticle", "dgs"}, {dgs, "createArticle", "dgs"}, {dgs, "helper", ""},
		{spring, "bookById", "spring-graphql"}, {spring, "author", "spring-graphql"},
		{android, "onCreate", "android"}, {android, "onReceive", "android"}, {android, "refresh", ""},
	} {
		if got := javaEntryFramework(t, tc.src, tc.name); got != tc.want {
			t.Errorf("%s: framework %q, want %q", tc.name, got, tc.want)
		}
	}
}
