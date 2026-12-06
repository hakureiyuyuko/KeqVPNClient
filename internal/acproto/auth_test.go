package acproto

import "testing"

func TestParseLoginSuccess(t *testing.T) {
	body := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="complete"><version who="sg">0.1(1)</version>
<auth id="success"><title>SSL VPN Service</title></auth></config-auth>`)
	doc, err := parseLoginDoc(body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !doc.success() {
		t.Fatal("expected success")
	}
}

func TestParseLoginUsernameForm(t *testing.T) {
	body := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request"><version who="sg">0.1(1)</version>
<auth id="main"><message>Please enter your username.</message>
<form method="post" action="/auth"><input type="text" name="username" label="Username:" /></form>
</auth></config-auth>`)
	doc, err := parseLoginDoc(body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if doc.success() {
		t.Fatal("must not be success")
	}
	if !doc.wants("username") || doc.wants("password") {
		t.Fatalf("unexpected form: %+v", doc.Auth.Form)
	}
	if doc.action() != "/auth" {
		t.Fatalf("action = %q", doc.action())
	}
}

func TestParseLoginError(t *testing.T) {
	body := []byte(`<auth id="main"><message>Please enter your username and password.</message>
<error id="15" param1="" param2="">Login failed.</error></auth>`)
	doc, err := parseLoginDoc(body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if doc.success() {
		t.Fatal("must not be success")
	}
	if doc.message() != "Login failed." {
		t.Fatalf("message = %q", doc.message())
	}
}
