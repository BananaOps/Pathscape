package auth

import (
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
)

func TestRoles(t *testing.T) {
	m, err := ParseRoleMap("reader=all-staff, security=sec-team ,admin=sec-team")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(m["sec-team"], ",") != "security,admin" {
		t.Errorf("map: %v", m)
	}
	if _, err := ParseRoleMap("boss=x"); err == nil {
		t.Error("unknown role must be refused")
	}
	if _, err := New(Config{Issuer: "https://idp.example.org", ClientID: "c", PublicURL: "https://p.example.org"}, nil, nil); err == nil {
		t.Error("single sign-on without roles must be refused")
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := Config{Issuer: "https://idp.example.org", ClientID: "c", PublicURL: "https://p.example.org/", RoleMap: m}

	// Keycloak realm roles sit in a nested claim.
	cfg.RolesClaim = "realm_access.roles"
	a, err := New(cfg, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	id, err := a.identity(map[string]any{"sub": "u", "preferred_username": "ada", "realm_access": map[string]any{"roles": []any{"sec-team", "x"}}})
	if err != nil || id.Name != "ada" || strings.Join(id.Roles, ",") != "security,admin" {
		t.Errorf("nested claim: %+v %v", id, err)
	}

	// Entra ID leaves groups out of the token of an account in many groups.
	cfg.RolesClaim = "groups"
	a, _ = New(cfg, nil, log)
	_, err = a.identity(map[string]any{"sub": "u", "_claim_names": map[string]any{"groups": "src1"}})
	if !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "application roles") {
		t.Errorf("groups overage: %v", err)
	}
	if _, err := a.identity(map[string]any{"sub": "u", "groups": []any{"nobody"}}); err != ErrForbidden {
		t.Errorf("no mapped group: %v", err)
	}
	for in, want := range map[string]string{"/#/list": "/#/list", "//evil.example": "/", "https://evil.example": "/", "/\\evil": "/"} {
		if got := safeNext(in); got != want {
			t.Errorf("next %q: %q", in, got)
		}
	}
}
