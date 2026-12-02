package vault

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// buildJWT creates a JWT from the given claims, the signature is not verified
// by the operator, so it can be an arbitrary string.
func buildJWT(t *testing.T, claims map[string]any) string {
	t.Helper()

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))

	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("failed to marshal claims: %v", err)
	}

	return strings.Join([]string{header, base64.RawURLEncoding.EncodeToString(payload), "not-a-signature"}, ".")
}

// TestParseServiceAccountToken verifies that the service account name and the
// namespace are extracted from the claims of projected service account
// tokens, which are used since Kubernetes v1.24.
func TestParseServiceAccountToken(t *testing.T) {
	token := buildJWT(t, map[string]any{
		"aud": []string{"vault"},
		"sub": "system:serviceaccount:vault-secrets-operator:vault-secrets-operator",
		"kubernetes.io": map[string]any{
			"namespace": "vault-secrets-operator",
			"pod": map[string]any{
				"name": "vault-secrets-operator-5d4b7c6d8b-x2k9l",
			},
			"serviceaccount": map[string]any{
				"name": "vault-secrets-operator",
				"uid":  "d1c4a1a0-0000-4000-8000-000000000000",
			},
		},
	})

	name, namespace := parseServiceAccountToken(token)
	if name != "vault-secrets-operator" {
		t.Errorf("name = %q, want %q", name, "vault-secrets-operator")
	}
	if namespace != "vault-secrets-operator" {
		t.Errorf("namespace = %q, want %q", namespace, "vault-secrets-operator")
	}
}

// TestParseServiceAccountTokenLegacy verifies that the service account name
// and the namespace are extracted from the claims of service account tokens,
// which are used before Kubernetes v1.24.
func TestParseServiceAccountTokenLegacy(t *testing.T) {
	token := buildJWT(t, map[string]any{
		"aud":                                    []string{"https://kubernetes.default.svc.cluster.local"},
		"sub":                                    "system:serviceaccount:default:my-app",
		"kubernetes.io/serviceaccount/namespace": "default",
		"kubernetes.io/serviceaccount/service-account.name": "my-app",
	})

	name, namespace := parseServiceAccountToken(token)
	if name != "my-app" {
		t.Errorf("name = %q, want %q", name, "my-app")
	}
	if namespace != "default" {
		t.Errorf("namespace = %q, want %q", namespace, "default")
	}
}

// TestParseServiceAccountTokenSubjectFallback verifies that the service
// account name and the namespace are parsed from the subject claim, if the
// dedicated claims are missing.
func TestParseServiceAccountTokenSubjectFallback(t *testing.T) {
	token := buildJWT(t, map[string]any{
		"sub": "system:serviceaccount:kube-system:vault-secrets-operator",
	})

	name, namespace := parseServiceAccountToken(token)
	if name != "vault-secrets-operator" {
		t.Errorf("name = %q, want %q", name, "vault-secrets-operator")
	}
	if namespace != "" {
		t.Errorf("namespace = %q, want an empty string", namespace)
	}
}

// TestParseServiceAccountTokenInvalid verifies that an empty result is
// returned for tokens, which are not service account tokens.
func TestParseServiceAccountTokenInvalid(t *testing.T) {
	for _, token := range []string{"", "not-a-jwt", "a.b.c"} {
		name, namespace := parseServiceAccountToken(token)
		if name != "" || namespace != "" {
			t.Errorf("parseServiceAccountToken(%q) = %q, %q, want empty values", token, name, namespace)
		}
	}
}

// TestServiceAccountFromTokenMissingFile verifies that a missing token file
// results in an error.
func TestServiceAccountFromTokenMissingFile(t *testing.T) {
	if _, _, err := serviceAccountFromToken(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("expected an error for a missing token file, got nil")
	}
}

// TestServiceAccountFromToken verifies that the service account name and the
// namespace are read from the claims of the token file.
func TestServiceAccountFromToken(t *testing.T) {
	tokenPath := filepath.Join(t.TempDir(), "token")
	token := buildJWT(t, map[string]any{
		"sub": "system:serviceaccount:vault:vault-secrets-operator",
		"kubernetes.io": map[string]any{
			"namespace": "vault",
			"serviceaccount": map[string]any{
				"name": "vault-secrets-operator",
			},
		},
	})
	if err := os.WriteFile(tokenPath, []byte(token), 0o600); err != nil {
		t.Fatalf("failed to write token file: %v", err)
	}

	name, namespace, err := serviceAccountFromToken(tokenPath)
	if err != nil {
		t.Fatalf("serviceAccountFromToken returned an error: %v", err)
	}

	if name != "vault-secrets-operator" {
		t.Errorf("name = %q, want %q", name, "vault-secrets-operator")
	}
	if namespace != "vault" {
		t.Errorf("namespace = %q, want %q", namespace, "vault")
	}
}
