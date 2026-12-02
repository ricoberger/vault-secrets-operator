package vault

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/vault/api"
)

// newLookupHandler returns an http.Handler, which mimics the
// auth/token/lookup-self endpoint of Vault. If the given token type is empty
// the handler responds with a 403, so that the lookup of the token fails.
func newLookupHandler(tokenType string, ttl int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if tokenType == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))

			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"type": tokenType,
				"ttl":  ttl,
			},
		})
	})
}

// newTestVaultClient returns a Vault API client, which points against a
// test server, which mimics the auth/token/lookup-self endpoint of Vault.
func newTestVaultClient(t *testing.T, tokenType string, ttl int) *api.Client {
	t.Helper()

	srv := httptest.NewServer(newLookupHandler(tokenType, ttl))
	t.Cleanup(srv.Close)

	config := api.DefaultConfig()
	config.Address = srv.URL

	apiClient, err := api.NewClient(config)
	if err != nil {
		t.Fatalf("failed to create Vault API client: %v", err)
	}
	apiClient.SetToken("test-token")

	return apiClient
}

// TestBatchTokenFromLookupData verifies that the type and the remaining TTL of
// a token are extracted from the data of a token lookup response.
func TestBatchTokenFromLookupData(t *testing.T) {
	tests := []struct {
		name      string
		data      map[string]any
		wantBatch bool
		wantTTL   int
	}{
		{"batch token", map[string]any{"type": "batch", "ttl": json.Number("600")}, true, 600},
		{"service token", map[string]any{"type": "service", "ttl": json.Number("3600")}, false, 3600},
		{"missing type", map[string]any{"ttl": json.Number("600")}, false, 600},
		{"missing ttl", map[string]any{"type": "batch"}, true, 0},
		{"unsupported ttl", map[string]any{"type": "batch", "ttl": "600"}, true, 0},
		{"nil data", nil, false, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isBatch, ttl := batchTokenFromLookupData(tt.data)
			if isBatch != tt.wantBatch {
				t.Errorf("isBatch = %t, want %t", isBatch, tt.wantBatch)
			}
			if ttl != tt.wantTTL {
				t.Errorf("ttl = %d, want %d", ttl, tt.wantTTL)
			}
		})
	}
}

// TestLookupTokenInfo verifies that the token information is requested from
// Vault and that a failed lookup is treated as a service token with an
// unknown TTL.
func TestLookupTokenInfo(t *testing.T) {
	t.Run("batch token", func(t *testing.T) {
		apiClient := newTestVaultClient(t, "batch", 600)

		isBatch, ttl := lookupTokenInfo(apiClient)
		if !isBatch {
			t.Errorf("isBatch = %t, want %t", isBatch, true)
		}
		if ttl != 600 {
			t.Errorf("ttl = %d, want %d", ttl, 600)
		}
	})

	t.Run("service token", func(t *testing.T) {
		apiClient := newTestVaultClient(t, "service", 3600)

		isBatch, ttl := lookupTokenInfo(apiClient)
		if isBatch {
			t.Errorf("isBatch = %t, want %t", isBatch, false)
		}
		if ttl != 3600 {
			t.Errorf("ttl = %d, want %d", ttl, 3600)
		}
	})

	t.Run("failed lookup", func(t *testing.T) {
		apiClient := newTestVaultClient(t, "", 0)

		isBatch, ttl := lookupTokenInfo(apiClient)
		if isBatch {
			t.Errorf("isBatch = %t, want %t", isBatch, false)
		}
		if ttl != 0 {
			t.Errorf("ttl = %d, want %d", ttl, 0)
		}
	})
}

// TestDetectBatchTokenOverride verifies that the token type can be forced via
// the batch token override and that a forced service token skips the lookup.
func TestDetectBatchTokenOverride(t *testing.T) {
	forcedTrue := true
	forcedFalse := false

	t.Run("auto detection", func(t *testing.T) {
		apiClient := newTestVaultClient(t, "batch", 600)

		isBatch, ttl := detectBatchToken(apiClient, nil)
		if !isBatch || ttl != 600 {
			t.Errorf("isBatch, ttl = %t, %d, want %t, %d", isBatch, ttl, true, 600)
		}
	})

	t.Run("auto detection with failed lookup", func(t *testing.T) {
		apiClient := newTestVaultClient(t, "", 0)

		isBatch, ttl := detectBatchToken(apiClient, nil)
		if isBatch || ttl != 0 {
			t.Errorf("isBatch, ttl = %t, %d, want %t, %d", isBatch, ttl, false, 0)
		}
	})

	t.Run("forced batch ignores the lookup result", func(t *testing.T) {
		apiClient := newTestVaultClient(t, "service", 600)

		isBatch, ttl := detectBatchToken(apiClient, &forcedTrue)
		if !isBatch {
			t.Errorf("isBatch = %t, want %t", isBatch, true)
		}
		if ttl != 600 {
			t.Errorf("ttl = %d, want %d", ttl, 600)
		}
	})

	t.Run("forced service skips the lookup", func(t *testing.T) {
		apiClient := newTestVaultClient(t, "batch", 600)

		isBatch, ttl := detectBatchToken(apiClient, &forcedFalse)
		if isBatch || ttl != 0 {
			t.Errorf("isBatch, ttl = %t, %d, want %t, %d", isBatch, ttl, false, 0)
		}
	})
}

// TestCreateClientBatchToken verifies that the token auth method detects batch
// tokens and that the lease duration is taken from the remaining TTL of the
// token, if it is not configured via the environment.
func TestCreateClientBatchToken(t *testing.T) {
	srv := httptest.NewServer(newLookupHandler("batch", 600))
	t.Cleanup(srv.Close)

	t.Setenv("VAULT_ADDRESS", srv.URL)
	t.Setenv("VAULT_AUTH_METHOD", "token")
	t.Setenv("VAULT_TOKEN", "test-token")

	client, err := CreateClient("")
	if err != nil {
		t.Fatalf("CreateClient() error = %v", err)
	}

	if !client.IsBatchToken() {
		t.Errorf("IsBatchToken() = %t, want %t", client.IsBatchToken(), true)
	}
	if client.tokenLeaseDuration != 600 {
		t.Errorf("tokenLeaseDuration = %d, want %d", client.tokenLeaseDuration, 600)
	}
	if client.tokenRenewalInterval != 300 {
		t.Errorf("tokenRenewalInterval = %f, want %f", client.tokenRenewalInterval, 300.0)
	}
}

// TestCreateClientBatchTokenLeaseDuration verifies that an explicitly
// configured lease duration is preferred over the remaining TTL of a batch
// token.
func TestCreateClientBatchTokenLeaseDuration(t *testing.T) {
	srv := httptest.NewServer(newLookupHandler("batch", 600))
	t.Cleanup(srv.Close)

	t.Setenv("VAULT_ADDRESS", srv.URL)
	t.Setenv("VAULT_AUTH_METHOD", "token")
	t.Setenv("VAULT_TOKEN", "test-token")
	t.Setenv("VAULT_TOKEN_LEASE_DURATION", "120")

	client, err := CreateClient("")
	if err != nil {
		t.Fatalf("CreateClient() error = %v", err)
	}

	if !client.IsBatchToken() {
		t.Errorf("IsBatchToken() = %t, want %t", client.IsBatchToken(), true)
	}
	if client.tokenLeaseDuration != 120 {
		t.Errorf("tokenLeaseDuration = %d, want %d", client.tokenLeaseDuration, 120)
	}
}

// TestCreateClientBatchTokenFromFile verifies that for a batch token, which is
// loaded from a file, a new token is requested by re-reading the file.
func TestCreateClientBatchTokenFromFile(t *testing.T) {
	srv := httptest.NewServer(newLookupHandler("batch", 600))
	t.Cleanup(srv.Close)

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("test-token"), 0o600); err != nil {
		t.Fatalf("failed to write token file: %v", err)
	}

	t.Setenv("VAULT_ADDRESS", srv.URL)
	t.Setenv("VAULT_AUTH_METHOD", "token")
	t.Setenv("VAULT_TOKEN", "")
	t.Setenv("VAULT_TOKEN_PATH", tokenFile)

	client, err := CreateClient("")
	if err != nil {
		t.Fatalf("CreateClient() error = %v", err)
	}

	if !client.IsBatchToken() {
		t.Fatalf("IsBatchToken() = %t, want %t", client.IsBatchToken(), true)
	}
	if client.requestToken == nil {
		t.Fatal("requestToken is nil, want a function to re-read the token file")
	}

	if err := os.WriteFile(tokenFile, []byte("new-token"), 0o600); err != nil {
		t.Fatalf("failed to rotate token file: %v", err)
	}

	if err := client.requestToken(client); err != nil {
		t.Fatalf("requestToken() error = %v", err)
	}

	if client.client.Token() != "new-token" {
		t.Errorf("token = %q, want %q", client.client.Token(), "new-token")
	}
}

// TestCreateClientServiceTokenFallback verifies that a token, which could not
// be looked up, is treated as a service token and therefore requires the lease
// duration to be configured via the environment.
func TestCreateClientServiceTokenFallback(t *testing.T) {
	srv := httptest.NewServer(newLookupHandler("", 0))
	t.Cleanup(srv.Close)

	t.Setenv("VAULT_ADDRESS", srv.URL)
	t.Setenv("VAULT_AUTH_METHOD", "token")
	t.Setenv("VAULT_TOKEN", "test-token")

	t.Run("missing lease duration", func(t *testing.T) {
		t.Setenv("VAULT_TOKEN_LEASE_DURATION", "")

		if _, err := CreateClient(""); err == nil {
			t.Error("CreateClient() did not return an error for a missing lease duration")
		}
	})

	t.Run("configured lease duration", func(t *testing.T) {
		t.Setenv("VAULT_TOKEN_LEASE_DURATION", "300")

		client, err := CreateClient("")
		if err != nil {
			t.Fatalf("CreateClient() error = %v", err)
		}

		if client.IsBatchToken() {
			t.Errorf("IsBatchToken() = %t, want %t", client.IsBatchToken(), false)
		}
		if client.tokenLeaseDuration != 300 {
			t.Errorf("tokenLeaseDuration = %d, want %d", client.tokenLeaseDuration, 300)
		}
	})
}

// TestCreateClientBatchTokenOverride verifies that the token type can be
// forced via the VAULT_BATCH_TOKEN environment variable.
func TestCreateClientBatchTokenOverride(t *testing.T) {
	srv := httptest.NewServer(newLookupHandler("", 0))
	t.Cleanup(srv.Close)

	t.Setenv("VAULT_ADDRESS", srv.URL)
	t.Setenv("VAULT_AUTH_METHOD", "token")
	t.Setenv("VAULT_TOKEN", "test-token")

	t.Run("invalid value", func(t *testing.T) {
		t.Setenv("VAULT_BATCH_TOKEN", "invalid")

		if _, err := CreateClient(""); err == nil {
			t.Error("CreateClient() did not return an error for an invalid VAULT_BATCH_TOKEN value")
		}
	})

	t.Run("forced batch without determinable TTL", func(t *testing.T) {
		t.Setenv("VAULT_BATCH_TOKEN", "true")
		t.Setenv("VAULT_TOKEN_LEASE_DURATION", "")

		if _, err := CreateClient(""); err == nil {
			t.Error("CreateClient() did not return an error for a batch token without lease duration")
		}
	})
}
