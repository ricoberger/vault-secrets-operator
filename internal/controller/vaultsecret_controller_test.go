package controller

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"maps"
	"math/big"
	"reflect"
	"testing"
	"time"

	ricobergerdev1alpha1 "github.com/ricoberger/vault-secrets-operator/api/v1alpha1"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// testCertPEM generates a self-signed certificate which expires at notAfter and
// returns it as a PEM encoded byte slice.
func testCertPEM(t *testing.T, commonName string, notAfter time.Time) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestCertificateExpiration verifies that certificateExpiration extracts the
// expiration date of the certificate which expires first from the Secret data.
func TestCertificateExpiration(t *testing.T) {
	leaf := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	ca := time.Now().Add(720 * time.Hour).Truncate(time.Second)

	leafPEM := testCertPEM(t, "leaf", leaf)
	caPEM := testCertPEM(t, "ca", ca)

	t.Run("single certificate", func(t *testing.T) {
		got, ok := certificateExpiration(map[string][]byte{
			"certificate": leafPEM,
		})
		if !ok {
			t.Fatal("expected a certificate to be found")
		}
		if !got.Equal(leaf) {
			t.Errorf("expiration = %s, want %s", got, leaf)
		}
	})

	t.Run("leaf and ca in separate keys returns earliest", func(t *testing.T) {
		got, ok := certificateExpiration(map[string][]byte{
			"certificate": leafPEM,
			"issuing_ca":  caPEM,
			"private_key": []byte("not a certificate"),
		})
		if !ok {
			t.Fatal("expected a certificate to be found")
		}
		if !got.Equal(leaf) {
			t.Errorf("expiration = %s, want %s (the leaf)", got, leaf)
		}
	})

	t.Run("certificate chain in a single value returns earliest", func(t *testing.T) {
		chain := append(append([]byte{}, caPEM...), leafPEM...)
		got, ok := certificateExpiration(map[string][]byte{
			"tls.crt": chain,
		})
		if !ok {
			t.Fatal("expected a certificate to be found")
		}
		if !got.Equal(leaf) {
			t.Errorf("expiration = %s, want %s (the leaf)", got, leaf)
		}
	})

	t.Run("certificate moved to a custom key via template", func(t *testing.T) {
		got, ok := certificateExpiration(map[string][]byte{
			"my-custom-key": leafPEM,
		})
		if !ok {
			t.Fatal("expected a certificate to be found")
		}
		if !got.Equal(leaf) {
			t.Errorf("expiration = %s, want %s", got, leaf)
		}
	})

	t.Run("no certificate present", func(t *testing.T) {
		if _, ok := certificateExpiration(map[string][]byte{
			"username": []byte("admin"),
			"password": []byte("s3cr3t"),
		}); ok {
			t.Error("expected no certificate to be found")
		}
	})

	t.Run("private key only", func(t *testing.T) {
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("dummy")})
		if _, ok := certificateExpiration(map[string][]byte{
			"private_key": keyPEM,
		}); ok {
			t.Error("expected no certificate to be found")
		}
	})

	t.Run("empty data", func(t *testing.T) {
		if _, ok := certificateExpiration(map[string][]byte{}); ok {
			t.Error("expected no certificate to be found")
		}
	})
}

// TestMergeSecretsPaths verifies that merging multiple Vault paths follows the
// first-wins strategy for duplicate keys.
func TestMergeSecretsPaths(t *testing.T) {
	secretsPaths := []secretPath{
		{Path: "kv/secret1", Secrets: map[string][]byte{
			"shared": []byte("from-secret1"),
			"only1":  []byte("value1"),
		}},
		{Path: "kv/secret2", Secrets: map[string][]byte{
			"shared": []byte("from-secret2"),
			"only2":  []byte("value2"),
		}},
	}

	got := mergeSecretsPaths(secretsPaths)

	want := map[string]string{
		"shared": "from-secret1",
		"only1":  "value1",
		"only2":  "value2",
	}

	if len(got) != len(want) {
		t.Fatalf("got %d keys, want %d: %v", len(got), len(want), got)
	}
	for k, v := range want {
		if string(got[k]) != v {
			t.Errorf("key %q = %q, want %q", k, string(got[k]), v)
		}
	}
}

// TestNewSecretForCRMultiplePaths verifies that the merged data and the
// per-path templating context (.SecretsPaths) are set up correctly when a
// secret is built from multiple Vault paths.
func TestNewSecretForCRMultiplePaths(t *testing.T) {
	cr := &ricobergerdev1alpha1.VaultSecret{}
	cr.Name = "example"
	cr.Namespace = "default"
	cr.Spec.Path = "kv/secret1"
	cr.Spec.Paths = []string{"kv/secret2"}
	cr.Spec.Type = corev1.SecretTypeOpaque

	secretsPaths := []secretPath{
		{Path: "kv/secret1", Secrets: map[string][]byte{"shared": []byte("first")}},
		{Path: "kv/secret2", Secrets: map[string][]byte{"shared": []byte("second")}},
	}
	data := mergeSecretsPaths(secretsPaths)

	t.Run("without templates uses first-wins merged data", func(t *testing.T) {
		secret, err := newSecretForCR(cr, data, secretsPaths)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := string(secret.Data["shared"]); got != "first" {
			t.Errorf("shared = %q, want %q", got, "first")
		}
	})

	t.Run("templates expose all paths via SecretsPaths", func(t *testing.T) {
		crWithTemplates := cr.DeepCopy()
		crWithTemplates.Spec.Templates = map[string]string{
			"combined": "{%- range .SecretsPaths %}{% .Secrets.shared %},{% end -%}",
			"firstWin": "{% .Secrets.shared %}",
		}

		secret, err := newSecretForCR(crWithTemplates, data, secretsPaths)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := string(secret.Data["combined"]); got != "first,second," {
			t.Errorf("combined = %q, want %q", got, "first,second,")
		}
		if got := string(secret.Data["firstWin"]); got != "first" {
			t.Errorf("firstWin = %q, want %q", got, "first")
		}
	})
}

func testVaultSecret(strategy string) *ricobergerdev1alpha1.VaultSecret {
	cr := &ricobergerdev1alpha1.VaultSecret{}
	cr.Name = "example"
	cr.Namespace = "default"
	cr.UID = "1234"
	cr.Spec.Type = corev1.SecretTypeOpaque
	cr.Spec.ReconcileStrategy = strategy

	return cr
}

func TestReconcileStrategyHelpers(t *testing.T) {
	tests := []struct {
		strategy          string
		wantMergeData     bool
		wantMergeMetadata bool
	}{
		{strategy: "", wantMergeData: false, wantMergeMetadata: false},
		{strategy: reconcileStrategyReplace, wantMergeData: false, wantMergeMetadata: false},
		{strategy: reconcileStrategyMerge, wantMergeData: true, wantMergeMetadata: false},
		{strategy: reconcileStrategyMergeMetadata, wantMergeData: false, wantMergeMetadata: true},
		{strategy: reconcileStrategyMergeAll, wantMergeData: true, wantMergeMetadata: true},
	}

	for _, tt := range tests {
		cr := testVaultSecret(tt.strategy)
		if got := shouldMergeData(cr); got != tt.wantMergeData {
			t.Errorf("shouldMergeData(%q) = %v, want %v", tt.strategy, got, tt.wantMergeData)
		}
		if got := shouldMergeMetadata(cr); got != tt.wantMergeMetadata {
			t.Errorf("shouldMergeMetadata(%q) = %v, want %v", tt.strategy, got, tt.wantMergeMetadata)
		}
	}
}

func TestMergeStringMaps(t *testing.T) {
	tests := []struct {
		name   string
		wanted map[string]string
		found  map[string]string
		want   map[string]string
	}{
		{
			name: "both empty",
		},
		{
			name:   "only wanted",
			wanted: map[string]string{"app": "db"},
			want:   map[string]string{"app": "db"},
		},
		{
			name:  "only found",
			found: map[string]string{"other": "x"},
			want:  map[string]string{"other": "x"},
		},
		{
			name:   "wanted value wins",
			wanted: map[string]string{"app": "db"},
			found:  map[string]string{"app": "old", "other": "x"},
			want:   map[string]string{"app": "db", "other": "x"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantedBefore := maps.Clone(tt.wanted)

			got := mergeStringMaps(tt.wanted, tt.found)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("mergeStringMaps() = %v, want %v", got, tt.want)
			}
			if !reflect.DeepEqual(tt.wanted, wantedBefore) {
				t.Errorf("mergeStringMaps() modified wanted: %v, before %v", tt.wanted, wantedBefore)
			}
		})
	}
}

func TestSetSecretOwner(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := ricobergerdev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	tests := []struct {
		name      string
		strategy  string
		wantOwner bool
	}{
		{name: "default sets owner reference", strategy: "", wantOwner: true},
		{name: "Replace sets owner reference", strategy: reconcileStrategyReplace, wantOwner: true},
		{name: "Merge sets owner reference", strategy: reconcileStrategyMerge, wantOwner: true},
		{name: "MergeMetadata sets no owner reference", strategy: reconcileStrategyMergeMetadata, wantOwner: false},
		{name: "MergeAll sets no owner reference", strategy: reconcileStrategyMergeAll, wantOwner: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "example", Namespace: "default"}}
			if err := setSecretOwner(testVaultSecret(tt.strategy), secret, scheme); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			refs := secret.OwnerReferences
			if tt.wantOwner {
				if len(refs) != 1 || refs[0].Kind != "VaultSecret" || refs[0].Name != "example" || refs[0].Controller == nil || !*refs[0].Controller {
					t.Errorf("owner references = %+v, want the VaultSecret as controller", refs)
				}
			} else if len(refs) != 0 {
				t.Errorf("owner references = %+v, want none", refs)
			}
		})
	}
}

func TestMergeSecretMetadata(t *testing.T) {
	otherOwner := metav1.OwnerReference{APIVersion: "acid.zalan.do/v1", Kind: "postgresql", Name: "db", UID: "5678"}
	found := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Labels:      map[string]string{"app": "old", "team": "dba"},
		Annotations: map[string]string{"app": "old", "resize": "true"},
		OwnerReferences: []metav1.OwnerReference{
			otherOwner,
			{APIVersion: "ricoberger.de/v1alpha1", Kind: "VaultSecret", Name: "example", UID: "1234"},
		},
	}}

	tests := []struct {
		name                string
		strategy            string
		wantLabels          map[string]string
		wantAnnotations     map[string]string
		wantOwnerReferences []metav1.OwnerReference
	}{
		{
			name:            "Replace drops foreign metadata",
			strategy:        reconcileStrategyReplace,
			wantLabels:      map[string]string{"app": "db"},
			wantAnnotations: map[string]string{"app": "db"},
		},
		{
			name:            "Merge drops foreign metadata",
			strategy:        reconcileStrategyMerge,
			wantLabels:      map[string]string{"app": "db"},
			wantAnnotations: map[string]string{"app": "db"},
		},
		{
			name:                "MergeMetadata keeps foreign metadata and drops VaultSecret ownerRef",
			strategy:            reconcileStrategyMergeMetadata,
			wantLabels:          map[string]string{"app": "db", "team": "dba"},
			wantAnnotations:     map[string]string{"app": "db", "resize": "true"},
			wantOwnerReferences: []metav1.OwnerReference{otherOwner},
		},
		{
			name:                "MergeAll keeps foreign metadata and drops VaultSecret ownerRef",
			strategy:            reconcileStrategyMergeAll,
			wantLabels:          map[string]string{"app": "db", "team": "dba"},
			wantAnnotations:     map[string]string{"app": "db", "resize": "true"},
			wantOwnerReferences: []metav1.OwnerReference{otherOwner},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cr := testVaultSecret(tt.strategy)
			cr.Labels = map[string]string{"app": "db"}
			cr.Annotations = map[string]string{"app": "db"}
			secret, err := newSecretForCR(cr, nil, nil)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			mergeSecretMetadata(cr, secret, found)
			if !reflect.DeepEqual(secret.Labels, tt.wantLabels) {
				t.Errorf("labels = %v, want %v", secret.Labels, tt.wantLabels)
			}
			if !reflect.DeepEqual(secret.Annotations, tt.wantAnnotations) {
				t.Errorf("annotations = %v, want %v", secret.Annotations, tt.wantAnnotations)
			}
			if !reflect.DeepEqual(secret.OwnerReferences, tt.wantOwnerReferences) {
				t.Errorf("owner references = %+v, want %+v", secret.OwnerReferences, tt.wantOwnerReferences)
			}
			if _, ok := cr.Annotations["resize"]; ok {
				t.Errorf("mergeSecretMetadata() modified VaultSecret annotations: %v", cr.Annotations)
			}
			if _, ok := cr.Labels["team"]; ok {
				t.Errorf("mergeSecretMetadata() modified VaultSecret labels: %v", cr.Labels)
			}
		})
	}
}

func TestMergeMetadataAndDataStrategies(t *testing.T) {
	otherOwner := metav1.OwnerReference{APIVersion: "acid.zalan.do/v1", Kind: "postgresql", Name: "db", UID: "5678"}
	found := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Labels:          map[string]string{"app": "db", "team": "dba"},
			Annotations:     map[string]string{"app": "db", "resize": "true"},
			OwnerReferences: []metav1.OwnerReference{otherOwner},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			"vault-key": []byte("old-val"),
			"other-key": []byte("keep-me"),
		},
	}

	t.Run("MergeMetadata replaces data and keeps foreign metadata", func(t *testing.T) {
		cr := testVaultSecret(reconcileStrategyMergeMetadata)
		cr.Labels = map[string]string{"app": "db"}
		cr.Annotations = map[string]string{"app": "db"}
		secret, err := newSecretForCR(cr, map[string][]byte{"vault-key": []byte("new-val")}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		mergeSecretMetadata(cr, secret, found)
		if shouldMergeData(cr) {
			secret = mergeSecretData(secret, found)
		}

		wantData := map[string][]byte{"vault-key": []byte("new-val")}
		if !reflect.DeepEqual(secret.Data, wantData) {
			t.Errorf("data = %v, want %v", secret.Data, wantData)
		}
		if !reflect.DeepEqual(secret.OwnerReferences, []metav1.OwnerReference{otherOwner}) {
			t.Errorf("owner references = %+v, want %+v", secret.OwnerReferences, []metav1.OwnerReference{otherOwner})
		}
	})

	t.Run("MergeAll merges both data and foreign metadata", func(t *testing.T) {
		cr := testVaultSecret(reconcileStrategyMergeAll)
		cr.Labels = map[string]string{"app": "db"}
		cr.Annotations = map[string]string{"app": "db"}
		secret, err := newSecretForCR(cr, map[string][]byte{"vault-key": []byte("new-val")}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		mergeSecretMetadata(cr, secret, found)
		if shouldMergeData(cr) {
			secret = mergeSecretData(secret, found)
		}

		wantData := map[string][]byte{
			"vault-key": []byte("new-val"),
			"other-key": []byte("keep-me"),
		}
		if !reflect.DeepEqual(secret.Data, wantData) {
			t.Errorf("data = %v, want %v", secret.Data, wantData)
		}
		if !reflect.DeepEqual(secret.Labels, found.Labels) {
			t.Errorf("labels = %v, want %v", secret.Labels, found.Labels)
		}
		if !reflect.DeepEqual(secret.Annotations, found.Annotations) {
			t.Errorf("annotations = %v, want %v", secret.Annotations, found.Annotations)
		}
		if !reflect.DeepEqual(secret.OwnerReferences, found.OwnerReferences) {
			t.Errorf("owner references = %+v, want %+v", secret.OwnerReferences, found.OwnerReferences)
		}
	})
}

func TestSecretsEqual(t *testing.T) {
	otherOwner := metav1.OwnerReference{APIVersion: "acid.zalan.do/v1", Kind: "postgresql", Name: "db", UID: "5678"}
	vaultOwner := metav1.OwnerReference{APIVersion: "ricoberger.de/v1alpha1", Kind: "VaultSecret", Name: "example", UID: "1234"}

	base := func() *corev1.Secret {
		return &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Labels:          map[string]string{"app": "db", "team": "dba"},
				Annotations:     map[string]string{"app": "db", "resize": "true"},
				OwnerReferences: []metav1.OwnerReference{otherOwner},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{"key": []byte("val")},
		}
	}

	t.Run("identical secrets are equal", func(t *testing.T) {
		if !secretsEqual(base(), base()) {
			t.Error("expected identical secrets to be equal")
		}
	})

	t.Run("nil and empty metadata slices/maps are equal", func(t *testing.T) {
		a := &corev1.Secret{Type: corev1.SecretTypeOpaque, Data: map[string][]byte{"k": []byte("v")}}
		b := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Labels:          map[string]string{},
				Annotations:     map[string]string{},
				OwnerReferences: []metav1.OwnerReference{},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{"k": []byte("v")},
		}
		if !secretsEqual(a, b) {
			t.Error("expected nil and empty metadata maps/slices to be equal")
		}
	})

	t.Run("different owner references are not equal", func(t *testing.T) {
		a := base()
		b := base()
		b.OwnerReferences = []metav1.OwnerReference{otherOwner, vaultOwner}
		if secretsEqual(a, b) {
			t.Error("expected secrets with different owner references to not be equal")
		}
	})

	t.Run("already merged secret matches found secret", func(t *testing.T) {
		found := base()
		cr := testVaultSecret(reconcileStrategyMergeMetadata)
		cr.Labels = map[string]string{"app": "db"}
		cr.Annotations = map[string]string{"app": "db"}
		secret, err := newSecretForCR(cr, map[string][]byte{"key": []byte("val")}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		mergeSecretMetadata(cr, secret, found)
		if !secretsEqual(secret, found) {
			t.Error("expected merged secret to equal found secret so update is skipped")
		}
	})
}
