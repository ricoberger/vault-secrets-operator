package vault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// tokenRequestExpirationSeconds is the time to live for the service account
// tokens, which are requested via the Kubernetes TokenRequest API. The token
// is only used for the login against Vault, a new token is requested on every
// login, so a short lifetime is sufficient.
const tokenRequestExpirationSeconds int64 = 3600

// tokenRequestTimeout is the timeout for the request against the Kubernetes
// TokenRequest API.
const tokenRequestTimeout = 10 * time.Second

// namespaceServiceAccountPath is the path of the file, which contains the
// namespace of the pod. The file is part of the service account volume, which
// is mounted into every pod by Kubernetes.
const namespaceServiceAccountPath = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

// requestServiceAccountToken requests a new service account token with the
// given audience via the Kubernetes TokenRequest API and returns it. This is
// needed when the Vault role is configured with an audience: in this case
// Vault only accepts JWTs whose aud claim contains the configured audience,
// while the mounted service account token always contains the API server
// audience (e.g. https://kubernetes.default.svc.cluster.local).
//
// The service account name and the namespace, for which the token is
// requested, are taken from the claims of the mounted service account token.
// The mounted token is also used to authenticate the request against the
// Kubernetes API, so no additional credentials are required.
func requestServiceAccountToken(serviceAccountTokenPath, audience string) (string, error) {
	serviceAccountName, serviceAccountNamespace, err := serviceAccountFromToken(serviceAccountTokenPath)
	if err != nil {
		return "", err
	}

	config, err := rest.InClusterConfig()
	if err != nil {
		return "", err
	}

	// Authenticate the request against the Kubernetes API with the same
	// service account token, which is used for the Vault authentication. This
	// ensures that the TokenRequest is performed for the service account of
	// the operator, even if the token is mounted at a custom path via the
	// VAULT_TOKEN_PATH environment variable.
	config.BearerTokenFile = serviceAccountTokenPath

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), tokenRequestTimeout)
	defer cancel()

	expirationSeconds := tokenRequestExpirationSeconds
	request := &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{
			Audiences:         []string{audience},
			ExpirationSeconds: &expirationSeconds,
		},
	}

	token, err := clientset.CoreV1().ServiceAccounts(serviceAccountNamespace).CreateToken(
		ctx, serviceAccountName, request, metav1.CreateOptions{},
	)
	if err != nil {
		return "", fmt.Errorf("could not request service account token for audience %q: %w", audience, err)
	}

	if token.Status.Token == "" {
		return "", errors.New("the Kubernetes TokenRequest API returned an empty token")
	}

	return token.Status.Token, nil
}

// serviceAccountFromToken returns the name of the service account and the
// namespace from the claims of the mounted service account token.
func serviceAccountFromToken(serviceAccountTokenPath string) (string, string, error) {
	//nolint:gosec
	token, err := os.ReadFile(serviceAccountTokenPath)
	if err != nil {
		return "", "", err
	}

	name, namespace := parseServiceAccountToken(string(token))

	if name == "" {
		return "", "", errors.New("could not determine the service account name from the service account token claims")
	}

	if namespace == "" {
		// The namespace claim is missing in the token, so we fallback to the
		// namespace file, which is mounted next to the service account token.
		//nolint:gosec
		namespaceBytes, nsErr := os.ReadFile(namespaceServiceAccountPath)
		if nsErr != nil {
			return "", "", fmt.Errorf("could not determine the namespace of the service account: %w", nsErr)
		}

		namespace = strings.TrimSpace(string(namespaceBytes))
	}

	return name, namespace, nil
}

// parseServiceAccountToken extracts the service account name and the
// namespace from the claims of the given JWT. Both values can be empty, if
// the token is not a valid service account token.
func parseServiceAccountToken(token string) (name string, namespace string) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return "", ""
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ""
	}

	var claims struct {
		Subject string `json:"sub"`
		// Kubernetes holds the claims of projected service account tokens,
		// which are used since Kubernetes v1.24.
		Kubernetes struct {
			Namespace      string `json:"namespace"`
			ServiceAccount struct {
				Name string `json:"name"`
			} `json:"serviceaccount"`
		} `json:"kubernetes.io"`
		// Legacy claims, which are used by service account tokens created
		// before Kubernetes v1.24.
		LegacyNamespace   string `json:"kubernetes.io/serviceaccount/namespace"`
		LegacyServiceName string `json:"kubernetes.io/serviceaccount/service-account.name"`
	}

	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", ""
	}

	name = claims.Kubernetes.ServiceAccount.Name
	if name == "" {
		name = claims.LegacyServiceName
	}

	namespace = claims.Kubernetes.Namespace
	if namespace == "" {
		namespace = claims.LegacyNamespace
	}

	// As a last resort we parse the subject claim, which has the format
	// "system:serviceaccount:<namespace>:<name>" for service account tokens.
	if name == "" {
		if subject := claims.Subject; strings.HasPrefix(subject, "system:serviceaccount:") {
			_, name, _ = strings.Cut(strings.TrimPrefix(subject, "system:serviceaccount:"), ":")
		}
	}

	return name, namespace
}
