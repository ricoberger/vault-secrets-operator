package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	gcpmetadata "cloud.google.com/go/compute/metadata"
	gcpcredentials "cloud.google.com/go/iam/credentials/apiv1"
	gcpcredentialspb "cloud.google.com/go/iam/credentials/apiv1/credentialspb"
	"github.com/hashicorp/vault/api"
	"github.com/leosayous21/go-azure-msi/msi"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/iam/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

var (
	// log is our customized logger.
	log = logf.Log.WithName("vault")

	// SharedClient is our Vault client which is used for the token auth method
	// and the kubernetes auth method with a a globally configured Vault role
	// via the VAULT_KUBERNETES_ROLE environment variable. The client is then
	// used for all requests against Vault, except for secrets, which have the
	// vaultRole property specified. If the operator is configured with the
	// Kubernetes auth method, but without a VAULT_KUBERNETES_ROLE the client
	// can be nil. When the client is nil every secret must contain the
	// vaultRole property.
	SharedClient *Client

	// ReconciliationTime specify the time in seconds after a vault secret is
	// reconciled.
	ReconciliationTime int
)

// InitSharedClient is used to initialize the shared client, when the
// VAULT_KUBERNETES_ROLE is specified.
func InitSharedClient() error {
	var err error

	// Parse the environment variable for the reconciliation time. If the time
	// is not specify we set it to 0. If the reconciliation time is 0 we skip
	// the reconciliation of a vault secret. The reconciliation time can be
	// specified via the VAULT_RECONCILIATION_TIME environment variable.
	if ReconciliationTime, err = strconv.Atoi(os.Getenv("VAULT_RECONCILIATION_TIME")); err != nil {
		log.WithValues("ReconciliationTime", 0).Info("Reconciliation will be skipped because it is 0.")
		ReconciliationTime = 0
	} else {
		log.WithValues("ReconciliationTime", ReconciliationTime).Info("Reconciliation is enabled.")
	}

	vaultKubernetesRole := os.Getenv("VAULT_KUBERNETES_ROLE")
	SharedClient, err = CreateClient(vaultKubernetesRole)
	if err != nil {
		return err
	}

	return nil
}

// CreateClient is used by the InitSharedClient and directly for a
// reconciliation loop to create a new Vault client.
// nolint:gocyclo
func CreateClient(vaultKubernetesRole string) (*Client, error) {
	vaultAddress := os.Getenv("VAULT_ADDRESS")
	vaultHeader := os.Getenv("VAULT_HEADER")
	vaultAuthMethod := os.Getenv("VAULT_AUTH_METHOD")
	vaultUser := os.Getenv("VAULT_USER")
	vaultPassword := os.Getenv("VAULT_PASSWORD")
	vaultToken := os.Getenv("VAULT_TOKEN")
	vaultTokenPath := os.Getenv("VAULT_TOKEN_PATH")
	vaultTokenLeaseDuration := os.Getenv("VAULT_TOKEN_LEASE_DURATION")
	vaultRenewToken := os.Getenv("VAULT_RENEW_TOKEN")
	vaultTokenRenewalInterval := os.Getenv("VAULT_TOKEN_RENEWAL_INTERVAL")
	vaultTokenRenewalRetryInterval := os.Getenv("VAULT_TOKEN_RENEWAL_RETRY_INTERVAL")
	vaultKubernetesPath := os.Getenv("VAULT_KUBERNETES_PATH")
	vaultAppRolePath := os.Getenv("VAULT_APP_ROLE_PATH")
	vaultAzurePath := os.Getenv("VAULT_AZURE_PATH")
	vaultAzureRole := os.Getenv("VAULT_AZURE_ROLE")
	vaultAzureIsScaleset := os.Getenv("VAULT_AZURE_ISSCALESET")
	vaultAwsRegion := os.Getenv("VAULT_AWS_REGION")
	vaultAwsPath := os.Getenv("VAULT_AWS_PATH")
	vaultAwsAuthType := os.Getenv("VAULT_AWS_AUTH_TYPE")
	vaultAwsRole := os.Getenv("VAULT_AWS_ROLE")
	vaultGcpPath := os.Getenv("VAULT_GCP_PATH")
	vaultGcpAuthType := os.Getenv("VAULT_GCP_AUTH_TYPE")
	vaultGcpRole := os.Getenv("VAULT_GCP_ROLE")
	vaultGcpServiceAccountEmail := os.Getenv("VAULT_GCP_SERVICE_ACCOUNT_EMAIL")
	vaultTokenMaxTTL := os.Getenv("VAULT_TOKEN_MAX_TTL")
	vaultNamespace := os.Getenv("VAULT_NAMESPACE")
	vaultPKIRenew := os.Getenv("VAULT_PKI_RENEW")
	vaultKubernetesAudience := os.Getenv("VAULT_KUBERNETES_AUDIENCE")

	// Create new Vault configuration. This configuration is used to create the
	// API client. We set the timeout of the HTTP client to 10 seconds.
	// See: https://medium.com/@nate510/don-t-use-go-s-default-http-client-4804cb19f779
	config := api.DefaultConfig()
	config.Address = vaultAddress

	apiClient, err := api.NewClient(config)
	if err != nil {
		return nil, err
	}

	renewToken, err := strconv.ParseBool(vaultRenewToken)
	if err != nil {
		renewToken = true
	}

	if len(vaultPKIRenew) == 0 {
		vaultPKIRenew = "1h"
	}

	pkiRenew, err := time.ParseDuration(vaultPKIRenew)
	if err != nil {
		return nil, err
	}

	vaultRestrictNamespace, err := strconv.ParseBool(os.Getenv("VAULT_RESTRICT_NAMESPACE"))
	if err != nil {
		vaultRestrictNamespace = false
	}

	// The token type can be forced via the VAULT_BATCH_TOKEN environment
	// variable. This is only required when the operator can not determine the
	// type of the token itself, e.g. when the token does not have the
	// permission to look itself up. If the environment variable is not set the
	// operator detects the token type via a lookup of the token.
	var batchTokenOverride *bool
	if vaultBatchToken := os.Getenv("VAULT_BATCH_TOKEN"); vaultBatchToken != "" {
		forced, err := strconv.ParseBool(vaultBatchToken)
		if err != nil {
			return nil, fmt.Errorf("invalid VAULT_BATCH_TOKEN environment variable: %w", err)
		}

		batchTokenOverride = &forced
	}

	// Check which authentication method should be used.
	if vaultAuthMethod == "token" {
		// Check the required token and the provided lease duration for the
		// token. If the values are empty or the lease duration could not be
		// parsed we return an error.
		if vaultToken == "" {
			// If the token is not passed via environment variable we check if,
			// we can load the token from a file. Therefor a volume must be
			// mounted to the container and the path to the token must be
			// provided.
			if vaultTokenPath == "" {
				return nil, fmt.Errorf("missing vault token")
			}

			//nolint:gosec
			t, err := os.ReadFile(vaultTokenPath)
			if err != nil {
				return nil, err
			}

			vaultToken = string(t)
		}

		// Set the token, which should be used for the interaction with Vault,
		// so that the type of the token can be determined via a lookup.
		apiClient.SetToken(vaultToken)

		batchToken, tokenTTL := detectBatchToken(apiClient, batchTokenOverride)

		// For batch tokens the lease duration can be omitted, because the
		// remaining TTL of the token is returned by the lookup above.
		var tokenLeaseDuration int
		if vaultTokenLeaseDuration != "" {
			tokenLeaseDuration, err = strconv.Atoi(vaultTokenLeaseDuration)
			if err != nil {
				return nil, err
			}
		} else if batchToken && tokenTTL > 0 {
			tokenLeaseDuration = tokenTTL
			log.WithValues("tokenLeaseDuration", tokenLeaseDuration).Info("Use the remaining TTL of the batch token as lease duration.")
		} else {
			return nil, fmt.Errorf("missing lease duration for vault token")
		}

		if batchToken && tokenLeaseDuration <= 0 {
			return nil, fmt.Errorf("missing lease duration for vault token")
		}

		tokenRenewalInterval, err := strconv.ParseFloat(vaultTokenRenewalInterval, 64)
		if err != nil {
			tokenRenewalInterval = float64(tokenLeaseDuration) * 0.5
		}

		tokenRenewalRetryInterval, err := strconv.ParseFloat(vaultTokenRenewalRetryInterval, 64)
		if err != nil {
			tokenRenewalRetryInterval = 30.0
		}

		// Batch tokens can not be renewed. If the token is loaded from a file
		// the file can be rotated by an external process (e.g. Vault Agent),
		// so a new token is requested by re-reading the file.
		var requestToken RequestToken
		if batchToken && vaultTokenPath != "" {
			requestToken = func(c *Client) error {
				t, err := os.ReadFile(vaultTokenPath)
				if err != nil {
					return err
				}
				if len(t) == 0 {
					return fmt.Errorf("vault token file %s is empty", vaultTokenPath)
				}

				c.client.SetToken(string(t))

				// Update the lease duration of the new token, if the remaining
				// TTL could be determined via a lookup.
				if _, ttl := lookupTokenInfo(c.client); ttl > 0 {
					c.tokenLeaseDuration = ttl
				}

				return nil
			}
		}

		return &Client{
			client:                    apiClient,
			renewToken:                renewToken,
			batchToken:                batchToken,
			tokenLeaseDuration:        tokenLeaseDuration,
			tokenRenewalInterval:      tokenRenewalInterval,
			tokenRenewalRetryInterval: tokenRenewalRetryInterval,
			rootVaultNamespace:        vaultNamespace,
			restrictNamespace:         vaultRestrictNamespace,
			requestToken:              requestToken,
			pkiRenew:                  pkiRenew,
		}, nil
	}

	if vaultAuthMethod == "kubernetes" {
		// Check the required mount path and role for the Kubernetes Auth
		// Method. If one of the env variable is missing we return an error.
		if vaultKubernetesPath == "" {
			return nil, fmt.Errorf("missing Kubernetes auth path")
		}

		// For the shared client the Vault role must be specified via the
		// VAULT_KUBERNETES_ROLE environment variable. If this environment
		// variable is missing we return nil instead of an error, because the
		// operator will work as usual, when each secret specifies the vaultRole
		// property.
		if vaultKubernetesRole == "" {
			return nil, nil
		}

		// #nosec G101
		serviceAccountTokenPath := "/var/run/secrets/kubernetes.io/serviceaccount/token"

		if vaultTokenPath != "" {
			serviceAccountTokenPath = vaultTokenPath
		}

		// The audience for the Kubernetes auth method can be specified via
		// the VAULT_KUBERNETES_AUDIENCE environment variable. If the audience
		// is set, the operator requests a service account token with this
		// audience via the Kubernetes TokenRequest API for every login,
		// instead of using the mounted service account token. This is
		// required when the Vault role is configured with an audience,
		// because Vault then only accepts JWTs whose aud claim contains the
		// configured audience.
		//
		// The mounted service account token can be rotated by the kubelet, so
		// the file is read on every login.
		getKubeJWT := func() (string, error) {
			if vaultKubernetesAudience != "" {
				return requestServiceAccountToken(serviceAccountTokenPath, vaultKubernetesAudience)
			}

			//nolint:gosec
			kubeToken, err := os.ReadFile(serviceAccountTokenPath)
			if err != nil {
				return "", err
			}

			return string(kubeToken), nil
		}

		// Read the service account token value and create a map for the
		// authentication against Vault.
		kubeToken, err := getKubeJWT()
		if err != nil {
			return nil, err
		}

		data := make(map[string]any)
		data["jwt"] = string(kubeToken)
		data["role"] = vaultKubernetesRole

		// Authenticate against vault using the Kubernetes Auth Method and set
		// the token which the client should use for further interactions with
		// Vault. We also set the lease duration of the token for the renew
		// function.
		secret, err := apiClient.Logical().Write(vaultKubernetesPath+"/login", data)
		if err != nil {
			return nil, err
		} else if secret.Auth == nil {
			return nil, fmt.Errorf("missing authentication information")
		}

		tokenLeaseDuration := secret.Auth.LeaseDuration

		tokenRenewalInterval, err := strconv.ParseFloat(vaultTokenRenewalInterval, 64)
		if err != nil {
			tokenRenewalInterval = float64(tokenLeaseDuration) * 0.5
		}

		tokenRenewalRetryInterval, err := strconv.ParseFloat(vaultTokenRenewalRetryInterval, 64)
		if err != nil {
			tokenRenewalRetryInterval = 30.0
		}

		tokenMaxTTL, err := strconv.Atoi(vaultTokenMaxTTL)
		if err != nil {
			// Vault default max TTL is 32 days, use 16 days as the reasonable
			// default if VAULT_TOKEN_MAX_TTL not set.
			// https://learn.hashicorp.com/tutorials/vault/tokens
			tokenMaxTTL = 16 * 24 * 60 * 60
		}

		apiClient.SetToken(secret.Auth.ClientToken)

		batchToken, _ := detectBatchToken(apiClient, batchTokenOverride)

		return &Client{
			client:                    apiClient,
			renewToken:                renewToken,
			batchToken:                batchToken,
			tokenLeaseDuration:        tokenLeaseDuration,
			tokenRenewalInterval:      tokenRenewalInterval,
			tokenRenewalRetryInterval: tokenRenewalRetryInterval,
			tokenMaxTTL:               tokenMaxTTL,
			rootVaultNamespace:        vaultNamespace,
			restrictNamespace:         vaultRestrictNamespace,
			requestToken: func(c *Client) error {
				// Request the service account token value and create a map
				// for the authentication against Vault again as the token
				// might have changed or expired.
				kubeToken, err := getKubeJWT()
				if err != nil {
					return err
				}

				data := make(map[string]any)
				data["jwt"] = string(kubeToken)
				data["role"] = vaultKubernetesRole

				// Reauthenticate with Vault and update the token for further
				// interactions with Vault.
				secret, err := apiClient.Logical().Write(vaultKubernetesPath+"/login", data)
				if err != nil {
					return err
				} else if secret.Auth == nil {
					return fmt.Errorf("missing authentication information")
				}

				c.client.SetToken(secret.Auth.ClientToken)

				// Update token lease duration and renewal interval
				c.tokenLeaseDuration = secret.Auth.LeaseDuration
				c.tokenRenewalInterval, err = strconv.ParseFloat(vaultTokenRenewalInterval, 64)
				if err != nil {
					c.tokenRenewalInterval = float64(c.tokenLeaseDuration) * 0.5
				}

				return nil
			},
			pkiRenew: pkiRenew,
		}, nil
	}

	if vaultAuthMethod == "approle" {
		vaultRoleID := setVaultIDs("role")
		vaultSecretID := setVaultIDs("secret")

		if vaultRoleID == "" {
			return nil, fmt.Errorf("missing role id for AppRole auth method")
		}
		if vaultSecretID == "" {
			return nil, fmt.Errorf("missing secret id for AppRole auth method")
		}

		appRolePath := "auth/approle"
		if vaultAppRolePath != "" {
			appRolePath = vaultAppRolePath
		}

		data := make(map[string]any)
		data["role_id"] = vaultRoleID
		data["secret_id"] = vaultSecretID

		// Authenticate against vault using the AppRole Auth Method and set
		// the token which the client should use for further interactions with
		// Vault. We also set the lease duration of the token for the renew
		// function.
		secret, err := apiClient.Logical().Write(appRolePath+"/login", data)
		if err != nil {
			return nil, err
		} else if secret.Auth == nil {
			return nil, fmt.Errorf("missing authentication information")
		}

		tokenLeaseDuration := secret.Auth.LeaseDuration

		tokenRenewalInterval, err := strconv.ParseFloat(vaultTokenRenewalInterval, 64)
		if err != nil {
			tokenRenewalInterval = float64(tokenLeaseDuration) * 0.5
		}

		tokenRenewalRetryInterval, err := strconv.ParseFloat(vaultTokenRenewalRetryInterval, 64)
		if err != nil {
			tokenRenewalRetryInterval = 30.0
		}

		tokenMaxTTL, err := strconv.Atoi(vaultTokenMaxTTL)
		if err != nil {
			// Vault default max TTL is 32 days, use 16 days as the reasonable
			// default if VAULT_TOKEN_MAX_TTL not set.
			// https://learn.hashicorp.com/tutorials/vault/tokens
			tokenMaxTTL = 16 * 24 * 60 * 60
		}

		apiClient.SetToken(secret.Auth.ClientToken)

		batchToken, _ := detectBatchToken(apiClient, batchTokenOverride)

		return &Client{
			client:                    apiClient,
			renewToken:                renewToken,
			batchToken:                batchToken,
			tokenLeaseDuration:        tokenLeaseDuration,
			tokenRenewalInterval:      tokenRenewalInterval,
			tokenRenewalRetryInterval: tokenRenewalRetryInterval,
			tokenMaxTTL:               tokenMaxTTL,
			rootVaultNamespace:        vaultNamespace,
			restrictNamespace:         vaultRestrictNamespace,
			requestToken: func(c *Client) error {
				secret, err := apiClient.Logical().Write(appRolePath+"/login", data)
				if err != nil {
					return err
				}
				c.client.SetToken(secret.Auth.ClientToken)
				// Update token lease duration and renewal interval
				c.tokenLeaseDuration = secret.Auth.LeaseDuration
				c.tokenRenewalInterval, err = strconv.ParseFloat(vaultTokenRenewalInterval, 64)
				if err != nil {
					c.tokenRenewalInterval = float64(c.tokenLeaseDuration) * 0.5
				}
				return nil
			},
			pkiRenew: pkiRenew,
		}, nil
	}

	if vaultAuthMethod == "userpass" {
		if vaultUser == "" {
			return nil, fmt.Errorf("missing username for userpass auth method")
		}
		if vaultPassword == "" {
			return nil, fmt.Errorf("missing password for userpass auth method")
		}

		data := make(map[string]any)
		data["password"] = vaultPassword

		userPassLoginPath := "auth/userpass/login/" + vaultUser
		secret, err := apiClient.Logical().Write(userPassLoginPath, data)
		if err != nil {
			return nil, err
		}
		if secret.Auth == nil {
			return nil, fmt.Errorf("missing authentication information")
		}

		tokenLeaseDuration := secret.Auth.LeaseDuration

		tokenRenewalInterval, err := strconv.ParseFloat(vaultTokenRenewalInterval, 64)
		if err != nil {
			tokenRenewalInterval = float64(tokenLeaseDuration) * 0.5
		}

		tokenRenewalRetryInterval, err := strconv.ParseFloat(vaultTokenRenewalRetryInterval, 64)
		if err != nil {
			tokenRenewalRetryInterval = 30.0
		}

		tokenMaxTTL, err := strconv.Atoi(vaultTokenMaxTTL)
		if err != nil {
			// Vault default max TTL is 32 days, use 16 days as the reasonable
			// default if VAULT_TOKEN_MAX_TTL not set.
			// https://learn.hashicorp.com/tutorials/vault/tokens
			tokenMaxTTL = 16 * 24 * 60 * 60
		}

		apiClient.SetToken(secret.Auth.ClientToken)

		batchToken, _ := detectBatchToken(apiClient, batchTokenOverride)

		return &Client{
			client:                    apiClient,
			renewToken:                renewToken,
			batchToken:                batchToken,
			tokenLeaseDuration:        tokenLeaseDuration,
			tokenRenewalInterval:      tokenRenewalInterval,
			tokenRenewalRetryInterval: tokenRenewalRetryInterval,
			tokenMaxTTL:               tokenMaxTTL,
			rootVaultNamespace:        vaultNamespace,
			restrictNamespace:         vaultRestrictNamespace,
			requestToken: func(c *Client) error {
				secret, err := apiClient.Logical().Write(userPassLoginPath, data)
				if err != nil {
					return err
				}
				if secret.Auth == nil {
					return fmt.Errorf("missing authentication information")
				}

				c.client.SetToken(secret.Auth.ClientToken)
				// Update token lease duration and renewal interval
				c.tokenLeaseDuration = secret.Auth.LeaseDuration
				c.tokenRenewalInterval, err = strconv.ParseFloat(vaultTokenRenewalInterval, 64)
				if err != nil {
					c.tokenRenewalInterval = float64(c.tokenLeaseDuration) * 0.5
				}

				return nil
			},
			pkiRenew: pkiRenew,
		}, nil
	}

	if vaultAuthMethod == "azure" {
		// Check the required mount path and role for the Kubernetes Auth
		// Method. If one of the env variable is missing we return an error.
		if vaultAzurePath == "" {
			vaultAzurePath = "auth/azure"
		}

		// For the shared client the Vault role must be specified via the
		// VAULT_KUBERNETES_ROLE environment variable. If this environment
		// variable is missing we return nil instead of an error, because the
		// operator will work as usual, when each secret specifies the vaultRole
		// property.
		if vaultAzureRole == "" {
			vaultAzureRole = "default"
		}

		// The MSI token and the instance metadata are requested for every
		// login, because they can change or expire.
		azureLoginDataFunc := func() (map[string]any, error) {
			msiToken, err := msi.GetMsiToken()
			if err != nil {
				return nil, err
			}
			metadata, err := msi.GetInstanceMetadata()
			if err != nil {
				return nil, err
			}

			data := make(map[string]any)
			data["jwt"] = msiToken.AccessToken
			data["role"] = vaultAzureRole
			data["subscription_id"] = metadata.SubscriptionId
			data["resource_group_name"] = metadata.ResourceGroupName
			if vaultAzureIsScaleset == "true" {
				data["vmss_name"] = metadata.VMssName
			} else {
				data["vm_name"] = metadata.VMName
			}

			return data, nil
		}

		// Create login data according to the Azure instance.
		data, err := azureLoginDataFunc()
		if err != nil {
			return nil, err
		}

		// Authenticate against vault using the Azure Auth Method and set
		// the token which the client should use for further interactions with
		// Vault. We also set the lease duration of the token for the renew
		// function.
		secret, err := apiClient.Logical().Write(vaultAzurePath+"/login", data)
		if err != nil {
			return nil, err
		} else if secret.Auth == nil {
			return nil, fmt.Errorf("missing authentication information")
		}

		tokenLeaseDuration := secret.Auth.LeaseDuration

		tokenRenewalInterval, err := strconv.ParseFloat(vaultTokenRenewalInterval, 64)
		if err != nil {
			tokenRenewalInterval = float64(tokenLeaseDuration) * 0.5
		}

		tokenRenewalRetryInterval, err := strconv.ParseFloat(vaultTokenRenewalRetryInterval, 64)
		if err != nil {
			tokenRenewalRetryInterval = 30.0
		}

		apiClient.SetToken(secret.Auth.ClientToken)

		batchToken, _ := detectBatchToken(apiClient, batchTokenOverride)

		return &Client{
			client:                    apiClient,
			renewToken:                renewToken,
			batchToken:                batchToken,
			tokenLeaseDuration:        tokenLeaseDuration,
			tokenRenewalInterval:      tokenRenewalInterval,
			tokenRenewalRetryInterval: tokenRenewalRetryInterval,
			rootVaultNamespace:        vaultNamespace,
			restrictNamespace:         vaultRestrictNamespace,
			requestToken: func(c *Client) error {
				data, err := azureLoginDataFunc()
				if err != nil {
					return err
				}

				secret, err := apiClient.Logical().Write(vaultAzurePath+"/login", data)
				if err != nil {
					return err
				} else if secret.Auth == nil {
					return fmt.Errorf("missing authentication information")
				}

				c.client.SetToken(secret.Auth.ClientToken)
				// Update token lease duration and renewal interval
				c.tokenLeaseDuration = secret.Auth.LeaseDuration
				c.tokenRenewalInterval, err = strconv.ParseFloat(vaultTokenRenewalInterval, 64)
				if err != nil {
					c.tokenRenewalInterval = float64(c.tokenLeaseDuration) * 0.5
				}

				return nil
			},
			pkiRenew: pkiRenew,
		}, nil
	}

	if vaultAuthMethod == "aws" {
		// Check the required mount path and role for the AWS Auth
		// Method. If one of the env variable is missing we return an error.
		if vaultAwsPath == "" {
			vaultAwsPath = "auth/aws"
		}

		// The hashicorp/vault/api/auth/aws library expects the mount path
		// without the "auth/" prefix (it prepends "auth/" itself), so we strip
		// it to stay backwards compatible with the VAULT_AWS_PATH configuration.
		awsCfg := awsAuthConfig{
			authType:       vaultAwsAuthType,
			region:         vaultAwsRegion,
			role:           vaultAwsRole,
			mountPath:      strings.TrimPrefix(vaultAwsPath, "auth/"),
			serverIDHeader: vaultHeader,
			// #nosec G101
			kubeTokenPath: "/var/run/secrets/kubernetes.io/serviceaccount/token",
		}

		// Authenticate against Vault using the AWS Auth Method and set the token
		// which the client should use for further interactions with Vault. We
		// also set the lease duration of the token for the renew function.
		secret, err := awsLogin(context.Background(), apiClient, awsCfg)
		if err != nil {
			return nil, err
		}

		tokenLeaseDuration := secret.Auth.LeaseDuration

		tokenRenewalInterval, err := strconv.ParseFloat(vaultTokenRenewalInterval, 64)
		if err != nil {
			tokenRenewalInterval = float64(tokenLeaseDuration) * 0.5
		}

		tokenRenewalRetryInterval, err := strconv.ParseFloat(vaultTokenRenewalRetryInterval, 64)
		if err != nil {
			tokenRenewalRetryInterval = 30.0
		}

		// Tokens have to be reissued after a short period
		tokenMaxTTL, err := strconv.Atoi(vaultTokenMaxTTL)
		if err != nil {
			// Vault default max TTL is 32 days, use 16 days as the reasonable
			// default if VAULT_TOKEN_MAX_TTL not set.
			// https://learn.hashicorp.com/tutorials/vault/tokens
			tokenMaxTTL = 16 * 24 * 60 * 60
		}

		apiClient.SetToken(secret.Auth.ClientToken)

		batchToken, _ := detectBatchToken(apiClient, batchTokenOverride)

		return &Client{
			client:                    apiClient,
			renewToken:                renewToken,
			batchToken:                batchToken,
			tokenLeaseDuration:        tokenLeaseDuration,
			tokenRenewalInterval:      tokenRenewalInterval,
			tokenRenewalRetryInterval: tokenRenewalRetryInterval,
			rootVaultNamespace:        vaultNamespace,
			restrictNamespace:         vaultRestrictNamespace,
			tokenMaxTTL:               tokenMaxTTL,
			requestToken: func(c *Client) error {
				secret, err := awsLogin(context.Background(), c.client, awsCfg)
				if err != nil {
					return err
				}
				c.client.SetToken(secret.Auth.ClientToken)
				// Update token lease duration and renewal interval
				c.tokenLeaseDuration = secret.Auth.LeaseDuration
				c.tokenRenewalInterval, err = strconv.ParseFloat(vaultTokenRenewalInterval, 64)
				if err != nil {
					c.tokenRenewalInterval = float64(c.tokenLeaseDuration) * 0.5
				}
				return nil
			},
			pkiRenew: pkiRenew,
		}, nil
	}

	if vaultAuthMethod == "gcp" {
		// Check the required mount path and role for the GCP Auth Method. If
		// one of the env variable is missing we return an error.
		if vaultGcpPath == "" {
			vaultGcpPath = "auth/gcp"
		}

		var gcpLoginDataFunc func() (map[string]any, error)

		switch vaultGcpAuthType {
		case "gce":
			gcpLoginDataFunc = func() (map[string]any, error) {
				// Read the service account token value and create a map for the
				// authentication against Vault.
				tokenSource, err := google.DefaultTokenSource(context.TODO(), iam.CloudPlatformScope)
				if err != nil {
					return nil, err
				}
				jwt, err := tokenSource.Token()
				if err != nil {
					return nil, err
				}

				return map[string]any{
					"jwt":  jwt.AccessToken,
					"role": vaultGcpRole,
				}, nil
			}
		case "iam":
			gcpLoginDataFunc = func() (map[string]any, error) {
				// Read the service account token value and create a map for the
				// authentication against Vault.
				c, err := gcpcredentials.NewIamCredentialsClient(context.TODO())
				if err != nil {
					return nil, fmt.Errorf("could not create IAM client: %w", err)
				}

				if vaultGcpServiceAccountEmail == "" {
					metadataClient := gcpmetadata.NewClient(nil)
					vaultGcpServiceAccountEmail, err = metadataClient.EmailWithContext(context.Background(), "default")
					if err != nil {
						return nil, fmt.Errorf("could not obtain service account from credentials; a service account to authenticate as must be provided")
					}
				}

				ttl := time.Minute * time.Duration(15)
				jwtPayload := map[string]any{
					"aud": fmt.Sprintf("vault/%s", vaultGcpRole),
					"sub": vaultGcpServiceAccountEmail,
					"exp": time.Now().Add(ttl).Unix(),
				}

				payloadBytes, err := json.Marshal(jwtPayload)
				if err != nil {
					return nil, fmt.Errorf("could not convert JWT payload to JSON string: %w", err)
				}

				resourceName := fmt.Sprintf("projects/-/serviceAccounts/%s", vaultGcpServiceAccountEmail)
				req := &gcpcredentialspb.SignJwtRequest{
					Name:    resourceName,
					Payload: string(payloadBytes),
				}
				resp, err := c.SignJwt(context.TODO(), req)
				if err != nil {
					return nil, fmt.Errorf("unable to sign JWT for %s using given Vault credentials: %w", resourceName, err)
				}

				return map[string]any{
					"jwt":  resp.SignedJwt,
					"role": vaultGcpRole,
				}, nil
			}
		default:
			gcpLoginDataFunc = func() (map[string]any, error) {
				return nil, fmt.Errorf("invalid gcp authentication type")
			}
		}

		// Create login data according to GCP Auth Type
		data, err := gcpLoginDataFunc()
		if err != nil {
			return nil, err
		}

		// Authenticate against vault using the GCP Auth Method and set
		// the token which the client should use for further interactions with
		// Vault. We also set the lease duration of the token for the renew
		// function.
		secret, err := apiClient.Logical().Write(vaultGcpPath+"/login", data)
		if err != nil {
			return nil, err
		} else if secret.Auth == nil {
			return nil, fmt.Errorf("missing authentication information")
		}

		tokenLeaseDuration := secret.Auth.LeaseDuration

		tokenRenewalInterval, err := strconv.ParseFloat(vaultTokenRenewalInterval, 64)
		if err != nil {
			tokenRenewalInterval = float64(tokenLeaseDuration) * 0.5
		}

		tokenRenewalRetryInterval, err := strconv.ParseFloat(vaultTokenRenewalRetryInterval, 64)
		if err != nil {
			tokenRenewalRetryInterval = 30.0
		}

		apiClient.SetToken(secret.Auth.ClientToken)

		batchToken, _ := detectBatchToken(apiClient, batchTokenOverride)

		return &Client{
			client:                    apiClient,
			renewToken:                renewToken,
			batchToken:                batchToken,
			tokenLeaseDuration:        tokenLeaseDuration,
			tokenRenewalInterval:      tokenRenewalInterval,
			tokenRenewalRetryInterval: tokenRenewalRetryInterval,
			rootVaultNamespace:        vaultNamespace,
			restrictNamespace:         vaultRestrictNamespace,
			requestToken: func(c *Client) error {
				data, err := gcpLoginDataFunc()
				if err != nil {
					return err
				}
				secret, err := apiClient.Logical().Write(vaultGcpPath+"/login", data)
				if err != nil {
					return err
				}
				c.client.SetToken(secret.Auth.ClientToken)
				// Update token lease duration and renewal interval
				c.tokenLeaseDuration = secret.Auth.LeaseDuration
				c.tokenRenewalInterval, err = strconv.ParseFloat(vaultTokenRenewalInterval, 64)
				if err != nil {
					c.tokenRenewalInterval = float64(c.tokenLeaseDuration) * 0.5
				}
				return nil
			},
			pkiRenew: pkiRenew,
		}, nil
	}

	return nil, fmt.Errorf("invalid authentication method")
}

func setVaultIDs(idType string) string {
	var idPath string

	if idType == "role" {
		id, found := os.LookupEnv("VAULT_ROLE_ID")
		if found {
			return id
		}
		idPath = os.Getenv("VAULT_ROLE_ID_PATH")
	}

	if idType == "secret" {
		id, found := os.LookupEnv("VAULT_SECRET_ID")
		if found {
			return id
		}
		idPath = os.Getenv("VAULT_SECRET_ID_PATH")
	}

	//nolint:gosec
	id, err := os.ReadFile(idPath)
	if err != nil {
		log.WithValues("VaultFilePath", idPath).Error(err, "missing secret vault-secrets-operator or bad path in volume")
		return string(id)
	}

	return string(id)
}

// detectBatchToken determines whether the token of the given API client is a
// batch token. Batch tokens are stateless and can not be renewed by Vault, so
// the operator must request a new token instead of renewing the current one.
//
// Unless the token type is forced via the VAULT_BATCH_TOKEN environment
// variable, the operator requests the token information from Vault
// (auth/token/lookup-self). If the lookup fails, the token is treated as a
// service token and the operator falls back to the renewal behavior.
//
// The returned TTL is the remaining lifetime of the token in seconds, or 0 if
// it could not be determined.
func detectBatchToken(apiClient *api.Client, batchTokenOverride *bool) (bool, int) {
	// If the token type is forced to "service" via the environment variable
	// the lookup is skipped.
	if batchTokenOverride != nil && !*batchTokenOverride {
		return false, 0
	}

	isBatch, ttl := lookupTokenInfo(apiClient)

	// If the token type is forced to "batch" via the environment variable the
	// result of the lookup is ignored, except for the TTL.
	if batchTokenOverride != nil && *batchTokenOverride {
		return true, ttl
	}

	return isBatch, ttl
}

// lookupTokenInfo requests the information about the current token from Vault
// and returns whether it is a batch token, together with the remaining TTL of
// the token in seconds. If the lookup fails the token is treated as a service
// token with an unknown TTL.
func lookupTokenInfo(apiClient *api.Client) (bool, int) {
	secret, err := apiClient.Auth().Token().LookupSelf()
	if err != nil {
		log.Error(err, "Could not look up the Vault token, assuming it is not a batch token.")
		return false, 0
	}

	if secret == nil {
		return false, 0
	}

	return batchTokenFromLookupData(secret.Data)
}

// batchTokenFromLookupData checks the data of a token lookup response and
// returns whether the token is a batch token, together with the remaining TTL
// of the token in seconds.
func batchTokenFromLookupData(data map[string]any) (bool, int) {
	if data == nil {
		return false, 0
	}

	var ttl int
	switch value := data["ttl"].(type) {
	case json.Number:
		if seconds, err := value.Int64(); err == nil {
			ttl = int(seconds)
		}
	case int64:
		ttl = int(value)
	case float64:
		ttl = int(value)
	}

	tokenType, ok := data["type"].(string)
	if !ok {
		return false, ttl
	}

	return tokenType == "batch", ttl
}
