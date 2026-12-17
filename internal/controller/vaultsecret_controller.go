package controller

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"maps"
	"os"
	"reflect"
	"text/template"
	"time"

	ricobergerdev1alpha1 "github.com/ricoberger/vault-secrets-operator/api/v1alpha1"
	"github.com/ricoberger/vault-secrets-operator/internal/validators"
	"github.com/ricoberger/vault-secrets-operator/internal/vault"

	"github.com/Masterminds/sprig/v3"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logr "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const (
	conditionTypeSecretCreated     = "SecretCreated"
	conditionReasonFetchFailed     = "FetchFailed"
	conditionReasonCreated         = "Created"
	conditionReasonCreateFailed    = "CreateFailed"
	conditionReasonUpdated         = "Updated"
	conditionReasonUpdateFailed    = "UpdateFailed"
	conditionReasonMergeFailed     = "MergeFailed"
	conditionReasonInvalidResource = "InvalidResource"

	vaultsecretsFinalizer = "vaultsecrets.ricoberger.de/finalizer"

	// coManagedAnnotation marks a VaultSecret whose Secret is also managed by
	// another controller. The operator then sets no owner reference on the
	// Secret and keeps the labels, annotations and owner references other
	// controllers add to it.
	coManagedAnnotation = "vaultsecrets.ricoberger.de/co-managed"
)

const (
	kvEngine  = "kv"
	pkiEngine = "pki"
)

var (
	vaultSecretsReconciliationsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "vaultsecrets_reconciliations_total",
			Help: "Total number of reconciliations",
		},
		[]string{"namespace", "name", "status"},
	)
	vaultSecretsReconciliationStatus = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "vaultsecrets_reconciliation_status",
			Help: "Reconciliation status (0 = failed and 1 = ok)",
		},
		[]string{"namespace", "name"},
	)
)

// VaultSecretReconciler reconciles a VaultSecret object
type VaultSecretReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// NamespaceFilter, when non-nil, restricts reconciliation to namespaces
	// selected by name or label. It is only set when a label selector is
	// configured (which forces a cluster-wide cache); otherwise it is nil and
	// behavior is unchanged.
	NamespaceFilter *NamespaceFilter
}

func init() {
	// Register custom metrics with the global prometheus registry
	metrics.Registry.MustRegister(vaultSecretsReconciliationsTotal)
	metrics.Registry.MustRegister(vaultSecretsReconciliationStatus)
}

// +kubebuilder:rbac:groups=ricoberger.de,resources=vaultsecrets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=ricoberger.de,resources=vaultsecrets/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=ricoberger.de,resources=vaultsecrets/finalizers,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=secrets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=core,resources=namespaces,verbs=get;list;watch

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
//
// For more details, check Reconcile and its Result here:
// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.7.0/pkg/reconcile
// nolint:gocyclo
func (r *VaultSecretReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logr.FromContext(ctx)

	// Set reconciliation if the vault-secret does not specify a version.
	reconcileResult := ctrl.Result{}
	if vault.ReconciliationTime > 0 {
		reconcileResult = ctrl.Result{
			RequeueAfter: time.Second * time.Duration(vault.ReconciliationTime),
		}
	}

	// Fetch the VaultSecret instance
	instance := &ricobergerdev1alpha1.VaultSecret{}

	err := r.Get(ctx, req.NamespacedName, instance)
	if err != nil {
		if errors.IsNotFound(err) {
			// Request object not found, could have been deleted after reconcile
			// request.
			// Owned objects are automatically garbage collected. For additional
			// cleanup logic use finalizers.
			// Return and don't requeue
			return ctrl.Result{}, nil
		}
		// Error reading the object - requeue the request.
		return ctrl.Result{}, err
	}

	// Check if the VaultSecret instance is marked to be deleted, which is
	// indicated by the deletion timestamp being set. The object will be
	// deleted.
	isVaultSecretMarkedToBeDeleted := instance.GetDeletionTimestamp() != nil
	if isVaultSecretMarkedToBeDeleted {
		vaultSecretsReconciliationsTotal.DeleteLabelValues(instance.Namespace, instance.Name, string(metav1.ConditionTrue))
		vaultSecretsReconciliationsTotal.DeleteLabelValues(instance.Namespace, instance.Name, string(metav1.ConditionFalse))
		vaultSecretsReconciliationStatus.DeleteLabelValues(instance.Namespace, instance.Name)

		if controllerutil.ContainsFinalizer(instance, vaultsecretsFinalizer) {
			// Remove the vaultsecretsFinalizer. Once the finalizer is removed
			// the object will be deleted.
			controllerutil.RemoveFinalizer(instance, vaultsecretsFinalizer)
			err = r.Update(ctx, instance)
			if err != nil {
				log.Error(err, "Failed to remove finalizer.")
				r.updateConditions(ctx, instance, conditionReasonUpdateFailed, err.Error(), metav1.ConditionFalse)
				return ctrl.Result{}, err
			}
		}

		return ctrl.Result{}, nil
	}

	// Skip VaultSecrets whose namespace is no longer selected for watching.
	// Deletion is handled above, so finalizers are always removed regardless of
	// namespace selection.
	if r.NamespaceFilter != nil {
		ns := &corev1.Namespace{}
		if err := r.Get(ctx, types.NamespacedName{Name: instance.Namespace}, ns); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
		if !r.NamespaceFilter.Matches(instance.Namespace, ns.Labels) {
			return ctrl.Result{}, nil
		}
	}

	// Add the vaultsecretsFinalizer to the VaultSecret. The finilizer is needed
	// so that we can remove the metrics for a delete secret.
	if !controllerutil.ContainsFinalizer(instance, vaultsecretsFinalizer) {
		controllerutil.AddFinalizer(instance, vaultsecretsFinalizer)
		err := r.Update(ctx, instance)
		if err != nil {
			log.Error(err, "Failed to add finalizer.")
			r.updateConditions(ctx, instance, conditionReasonUpdateFailed, err.Error(), metav1.ConditionFalse)
			return ctrl.Result{}, err
		}
	}

	// Get secret from Vault.
	// If the VaultSecret contains the vaulRole property we are creating a new
	// client with the specified Vault Role to get the secret.
	// When the property isn't set we are using the shared client. It is also
	// possible that the shared client is nil, so that we have to check for this
	// first. This could happen since we do not return an error when we
	// initializing the client during start up, to not require a default Vault
	// Role.
	var data map[string][]byte

	var secretsPaths []secretPath

	var vaultClient *vault.Client

	if instance.Spec.VaultRole != "" {
		log.WithValues("vaultRole", instance.Spec.VaultRole).Info("Create client to get secret from Vault")
		vaultClient, err = vault.CreateClient(instance.Spec.VaultRole)
		if err != nil {
			// Error creating the Vault client - requeue the request.
			r.updateConditions(ctx, instance, conditionReasonFetchFailed, err.Error(), metav1.ConditionFalse)
			return ctrl.Result{}, err
		}
	} else {
		log.Info("Use shared client to get secret from Vault")
		if vault.SharedClient == nil {
			err = fmt.Errorf("shared client not initialized and vaultRole property missing")
			log.Error(err, "Could not get secret from Vault")
			r.updateConditions(ctx, instance, conditionReasonFetchFailed, err.Error(), metav1.ConditionFalse)
			return ctrl.Result{}, err
		}

		vaultClient = vault.SharedClient
	}

	// If the `VAULT_RESTRICT_NAMESPACE` environment variable is set to `true`
	// the operator should only reconcile secrets which have the same Vault
	// namespace configured as the operator (via the `VAULT_NAMESPACE`
	// environment variable).
	if restricted, rootNamespace := vaultClient.IsNamespaceRestricted(); restricted && instance.Spec.VaultNamespace != rootNamespace {
		log.Info("Ignore secret, since the operator is restricted to the another Vault namespace", "vaultNamespace", instance.Spec.VaultNamespace, "rootNamespace", rootNamespace)
		return ctrl.Result{}, nil
	}

	// Validate that at least one Vault path is configured via the 'path' or
	// 'paths' field.
	if err := validators.ValidatePaths(instance); err != nil {
		log.Error(err, "Resource validation failed")
		r.updateConditions(ctx, instance, conditionReasonInvalidResource, err.Error(), metav1.ConditionFalse)
		return ctrl.Result{}, err
	}

	switch instance.Spec.SecretEngine {
	case "", kvEngine:
		// Build the ordered list of Vault paths. The optional 'path' field is
		// fetched first, followed by the paths from the 'paths' field. All
		// paths share the same top-level options (e.g. keys, version, isBinary
		// and vaultNamespace). When multiple secrets contain the same key, the
		// value from the first path in this list wins.
		paths := make([]string, 0, len(instance.Spec.Paths)+1)
		if instance.Spec.Path != "" {
			paths = append(paths, instance.Spec.Path)
		}
		paths = append(paths, instance.Spec.Paths...)

		secretsPaths = make([]secretPath, 0, len(paths))

		for _, path := range paths {
			pathData, err := vaultClient.GetSecret(path, instance.Spec.Keys, instance.Spec.Version, instance.Spec.IsBinary, instance.Spec.VaultNamespace)
			if err != nil {
				// Error while getting the secret from Vault - requeue the
				// request. A failure for any single path fails the whole
				// reconciliation, so that we never create a partial secret.
				log.Error(err, "Could not get secret from vault", "path", path)
				r.updateConditions(ctx, instance, conditionReasonFetchFailed, err.Error(), metav1.ConditionFalse)
				return ctrl.Result{}, err
			}

			secretsPaths = append(secretsPaths, secretPath{Path: path, Secrets: pathData})
		}

		// Merge the fetched data of all paths. The first path which provides a
		// key wins, so we do not overwrite existing keys.
		data = mergeSecretsPaths(secretsPaths)

	case pkiEngine:
		if err := validators.ValidatePKI(instance); err != nil {
			log.Error(err, "Resource validation failed")
			r.updateConditions(ctx, instance, conditionReasonInvalidResource, err.Error(), metav1.ConditionFalse)
			return ctrl.Result{}, err
		}

		// Before issuing a new certificate we check if the Secret already
		// exists and contains a certificate which is still valid. If the
		// remaining lifetime of the existing certificate is larger than the
		// configured renew window (VAULT_PKI_RENEW), we skip issuing a new
		// certificate. This avoids unnecessary updates of the Kubernetes Secret
		// on every reconcile (e.g. after an operator restart or leader
		// failover), which could trigger unwanted rollout restarts of workloads
		// referencing the Secret.
		existing := &corev1.Secret{}
		err = r.Get(ctx, types.NamespacedName{Name: instance.Name, Namespace: instance.Namespace}, existing)
		if err != nil && !errors.IsNotFound(err) {
			log.Error(err, "Could not get secret")
			r.updateConditions(ctx, instance, conditionReasonFetchFailed, err.Error(), metav1.ConditionFalse)
			return ctrl.Result{}, err
		}

		if err == nil {
			if certExpiration, ok := certificateExpiration(existing.Data); ok {
				renewAfter := time.Until(certExpiration) - vaultClient.GetPKIRenew()
				if renewAfter > 0 {
					// The existing certificate is still valid and outside the
					// renew window, so we leave the existing Secret untouched.
					// We mirror the behaviour of the "no change" path below to
					// avoid unnecessary status updates and requeue shortly
					// before the certificate needs to be renewed.
					log.Info("Skip updating a Secret cause the certificate is still valid", "Secret.Namespace", instance.Namespace, "Secret.Name", instance.Name)
					log.Info(fmt.Sprintf("Certificate will expire on %s and will be renewed on %s", certExpiration.String(), time.Now().Add(renewAfter).String()))
					reconcileResult.RequeueAfter = renewAfter
					vaultSecretsReconciliationsTotal.WithLabelValues(instance.Namespace, instance.Name, string(metav1.ConditionTrue)).Inc()
					vaultSecretsReconciliationStatus.WithLabelValues(instance.Namespace, instance.Name).Set(1)
					return reconcileResult, nil
				}
			}
		}

		var expiration *time.Time
		data, expiration, err = vaultClient.GetCertificate(instance.Spec.Path, instance.Spec.Role, instance.Spec.EngineOptions)
		if err != nil {
			log.Error(err, "Could not get certificate from vault")
			r.updateConditions(ctx, instance, conditionReasonFetchFailed, err.Error(), metav1.ConditionFalse)
			return ctrl.Result{}, err
		}

		// Requeue before expiration
		log.Info(fmt.Sprintf("Certificate will expire on %s", expiration.String()))
		ra := time.Until(*expiration) - vaultClient.GetPKIRenew()
		if ra <= 0 {
			reconcileResult.RequeueAfter = 0 * time.Second
		} else {
			reconcileResult.RequeueAfter = ra
			log.Info(fmt.Sprintf("Certificate will be renewed on %s", time.Now().Add(ra).String()))
		}
	}

	// Define a new Secret object
	secret, err := newSecretForCR(instance, data, secretsPaths)
	if err != nil {
		// Error while creating the Kubernetes secret - requeue the request.
		log.Error(err, "Could not create Kubernetes secret")
		r.updateConditions(ctx, instance, conditionReasonCreateFailed, err.Error(), metav1.ConditionFalse)
		return ctrl.Result{}, err
	}

	// Set VaultSecret instance as the owner and controller, unless the Secret
	// is co-managed
	err = setSecretOwner(instance, secret, r.Scheme)
	if err != nil {
		log.Error(err, "Could not set owner reference")
		r.updateConditions(ctx, instance, conditionReasonCreateFailed, err.Error(), metav1.ConditionFalse)
		return ctrl.Result{}, err
	}

	// Check if this Secret already exists
	found := &corev1.Secret{}
	err = r.Get(ctx, types.NamespacedName{Name: secret.Name, Namespace: secret.Namespace}, found)
	if err != nil && errors.IsNotFound(err) {
		log.Info("Creating a new Secret", "Secret.Namespace", secret.Namespace, "Secret.Name", secret.Name)
		err = r.Create(ctx, secret)
		if err != nil {
			log.Error(err, "Could not create secret")
			r.updateConditions(ctx, instance, conditionReasonCreateFailed, err.Error(), metav1.ConditionFalse)
			return ctrl.Result{}, err
		}

		// Secret created successfully - requeue only if no version is specified
		r.updateConditions(ctx, instance, conditionReasonCreated, "Secret was created", metav1.ConditionTrue)
		return reconcileResult, nil
	} else if err != nil {
		log.Error(err, "Could not create secret")
		r.updateConditions(ctx, instance, conditionReasonCreateFailed, err.Error(), metav1.ConditionFalse)
		return ctrl.Result{}, err
	}

	// Keep labels, annotations and owner references of other controllers, if
	// co-managed
	keepForeignMetadata(instance, secret, found)

	// Secret already exists, update the secret
	// Merge -> Checks the existing data keys and merge them into the updated
	//          secret
	// Replace -> Do not check the data keys and replace the secret
	if instance.Spec.ReconcileStrategy == "Merge" {
		secret = mergeSecretData(secret, found)

		if secret.Type == found.Type && reflect.DeepEqual(secret.Data, found.Data) && reflect.DeepEqual(secret.Labels, found.Labels) && reflect.DeepEqual(secret.Annotations, found.Annotations) && len(instance.Status.Conditions) == 1 && instance.Status.Conditions[0].Status == metav1.ConditionTrue {
			log.Info("Skip updating a Secret cause data no change", "Secret.Namespace", secret.Namespace, "Secret.Name", secret.Name)
		} else {
			log.Info("Updating a Secret", "Secret.Namespace", secret.Namespace, "Secret.Name", secret.Name)
			err = r.Update(ctx, secret)
			if err != nil {
				log.Error(err, "Could not update secret")
				r.updateConditions(ctx, instance, conditionReasonMergeFailed, err.Error(), metav1.ConditionFalse)
				return ctrl.Result{}, err
			}
			r.updateConditions(ctx, instance, conditionReasonUpdated, "Secret was updated", metav1.ConditionTrue)
		}
	} else {
		if secret.Type == found.Type && reflect.DeepEqual(secret.Data, found.Data) && reflect.DeepEqual(secret.Labels, found.Labels) && reflect.DeepEqual(secret.Annotations, found.Annotations) && len(instance.Status.Conditions) == 1 && instance.Status.Conditions[0].Status == metav1.ConditionTrue {
			// Skip updating the secret if there is not change to prevent
			// unnecessary Kubernetes API calls. We still increase the total
			// reconciliations metric and set the reconciliation status to 1, to
			// reflect that the reconciliation was successful, even if there was
			// no change.
			log.Info("Skip updating a Secret cause no change", "Secret.Namespace", secret.Namespace, "Secret.Name", secret.Name)
			vaultSecretsReconciliationsTotal.WithLabelValues(instance.Namespace, instance.Name, string(metav1.ConditionTrue)).Inc()
			vaultSecretsReconciliationStatus.WithLabelValues(instance.Namespace, instance.Name).Set(1)
		} else {
			log.Info("Updating a Secret", "Secret.Namespace", secret.Namespace, "Secret.Name", secret.Name)
			err = r.Update(ctx, secret)
			if err != nil {
				log.Error(err, "Could not update secret")
				r.updateConditions(ctx, instance, conditionReasonUpdateFailed, err.Error(), metav1.ConditionFalse)
				return ctrl.Result{}, err
			}
			r.updateConditions(ctx, instance, conditionReasonUpdated, "Secret was updated", metav1.ConditionTrue)
		}
	}

	// Secret updated successfully - requeue only if no version is specified
	return reconcileResult, nil
}

func (r *VaultSecretReconciler) updateConditions(ctx context.Context, instance *ricobergerdev1alpha1.VaultSecret, reason, message string, status metav1.ConditionStatus) {
	vaultSecretsReconciliationsTotal.WithLabelValues(instance.Namespace, instance.Name, string(status)).Inc()
	if status == metav1.ConditionTrue {
		vaultSecretsReconciliationStatus.WithLabelValues(instance.Namespace, instance.Name).Set(1)
	} else {
		vaultSecretsReconciliationStatus.WithLabelValues(instance.Namespace, instance.Name).Set(0)
	}

	instance.Status.Conditions = []metav1.Condition{{
		Type:               conditionTypeSecretCreated,
		Status:             status,
		ObservedGeneration: instance.GetGeneration(),
		LastTransitionTime: metav1.NewTime(time.Now()),
		Reason:             reason,
		Message:            message,
	}}

	err := r.Status().Update(ctx, instance)
	if err != nil {
		logr.FromContext(ctx).Error(err, "Could not update status")
	}
}

// ignorePredicate is used to ignore updates to CR status in which case
// metadata.Generation does not change.
func ignorePredicate() predicate.Predicate {
	return predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			return e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration()
		},
	}
}

// mapNamespaceToVaultSecrets enqueues every VaultSecret in a namespace when
// that namespace becomes (or remains) selected, so label changes are picked up
// dynamically.
func (r *VaultSecretReconciler) mapNamespaceToVaultSecrets(ctx context.Context, obj client.Object) []reconcile.Request {
	if r.NamespaceFilter == nil || !r.NamespaceFilter.Matches(obj.GetName(), obj.GetLabels()) {
		return nil
	}
	list := &ricobergerdev1alpha1.VaultSecretList{}
	if err := r.List(ctx, list, client.InNamespace(obj.GetName())); err != nil {
		return nil
	}
	reqs := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{
			Namespace: list.Items[i].Namespace,
			Name:      list.Items[i].Name,
		}})
	}
	return reqs
}

// namespaceBecameMatching admits only namespace events that bring a namespace
// into the watched set: a namespace created already matching, or updated from
// non-matching to matching. Namespaces that already matched are handled by the
// primary VaultSecret watch, so re-enqueuing them here only causes redundant
// reconciles (and status-update races), which this predicate avoids.
func (r *VaultSecretReconciler) namespaceBecameMatching() predicate.Predicate {
	matches := func(o client.Object) bool {
		return r.NamespaceFilter != nil && r.NamespaceFilter.Matches(o.GetName(), o.GetLabels())
	}
	return predicate.Funcs{
		CreateFunc:  func(e event.CreateEvent) bool { return matches(e.Object) },
		UpdateFunc:  func(e event.UpdateEvent) bool { return !matches(e.ObjectOld) && matches(e.ObjectNew) },
		DeleteFunc:  func(event.DeleteEvent) bool { return false },
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

// SetupWithManager sets up the controller with the Manager.
func (r *VaultSecretReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.NamespaceFilter == nil {
		// No label selector configured: unchanged behavior.
		return ctrl.NewControllerManagedBy(mgr).
			For(&ricobergerdev1alpha1.VaultSecret{}).
			Owns(&corev1.Secret{}).
			WithEventFilter(ignorePredicate()).
			Complete(r)
	}

	// Label selector configured: the cache is cluster-wide, so the Reconcile
	// guard is the single source of truth for namespace selection. Here we only
	// add a Namespace watch to pick up label changes dynamically. Per-watch
	// predicates are used (instead of WithEventFilter) because ignorePredicate
	// keys on generation, which namespaces do not bump on label changes.
	return ctrl.NewControllerManagedBy(mgr).
		For(&ricobergerdev1alpha1.VaultSecret{}, builder.WithPredicates(ignorePredicate())).
		Owns(&corev1.Secret{}, builder.WithPredicates(ignorePredicate())).
		Watches(&corev1.Namespace{},
			handler.EnqueueRequestsFromMapFunc(r.mapNamespaceToVaultSecrets),
			builder.WithPredicates(r.namespaceBecameMatching())).
		Complete(r)
}

// Context provided to the templating engine

// secretPath holds the secret data fetched from a single Vault path. It is used
// to build the ordered .SecretsPaths list for the templating context, so that
// all secrets are available in the template, even when multiple paths contain
// the same key.
type secretPath struct {
	Path    string
	Secrets map[string][]byte
}

// mergeSecretsPaths merges the secret data of the given paths into a single
// map. The paths are processed in order and the first path which provides a
// given key wins, so existing keys are never overwritten.
func mergeSecretsPaths(secretsPaths []secretPath) map[string][]byte {
	data := make(map[string][]byte)
	for _, sp := range secretsPaths {
		for key, value := range sp.Secrets {
			if _, ok := data[key]; !ok {
				data[key] = value
			}
		}
	}
	return data
}

type templateVaultContext struct {
	Path    string
	Paths   []string
	Address string
}

// templateSecretPath is the per-path secret data as exposed to the templating
// engine (with values converted to strings).
type templateSecretPath struct {
	Path    string
	Secrets map[string]string
}

type templateContext struct {
	Secrets      map[string]string
	SecretsPaths []templateSecretPath
	Vault        templateVaultContext
	Namespace    string
	Labels       map[string]string
	Annotations  map[string]string
}

// runTemplate executes a template with the given secrets map, filled with the
// Vault secrets
func runTemplate(cr *ricobergerdev1alpha1.VaultSecret, tmpl string, secrets map[string][]byte, secretsPaths []secretPath) ([]byte, error) {
	// Set up the context
	sd := templateContext{
		Secrets: make(map[string]string, len(secrets)),
		Vault: templateVaultContext{
			Path:    cr.Spec.Path,
			Paths:   cr.Spec.Paths,
			Address: os.Getenv("VAULT_ADDRESS"),
		},
		Namespace:   cr.Namespace,
		Labels:      cr.Labels,
		Annotations: cr.Annotations,
	}

	// For templating, these should all be strings, convert
	for k, v := range secrets {
		sd.Secrets[k] = string(v)
	}

	// Expose the per-path secrets in order, so that all secrets are available
	// in the template even when multiple paths contain the same key.
	sd.SecretsPaths = make([]templateSecretPath, 0, len(secretsPaths))
	for _, sp := range secretsPaths {
		converted := make(map[string]string, len(sp.Secrets))
		for k, v := range sp.Secrets {
			converted[k] = string(v)
		}
		sd.SecretsPaths = append(sd.SecretsPaths, templateSecretPath{Path: sp.Path, Secrets: converted})
	}

	funcmap := templatingFunctions()

	tmplParser := template.New("data").Funcs(funcmap)

	// use other delimiters to prevent clashing with Helm templates
	tmplParser.Delims("{%", "%}")

	t, err := tmplParser.Parse(tmpl)
	if err != nil {
		return nil, err
	}

	var bout bytes.Buffer
	err = t.Execute(&bout, sd)
	if err != nil {
		return nil, err
	}

	return bout.Bytes(), nil
}

func templatingFunctions() template.FuncMap {
	// We need to exclude some functions for security reasons and proper
	// working of the operator, don't use TxtFuncMap:
	// - no environment-variable related functions to prevent secrets from
	//   accessing the VAULT environment variables
	// - no filesystem functions? Directory functions don't actually allow
	//   access to the FS, so they're OK.
	// - no other non-idempotent functions like random and crypto functions
	funcmap := sprig.HermeticTxtFuncMap()

	// contain random inputs for cryptographic reasons
	delete(funcmap, "genPrivateKey")
	delete(funcmap, "genCA")
	delete(funcmap, "genCAWithKey")
	delete(funcmap, "genSelfSignedCert")
	delete(funcmap, "genSelfSignedCertWithKey")
	delete(funcmap, "genSignedCert")
	delete(funcmap, "genSignedCertWithKey")
	delete(funcmap, "htpasswd")
	delete(funcmap, "bcrypt")

	// plain random functions
	delete(funcmap, "randInt")

	return funcmap
}

// newSecretForCR returns a secret with the same name/namespace as the CR. The
// secret will include all labels and annotations from the CR.
func newSecretForCR(cr *ricobergerdev1alpha1.VaultSecret, data map[string][]byte, secretsPaths []secretPath) (*corev1.Secret, error) {
	if cr.Spec.Templates != nil {
		newdata := make(map[string][]byte)
		for k, v := range cr.Spec.Templates {
			templated, err := runTemplate(cr, v, data, secretsPaths)
			if err != nil {
				return nil, fmt.Errorf("template ERROR: %w", err)
			}
			newdata[k] = templated
		}
		data = newdata
	}

	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        cr.Name,
			Namespace:   cr.Namespace,
			Labels:      cr.Labels,
			Annotations: cr.Annotations,
		},
		Data: data,
		Type: cr.Spec.Type,
	}, nil
}

// isCoManaged reports whether another controller manages the Secret of the
// VaultSecret too.
func isCoManaged(cr *ricobergerdev1alpha1.VaultSecret) bool {
	return cr.Annotations[coManagedAnnotation] == "true"
}

// setSecretOwner sets the VaultSecret as the owner and controller of the
// Secret. A co-managed Secret gets no owner reference, because the other
// controller may remove it, which makes both controllers update the Secret.
func setSecretOwner(cr *ricobergerdev1alpha1.VaultSecret, secret *corev1.Secret, scheme *runtime.Scheme) error {
	if isCoManaged(cr) {
		return nil
	}

	return ctrl.SetControllerReference(cr, secret, scheme)
}

// keepForeignMetadata keeps the labels, annotations and owner references which
// other controllers added to the found Secret, when the Secret is co-managed.
// Otherwise the operator removes them on every update and the other controller
// adds them again, so both keep updating the Secret. Values from the
// VaultSecret win. An owner reference to the VaultSecret itself is dropped,
// because a co-managed Secret has no owner reference of the operator.
func keepForeignMetadata(cr *ricobergerdev1alpha1.VaultSecret, secret, found *corev1.Secret) {
	if !isCoManaged(cr) {
		return
	}

	secret.Labels = keepForeignEntries(secret.Labels, found.Labels)
	secret.Annotations = keepForeignEntries(secret.Annotations, found.Annotations)

	for _, ref := range found.OwnerReferences {
		if ref.UID != cr.UID {
			secret.OwnerReferences = append(secret.OwnerReferences, ref)
		}
	}
}

// keepForeignEntries returns the wanted entries plus the entries of found whose
// keys are not wanted. Values of wanted keys win. The wanted map is not
// modified, because it is shared with the VaultSecret.
func keepForeignEntries(wanted, found map[string]string) map[string]string {
	merged := maps.Clone(wanted)
	for key, value := range found {
		if _, ok := wanted[key]; !ok {
			if merged == nil {
				merged = make(map[string]string, len(found))
			}
			merged[key] = value
		}
	}

	return merged
}

func mergeSecretData(newSecret, foundSecret *corev1.Secret) *corev1.Secret {
	for key, value := range foundSecret.Data {
		if _, ok := newSecret.Data[key]; !ok {
			newSecret.Data[key] = value
		}
	}

	return newSecret
}

// certificateExpiration parses the certificates contained in the provided
// Secret data and returns the expiration date (NotAfter) of the certificate
// which expires first. For a Secret created from Vault's PKI engine this is the
// leaf certificate. All data values are scanned so that the function also works
// when the certificate was moved into a different key via templates. The
// returned boolean is false when no certificate could be found, e.g. when the
// Secret does not (yet) contain a certificate or when a template transformed it
// into a format which can not be parsed.
func certificateExpiration(data map[string][]byte) (time.Time, bool) {
	var expiration time.Time
	found := false

	for _, value := range data {
		rest := value
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}

			if block.Type != "CERTIFICATE" {
				continue
			}

			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}

			if !found || cert.NotAfter.Before(expiration) {
				expiration = cert.NotAfter
				found = true
			}
		}
	}

	return expiration, found
}
