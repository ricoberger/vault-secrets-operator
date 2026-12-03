#!/usr/bin/env bash

set -o errexit

# This test covers the batch token support of the operator:
#
#   1. A batch token with a short TTL (300s) is stored in a Kubernetes Secret,
#      which is mounted into the operator Pod. No lease duration is configured,
#      so the operator has to detect the token type and the remaining TTL of
#      the token via a token lookup, otherwise it fails to start.
#   2. The token file is rotated by updating the Kubernetes Secret with a new
#      batch token, which has a longer TTL (600s).
#   3. Since batch tokens can not be renewed, the operator re-reads the token
#      file once half of the TTL of the first token is passed and keeps working
#      with the rotated token.
#   4. The test waits until the first batch token expired and verifies that the
#      operator can still read secrets with the rotated token. It also checks
#      the log output for the message, which is logged when a new batch token
#      is requested.

# Build the image for the operator and push the image to our local registry
docker build . -t localhost:5000/vault-secrets-operator:test
docker push localhost:5000/vault-secrets-operator:test

kubectl create ns vault
kubectl create ns vault-secrets-operator

# Install Vault in the cluster and create a new secret engine for the operator
helm repo add hashicorp https://helm.releases.hashicorp.com
helm upgrade --install vault hashicorp/vault --namespace=vault --version=0.34.0 --set server.dev.enabled=true --set injector.enabled=false --set server.image.tag="2.0.4"

sleep 10s
kubectl wait pod/vault-0 --namespace=vault  --for=condition=Ready --timeout=180s
kubectl port-forward --namespace vault vault-0 8200 &
sleep 10s

vault login root
vault secrets enable -path=kvv2 -version=2 kv
cat <<EOF | vault policy write vault-secrets-operator -
path "kvv2/data/*" {
  capabilities = ["read"]
}
EOF
vault kv put kvv2/helloworld foo=bar

# Create the first batch token with a short TTL and store it in a Kubernetes
# Secret, which is mounted into the operator Pod. The default policy is kept,
# so that the operator can lookup the token itself.
BATCH_TOKEN=$(vault token create -type=batch -policy=vault-secrets-operator -ttl=300s -field=token)
echo "$BATCH_TOKEN"

kubectl create secret generic vault-secrets-operator-token \
  --namespace=vault-secrets-operator \
  --from-literal=token="$BATCH_TOKEN"

cat <<EOF > ./values.yaml
vault:
  address: http://vault.vault.svc.cluster.local:8200
  authMethod: token
  tokenPath: /etc/vault-secrets-operator/token
image:
  repository: localhost:5000/vault-secrets-operator
  tag: test
  volumeMounts:
    - name: vault-token
      mountPath: /etc/vault-secrets-operator
      readOnly: true
volumes:
  - name: vault-token
    secret:
      secretName: vault-secrets-operator-token
serviceAccount:
  createSecret: false
EOF

helm upgrade --install vault-secrets-operator ./charts/vault-secrets-operator --namespace=vault-secrets-operator -f ./values.yaml

cat <<EOF | kubectl apply -f -
apiVersion: ricoberger.de/v1alpha1
kind: VaultSecret
metadata:
  name: helloworld
  namespace: vault-secrets-operator
spec:
  path: kvv2/helloworld
  type: Opaque
EOF

# The operator must start without a configured lease duration, which only works
# if the batch token and its remaining TTL are detected via the token lookup,
# and it must create the Kubernetes secret for our example with the batch token.
kubectl wait pod --namespace=vault-secrets-operator -l app.kubernetes.io/instance=vault-secrets-operator --for=condition=Ready --timeout=180s
sleep 10s
kubectl get secret --namespace=vault-secrets-operator helloworld -o yaml

# Rotate the batch token by updating the Kubernetes Secret. The kubelet
# propagates the update to the mounted token file within a minute.
NEW_BATCH_TOKEN=$(vault token create -type=batch -policy=vault-secrets-operator -ttl=600s -field=token)
kubectl create secret generic vault-secrets-operator-token \
  --namespace=vault-secrets-operator \
  --from-literal=token="$NEW_BATCH_TOKEN" \
  --dry-run=client -o yaml | kubectl apply -f -

# Wait until the first batch token expired. The operator must have requested a
# new token via the rotated token file before this point, otherwise it can not
# create the Kubernetes secret for our second example below.
until ! vault token lookup "$BATCH_TOKEN" > /dev/null 2>&1; do sleep 10s; done
sleep 10s

cat <<EOF | kubectl apply -f -
apiVersion: ricoberger.de/v1alpha1
kind: VaultSecret
metadata:
  name: helloworld2
  namespace: vault-secrets-operator
spec:
  path: kvv2/helloworld
  type: Opaque
EOF

# The operator must create the Kubernetes secret with the rotated batch token,
# because the first batch token expired while waiting above.
sleep 10s
kubectl get secret --namespace=vault-secrets-operator helloworld2 -o yaml

# The log output must contain the message, which is logged when the operator
# requests a new batch token instead of renewing it.
kubectl logs --namespace=vault-secrets-operator -l app.kubernetes.io/instance=vault-secrets-operator | grep -q "Request new Vault token"
kubectl logs --namespace=vault-secrets-operator -l app.kubernetes.io/instance=vault-secrets-operator
