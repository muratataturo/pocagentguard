#!/usr/bin/env bash
set -euo pipefail

# Deploy AgentGuard OTel Collector to Google Cloud Run (authenticated via Cloud Run IAM).
# Exports OTLP/HTTP Logs -> Google Cloud Logging and OTLP/HTTP Traces -> Google Cloud Trace.
#
# Usage:
#   GCP_PROJECT_ID=<your-project> GCP_REGION=asia-northeast1 ./deploy/gcp/deploy.sh

PROJECT_ID="${GCP_PROJECT_ID:?Set GCP_PROJECT_ID (e.g. export GCP_PROJECT_ID=my-project)}"
REGION="${GCP_REGION:-asia-northeast1}"
SERVICE_NAME="${GCP_SERVICE_NAME:-agentguard-otel}"
SA_NAME="${GCP_SA_NAME:-agentguard-otel-sa}"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "=== [1/4] Enabling required GCP APIs on ${PROJECT_ID} ==="
gcloud services enable \
  run.googleapis.com \
  cloudbuild.googleapis.com \
  artifactregistry.googleapis.com \
  logging.googleapis.com \
  cloudtrace.googleapis.com \
  --project "$PROJECT_ID"

echo "=== [2/4] Ensuring dedicated Service Account (${SA_EMAIL}) ==="
if ! gcloud iam service-accounts describe "$SA_EMAIL" --project "$PROJECT_ID" >/dev/null 2>&1; then
  gcloud iam service-accounts create "$SA_NAME" \
    --display-name "AgentGuard OTel Collector" \
    --project "$PROJECT_ID"
fi

gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/logging.logWriter" \
  --condition=None \
  --quiet >/dev/null

gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/cloudtrace.agent" \
  --condition=None \
  --quiet >/dev/null

echo "=== [3/4] Building & Deploying ${SERVICE_NAME} to Cloud Run (${REGION}) ==="
gcloud run deploy "$SERVICE_NAME" \
  --source "$SCRIPT_DIR" \
  --region "$REGION" \
  --project "$PROJECT_ID" \
  --service-account "$SA_EMAIL" \
  --no-allow-unauthenticated \
  --port 8080 \
  --memory 512Mi \
  --min-instances 0 \
  --max-instances 3 \
  --quiet

URL="$(gcloud run services describe "$SERVICE_NAME" --region "$REGION" --project "$PROJECT_ID" --format='value(status.url)')"

echo "=== [4/4] Done ==="
echo "Cloud Run OTel Collector URL: ${URL}"
echo ""
echo "Configure AgentGuard to use this remote collector:"
echo "  agentguard telemetry set-remote --endpoint \"${URL}\" --auth gcloud-id-token"
echo "  agentguard telemetry test"
