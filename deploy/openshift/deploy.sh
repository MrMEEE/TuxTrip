#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
namespace=tuxtrip
route_host=${ROUTE_HOST:-tuxtrip.apps.okd.outerrim.lan}
storage_class=${STORAGE_CLASS:-nfs-backup}

for module in backend frontend; do
    if [ ! -f "$module/.git" ]; then
        echo "Initialize submodules first: git submodule update --init --recursive" >&2
        exit 1
    fi
done
backend_ref=${BACKEND_REF:-$(git -C backend rev-parse HEAD)}
frontend_ref=${FRONTEND_REF:-$(git -C frontend rev-parse HEAD)}

if [ -z "$(oc -n "$namespace" get secret tuxtrip --ignore-not-found -o name)" ]; then
    oc -n "$namespace" create secret generic tuxtrip \
        --from-literal=JWT_SECRET_KEY="$(openssl rand -hex 48)" \
        --from-literal=ADMIN_PASSWORD="$(openssl rand -hex 24)" \
        --from-literal=NOMINATIM_PASSWORD="$(openssl rand -hex 24)"
fi

oc -n "$namespace" process -f deploy/openshift/maps.yaml \
    -p STORAGE_CLASS="$storage_class" | oc -n "$namespace" apply -f -
oc -n "$namespace" apply -f deploy/openshift/network.yaml
oc -n "$namespace" process -f deploy/openshift/builds.yaml \
    -p BACKEND_REF="$backend_ref" -p FRONTEND_REF="$frontend_ref" \
    | oc -n "$namespace" apply -f -

for build in tuxtrip-backend tuxtrip-frontend-assets tuxtrip-frontend; do
    oc -n "$namespace" start-build "$build" --wait
done

backend_image=$(oc -n "$namespace" get istag tuxtrip-backend:latest -o jsonpath='{.image.dockerImageReference}')
frontend_image=$(oc -n "$namespace" get istag tuxtrip-frontend:latest -o jsonpath='{.image.dockerImageReference}')
oc -n "$namespace" process -f deploy/openshift/app.yaml \
    -p BACKEND_IMAGE="$backend_image" -p FRONTEND_IMAGE="$frontend_image" \
    -p ROUTE_HOST="$route_host" -p STORAGE_CLASS="$storage_class" \
    | oc -n "$namespace" apply -f -

for deployment in tuxtrip-backend tuxtrip-frontend; do
    oc -n "$namespace" rollout status "deployment/$deployment" --timeout=10m
done
oc -n "$namespace" wait --for=condition=complete job/tuxtrip-osrm-import --timeout=120m
for deployment in tuxtrip-osrm tuxtrip-nominatim-db tuxtrip-nominatim; do
    oc -n "$namespace" rollout status "deployment/$deployment" --timeout=120m
done
echo "Deployed: https://$route_host"
