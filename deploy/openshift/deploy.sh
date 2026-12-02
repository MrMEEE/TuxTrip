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

osrm_claim=$(oc -n "$namespace" get deployment tuxtrip-osrm --ignore-not-found \
    -o jsonpath='{.spec.template.spec.volumes[?(@.name=="data")].persistentVolumeClaim.claimName}')
if [ -n "$osrm_claim" ] && [ "$osrm_claim" != tuxtrip-osrm-26-11 ]; then
    echo "Validate and migrate OSRM 26.11 data on a separate PVC before redeploying; see deploy/openshift/README.md." >&2
    exit 1
fi

db_claim=$(oc -n "$namespace" get deployment tuxtrip-nominatim-db --ignore-not-found \
    -o jsonpath='{.spec.template.spec.volumes[?(@.name=="data")].persistentVolumeClaim.claimName}')
if [ -n "$db_claim" ] && [ "$db_claim" != tuxtrip-nominatim-db-ubi10 ]; then
    echo "Migrate and validate the existing Nominatim database before deploying UBI 10; see deploy/openshift/README.md." >&2
    exit 1
fi
candidate_replicas=$(oc -n "$namespace" get deployment tuxtrip-nominatim-db-candidate \
    --ignore-not-found -o jsonpath='{.spec.replicas}')
if [ -n "$candidate_replicas" ] && [ "$candidate_replicas" != 0 ]; then
    echo "Stop the database candidate before the main deployment mounts its PVC." >&2
    exit 1
fi

if [ -z "$(oc -n "$namespace" get secret tuxtrip --ignore-not-found -o name)" ]; then
    oc -n "$namespace" create secret generic tuxtrip \
        --from-literal=JWT_SECRET_KEY="$(openssl rand -hex 48)" \
        --from-literal=ADMIN_PASSWORD="$(openssl rand -hex 24)" \
        --from-literal=NOMINATIM_PASSWORD="$(openssl rand -hex 24)"
fi

oc -n "$namespace" apply -f deploy/openshift/network.yaml
oc -n "$namespace" process -f deploy/openshift/builds.yaml \
    -p BACKEND_REF="$backend_ref" -p FRONTEND_REF="$frontend_ref" \
    | oc -n "$namespace" apply -f -

oc -n "$namespace" process -f deploy/openshift/map-builds.yaml \
    -p BACKEND_REF="$backend_ref" -p NAMESPACE="$namespace" \
    | oc -n "$namespace" apply -f -

for build in tuxtrip-native-builder tuxtrip-osrm tuxtrip-nominatim-builder \
    tuxtrip-postgis tuxtrip-nominatim tuxtrip-backend \
    tuxtrip-frontend-assets tuxtrip-frontend; do
    oc -n "$namespace" start-build "$build" --wait
done

backend_image=$(oc -n "$namespace" get istag tuxtrip-backend:latest -o jsonpath='{.image.dockerImageReference}')
frontend_image=$(oc -n "$namespace" get istag tuxtrip-frontend:latest -o jsonpath='{.image.dockerImageReference}')
osrm_image=$(oc -n "$namespace" get istag tuxtrip-osrm:latest -o jsonpath='{.image.dockerImageReference}')
nominatim_image=$(oc -n "$namespace" get istag tuxtrip-nominatim:latest -o jsonpath='{.image.dockerImageReference}')
postgis_image=$(oc -n "$namespace" get istag tuxtrip-postgis:latest -o jsonpath='{.image.dockerImageReference}')
map_parameters=(-p STORAGE_CLASS="$storage_class" -p OSRM_IMAGE="$osrm_image" \
    -p NOMINATIM_IMAGE="$nominatim_image" -p POSTGIS_IMAGE="$postgis_image")
oc -n "$namespace" process -f deploy/openshift/maps.yaml "${map_parameters[@]}" \
    | oc -n "$namespace" apply -l 'tuxtrip.component!=map-import' -f -
if [ -z "$(oc -n "$namespace" get job tuxtrip-osrm-import-26-11 --ignore-not-found -o name)" ]; then
    oc -n "$namespace" process -f deploy/openshift/maps.yaml "${map_parameters[@]}" \
        | oc -n "$namespace" apply -l tuxtrip.component=map-import -f -
else
    echo "Preserving the existing immutable OSRM import Job and its map data."
fi

oc -n "$namespace" process -f deploy/openshift/app.yaml \
    -p BACKEND_IMAGE="$backend_image" -p FRONTEND_IMAGE="$frontend_image" \
    -p ROUTE_HOST="$route_host" -p STORAGE_CLASS="$storage_class" \
    | oc -n "$namespace" apply -f -

for deployment in tuxtrip-backend tuxtrip-frontend; do
    oc -n "$namespace" rollout status "deployment/$deployment" --timeout=10m
done
oc -n "$namespace" wait --for=condition=complete job/tuxtrip-osrm-import-26-11 --timeout=120m
for deployment in tuxtrip-osrm tuxtrip-nominatim-db tuxtrip-nominatim; do
    oc -n "$namespace" rollout status "deployment/$deployment" --timeout=120m
done
echo "Deployed: https://$route_host"
