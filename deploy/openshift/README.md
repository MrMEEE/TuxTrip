# OKD / OpenShift

All commands and resources target **tuxtrip**. No other project, current CLI
project selection, or cluster-wide object is modified.

## Components

- Backend: native S2I using `registry.access.redhat.com/ubi10/python-312-minimal`.
  Gunicorn, one process with four threads, single replica, Recreate rollouts,
  persistent SQLite on a 1 GiB PVC. Liveness and database readiness probes.
- Frontend assets: native S2I using `registry.access.redhat.com/ubi10/nodejs-22`.
  Custom assemble script uses `npm ci` and `npm run build`.
- Frontend runtime: chained native S2I using
  `registry.access.redhat.com/ubi10/nginx-126`, copying only the compiled assets
  from the assets ImageStream plus
  [Nginx configuration](../../frontend/deploy/nginx/nginx.conf).
  Serves SPA paths and proxies `/api/` and `/routing/` internally. No Node.js
  development server is exposed.
- OSRM: upstream `ghcr.io/project-osrm/osrm-backend:v6.0.0`, non-root.
  An idempotent import Job downloads Denmark OpenStreetMap data from Geofabrik
  and runs extract, partition and customize. The server waits for the completion
  marker on its 10 GiB PVC.
- Nominatim: upstream `mediagis/nominatim:5.3`, using a separate
  `postgis/postgis:16-3.5` PostgreSQL service with a 40 GiB PVC. The Nominatim
  project/import marker has its own 40 GiB PVC. First startup imports the
  Denmark PBF already downloaded by the OSRM Job. No scheduled map updates
  are configured.
- The default storage class is `nfs-backup`, explicitly selected because there
  is no default class. PVC capacities are requests; enforce NFS quotas and
  verify backups separately.
- One edge-terminated HTTPS Route redirects HTTP to HTTPS. Only Nginx is
  exposed; backend, OSRM, Nominatim and PostgreSQL use internal Services.
  Ingress policies allow same-project communication and external traffic only
  to Nginx port 8080, including host-networked OpenShift routers.
- Every runtime pod uses restricted non-root settings and disables service
  account token mounts. No SCC, elevated RoleBinding or ClusterRole is needed.
  Nominatim bypasses the upstream root-only all-in-one startup and connects to
  the external PostgreSQL service, avoiding NFS root-squash ownership failures.
  Database setup does not enable shell tracing or log credentials.

Map images are specialized upstream images, not UBI/S2I images. The backend and
both frontend stages use UBI 10/S2I. Builder tags track Red Hat updates; deployed
application images are resolved to immutable digests by the deployment script.

## Deploy

Prerequisites: authenticated `oc`, permission to create project resources,
`git`, `openssl`, and enough cluster capacity. Map import limits are
6 GiB / 2 CPUs for OSRM, 4 GiB / 2 CPUs for Nominatim and 4 GiB / 2 CPUs for
PostgreSQL; normal application pods request much less. Map import may take an
hour or more depending on download speed, NFS and available CPU.

For a fresh cluster, create the project once without switching CLI context:

```sh
oc new-project tuxtrip --skip-config-write
```

From the repository root:

```sh
git submodule update --init --recursive
bash deploy/openshift/deploy.sh
```

Optional script environment: `ROUTE_HOST`, `STORAGE_CLASS`, `BACKEND_REF`,
`FRONTEND_REF`. Build refs default to the local submodule commit SHAs; **push
them to their repositories before deploying**. Other map parameters can be
supplied when manually processing [maps.yaml](maps.yaml). Keep existing
PVC storage classes unchanged on redeploy; Kubernetes cannot change them in place.

All three BuildConfigs use **Git sources**, fetched directly by OKD from
`https://github.com/MrMEEE/TuxTripBE.git` or
`https://github.com/MrMEEE/TuxTripFE.git`. No source archives or local files
are uploaded. Both repositories are publicly readable, so no GitHub SSH key
is copied into the cluster. If they become private, configure a dedicated
read-only source Secret before building.

The frontend runtime fetches its Nginx configuration from the frontend Git
repository and takes only compiled assets from the preceding Node.js image.
Builds have no automatic triggers: rerun the script after source changes.

The script generates random credentials only if Secret `tuxtrip` does not
exist. It never rotates existing secrets or resets existing user passwords.
Login username is `admin`. Retrieve its initial password locally:

```sh
oc -n tuxtrip get secret tuxtrip -o jsonpath='{.data.ADMIN_PASSWORD}' | base64 -d; echo
```

Change the administrator password using user administration after first login.
The Secret is only a bootstrap value: changing it does not change an existing
account's password. Preserve `JWT_SECRET_KEY` across releases. Do not commit
Secret contents or database backups.

## Verify and operate

```sh
oc -n tuxtrip get builds,pods,pvc,route
oc -n tuxtrip logs deployment/tuxtrip-backend
oc -n tuxtrip logs job/tuxtrip-osrm-import -c import --tail=30
oc -n tuxtrip logs deployment/tuxtrip-nominatim --tail=30
oc -n tuxtrip logs deployment/tuxtrip-nominatim-db --tail=30
curl --fail https://tuxtrip.apps.okd.outerrim.lan/api/health/ready
curl --fail 'https://tuxtrip.apps.okd.outerrim.lan/routing/route/v1/driving/12.5683,55.6761;12.5700,55.6800?overview=false'
```

Use your organization's ingress CA with curl if it is not installed locally.
Readiness of the backend does not imply maps are ready. Verify address search
and route calculation after the imports finish.

The OSRM import Job and completion marker make redeploys reuse existing map
data. Updating the dataset is an explicit maintenance operation: stop both
map servers, back up data, remove the marker and recreate the import Job, then
restart the server after completion. Do not overwrite files used by a running
OSRM server or a running Nominatim import. Nominatim updates likewise require
a separate planned operation.

Back up SQLite consistently (SQLite backup API or stop the backend) and use
PostgreSQL logical backups for Nominatim. PVCs survive app redeploys but not
project deletion. SQLite is intentionally single-replica; use a database
migration project before scaling the backend. `db.create_all()` creates missing
tables but is not a schema migration system.

To roll back application images, process [app.yaml](app.yaml) with previously
verified image digests. Check database compatibility and backups first.
