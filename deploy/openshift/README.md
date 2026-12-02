# OKD / OpenShift

All commands and resources target **tuxtrip**. No other project, current CLI
project selection, or cluster-wide object is modified.

## Upgrade status

The stable frontend/backend dependency upgrades are deployed and verified.
OSRM 26.11 is deployed on UBI 10 with a separately generated Denmark dataset.
Candidate routing, authenticated backend geometry and restart/persistence
checks passed. The original OSRM PVC remains available for rollback.
Nominatim and PostgreSQL/PostGIS are also deployed on UBI 10. Logical migration
preserved 3,538,135 places, 2,536,103 search entries and 366,105 words; schema,
index validity, Danish address searches and database/API restart checks passed.
All five runtime deployments are ready under `restricted-v2`.
Original map, database and project PVCs and private logical backups are retained
for rollback. No candidate workloads remain.

The optional Wikipedia/Wikidata importance dataset is not imported; Nominatim
reports a ranking-quality warning, not a database integrity failure. Local
HTTPS smoke tests used `curl --insecure` because the OKD ingress CA is not
trusted on this workstation; browser checks used a temporary local port-forward.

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
- OSRM: Git-pinned v26.11.0, compiled on UBI 10 using upstream's pinned
  vcpkg dependency registry. The download init container uses the same image.
  An idempotent import Job downloads Denmark OpenStreetMap data from Geofabrik
  and runs extract, partition and customize. The server waits for the completion
  marker on its versioned 10 GiB PVC (`tuxtrip-osrm-26-11`).
- Nominatim: 5.3.3, assembled with S2I on UBI 10 Python using a custom
  osm2pgsql/native dependency builder. A separate UBI 10 PostgreSQL 16.16 /
  PostGIS 3.5.7 service uses a 40 GiB PVC. The Nominatim
  project/import marker has its own 40 GiB PVC (`tuxtrip-nominatim-ubi10`).
  First startup imports the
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
  Nominatim connects to the external PostgreSQL service, avoiding root-only
  all-in-one startup and NFS root-squash ownership failures.
  Database setup does not enable shell tracing or log credentials.

All image bases are UBI 10. Native dependencies require Docker-strategy builds;
the backend, both frontend stages and final Nominatim assembly use S2I.
Signed CentOS Stream 10 and EPEL 10 repositories supplement UBI packages, with
lower priority and core-library exclusions. CentOS uses its SHA256-certified
official signing key; signature checking and the default crypto policy remain
enabled. PostgreSQL/PostGIS packages come from signed PGDG EL10 repositories.
These are custom UBI-based images, not Red Hat-supported complete stacks.
Builder tags track updates; deployed runtime images resolve to immutable digests.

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

All eight BuildConfigs use **Git sources**, fetched directly by OKD from
`https://github.com/MrMEEE/TuxTripBE.git` or
`https://github.com/MrMEEE/TuxTripFE.git`. No source archives or local files
are uploaded. Both repositories are publicly readable, so no GitHub SSH key
is copied into the cluster. If they become private, configure a dedicated
read-only source Secret before building.

The frontend runtime fetches its Nginx configuration from the frontend Git
repository and takes only compiled assets from the preceding Node.js image.
Builds have no automatic triggers: rerun the script after source changes.
Frontend dependencies use stable releases (including Vue i18n 11 rather than
the previous v12 alpha). Dependency manifests and lockfiles live in the
submodule repositories.

## Migrating existing map data

The script deliberately refuses to replace the original Debian-based database
PVC with a UBI image. Do not mount that physical PGDATA into the new image.
Use a logical migration instead, after the import/indexing has completed:

1. Keep the existing database and `tuxtrip-nominatim-db` PVC for rollback.
   Record the existing image digests and stop Nominatim before the final backup.
2. Process [database-candidate.yaml](database-candidate.yaml) with the built
   `POSTGIS_IMAGE` digest. It creates a separate internal service and a fresh
   `tuxtrip-nominatim-db-ubi10` PVC. It does not expose a Route. This is a
   one-time migration template: do not reapply it after promotion while the
   main database mounts that PVC.
3. Use `pg_dump -Fc` against the original `nominatim` database; retain a private
   backup outside Git. Restore into a newly created candidate database with
   `pg_restore --exit-on-error --no-owner`. PostgreSQL sockets in the UBI image
   are in `/tmp`; specify `-h /tmp` for local administrative connections.
   Transfer the archive separately from running restore, and wait for the
   restore processes to finish before checking row counts.
4. Verify extension versions, table row counts, database checks and address
   search through an isolated Nominatim candidate with
   `NOMINATIM_DB_HOST=tuxtrip-nominatim-db-candidate`. Copy the completed
   original project to the separate `tuxtrip-nominatim-ubi10` PVC first,
   retaining its `project/import-finished` marker. Do not run two importers or
   let a candidate modify the original Nominatim project volume.
5. Scale the database candidate to zero and wait for its pod to terminate
   before mounting its PVC in the main database deployment. Process
   [maps.yaml](maps.yaml) with all three tested image digests. Preserve the old
   PVC until backup and restart tests have passed. To roll back, stop the new
   database first, then restore the previous deployment template with its old
   image, claim, entrypoint and probe settings. Merely swapping a Debian image
   into the UBI template does not restore its startup/socket configuration.

OSRM data formats can change between releases. Validate the new server against
an isolated copy, or regenerate into a separate PVC from the retained PBF.
Never replace or regenerate the live dataset in place. Switch image and data
claim together only after routing checks pass; retain the old claim for rollback.
The deployment script preserves an existing immutable import Job. To update its
image, explicitly delete/recreate only the completed Job after confirming that
the completion marker remains; do not delete map PVCs or remove their markers.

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

To reset the existing administrator from the OKD console, open the backend pod
terminal and run `tuxtrip user set-password`. The password is prompted for
without echo. See the [backend documentation](../../backend/README.md) for
resetting other users and token-expiry behavior.

## Verify and operate

```sh
oc -n tuxtrip get builds,pods,pvc,route
oc -n tuxtrip logs deployment/tuxtrip-backend
oc -n tuxtrip logs job/tuxtrip-osrm-import-26-11 -c import --tail=30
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
