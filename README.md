# Patchscape

Patchscape shows what you run, which vulnerabilities affect it and what to fix first. It does not scan anything itself: it brings together the results of the scanners you already have.

> **Status:** early development. This version collects Kubernetes workloads and Trivy Operator findings, and ranks them by real risk with the CISA KEV catalogue and EPSS, and serves them over an HTTP API and a read-only web interface.

## Principles

- **Closed on evidence only.** A finding closes when a scan of the running version no longer sees it, or when a complete inventory no longer contains the component. A failed scan, or a new version not scanned yet, never closes anything.
- **"Not verified" is not "healthy".** A component that no scan covers is listed as such.
- **Read-only.** Collectors only list resources, and no data leaves your servers.
- **Neutral core.** Each connector converts its source to [one format](internal/ingest/ingest.go).

## Try it locally

```sh
export PATCHSCAPE_READ_TOKEN=$(openssl rand -hex 32)
docker compose up --build -d
docker compose exec patchscape /patchscape source my-cluster   # prints the token of this source
```

With [Trivy Operator](https://github.com/aquasecurity/trivy-operator) in your cluster, collect it once from your machine:

```sh
kubectl proxy --port 8001 &
PATCHSCAPE_KUBE_URL=http://127.0.0.1:8001 PATCHSCAPE_SERVER=http://127.0.0.1:8080 \
  PATCHSCAPE_SOURCE_TOKEN=<token> go run ./cmd/patchscape collect
curl -H "Authorization: Bearer $PATCHSCAPE_READ_TOKEN" http://127.0.0.1:8080/api/v1/components
```

## Install on Kubernetes

You need a PostgreSQL database and Trivy Operator. No image is published yet: build the `Dockerfile` and push it to your registry.

```sh
kubectl create namespace patchscape
kubectl -n patchscape create secret generic patchscape-server \
  --from-literal=database-url='postgres://…' --from-literal=read-token="$(openssl rand -hex 32)"
helm -n patchscape install patchscape deploy/helm/patchscape --set image.repository=<your image> \
  --set server.existingSecret=patchscape-server --set collector.existingSecret=patchscape-collector
kubectl -n patchscape create secret generic patchscape-collector \
  --from-literal=token="$(kubectl -n patchscape exec deploy/patchscape -- /patchscape source my-cluster)"
```

The collector runs every six hours. To run it now: `kubectl -n patchscape create job first --from=cronjob/patchscape-collector`.

To add a cluster, install the chart there with `server.enabled=false` and `collector.serverUrl`, using HTTPS.

## API

| Request | Answer |
| --- | --- |
| `GET /api/v1/components` | Components, triage level, reasons and deadline, open vulnerabilities by severity and by level, last verification |
| `GET /api/v1/components/{id}/findings` | Open findings of a component |
| `GET /api/v1/vulnerabilities` | Open vulnerabilities, with triage level, KEV, EPSS, worst severity and the number of components they reach |
| `GET /api/v1/vulnerabilities/{id}/findings` | Components affected by a CVE |
| `GET /api/v1/sources` | Health and coverage of each source |
| `GET /api/v1/feeds` | Health of the public feeds (KEV, EPSS) |
| `GET /api/v1/triage` | Triage rules in force |
| `POST /api/v1/reports` | Report of a connector, with the token of its source |

## Known limits

- Exposure is detected on Kubernetes only, and criticality is not recorded yet. Ingress classes whose controller publishes no address must be described in `collector.ingressClasses`; until then their backends count as exposed.
- The server downloads the KEV catalogue and the EPSS file from the Internet every day; set a mirror or turn it off in the chart (`server.feeds`).
- One shared read token. Single sign-on (OpenID Connect) and roles come with the web interface: see [Access](docs/design.md#access).
- The control plane and node reports of Trivy Operator are not read yet.
- Trivy Operator settings that hide findings, such as a severity filter, hide them here too.

## Develop

The design, the rules and the roadmap are in [docs/design.md](docs/design.md).

With [Task](https://taskfile.dev) and Docker, everything runs locally. Run `task` to list the tasks.

```sh
task test        # starts PostgreSQL in Docker, then runs every test on a separate test database
task serve       # server and interface on http://127.0.0.1:8080, read token "local-read-token" (needs Node.js)
task demo        # in another terminal: sends a sample report
task feeds       # downloads KEV and EPSS once (the server also does it at start)
task api -- components
```

Without Task: `PATCHSCAPE_TEST_DATABASE_URL=postgres://… go test ./...` erases that database. Without the variable, the database tests are skipped.

To try the collector on a real cluster without installing anything in it, `task snapshot:take` copies it read-only and scans its images with Trivy. How each source is read, and how to study a new one, is in [docs/integrations.md](docs/integrations.md).

## License

[Apache 2.0](LICENSE)
