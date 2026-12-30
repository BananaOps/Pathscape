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

You need Trivy Operator, and a PostgreSQL database: your own, or the one the chart can run (`postgresql.enabled`, one pod and one volume, no backup). The image is `docker.io/bananaops/pathscape`.

```sh
kubectl create namespace patchscape
kubectl -n patchscape create secret generic patchscape-server \
  --from-literal=database-url='postgres://…' --from-literal=oidc-client-secret='…'
helm -n patchscape install patchscape deploy/helm/patchscape --set image.repository=<your image> \
  --set server.existingSecret=patchscape-server --set collector.existingSecret=patchscape-collector
kubectl -n patchscape create secret generic patchscape-collector \
  --from-literal=token="$(kubectl -n patchscape exec deploy/patchscape -- /patchscape source my-cluster)"
```

The collector runs every six hours. To run it now: `kubectl -n patchscape create job first --from=cronjob/patchscape-collector`.

To add a cluster, install the chart there with `server.enabled=false` and `collector.serverUrl`, using HTTPS.

The chart also has `server.ingress` (class, host, TLS secret), `imagePullSecrets`, `nodeSelector`, `tolerations` and `affinity`.

### With Skaffold

Skaffold builds the image and deploys the chart to the **current kubectl context**: check it, or pass `--kube-context`.

```sh
skaffold dev --kube-context kind-kind   # local cluster: built-in PostgreSQL, trial token, http://localhost:8080
kubectl -n patchscape get secret patchscape-generated -o jsonpath='{.data.read-token}' | base64 -d
```

The collector is off there, as it needs a source token: create it as above, then install the chart with `collector.enabled=true`.

For a real cluster, copy `deploy/values.cluster.example.yaml` to `deploy/values.cluster.yaml` (not tracked), create the secrets, then `skaffold run -p cluster`: the image is pushed to the registry. `skaffold build -p release` pushes a multi-platform image tagged with the git tag.

### Single sign-on

Any OpenID Connect provider works. Register a confidential client with the redirect address `<public url>/auth/callback` and the post-logout address `<public url>/`, put its secret in the server secret under `oidc-client-secret`, and set `server.oidc` in the chart. Patchscape roles: `reader`, `ops`, `security`, `admin`. A person whose groups map to none of them is refused. Remove `read-token` from the secret once sign-on works.

- **Entra ID.** Issuer `https://login.microsoftonline.com/<tenant>/v2.0`. Prefer application roles: declare `reader`, `security`… on the app registration, assign them to groups, set `rolesClaim: roles` and map each role to itself (`roles: { reader: [reader], security: [security] }`). With the `groups` claim instead, Entra ID gives group object identifiers, and leaves the claim out for an account in more than 200 groups: Patchscape then refuses the sign-in and says why. For scripts and MCP clients, expose an API on the app, set `accessTokenAcceptedVersion` to 2 in its manifest and `audience` to its application ID URI.
- **Keycloak.** Issuer `https://<host>/realms/<realm>`. Add a "Group Membership" mapper to the client, claim `groups`, full path off, in the ID token, and map group names. Realm roles work too with `rolesClaim: realm_access.roles`, if they are added to the ID token. For scripts, add an audience mapper that puts the client in access tokens.

`task serve:sso` runs the whole flow locally against a Keycloak in Docker, with sample users `ada` (security), `bob` (reader) and `eve` (no role); the password is the name.

## API

| Request | Answer |
| --- | --- |
| `GET /api/v1/me` | Who is signed in, and with which roles |
| `GET /api/v1/components` | Components, triage level, reasons and deadline, open vulnerabilities by severity and by level, last verification |
| `GET /api/v1/components/{id}/findings` | Open findings of a component |
| `GET /api/v1/vulnerabilities` | Open vulnerabilities, with triage level, KEV, EPSS, worst severity and the number of components they reach. Whole by default; `q`, `id`, `only` (`kev` or `fixable`), `limit` and `offset` narrow it, and `X-Total-Count` says how many match |
| `GET /api/v1/vulnerabilities/{id}/findings` | Components affected by a CVE |
| `GET /api/v1/products` | Declared products, with the state of their CVE lookup |
| `POST /api/v1/products`, `PUT`, `DELETE /api/v1/products/{id}` | Declare, change or remove a product (roles ops, security, admin) |
| `POST /api/v1/products/{id}/confirm` | Confirm that the declared version is still the one in service |
| `GET /api/v1/products/{id}/events` | Who changed a declaration, and how |
| `GET /api/v1/cpe?q=` | Product names of the NVD dictionary, to declare a product |
| `PUT /api/v1/components/{id}/context` | Critical for the business and owner of a component (ops, security, admin); `…/context/events` gives its history |
| `POST /mcp` | MCP over HTTP, with an access token of the provider: see [Ask from Claude](#ask-from-claude-mcp) |
| `GET /api/v1/tickets` | Tickets, their state in Jira and what the scans say of their findings |
| `POST /api/v1/tickets`, `POST /api/v1/tickets/preview` | Create a ticket for some findings (`findings`: their `id`, `title`, `note`), or only see its text (ops, security, admin) |
| `GET /api/v1/digest` | The weekly summary: components by level, past their deadline, new findings of the week, end of support, five components to fix first, and its text |
| `GET /api/v1/inventory` | Products in service, recognized in images or declared: each version with the components that run it, its open CVEs and the version that fixes them |
| `GET /api/v1/links`, `POST /api/v1/links`, `POST /api/v1/links/{id}/confirm`, `DELETE /api/v1/links/{id}` | Links drawn between components: who calls whom (writing: ops, security, admin). Internet reaches a component along them, which the triage counts as exposure by default |
| `GET /api/v1/links/events` | Who drew or removed a link, last 200 changes |
| `GET /api/v1/sources` | Health and coverage of each source |
| `GET /api/v1/feeds` | Health of the public feeds (KEV, EPSS) |
| `POST /api/v1/tickets/link`, `POST /api/v1/tickets/{id}/unlink` | Tie findings to a ticket that exists (`findings`, `key`: its key or address), or untie those tied by hand (ops, security, admin) |
| `GET /api/v1/recent` | Flaws found, or newly exploited, lately: `days`, `level`, `open=1` for those without a ticket nor an acceptance, `first=1` to include first inventories |
| `GET /api/v1/acceptances` | Accepted risks, in force and ended |
| `POST /api/v1/acceptances`, `POST /api/v1/acceptances/{id}/revoke` | Accept the risk of some findings (`findings`, `reason`, `until`), or take it back (security, admin) |
| `GET /api/v1/triage` | Triage rules in force |
| `POST /api/v1/reports` | Report of a connector, with the token of its source |

## Declared products

What no scanner sees, such as firewalls, VPN gateways, managed databases or vendor software, is declared in the "Produits" view: product name from the NVD dictionary, version in service, location, exposure. Patchscape fetches the CVEs of the product from NVD every day and keeps those that affect the declared version. A new version closes what no longer applies. A declaration nobody confirmed for 90 days (`confirmDeclarations` in the triage rules) becomes "not verified". How it works and its limits: [docs/integrations.md](docs/integrations.md#declared-products-and-nvd).

Products that run in the clusters need no declaration: the server recognizes Jenkins, Nexus, Grafana, Loki, Tempo, Keycloak, RabbitMQ, Traefik, PostgreSQL, Redis, MongoDB and others from their image, and adds the CVEs of the application itself, which Trivy rarely sees. Add your own with `server.catalogue`, or name what a custom image runs with the pod annotation `patchscape.io/products: "vendor:product=version"`.

End of support comes from [endoflife.date](https://endoflife.date), downloaded whole every day: a recognized or declared version past the end of its release cycle counts as end of support, which raises its level. Products endoflife.date does not follow keep an unknown end of support.

## Weekly summary

Once a week the server sends the state of the inventory to a channel: components by level, those past their deadline, new urgent and high findings, end of support, and the five components to fix first with the version that fixes them. Put `digest-webhook` (a webhook that takes Slack messages: Slack, Mattermost, Rocket.Chat) or `digest-smtp` (`smtp://user:password@host:587`) in the server secret, and set `server.digest` (time, time zone, recipients). To send it now: `kubectl -n patchscape exec deploy/patchscape -- /patchscape digest`. The summary holds component names: send it to a private channel.

## Tickets in Jira

In the detail of a component, tick the fixes to do and create one ticket for them; from a CVE, create one for every component it touches. The text is shown before it is sent. Patchscape then reads the state of the ticket every five minutes, and says when it does not match the scans: closed while the flaw is still there, or fixed while the ticket is open. Closing a ticket never closes a finding.

A ticket people made themselves can be tied to flaws by its key or its address, in any project the account sees. Nothing is written in Jira.

It works with Jira Cloud and Data Center. Give a service account that can browse one project and create issues in it, put its token as `jira-token` in the server secret, and set the rest in the chart:

```yaml
server:
  jira:
    url: https://example.atlassian.net
    user: patchscape@example.org   # Cloud only
    project: OPS
    priorities: { urgent: Highest, high: High }
    fields: { parent: { key: OPS-1 } }   # whatever the project requires
```

The tickets name components and open flaws: use a project with restricted access. To try without Jira: `task jira` in one terminal, `task serve:sso JIRA=on` in another. The study and its limits: [docs/integrations.md](docs/integrations.md#jira).

## Ask from Claude (MCP)

The server answers MCP at `/mcp`: an assistant such as Claude Code can query the inventory with the rights of the person. Tools that read: `summary`, `list_components`, `component` (and its CVEs), `cve` (and what it touches), `products` (with end of support), `sources`. Tools that change the context, for the roles ops, security and admin: `set_component_context` (critical for the business, owner) and `add_link`; each change is kept with the name of the person and the mention MCP, and over `/mcp` only: `patchscape mcp` (stdio) reads.

It stays on OpenID Connect: the client sends an access token of your provider, checked like any other, and there is no token of Patchscape. A client without a token gets `401` with the address of the protected resource metadata (`/.well-known/oauth-protected-resource/mcp`, RFC 9728), which names your provider; it signs the person in there with OAuth 2.1 and PKCE, as MCP clients do.

At the provider, register a public client for MCP clients: authorization code with PKCE, redirect addresses on `http://localhost` and `http://127.0.0.1` (any port), and tokens whose audience is Patchscape (`server.oidc.audience`, the client of Patchscape by default):

- **Keycloak:** a public client with an audience mapper to the Patchscape client and the same groups mapper. `testdata/keycloak` has one, `patchscape-mcp`.
- **Entra ID:** expose a scope on the Patchscape application (`api://<application>/access`), set it in `server.oidc.mcpScopes`, and allow the MCP client to ask for it. Tokens then carry `aud` = the application: set it in `server.oidc.audience`.

```sh
claude mcp add --transport http patchscape https://patchscape.example.org/mcp
```

then sign in when Claude Code asks; give it the client identifier of the public client if your provider does not let clients register themselves. A token you already have works too: `--header "Authorization: Bearer <access token>"`. Then ask: "Which exposed components have an exploited flaw?", "Which products run past their end of support?".

Without network access to the server, `patchscape mcp` serves the same tools over stdio and reads the API with `PATCHSCAPE_TOKEN`, or with `PATCHSCAPE_TOKEN_COMMAND`, a command that prints a fresh access token.

## Known limits

- Exposure is detected on Kubernetes only. Criticality is set by people, in the detail of a component or through MCP. Ingress classes whose controller publishes no address must be described in `collector.ingressClasses`; until then their backends count as exposed.
- The server downloads the KEV catalogue, the EPSS file and the endoflife.date product list from the Internet every day; set mirrors or turn it off in the chart (`server.feeds`).
- MCP cannot accept a risk, create a ticket nor remove a link: those stay in the interface.
- NVD adds product data to new CVEs with a delay of days or weeks: a recent CVE of a declared product can be missing.
- An accepted risk has one end date and one reason for all its findings; to change them, take it back and accept again. See [Access](docs/design.md#access).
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
