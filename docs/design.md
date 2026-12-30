# Design

## What it is for

The product is a short list of fixes, each with an owner, a deadline and proof that it is done. The inventory of CVEs is the raw material, not the result.

- The unit of work is the **fix**, not the CVE: one image upgrade can close forty CVEs.
- Triage uses real risk (known exploitation, exposure, criticality), not the CVSS score alone.
- Patchscape never scans and never deploys a fix.

## Architecture

One Go program and one PostgreSQL database. The database also serves as the task queue: no Redis, no Kafka. The same program runs as the server (`serve`) or as a collector (`collect`) inside each cluster.

```
collector or connector -> ingest.Report -> POST /api/v1/reports -> store.Ingest -> PostgreSQL -> read API -> web interface
```

- `internal/ingest`: the neutral report format. The core knows nothing about Trivy, Kubernetes or AWS.
- `internal/collector`: the Kubernetes connector.
- `internal/store`: migrations, ingestion and queries.
- `internal/api`: HTTP API.

The levels are worked out when they are read, from every open finding. The server keeps the result in memory and asks the database, at each request, whether anything changed: triggers note each transaction in the table `changes`. A list is therefore never served past a change, even one made by another replica. A new table that the lists read needs the trigger; a test checks that none is forgotten.

Every integration, and the choice between pulling and receiving its data, is studied in [integrations.md](integrations.md) before it is written.

### Why a collector and not the Trivy Operator webhook

[The webhook](https://aquasecurity.github.io/trivy-operator/latest/tutorials/integrations/webhook) only sends the reports that are produced. It does not give the complete inventory, so a workload that was never scanned would stay invisible, and a lost message would go unnoticed. It could be added later to learn of new findings sooner, not to replace the collector.

## Access

Three kinds of callers, three ways in:

| Caller | Credential | Reaches |
| --- | --- | --- |
| Collector or connector | Token of its source, stored hashed | `POST /api/v1/reports` only |
| Person, in the web interface | OpenID Connect session | Read API, and the changes their role allows |
| Person, through an MCP client, or a script | Access token from the same identity provider | Same rights as in the interface |

Single sign-on uses OpenID Connect, so any provider works: Entra ID, Keycloak, Google, Okta, Dex.

- The interface uses the authorization code flow with PKCE, state and nonce. The session lives in PostgreSQL, only its hash stored, behind an `HttpOnly`, `SameSite=Lax` cookie: no other store. Roles are read at sign-in and kept for the session (12 hours by default).
- Discovery happens at the first sign-in, so the server starts while the provider is down.
- Requests that change something are refused when the browser says they come from another site (`http.CrossOriginProtection`).
- Groups that only the user info endpoint gives are read there. Entra ID leaves out the groups of an account in too many of them: the sign-in is refused with the reason, and application roles are the answer.
- The API and the MCP server accept a bearer access token from the same provider, checked against its keys, issuer and audience.
- Roles come from a group claim, mapped in configuration: `reader` (read), `ops` (context, tickets), `security` (accepts risks, sets triage rules), `admin` (sources). A user with no mapped group is refused.
- Every change records the subject of the person who made it, in `finding_events` or its equivalent.
- The shared read token stays for local trials. It is on only when `read-token` is in the secret.
- Dependencies: `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2`.

## MCP server

An [MCP](https://modelcontextprotocol.io) server lets a person ask questions of the inventory, and add context to it, from an assistant such as Claude. It reads and writes through the same store functions as the API: no second set of rules.

- **Read tools:** components and their open findings, components affected by a CVE, health of the sources, then the fix plan and the summary once step 3 exists.
- **Context tools:** written: `set_component_context` (critical for the business, owner) and `add_link`, over `/mcp` only, for the roles that write. Each change is recorded with the person's identity and the mention "MCP". Later: exposure by hand, declaring a product. Accepting a risk stays in the interface: a person decides it, an assistant does not.
- **Not through MCP:** accepting a risk, creating a ticket, changing triage rules, managing sources. These stay in the interface, decided by a person with the right role. MCP can prepare a draft.
- **Transport:** the server answers MCP over HTTP at `/mcp` ("streamable HTTP", one JSON answer a request, no session, no stream). It is an OAuth protected resource of the OpenID Connect provider: the client sends an access token of the provider, checked as for the API, and `/.well-known/oauth-protected-resource/mcp` (RFC 9728) names the provider for a client that has none. No token of Patchscape: identity stays with the provider. `patchscape mcp` serves the same tools over stdio for a machine that only reaches the API. Written, read tools only: `summary`, `list_components`, `component`, `cve`, `products`, `sources`.
- **Safety:** answers are paginated and bounded. Titles and descriptions come from scanners and public feeds: they are returned as data, and a model must not follow them.
- No dependency: both transports are a handful of JSON-RPC methods (`initialize`, `tools/list`, `tools/call`, `ping`), in `internal/mcp`. Token checks reuse the OpenID Connect verifier of the server.

## Rules that must hold

1. A finding closes only if a scan of the **running version** no longer sees it, or if a **complete** inventory no longer contains the target.
2. A failed scan, a partial inventory or an unscanned version closes nothing.
3. The key of a component never contains a version, a pod name or a revision hash.
4. "Not verified" and "exposure unknown" are shown as such, never as "healthy" or "internal".
5. Every change of state is written to `finding_events` with the scan that proves it.
6. Sources are isolated: one source never changes the data of another.
7. The inventory lists unpatched flaws, so every read requires authentication.

## Triage

The first rule that matches applies. Thresholds and deadlines are defaults, set in configuration: a JSON file named by `PATCHSCAPE_TRIAGE_RULES` (`server.triageRules` in the Helm chart), which only needs the values it changes. `GET /api/v1/triage` shows the rules in force. The levels are computed when read, never stored, so a change of rule or a new KEV entry applies at once.

| Level | Condition | Deadline |
| --- | --- | --- |
| Urgent | Exploited (KEV), on a component exposed to the Internet or critical | 72 hours |
| High priority | Otherwise exploited, or EPSS of 10% or more on an exposed or critical component | 14 days |
| Planned | Any other flaw with a fix | Next monthly cycle |
| Watch | No fix available | None |

A component past its end of support is "High priority" if exposed or critical, else "Planned", even with no known CVE. An accepted risk always has a reason and an end date, six months away at most (`acceptMax`). It covers the exact findings the person saw, not the same CVE on another component. It closes nothing: the flaw stays open and visible, but no longer counts in the level nor the deadline of its component. It ends at its date, when a person takes it back, or when the flaw enters the KEV catalogue after it was accepted. Ended ones are kept for the audit.

A recent risk is a flaw found lately, or one found before that has just become exploited. What a source brings in the first day after its first report (`firstInventory`) is its first inventory, new to Patchscape only: it is left out unless asked for.

The open CVEs over time (`GET /api/v1/history?step=day|week|month`, also by `source` and `location`) are worked out from `finding_events`. The past is counted with the rules, the KEV catalogue and the context of today, which are not kept day by day: the last point always equals the list of CVEs. Nothing is shown before the first report of a source, since it is unknown, not zero.

Exposure is detected on Kubernetes from Services, Ingresses and Gateway routes (see [integrations](integrations.md#kubernetes-exposure)); criticality is set by people, in the interface or through MCP, kept with its history, and triaged as an exposed component is (reason `critical`). When exposure cannot be detected it is "unknown", and the rule `unknownExposure` says how to count it: `exposed` by default, the cautious choice, which makes every exploited flaw urgent. A version whose support ends within `supportWarning` (six months by default) shows as ending soon; it changes no level. From then on, the version advised (interface, tickets, weekly summary, MCP) is no longer the first one that closes the CVEs, but the first branch supported beyond that time whose latest version closes them too, among long term support branches if the one in service is one. When no branch answers to all this, none is advised. Each decision lists its reasons, "exposure unknown" included, so nobody mistakes a guess for a fact. A deadline runs from when the flaw was found, or from when it entered KEV if that came later.

## Roadmap

| Step | Content | State |
| --- | --- | --- |
| 1. Base | Data model, Kubernetes collector, Trivy findings, API, packaging, local tasks | Written. Helm chart that can run alone (built-in PostgreSQL, Ingress) and Skaffold, tried on kind. Left: trial on a cluster with Trivy Operator, first CI run, image published. Node reports wait for the Inspector study |
| 2. See | Single sign-on (OpenID Connect) and roles, read-only MCP server over stdio, web interface: isometric map with links, components, CVEs, exposure detected on Kubernetes | Started: read-only interface on the real API (map, summary, components grouped by fix, CVEs, sources). Exposure detected on Kubernetes, single sign-on with roles. Links drawn on the map, with their history; paths from Internet go on through them. Exposed components stand on the edge of the map that faces Internet. Pointing at a component, or looking for a CVE, sets the rest of the map back and lights the paths from Internet. Read-only MCP server over HTTP with OpenID Connect tokens, and over stdio. Left: context through MCP |
| 3. Decide and act | KEV, EPSS, triage, fix plan, Jira tickets, exceptions, audit export, context through the interface and MCP, MCP over HTTP | Started: KEV and EPSS downloaded daily, triage levels, reasons and deadlines in the API and the interface, weekly summary by webhook and email. Criticality and owner of a component, by hand and through MCP. Tickets in Jira, made from fixes or from a CVE, or tied to one that exists, their state read back and compared with the scans. Risks accepted for a time, with a reason. The latest risks, found or newly exploited, that wait for a decision. Open CVEs over time in the summary. Left: exposure by hand, fix plan, audit export |
| 4. Declared products | Catalogue, version comparison, vendor advisories, end of support | Started: declarations with history and confirmation, CVEs from NVD by product, version comparison, products recognized from running images, products in service by version with their CVEs, components and the version that fixes them. End of support from endoflife.date, shown for each product, with a filter and a sort by date. Left: vendor advisories, import from a file |
| 5. Servers | Linux and Windows servers, cloud accounts | To do |

Links between components have a direction and a type (HTTP, data, queue, administration, other). The paths from Internet to exposed components come from the exposure evidence (Ingress, Gateway, LoadBalancer). What an application calls behind them is not seen by any source: people with a writing role draw it on the map, every change is kept with its author, and a path from Internet goes on along these links. A component that Internet reaches along drawn links counts as exposed by default (`reachedThroughLinks` in the triage rules, reason `reached`); set it to `internal` to keep links for display only. A link nobody confirmed within `confirmLinks` (six months by default) shows as to be reviewed, and still counts: removing it is a decision, not an oversight.

## Interface

React and TypeScript in `web/`, built by esbuild into `web/dist`, which the Go program embeds (`task web:build`). Colours show the triage level; the severity of the scanner stays visible on each CVE, but no longer decides. The interface reads the API only: it holds no data of its own. Motion for the map and transitions, dnd-kit for drag and drop, NumberFlow for counters. Check licences before adding components: React Bits forbids redistribution (Commons Clause).
