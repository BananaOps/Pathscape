# Integrations

Patchscape never scans. It reads what existing tools already know, and an integration is the piece of code that does this reading. This page holds the rules every integration follows, the study to fill in before writing one, and the studies already made.

## Four families

| Family | What it brings | Contract | Examples |
| --- | --- | --- | --- |
| **Inventory** | What runs, and what each scan found in it | `ingest.Report`, sent to `POST /api/v1/reports` with the token of its source | Trivy Operator, Amazon Inspector, a Trivy report from a CI pipeline |
| **Enrichment** | Facts about a vulnerability or a product, with no component in them | To define in step 3: one table per fact, each fact keeps its source and date | CISA KEV, EPSS, OSV, endoflife.date |
| **Context** | What only people know: owner, criticality, exposure, links | Interface and MCP server, recorded with the author's identity | Owner of a component, link from the Internet |
| **Action** | A change in another tool | To define in step 3 | Jira tickets |

An integration only translates. Triage, deadlines and closure stay in the core, so replacing a scanner never touches them.

## Pull or push

The rules that matter here are in [design.md](design.md#rules-that-must-hold): a finding closes only on a scan of the running version, or when a **complete** inventory no longer contains its target.

1. **Pull by default.** Reading the source on a schedule gives the complete inventory, so it can close findings by absence. A missed run is visible: the source shows its last success.
2. **Push when the source only knows events, or cannot be reached.** A pushed report that does not list the whole inventory is sent as `partial`. It still closes the findings of the targets it scanned, never a target by its absence.
3. **The server holds no access into the environments it watches.** When the source sits behind a boundary, such as a cluster, a collector runs on the inside, reads locally and sends the result out: `patchscape collect <source>`.
4. **Push may come on top of pull**, to learn of a new finding sooner, never in place of it.

Enrichment feeds are public and are always pulled by the server, once a day.

## Rules for every integration

- Read-only access, with the smallest rights the source allows.
- A source that fails sends a `failed` report: it closes nothing and shows the error.
- The component key is stable: no version, pod name or revision hash in it.
- One source never changes the data of another.
- Text from a source (titles, descriptions) is data. It is shown, never followed, by the interface or by a model through MCP.
- A test with a sample of the real format, in `internal/api/api_test.go` when it can close a finding.
- One dependency at most, and only an official client of the source.

## Study to fill in before writing code

Copy this list into a new section below and answer every point.

1. **Assets.** What does the source cover, and what does it not see?
2. **Where the data is.** API, resource, file: names and versions.
3. **Pull or push.** What the source allows, what we choose and why.
4. **Completeness.** Does it list the whole inventory? Can it close findings?
5. **Key.** What identifies a component and survives an upgrade?
6. **Access.** Rights and secrets needed, and who grants them.
7. **Volume and cost.** Size of one run, frequency, price of the source.
8. **Failure.** How a partial or failed read is detected and reported.
9. **Test data.** Where a neutral sample comes from.
10. **Upkeep.** What breaks when the source changes, and how often it changes.

## Catalogue

| Integration | Family | Mode | Can close | Step | State |
| --- | --- | --- | --- | --- | --- |
| [Trivy Operator](#trivy-operator) | Inventory | Pull, by a collector in each cluster | Yes | 1 | Written, not yet tried on a real cluster |
| [Kubernetes exposure](#kubernetes-exposure) | Context | Pull, by the same collector | — | 2 | Written and tried on a real snapshot |
| [CISA KEV](#cisa-kev) | Enrichment | Pull, daily, by the server | — | 3 | Written and tested on the real catalogue |
| [EPSS](#epss) | Enrichment | Pull, daily, by the server | — | 3 | Written and tested on the real file |
| Amazon Inspector | Inventory | Pull, read-only role | To confirm with its coverage API | 3 or 5 | To study first: it may cover EC2 Linux and Windows, EKS nodes and registries at once |
| Trivy or CycloneDX report from CI | Inventory | Push | No, always `partial` | Later | To study |
| Trivy CLI on a cluster (`trivy k8s`) | Inventory | Pull, from a machine or a CronJob outside the cluster | To study: it scans only the workloads it can list | Later | To study, for clusters where Trivy Operator cannot be installed |
| AWS Systems Manager Patch Manager | Inventory | Pull | Partly | 5 | To question: it reports missing patches, not CVEs, and may duplicate Inspector |
| [Declared products and NVD](#declared-products-and-nvd) | Inventory and enrichment | Declared in Patchscape; CVEs pulled from NVD by product, daily | Yes, on the declared version | 4 | Written |
| OSV | Enrichment | Pull, by name and version | — | 4 | To study: mapping a declared name to its identifier |
| [endoflife.date](#endoflifedate) | Enrichment | Pull, daily, by the server, the whole file | — | 4 | Written and tested on the real file |
| [Weekly summary](#weekly-summary) | Action | Push, by the server: Slack-compatible webhook, email | — | 3 | Written |
| [Jira](#jira) | Action | Push to create the ticket, pull to read its state | No: a ticket never closes a finding | 3 | Written, tested against a fake Jira, not yet tried on a real one |

## Trying a connector on real data

A real cluster can be replayed locally, even without Trivy Operator, to try the collector on real volumes and real image names:

```sh
task snapshot:take CONTEXT=<kubectl context> NAME=<name>   # read-only copy, then one `trivy image` per image
task serve                                                 # in another terminal
task snapshot:replay NAME=<name>                           # the real collector reads the copy
```

- The copy keeps only names, images, owners and phases: environment variables, volumes, labels and annotations are dropped by `tools/snapshot/minimize.jq`.
- Images are pulled with your own registry credentials. Log in to private registries first.
- `tools/snapshot` builds the reports that Trivy Operator would write, then serves the copy as a Kubernetes API.
- A snapshot describes the flaws of a real system. It stays in `.private/`, which git ignores, and is never committed, shared or used as test data in the repository.

## Kubernetes exposure

1. **Facts.** Whether a path from the Internet reaches a workload, and which one: the evidence is kept and shown.
2. **Where it lives.** Services, Ingresses, and Gateway API Gateways and HTTPRoutes of the cluster.
3. **Pull or push.** Pull, by the collector, in the same run as the inventory.
4. **Access.** `list` on services, ingresses, gateways and httproutes, added to the collector's role.
5. **Identity.** A Service selects pods by their labels; each pod leads to its workload, the component.
6. **Completeness.** A component is "internal" only when every list succeeded and no path reaches it. A list that is refused makes every component "unknown". A cluster without the Gateway API is not an error.
7. **Can it close?** No. It changes the level of a finding through the triage rules.
8. **Failure.** "Unknown", which the triage rules count as exposed by default.
9. **Volume.** A few hundred objects; one DNS lookup for each published load balancer.
10. **Test.** `internal/collector/exposure_test.go` covers each way in, with a fake resolver.

How a way in is judged, in this order:

| Way in | Exposed | Internal | Otherwise |
| --- | --- | --- | --- |
| Address published in the status of a LoadBalancer Service, an Ingress or a Gateway | It resolves to a public address | It resolves only to private addresses | Unknown if it does not resolve |
| Known annotation (AWS, Azure, GKE schemes, AWS Load Balancer Controller) | `internet-facing` | `internal` | — |
| Ingress class listed in `collector.ingressClasses` | `exposed` | `internal` | Unknown when the class is not listed |
| NodePort Service | — | — | `collector.nodePorts`, unknown by default |

Controllers such as Traefik or ingress-nginx often publish no address on their Ingresses: their classes must be described. The controller itself is reached through its own Service or Ingress and is judged like any other workload. A component with several ways in takes the widest: exposed, then unknown, then internal.

Not seen: a pod with `hostNetwork` or `hostPort`, a cloud load balancer created outside Kubernetes, a firewall or WAF in front of a public address. Manual context will correct these cases.

## Declared products and NVD

What no scanner sees: appliances, firewalls, VPN gateways, managed databases, vendor software on a VM, SaaS agents. A person declares the product and its version; Patchscape finds its CVEs.

1. **Assets.** Anything with a CPE name in the NVD dictionary. Not seen: products without a CPE, and CVEs that NVD has not analysed yet. Since 2024 NVD takes days to weeks to add CPE data to new CVEs, so a fresh CVE can be missing: vendor advisories will close this gap later.
2. **Where the data is.** Declarations: in Patchscape, through the interface and the API (`/api/v1/products`). CVEs: NVD CVE API 2.0, `virtualMatchString=cpe:2.3:<part>:<vendor>:<product>`, which returns every CVE of the product with its configurations. Product names: NVD CPE API 2.0, `keywordSearch`, to help a person pick the right name.
3. **Pull or push.** Pull, once a day and after each change of a declaration. Patchscape asks for a product, never for a version: what leaves is a list of public product names, not the versions we run nor our CVEs. The search box sends what the person types.
4. **Completeness.** The declarations are a complete inventory: a product deleted closes its findings as removed. A declared version is treated as scanned, so an upgrade closes what no longer matches, with the new version as evidence, but only while two things hold: NVD answered for this product, and a person confirmed the declaration within `confirmDeclarations` of the triage rules (90 days by default). Otherwise the product is "not verified" and nothing closes.
5. **Key.** The declaration's identifier, stable across versions. The CPE vendor and product identify the CVEs.
6. **Access.** Outbound HTTPS to services.nvd.nist.gov. An API key (`PATCHSCAPE_NVD_API_KEY`, free) raises the limit from 5 to 50 requests per 30 seconds; without it Patchscape waits 6 seconds between requests.
7. **Volume and cost.** One request per page of 2,000 CVEs and per product; then only the CVEs changed since the last success. A large product such as an operating system is a few pages the first time.
8. **Failure.** A product whose request fails keeps its last CVEs and the error shows next to it; its findings stay open and none are added.
9. **Test data.** `internal/api` serves a fake NVD with neutral products (`acme:widget`).
10. **Upkeep.** The NVD API changes rarely and announces it. The risk is in the data: missing or wrong CPE configurations.

How a CVE matches a declared version: any vulnerable CPE criterion of the same vendor and product whose version equals the declared one, or whose range contains it. A criterion whose version is `-` (not applicable) matches hardware only: for software it is mostly a distribution package, and matched every version of PostgreSQL in a trial. Platform conditions (an application "running on" an OS) are ignored, so a match may be too wide but never too narrow; for that reason a criterion that covers every version counts only when it stands alone, not when it holds only on one platform or in one distribution (`target_sw`). A product with editions, such as Jenkins LTS and weekly, matches only the criteria of its edition.

### Products recognized in images

Most infrastructure stacks run in the clusters, so their version is already known: it is the tag of their image. Trivy reports the packages of the image, rarely the CVEs of the application itself (a flaw of Grafana or Jenkins). On each report, the server recognizes known products from image names with a catalogue, and adds to the component one target per product, with the CVEs NVD gives for the tag's version.

- **Catalogue.** `internal/products/catalogue.json`: image repositories, registry left out, mapped to a CPE vendor and product. Each name was checked against NVD. `PATCHSCAPE_CATALOGUE` points to a file whose entries come first; `PATCHSCAPE_RECOGNIZE=off` turns it off. An image without a version in its tag (`latest`) is not recognized.
- **Custom images.** A pod annotation names what its image runs: `patchscape.io/products: "redhat:keycloak=26.1.0"`. The collector sends it with the component.
- **Evidence.** The version comes from the running image, the CVEs from NVD. The target is verified while its CVEs are less than 7 days old. A product recognized for the first time is looked up within minutes, and its CVEs show from the next report on.
- **Limits.** Distributions that backport fixes, such as EKS builds of CoreDNS or Bitnami images, keep the upstream version in their tag: their findings may already be fixed. Products without a CPE in NVD (VictoriaMetrics, Karpenter, Actions Runner Controller in a trial) are not followed this way: Trivy and their Go modules remain the only source. The fixed version is `versionEndExcluding` when NVD gives it. Versions compare by numbers and words: `7.2.10` is after `7.2.9`, `2.0` after `2.0rc1`.

## CISA KEV

1. **Facts.** The CVEs whose exploitation is known, with the date each one entered the catalogue, a due date and known use by ransomware.
2. **Where it lives.** One public JSON file, `known_exploited_vulnerabilities.json` on cisa.gov, about 1,900 entries and 1.5 MB.
3. **Pull or push.** Pull: the server downloads the whole file at start, then every day. Patchscape sends nothing about the inventory: no CVE list leaves.
4. **Access.** None. Outbound HTTPS from the server, or a mirror set with `PATCHSCAPE_KEV_URL`.
5. **Identity.** The CVE identifier, upper case.
6. **Completeness.** The file states its count: a file whose count does not match its entries is refused. A file with fewer than half the entries of the last one is refused too, so a cut download never empties the table.
7. **Can it close?** No. It changes the level of a finding, never its state.
8. **Failure.** The last good catalogue stays, and the error shows on `GET /api/v1/feeds` and in the interface. Triage then uses data that may be a few days old, which the date shows.
9. **Volume.** One download a day, replaced in one transaction.
10. **Test.** `internal/feeds` parses neutral samples; `TestFeedsDriveTriage` serves a catalogue, then a cut one, and checks that levels follow and that the cut one changes nothing.

A flaw that enters the catalogue after it was found gets its deadline from the day it entered, not from the day it was found: it is not late the day it becomes known.

## EPSS

1. **Facts.** For each CVE, the probability of exploitation in the next 30 days, and its percentile.
2. **Where it lives.** One public gzip CSV a day, `epss_scores-current.csv.gz` from the EPSS project, about 435,000 rows and 2 MB compressed. Its first line gives the model version and the date.
3. **Pull or push.** Pull, the whole file, at start then every day. The API by CVE exists but would send our CVE list out: not used.
4. **Access.** None. A mirror with `PATCHSCAPE_EPSS_URL`.
5. **Identity.** The CVE identifier.
6. **Completeness.** Values outside 0 to 1, or missing columns, refuse the file. Same rule as KEV for a file that shrinks by half.
7. **Can it close?** No.
8. **Failure.** As for KEV: the last good file stays and the error shows.
9. **Volume.** 435,000 rows copied in one transaction, about one second.
10. **Test.** As for KEV, with a plain and a gzip file.

EPSS changes every day: a finding can move between "Planned" and "High priority" without anything changing in the cluster. The threshold is in the triage rules.

## endoflife.date

1. **Facts.** For each product, its release cycles (PostgreSQL 17, MongoDB 7.0, Jenkins LTS 2.568), the date each one stops being supported, whether it is already over, and its latest version.
2. **Where it lives.** The public API v1 of endoflife.date, `GET /api/v1/products/full`: every product with its cycles in one JSON document, about 490 products and 3 MB. Each product lists identifiers, among them CPE names.
3. **Pull or push.** Pull, the whole file, at start then every day, like KEV. The API by product exists, but would tell which products we run: not used.
4. **Access.** None. A mirror with `PATCHSCAPE_EOL_URL`.
5. **Identity.** The CPE `part:vendor:product` the product lists, which is also how a recognized or declared product is known in Patchscape: no mapping to maintain. Products without a CPE on endoflife.date are kept out. The cycle of a version is the longest cycle name that equals the version or prefixes it at a dot: 2.568.3 belongs to 2.568, not 2; 17.6 to 17.
6. **Completeness.** A document with no product, or with fewer than half the cycles of the last one, is refused.
7. **Can it close?** No. A version past the end of its cycle counts as end of support, which the triage rules turn into a level, even with no CVE. A declared product keeps its own end-of-support flag on top.
8. **Failure.** The last good file stays, the error shows on `GET /api/v1/feeds`.
9. **Volume.** One download a day, about 3,000 cycles kept.
10. **Test.** `internal/feeds` parses a neutral sample; an API test checks that a recognized version past its cycle shows as end of support, and the inventory shows the date.

Products such as Wazuh, CoreDNS or Velero are not on endoflife.date: their end of support stays unknown, never "supported".

## Weekly summary

1. **What it sends.** Once a week, the state of the inventory: findings by level, those past their deadline, new urgent and high priority findings of the last seven days, components at end of support, and the five components to fix first with the version that fixes them. A link opens Patchscape. It shows the problem; it does not replace an on-call tool.
2. **Where it goes.** A webhook that takes `{"text": …}` (Slack incoming webhook, Mattermost, Rocket.Chat), and email over SMTP with STARTTLS. Either, both or none.
3. **Pull or push.** Push, by the server, at a time set in configuration (`Mon 08:00` and a time zone by default). `GET /api/v1/digest` shows the same summary to any reader; an admin can send it at once.
4. **What leaves.** Counts, component names and product versions: what the team already sees in Patchscape, sent to a channel the team chose. No CVE description. Keep the channel private.
5. **Access.** The webhook address and the SMTP password are secrets, in the server secret.
6. **Once only.** Each weekly slot is recorded in the database before sending: with several replicas or a restart, a slot is sent once. A slot missed by more than six hours is skipped rather than sent late.
7. **Failure.** A failed send is logged and retried at the next check, within the six hours.
8. **Test.** The summary is computed by the API and tested there; sending is tested against local servers.

## Jira

1. **What it does.** A person picks fixes of a component, or a CVE with everything it touches, and Patchscape creates one ticket: title, level, reasons, deadline, owner, a table of what to upgrade and to which version, and links back. It then reads the state of that ticket. A person can also tie flaws to a ticket that exists, by its key: Patchscape then only reads it. It writes nothing else: no comment, no transition, no ticket made on its own.
2. **Where it goes.** The REST API version 2, which Jira Cloud and Jira Data Center share, and which takes plain text. `POST /rest/api/2/issue` creates, `GET /rest/api/2/issue/{key}` reads. A search by label serves once in a while: `/rest/api/2/search/jql` on Cloud, where the older `/rest/api/2/search` is gone, and `/rest/api/2/search` on Data Center.
3. **Pull or push.** Push to create, when a person asks. Pull to read, every five minutes, the tickets not done and those done for less than a month. A webhook would be quicker, but needs an administrator of Jira and a way in from Jira to Patchscape: not worth it for a few tickets a week.
4. **Can it close?** No. A ticket holds the exact findings it was made for, and only a scan closes them. The gap is the point: "done in Jira, still there" when a scan after the closure sees the flaw, "done, scan awaited" until then, "fixed, ticket to close" when every finding is gone. A finding has one open ticket at most; it can have another once the first is done or deleted.
5. **Key.** A random label, `patchscape-<16 hexadecimal digits>`, written on the ticket and recorded before asking. When Jira does not answer, the ticket shows as "to confirm" and the next reading looks for its label: found, it is linked; not found, it is forgotten and can be asked again. So neither a lost answer nor two clicks make two tickets. A ticket moved to another project is followed under its new key.
6. **Access.** A service account that can browse the project and create issues in it, nothing more. Cloud: its email and an API token; with a scoped token, the address is `https://api.atlassian.com/ex/jira/<cloud id>`, and the scopes are `read:jira-work` and `write:jira-work`. Data Center: a personal access token. The address must use https. In Patchscape, the roles ops, security and admin create tickets; every reader sees them. The assistant (MCP) does not create any.
7. **What leaves.** Names and locations of components, packages, versions, CVE identifiers, owner, deadline, and the note of the person. Not the descriptions of the CVEs. The dialog shows the whole text before it is sent. Whoever reads the project learns of open flaws: restrict it.
8. **Rules of the project.** In configuration, never in code: project, type, labels, priority of each level, and any field the project requires (`fields`, sent as is). The due date and the priority are given up when Jira says they are not on its creation screen; any other refusal is shown to the person with the words of Jira.
9. **Failure.** A failed reading keeps the last known state and shows the error in the summary. A ticket deleted, or that our account no longer sees, shows as "not found", and is read again for three months.
10. **Test.** `internal/jira/jiratest` is a Jira in memory: the API tests run the whole life of a ticket against it, and `task jira` serves it for a local trial.
11. **Upkeep.** Low: four requests on a stable API. The search on Cloud is the part that changed last.

Text from a source is escaped, so a package or a component cannot put a mention, an image or a link in a ticket.

## Trivy Operator

1. **Assets.** Container images of workloads in a Kubernetes cluster: Deployment, StatefulSet, DaemonSet, CronJob, and bare pods. Not covered yet: nodes, the control plane, and images that Trivy Operator was configured to skip.
2. **Where the data is.** `VulnerabilityReport` resources (`aquasecurity.github.io/v1alpha1`), one per workload and container, matched by their `trivy-operator.resource.*` and `trivy-operator.container.name` labels. Workloads, ReplicaSets, Jobs and Pods come from the Kubernetes API.
3. **Pull or push.** Trivy Operator can also push its reports to a [webhook](https://aquasecurity.github.io/trivy-operator/latest/tutorials/integrations/webhook). We pull, because a webhook only sends the reports produced: a workload never scanned stays invisible, and a lost message goes unnoticed. The collector runs inside the cluster as a CronJob, every six hours by default, and pushes one report to the server.
4. **Completeness.** Yes. The collector lists every running workload, scanned or not, so the report is `success` and can close by absence. A container whose report describes another image is sent as not scanned: it closes nothing.
5. **Key.** `namespace/kind/name` of the top owner: a pod is traced back to its Deployment through its ReplicaSet.
6. **Access.** A ClusterRole with `list` only, on pods, workloads, ReplicaSets, Jobs and `vulnerabilityreports`. The collector holds the token of its source and nothing else.
7. **Volume and cost.** Tested locally on 400 components and 120,000 findings: 7 seconds per run. No cost beyond the cluster.
8. **Failure.** A missing CRD or an unreachable API sends a `failed` report with the error.
9. **Test data.** Simulated Kubernetes API in `internal/collector/collect_test.go`, and `testdata/demo-report.json` for a local trial.
10. **Upkeep.** The CRD is still `v1alpha1`: watch Trivy Operator releases for a change of version or labels.
