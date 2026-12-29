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
| CISA KEV | Enrichment | Pull, daily | — | 3 | To study |
| EPSS | Enrichment | Pull, daily | — | 3 | To study |
| Amazon Inspector | Inventory | Pull, read-only role | To confirm with its coverage API | 3 or 5 | To study first: it may cover EC2 Linux and Windows, EKS nodes and registries at once |
| Trivy or CycloneDX report from CI | Inventory | Push | No, always `partial` | Later | To study |
| Trivy CLI on a cluster (`trivy k8s`) | Inventory | Pull, from a machine or a CronJob outside the cluster | To study: it scans only the workloads it can list | Later | To study, for clusters where Trivy Operator cannot be installed |
| AWS Systems Manager Patch Manager | Inventory | Pull | Partly | 5 | To question: it reports missing patches, not CVEs, and may duplicate Inspector |
| OSV | Enrichment | Pull, by name and version | — | 4 | To study: mapping a declared name to its identifier |
| endoflife.date | Enrichment | Pull | — | 4 | To study |
| Jira | Action | Patchscape creates the ticket | — | 3 | To study: without reading the ticket state back, a closed ticket and an open flaw go unnoticed |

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
