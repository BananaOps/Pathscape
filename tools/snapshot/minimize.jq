# Keeps only what the collector reads from a Kubernetes list. Environment
# variables, volumes and annotations are dropped: they may hold secrets. Pod
# labels stay, since Services select pods by them.
def containers: [.[]? | {name, image}];
def podspec: {containers: (.containers | containers), initContainers: (.initContainers | containers)};
{
  apiVersion: "v1",
  kind: "List",
  metadata: {},
  items: [.items[] | {
    metadata: {
      name: .metadata.name,
      namespace: .metadata.namespace,
      labels: (if .kind == "Pod" then .metadata.labels else null end),
      ownerReferences: [.metadata.ownerReferences[]? | {kind, name, controller}]
    },
    spec: (
      {replicas: .spec.replicas}
      + (if .spec.template then {template: {spec: (.spec.template.spec | podspec)}} else {} end)
      + (if .spec.jobTemplate then {jobTemplate: {spec: {template: {spec: (.spec.jobTemplate.spec.template.spec | podspec)}}}} else {} end)
      + (if .spec.containers then (.spec | podspec) else {} end)
    ),
    status: {phase: .status.phase}
  }]
}
