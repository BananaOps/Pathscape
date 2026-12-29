# Keeps only what the collector reads from a Kubernetes list. Environment
# variables, volumes, annotations and labels are dropped: they may hold secrets.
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
