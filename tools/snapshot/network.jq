# Keeps only what the collector reads from Services and Ingresses: type,
# selector, backends, hosts, the annotations that say if a load balancer is
# internal, and the published addresses.
def lbkeys: ["service.beta.kubernetes.io/aws-load-balancer-scheme", "service.beta.kubernetes.io/aws-load-balancer-internal",
  "service.beta.kubernetes.io/azure-load-balancer-internal", "networking.gke.io/load-balancer-type",
  "alb.ingress.kubernetes.io/scheme", "kubernetes.io/ingress.class"];
def back: if .service then {service: {name: .service.name}} else null end;
{
  apiVersion: "v1",
  kind: "List",
  metadata: {},
  items: [.items[] | {
    metadata: {
      name: .metadata.name,
      namespace: .metadata.namespace,
      annotations: ((.metadata.annotations // {}) | with_entries(select(.key as $k | lbkeys | index($k))))
    },
    spec: (if .kind == "Service" then {type: .spec.type, selector: .spec.selector}
      else {
        ingressClassName: .spec.ingressClassName,
        defaultBackend: (.spec.defaultBackend | if . then back else null end),
        rules: [.spec.rules[]? | {host, http: (if .http then {paths: [.http.paths[] | {backend: (.backend | back)}]} else null end)}]
      } end),
    status: {loadBalancer: {ingress: [.status.loadBalancer.ingress[]? | {ip, hostname}]}}
  }]
}
