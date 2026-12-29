import type { LucideIcon } from 'lucide-react';
import { Box, Cloud, Cpu, Database, HardDrive, Lock, Package, Server, ShieldCheck, Waypoints } from 'lucide-react';
import {
  siApachekafka, siArgo, siElasticsearch, siFlux, siGithubactions, siGitlab, siGrafana, siHaproxy, siHarbor, siIstio, siJenkins, siKeycloak,
  siKibana, siKong, siKubernetes, siLinux, siMariadb, siMinio, siMongodb, siMysql, siNginx, siOpensearch, siOpentelemetry, siPostgresql,
  siPrometheus, siRabbitmq, siRedis, siSentry, siSonatype, siTraefikproxy, siTrivy, siVault, siVaultwarden, siVictoriametrics, siFluentbit,
  siEnvoyproxy, siCilium, siFalco, siThanos, siJaeger, siFortinet, siWireguard, siMattermost, siHelm,
} from 'simple-icons';

// The shape of a component on the map.
export type Shape = 'srv' | 'db' | 'net' | 'id' | 'box';

// An icon: the path of a Simple Icons logo (CC0), or a Lucide icon.
export type Icon = string | LucideIcon;

export interface Look { icon: Icon; shape: Shape; label?: string }

// Known products, recognized by a word of their image, product or name. The
// first rule that matches wins: put the specific ones first.
const RULES: [RegExp, Icon, Shape][] = [
  [/keycloak/, siKeycloak.path, 'id'],
  [/vaultwarden/, siVaultwarden.path, 'id'],
  [/hashicorp\/vault|\bvault\b/, siVault.path, 'id'],
  [/dex|oauth2-proxy|authelia/, Lock, 'id'],
  [/traefik/, siTraefikproxy.path, 'net'],
  [/ingress-nginx|nginx/, siNginx.path, 'net'],
  [/haproxy/, siHaproxy.path, 'net'],
  [/envoy/, siEnvoyproxy.path, 'net'],
  [/istio/, siIstio.path, 'net'],
  [/kong/, siKong.path, 'net'],
  [/cilium/, siCilium.path, 'net'],
  [/coredns|external-dns/, Waypoints, 'net'],
  [/load-balancer-controller/, Cloud, 'net'],
  [/fortinet|fortigate|fortios/, siFortinet.path, 'net'],
  [/wireguard/, siWireguard.path, 'net'],
  [/victoria|vmagent|vmalert|vmselect|vminsert|vmstorage|vmsingle/, siVictoriametrics.path, 'db'],
  [/thanos/, siThanos.path, 'db'],
  [/postgres/, siPostgresql.path, 'db'],
  [/mariadb/, siMariadb.path, 'db'],
  [/mysql/, siMysql.path, 'db'],
  [/redis|valkey/, siRedis.path, 'db'],
  [/mongo/, siMongodb.path, 'db'],
  [/rabbitmq/, siRabbitmq.path, 'db'],
  [/kafka|redpanda|strimzi/, siApachekafka.path, 'db'],
  [/opensearch/, siOpensearch.path, 'db'],
  [/elasticsearch/, siElasticsearch.path, 'db'],
  [/minio/, siMinio.path, 'db'],
  [/grafana|loki|tempo|alloy|mimir|oncall/, siGrafana.path, 'box'],
  [/prometheus|node-exporter|kube-state-metrics|alertmanager/, siPrometheus.path, 'box'],
  [/opentelemetry|otel/, siOpentelemetry.path, 'box'],
  [/jaeger/, siJaeger.path, 'box'],
  [/fluent-?bit/, siFluentbit.path, 'box'],
  [/kibana/, siKibana.path, 'box'],
  [/jenkins/, siJenkins.path, 'box'],
  [/nexus|sonatype/, siSonatype.path, 'box'],
  [/gitlab/, siGitlab.path, 'box'],
  [/harbor/, siHarbor.path, 'box'],
  [/actions-runner|gha-runner|actions\//, siGithubactions.path, 'box'],
  [/argo/, siArgo.path, 'box'],
  [/fluxcd|flux-/, siFlux.path, 'box'],
  [/helm/, siHelm.path, 'box'],
  [/trivy/, siTrivy.path, 'box'],
  [/falco/, siFalco.path, 'box'],
  [/wazuh/, ShieldCheck, 'box'],
  [/sentry/, siSentry.path, 'box'],
  [/mattermost/, siMattermost.path, 'box'],
  [/karpenter|autoscaler/, Cpu, 'box'],
  [/velero|backup/, HardDrive, 'db'],
  [/ebs-csi|efs-csi|csi-/, HardDrive, 'box'],
  [/kube-proxy|aws-node|kube-apiserver|etcd/, siKubernetes.path, 'srv'],
];

// What a component looks like, from what it runs.
export function lookOf(c: { name: string; kind: string; versions: string[]; products?: string[] }): Look {
  const text = [...(c.products ?? []), ...c.versions, c.name].join(' ').toLowerCase();
  for (const [re, icon, shape] of RULES) if (re.test(text)) return { icon, shape };
  if (c.kind === 'Node') return { icon: siLinux.path, shape: 'srv' };
  if (c.kind === 'Product') return { icon: Package, shape: 'srv' };
  if (c.kind === 'StatefulSet') return { icon: Database, shape: 'db' };
  if (c.kind === 'DaemonSet') return { icon: Server, shape: 'srv' };
  return { icon: Box, shape: 'box' };
}

export const kubernetesLogo = siKubernetes.path;
