package products

import "testing"

func TestCatalogueMatch(t *testing.T) {
	c, err := LoadCatalogue("")
	if err != nil {
		t.Fatal(err)
	}
	for image, want := range map[string]string{
		"docker.io/grafana/grafana:13.4.1":                              "Grafana 13.4.1 ",
		"registry.example.com/mirror/jenkins/jenkins:2.568.3-lts-jdk21": "Jenkins 2.568.3 lts",
		"jenkins/jenkins:2.570-jdk21":                                   "Jenkins 2.570 -",
		"traefik:v3.8.3":                                                "Traefik 3.8.3 ",
		"public.ecr.aws/bitnami/rabbitmq:3.12.0-debian-11-r0":           "RabbitMQ 3.12.0 ",
		"sonatype/nexus3:3.82.0-java17-ubi@sha256:abc":                  "Nexus Repository 3.82.0 ",
		"grafana/grafana:latest":                                        "",
		"example/grafana:1.0":                                           "",
		"grafana/grafana-image-renderer:3.0":                            "",
	} {
		got := ""
		if m, ok := c.Match(image); ok {
			got = m.Entry.Name + " " + m.Version + " " + m.Edition
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", image, got, want)
		}
	}
	for _, bad := range []string{"widget", "a:ac me:w", "x:y:z:w"} {
		if _, err := ParseProduct(bad); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}
