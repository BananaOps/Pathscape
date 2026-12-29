package feeds

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func TestParseEPSS(t *testing.T) {
	csv := "#model_version:v1,score_date:2026-01-01\ncve,epss,percentile\nCVE-0000-0001,0.5,0.9\ncve-0000-0001,0.4,0.8\n"
	var gz bytes.Buffer
	z := gzip.NewWriter(&gz)
	z.Write([]byte(csv))
	z.Close()
	for name, in := range map[string]string{"plain": csv, "gzip": gz.String()} {
		version, list, err := ParseEPSS(strings.NewReader(in))
		if err != nil || version != "model_version:v1,score_date:2026-01-01" || len(list) != 1 || list[0].Score != 0.5 {
			t.Errorf("%s: %q %+v %v", name, version, list, err)
		}
	}
	if _, _, err := ParseEPSS(strings.NewReader("cve,epss,percentile\nCVE-1,2,0.5\n")); err == nil {
		t.Error("a probability above 1 must be refused")
	}
}

func TestParseKEV(t *testing.T) {
	_, list, err := ParseKEV(strings.NewReader(`{"catalogVersion":"1","count":1,"vulnerabilities":[{"cveID":"cve-0000-0001","dateAdded":"2026-01-01","knownRansomwareCampaignUse":"Known"}]}`))
	if err != nil || len(list) != 1 || list[0].CVE != "CVE-0000-0001" || !list[0].Ransomware || list[0].DueDate != nil {
		t.Fatalf("%+v %v", list, err)
	}
	if _, _, err := ParseKEV(strings.NewReader(`{"count":2,"vulnerabilities":[]}`)); err == nil {
		t.Error("a cut catalogue must be refused")
	}
}
