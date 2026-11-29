package catalogue

import (
	"encoding/base64"
	"strings"
	"testing"
)

const l1 = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:33443?security=reality&encryption=none&pbk=cV6nKp-RGtPLOht6cg1Up0Tos0qaw8nITDsJCxOKvQk&fp=firefox&sni=www.example.com&sid=0123&flow=xtls-rprx-vision&type=tcp#a"
const l2 = "hysteria2://pw@203.0.113.11:8443?sni=www.example.com&obfs=salamander&obfs-password=x#b"

func TestParseBase64Subscription(t *testing.T) {
	body := base64.StdEncoding.EncodeToString([]byte(l1 + "\n" + l2 + "\nss://unsupported@x:1#c\n"))
	c, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Paths) != 2 || c.Paths[0].ID != "a" || c.Paths[1].Labels.Rail != "hy2" || !c.Paths[1].Labels.UDP {
		t.Fatalf("%+v", c.Paths)
	}
}

func TestParseJSONCatalogue(t *testing.T) {
	body := `{"v":1,"title":"t","paths":[{"id":"p1","uri":"` + l1 + `","labels":{"white":true,"budget_bytes":5}}],"probe_urls":["https://example.org/256k"],"priors":{"cell":{"p1":{"a":3,"b":1}}}}`
	c, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if c.Paths[0].Spec.ID != "p1" || c.Paths[0].Labels.Rail != "reality" || !c.Paths[0].Labels.White || c.Priors["cell"]["p1"].A != 3 {
		t.Fatalf("%+v", c)
	}
}

func TestMergePoolsPathsAndKeepsIDsApart(t *testing.T) {
	l3 := "hysteria2://pw@203.0.113.12:8443?sni=www.example.com#a"
	first, err := Parse([]byte(`{"v":1,"title":"one","paths":[{"uri":"` + l1 + `"}],"probe_urls":["https://example.org/1"],"priors":{"cell":{"a":{"a":3,"b":1}}},"feedback_url":"https://one.example/fb","refresh_sec":600}`))
	if err != nil {
		t.Fatal(err)
	}
	second, err := Parse([]byte(l3 + "\n" + l1 + "\n" + l2))
	if err != nil {
		t.Fatal(err)
	}
	second.Priors = map[string]map[string]Prior{"cell": {"a": {A: 7, B: 2}, "gone": {A: 1, B: 1}}}
	second.ProbeURLs = []string{"https://example.org/1", "https://example.org/2"}
	m := Merge([]*Catalogue{first, second})
	var ids []string
	for _, e := range m.Paths {
		if e.Spec.ID != e.ID {
			t.Fatalf("spec id %q for path %q", e.Spec.ID, e.ID)
		}
		ids = append(ids, e.ID)
	}
	// l1 is in both: once. Second's "a" (l3) clashes with first's "a": a#2, with its prior.
	if strings.Join(ids, ",") != "a,a#2,b" {
		t.Fatalf("ids %v", ids)
	}
	if m.Priors["cell"]["a"].A != 3 || m.Priors["cell"]["a#2"].A != 7 || len(m.Priors["cell"]) != 2 {
		t.Fatalf("priors %+v", m.Priors)
	}
	if m.Title != "one" || m.RefreshSec != 600 || m.FeedbackURL != "" || len(m.ProbeURLs) != 2 {
		t.Fatalf("%+v", m)
	}
	if Merge([]*Catalogue{first}).FeedbackURL != "https://one.example/fb" {
		t.Fatal("a single catalogue keeps its feedback URL")
	}
}

// A "#net=" line labels only the link after it, even when that link is skipped.
func TestNetHintLabelsTheNextLinkOnly(t *testing.T) {
	body := base64.StdEncoding.EncodeToString([]byte("#net=cell\n" + l1 + "\n#net=cell\nss://unsupported@x:1#c\n" + l2 + "\n"))
	c, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Paths) != 2 || c.Paths[0].Labels.Net != "cell" || c.Paths[1].Labels.Net != "" {
		t.Fatalf("paths %d, nets %q %q: want cell then none", len(c.Paths), c.Paths[0].Labels.Net, c.Paths[len(c.Paths)-1].Labels.Net)
	}
}

// A "#white" line marks only the link after it as an allow-listed entry, and
// stacks with "#net=" in either order.
func TestWhiteHintLabelsTheNextLinkOnly(t *testing.T) {
	body := base64.StdEncoding.EncodeToString([]byte("#net=cell\n#white\n" + l1 + "\n#white\nss://unsupported@x:1#c\n" + l2 + "\n"))
	c, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Paths) != 2 || !c.Paths[0].Labels.White || c.Paths[0].Labels.Net != "cell" || c.Paths[1].Labels.White {
		t.Fatalf("paths %d, labels %+v: want white+cell then plain", len(c.Paths), c.Paths)
	}
}

// A "#exit=" line names the country of the link after it only, upper-cased,
// and stacks with "#net=" and "#white"; a JSON catalogue carries it as labels.exit.
func TestExitHintLabelsTheNextLinkOnly(t *testing.T) {
	body := base64.StdEncoding.EncodeToString([]byte("#exit=se\n#net=cell\n#white\n" + l1 + "\n#exit=FI\nss://unsupported@x:1#c\n" + l2 + "\n"))
	c, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Paths) != 2 || c.Paths[0].Labels.Exit != "SE" || !c.Paths[0].Labels.White || c.Paths[0].Labels.Net != "cell" || c.Paths[1].Labels.Exit != "" {
		t.Fatalf("paths %d, labels %+v: want SE+white+cell then none", len(c.Paths), c.Paths)
	}
	j, err := Parse([]byte(`{"v":1,"title":"t","paths":[{"id":"a","uri":"` + l1 + `","labels":{"exit":"NL"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if j.Paths[0].Labels.Exit != "NL" {
		t.Fatalf("JSON labels %+v: want exit NL", j.Paths[0].Labels)
	}
}

// A "#group=" line names the group of the link after it only: the paths that
// come out at one address; a JSON catalogue carries it as labels.group.
func TestGroupLabelsTheNextLinkOnly(t *testing.T) {
	body := base64.StdEncoding.EncodeToString([]byte("#group=eu1-a\n#exit=nl\n" + l1 + "\n" + l2 + "\n"))
	c, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Paths) != 2 || c.Paths[0].Labels.Group != "eu1-a" || c.Paths[0].Labels.Exit != "NL" || c.Paths[1].Labels.Group != "" {
		t.Fatalf("paths %d, labels %+v: want group eu1-a then none", len(c.Paths), c.Paths)
	}
	j, err := Parse([]byte(`{"v":1,"title":"t","paths":[{"id":"a","uri":"` + l1 + `","labels":{"group":"g"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if j.Paths[0].Labels.Group != "g" {
		t.Fatalf("JSON labels %+v: want group g", j.Paths[0].Labels)
	}
}

// A "#control=" line replaces the client's control sites for the zone probe.
func TestControlProbesLine(t *testing.T) {
	c, err := Parse([]byte("#control=a.example, b.example,\n" + l1 + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.ControlProbes) != 2 || c.ControlProbes[0] != "a.example" || c.ControlProbes[1] != "b.example" {
		t.Fatalf("control probes %q", c.ControlProbes)
	}
	if len(c.Paths) != 1 {
		t.Fatalf("%d paths, want 1", len(c.Paths))
	}
}

// A "#lag=" line sets the answer-time rule; one out of bounds or malformed is
// ignored, and a merge keeps the first catalogue's.
func TestLagLine(t *testing.T) {
	c, err := Parse([]byte("#lag=150, 1.5, 60\n" + l1 + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Lag == nil || *c.Lag != (Lag{Ms: 150, Factor: 1.5, GapMs: 60}) || len(c.Paths) != 1 {
		t.Fatalf("lag %+v, %d paths", c.Lag, len(c.Paths))
	}
	for _, bad := range []string{"10,1.5,60", "150,1.0,60", "150,1.5,5", "150,1.5", "a,b,c", "150,NaN,60", "9999,1.5,60"} {
		b, err := Parse([]byte("#lag=" + bad + "\n" + l1 + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if b.Lag != nil {
			t.Fatalf("#lag=%s taken as %+v", bad, b.Lag)
		}
	}
	if m := Merge([]*Catalogue{c, {Paths: c.Paths}}); m.Lag == nil || m.Lag.Ms != 150 {
		t.Fatalf("merged lag %+v", m.Lag)
	}
}

// "#rupaths=" and "#rudirect=" lines carry names, cleaned; a bare zone is
// dropped (it would send a whole zone one way), and a merge keeps the first's.
func TestRuLines(t *testing.T) {
	c, err := Parse([]byte("#rupaths=Blocked.example.ru., ru, ,a b.ru\n#rudirect=bank.example.com\n" + l1 + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RuPaths) != 1 || c.RuPaths[0] != "blocked.example.ru" || len(c.RuDirect) != 1 || c.RuDirect[0] != "bank.example.com" {
		t.Fatalf("ru paths %q, ru direct %q", c.RuPaths, c.RuDirect)
	}
	if len(c.Paths) != 1 {
		t.Fatalf("%d paths, want 1", len(c.Paths))
	}
	m := Merge([]*Catalogue{c, {Paths: c.Paths, RuPaths: []string{"other.ru"}}})
	if len(m.RuPaths) != 1 || m.RuPaths[0] != "blocked.example.ru" || len(m.RuDirect) != 1 {
		t.Fatalf("merged ru paths %q, ru direct %q", m.RuPaths, m.RuDirect)
	}
}
