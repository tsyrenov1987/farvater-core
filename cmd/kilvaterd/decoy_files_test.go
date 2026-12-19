package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// KV-06: what the decoy answers to a visitor without a key, set against what
// a stock nginx (1.29, server_tokens off) answered to the same requests over
// the same files on 19.12.2026.
func TestDecoyFilesAnswerLikeNginx(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		mod := time.Unix(0x6b26bb27, 0)
		os.Chtimes(p, mod, mod)
	}
	write("index.html", "<html><body>hello</body></html>\n")
	write("sub/index.html", "sub\n")
	write("s.css", "body{}\n")
	os.Mkdir(filepath.Join(dir, "empty"), 0o755)

	ts := httptest.NewServer(newNginxDecoy(&nginxFiles{root: http.Dir(dir), scheme: "http"}))
	defer ts.Close()
	host := strings.TrimPrefix(ts.URL, "http://")
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	const page = "<html><body>hello</body></html>\n"
	const etag = `"6b26bb27-20"`
	for _, tc := range []struct {
		path string
		hdr  [2]string
		code int
		body string
		want map[string]string // "" is a header that must be absent
	}{
		{"/index.html", [2]string{}, 200, page, map[string]string{
			"Content-Type": "text/html", "Etag": etag, "Accept-Ranges": "bytes", "Location": ""}},
		{"/", [2]string{}, 200, page, map[string]string{"Content-Type": "text/html", "Etag": etag}},
		{"/s.css", [2]string{}, 200, "body{}\n", map[string]string{"Content-Type": "text/css", "Etag": `"6b26bb27-7"`}},
		{"/sub/index.html", [2]string{}, 200, "sub\n", nil},
		{"/", [2]string{"Range", "bytes=999999999-"}, 416, nginx416Body, map[string]string{
			"Content-Type": "text/html", "Content-Range": "bytes */32", "X-Content-Type-Options": "", "Etag": ""}},
		{"/", [2]string{"Range", "bytes=bad"}, 416, nginx416Body, nil},
		{"/", [2]string{"Range", "bytes=5-2"}, 416, nginx416Body, nil},
		{"/", [2]string{"Range", "bytes=0-3"}, 206, "<htm", map[string]string{
			"Content-Range": "bytes 0-3/32", "Accept-Ranges": "", "Etag": etag}},
		{"/", [2]string{"Range", "bytes=-5"}, 206, "tml>\n", map[string]string{"Content-Range": "bytes 27-31/32"}},
		{"/", [2]string{"Range", "bytes=0-1,4-5"}, 206,
			"\r\n--B\r\nContent-Type: text/html\r\nContent-Range: bytes 0-1/32\r\n\r\n<h" +
				"\r\n--B\r\nContent-Type: text/html\r\nContent-Range: bytes 4-5/32\r\n\r\nl>\r\n--B--\r\n",
			map[string]string{"Content-Length": "196"}},
		{"/sub", [2]string{}, 301, nginx301Body, map[string]string{
			"Content-Type": "text/html", "Location": "http://" + host + "/sub/"}},
		{"/sub?a=1", [2]string{}, 301, nginx301Body, map[string]string{"Location": "http://" + host + "/sub/?a=1"}},
		{"/empty/", [2]string{}, 403, nginx403Body, nil},
		{"/nofile", [2]string{}, 404, nginx404Body, nil},
		{"/index.html/", [2]string{}, 404, nginx404Body, nil},
		{"/", [2]string{"If-None-Match", etag}, 304, "", map[string]string{"Etag": etag, "Content-Type": ""}},
		{"/", [2]string{"If-None-Match", `"zz"`}, 200, page, nil},
		{"/", [2]string{"If-Modified-Since", "Sat, 19 Dec 2026 17:13:11 GMT"}, 304, "", nil},
		{"/", [2]string{"If-Modified-Since", "Sat, 19 Dec 2037 00:00:00 GMT"}, 200, page, nil},
	} {
		req, _ := http.NewRequest("GET", ts.URL+tc.path, nil)
		req.Header.Set("Accept-Encoding", "identity")
		if tc.hdr[0] != "" {
			req.Header.Set(tc.hdr[0], tc.hdr[1])
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		name := tc.path + " " + tc.hdr[0] + " " + tc.hdr[1]
		body := string(b)
		if ct := res.Header.Get("Content-Type"); strings.HasPrefix(ct, "multipart/byteranges; boundary=") {
			body = strings.ReplaceAll(body, strings.TrimPrefix(ct, "multipart/byteranges; boundary="), "B")
		}
		if res.StatusCode != tc.code || body != tc.body {
			t.Errorf("%s: %d %q, want %d %q", name, res.StatusCode, body, tc.code, tc.body)
		}
		if got := res.Header.Get("Server"); got != "nginx" {
			t.Errorf("%s: Server %q", name, got)
		}
		for k, v := range tc.want {
			if got := res.Header.Get(k); got != v {
				t.Errorf("%s: %s %q, want %q", name, k, got, v)
			}
		}
	}
}
