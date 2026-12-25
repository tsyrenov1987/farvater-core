package main

import (
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"

	"golang.org/x/net/http2/hpack"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// The HTTP-layer half of the server fingerprint, the counterpart of the TLS and
// HTTP/2 shaping (h2server.go). On the h2c path the TLS is the front proxy's
// OpenSSL and the HTTP/2 is kilvaterd's, shaped to a stock nginx's. But the
// static handler under it is Go's http.FileServer, whose HTTP responses are
// plainly Go, not nginx: no Server header, a text/plain "404 page not found"
// body for a miss, and 200 to a POST that nginx refuses on a static location.
// A request to a non-tunnel path reaches the decoy before any key is checked, so
// those responses are readable without a key and contradict the nginx below.
//
// nginxDecoy wraps the file handler so its responses match a stock nginx's: a
// bare "Server: nginx" header, nginx's HTML error pages, and 405 for methods
// other than GET and HEAD. It is applied only on the h2c path, where the rest of
// the stack is nginx; the direct-TLS path keeps the plain Go handler, since there
// the whole stack is Go and an nginx HTTP layer would be a fresh mismatch.

// nginx's stock error-page bodies (modern nginx, server_tokens off: a bare
// "nginx" footer, matching the bare Server header). CRLF line endings as nginx
// emits them.
const (
	nginx400Body = "<html>\r\n<head><title>400 Bad Request</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
	nginx404Body = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
	nginx403Body = "<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
	nginx405Body = "<html>\r\n<head><title>405 Not Allowed</title></head>\r\n<body>\r\n<center><h1>405 Not Allowed</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
)

// decoyAssetCache is the Cache-Control on the decoy site's static assets, as an
// nginx with an expires block for them sends. A CDN in front set to cache "same
// as origin" keeps only responses saying "public, max-age", so the site's
// images get served from its edges like any site's, while pages and the
// tunnel's own requests (whose paths end in no such extension) still go to us.
const decoyAssetCache = "public, max-age=86400"

// decoyAssets are the extensions decoyAssetCache applies to.
var decoyAssets = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".svg": true, ".ico": true,
	".css": true, ".js": true, ".woff": true, ".woff2": true,
}

// newNginxDecoy wraps a static file handler so its HTTP responses look like a
// stock nginx's.
func newNginxDecoy(files http.Handler) http.Handler {
	return &nginxDecoy{files: files}
}

type nginxDecoy struct{ files http.Handler }

func (d *nginxDecoy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "nginx")
	if r.Header.Get(h1OverHeader) != "" {
		// A split piece's head past nginx's room with no valid key: nginx
		// would have refused it as too large, and closed (h1OverHeader).
		if s, _ := r.Context().Value(shaperKey{}).(*settingsShaper); s != nil {
			s.refused.Store(true) // Close lingers, as after any refused head
		}
		status, body := nginxRefusalPage(http.StatusRequestHeaderFieldsTooLarge)
		w.Header().Set("Connection", "close")
		writeNginxError(w, status, body, r.Method == http.MethodHead)
		return
	}
	if r.ProtoMajor == 2 && !nginxH2Room(r) {
		status, body := http.StatusRequestHeaderFieldsTooLarge, "" // the shaper makes a GOAWAY of it
		s, _ := r.Context().Value(shaperKey{}).(*settingsShaper)
		if s != nil && s.hdr.keyed.Load() || len(r.Header[http.CanonicalHeaderKey(kilvater.SplitHeader+"0")]) > 0 {
			// The connection carries tunnels, or this is a split piece whose
			// key is not valid and a CDN's connection may: it is not ended
			// for this one request.
			status, body = nginxRefusalPage(status)
		}
		writeNginxError(w, status, body, r.Method == http.MethodHead)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if decoyAssets[strings.ToLower(path.Ext(r.URL.Path))] {
			w.Header().Set("Cache-Control", decoyAssetCache)
		}
		// Serve the file, but rewrite the Go handler's own error responses
		// (notably its text/plain 404) into nginx's HTML pages.
		d.files.ServeHTTP(&nginxErrorWriter{ResponseWriter: w, head: r.Method == http.MethodHead}, r)
	default:
		// nginx answers a static location only for GET and HEAD; anything else
		// is 405 Not Allowed.
		writeNginxError(w, http.StatusMethodNotAllowed, nginx405Body, r.Method == http.MethodHead)
	}
}

// nginx's room for an HTTP/2 request head, as on the nodes (ams1, 25.12.2026):
// a header past 8k on the wire, or 32k of them in all, ends the connection.
const (
	h2FieldMax = 8 << 10
	h2HeadMax  = 32 << 10
)

// nginxH2Room reports whether nginx has room for r's head. The tunnel's own
// requests, whose heads are longer (a split piece's 54 KB), do not come here.
func nginxH2Room(r *http.Request) bool {
	total := len(r.Method) + len(r.Host) + len(r.RequestURI)
	fits := func(s string) bool { // Huffman-coded when that is shorter
		return len(s) <= h2FieldMax || hpack.HuffmanEncodeLength(s) <= h2FieldMax
	}
	if !fits(r.RequestURI) {
		return false
	}
	for name, vals := range r.Header {
		for _, v := range vals {
			if total += len(name) + len(v); total > h2HeadMax {
				return false
			}
			if name == "Cookie" { // x/net has joined the fields it came in
				for _, c := range strings.Split(v, "; ") {
					if !fits(c) {
						return false
					}
				}
			} else if !fits(v) {
				return false
			}
		}
	}
	return total <= h2HeadMax
}

// writeNginxError sends one of nginx's stock error pages with its headers.
func writeNginxError(w http.ResponseWriter, code int, body string, head bool) {
	h := w.Header()
	h.Del("X-Content-Type-Options") // nginx does not send it; Go's http.Error does
	h.Set("Content-Type", "text/html")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(code)
	if !head {
		io.WriteString(w, body)
	}
}

// nginxErrorWriter intercepts the status the file handler writes: for the error
// statuses http.FileServer produces (404, 403) it substitutes nginx's HTML page
// and swallows the handler's own body; every other status (200 for a real file,
// 301 for a directory redirect, 304) passes straight through.
type nginxErrorWriter struct {
	http.ResponseWriter
	head        bool
	wroteHeader bool
	suppress    bool // an error body is being swallowed in favour of nginx's
}

func (w *nginxErrorWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	switch code {
	case http.StatusNotFound, http.StatusForbidden:
		body := nginx404Body
		if code == http.StatusForbidden {
			body = nginx403Body
		}
		h := w.Header()
		h.Del("X-Content-Type-Options")
		h.Del("Cache-Control") // nginx's expires skips error responses
		h.Set("Content-Type", "text/html")
		h.Set("Content-Length", strconv.Itoa(len(body)))
		w.ResponseWriter.WriteHeader(code)
		if !w.head {
			io.WriteString(w.ResponseWriter, body)
		}
		w.suppress = true
	default:
		w.ResponseWriter.WriteHeader(code)
	}
}

func (w *nginxErrorWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.suppress {
		return len(p), nil // the handler's own error body, dropped
	}
	return w.ResponseWriter.Write(p)
}
