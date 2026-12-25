package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// nginxFiles serves the decoy site's files the way a stock nginx does. Go's
// http.FileServer under an nginx face gave itself away to anyone without a
// key (KV-06): /index.html answered 301 to "./", a range past the end came as
// a text/plain 416 with Go's own words, a directory without the slash as a
// 301 with no body and a relative Location, one without an index as a
// listing, and a page as "text/html; charset=utf-8" with no ETag. Each answer
// here was set against a real nginx (1.29, server_tokens off) asked the same.
type nginxFiles struct {
	root   http.Dir
	scheme string // of the front proxy, for the Location of a redirect
}

const (
	nginx301Body = "<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n<center><h1>301 Moved Permanently</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
	nginx416Body = "<html>\r\n<head><title>416 Requested Range Not Satisfiable</title></head>\r\n<body>\r\n<center><h1>416 Requested Range Not Satisfiable</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
)

// nginxTypes is nginx's mime.types for what a site holds; the rest is
// application/octet-stream, its default_type. No charset: nginx adds none
// unless told to.
var nginxTypes = map[string]string{
	".html": "text/html", ".htm": "text/html", ".shtml": "text/html", ".css": "text/css", ".xml": "text/xml",
	".gif": "image/gif", ".jpeg": "image/jpeg", ".jpg": "image/jpeg", ".js": "application/javascript",
	".txt": "text/plain", ".png": "image/png", ".svg": "image/svg+xml", ".svgz": "image/svg+xml",
	".webp": "image/webp", ".avif": "image/avif", ".ico": "image/x-icon", ".bmp": "image/x-ms-bmp",
	".woff": "font/woff", ".woff2": "font/woff2", ".json": "application/json", ".pdf": "application/pdf",
	".zip": "application/zip", ".wasm": "application/wasm", ".mp4": "video/mp4", ".webm": "video/webm",
	".mp3": "audio/mpeg", ".ogg": "audio/ogg", ".rss": "application/rss+xml", ".atom": "application/atom+xml",
	".ttf": "application/octet-stream", ".map": "application/octet-stream",
	".webmanifest": "application/octet-stream",
}

// nginxBoundary numbers multipart answers as nginx does, one after another.
var nginxBoundary atomic.Uint64

func (f *nginxFiles) error(w http.ResponseWriter, r *http.Request, code int, body string) {
	w.Header().Del("Cache-Control")
	writeNginxError(w, code, body, r.Method == http.MethodHead)
}

func (f *nginxFiles) notFound(w http.ResponseWriter, r *http.Request, err error) {
	if os.IsPermission(err) {
		f.error(w, r, http.StatusForbidden, nginx403Body)
		return
	}
	f.error(w, r, http.StatusNotFound, nginx404Body)
}

func (f *nginxFiles) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	upath := r.URL.Path
	if !strings.HasPrefix(upath, "/") {
		upath = "/" + upath
	}
	name := path.Clean(upath)
	slash := strings.HasSuffix(upath, "/")
	file, err := f.root.Open(name)
	if err != nil {
		f.notFound(w, r, err)
		return
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil {
		f.notFound(w, r, err)
		return
	}
	if st.IsDir() {
		if !slash {
			loc := f.scheme + "://" + r.Host + r.URL.EscapedPath() + "/"
			if r.URL.RawQuery != "" {
				loc += "?" + r.URL.RawQuery
			}
			w.Header().Set("Location", loc)
			f.error(w, r, http.StatusMovedPermanently, nginx301Body)
			return
		}
		name = path.Join(name, "index.html")
		index, err := f.root.Open(name)
		if err != nil {
			f.error(w, r, http.StatusForbidden, nginx403Body) // no index, no listing
			return
		}
		defer index.Close()
		if st, err = index.Stat(); err != nil || st.IsDir() {
			f.error(w, r, http.StatusForbidden, nginx403Body)
			return
		}
		file = index
	} else if slash {
		f.error(w, r, http.StatusNotFound, nginx404Body) // a file is not a directory
		return
	}

	size, mod := st.Size(), st.ModTime().UTC().Truncate(time.Second)
	ctype := nginxTypes[strings.ToLower(path.Ext(name))]
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	lastMod := mod.Format(http.TimeFormat)
	etag := fmt.Sprintf(`"%x-%x"`, mod.Unix(), size)
	h := w.Header()
	h.Set("Last-Modified", lastMod)
	h.Set("ETag", etag)

	// nginx's not-modified filter: every validator sent must match, and the
	// date must be the file's own, not merely a later one.
	ims, inm := r.Header.Get("If-Modified-Since"), r.Header.Get("If-None-Match")
	if ims != "" || inm != "" {
		fresh := true
		if ims != "" {
			t, err := http.ParseTime(ims)
			fresh = err == nil && t.Equal(mod)
		}
		if fresh && inm != "" {
			fresh = etagListed(inm, etag)
		}
		if fresh {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}

	ranges, ok := []byteRange(nil), true
	if rh := r.Header.Get("Range"); len(rh) >= 6 && strings.EqualFold(rh[:6], "bytes=") {
		ifr := r.Header.Get("If-Range")
		if ifr == "" || ifr == etag || ifr == lastMod {
			ranges, ok = parseNginxRanges(rh[6:], size)
		}
	}
	if !ok {
		h.Del("Last-Modified")
		h.Del("ETag")
		h.Set("Content-Range", "bytes */"+strconv.FormatInt(size, 10))
		f.error(w, r, http.StatusRequestedRangeNotSatisfiable, nginx416Body)
		return
	}
	head := r.Method == http.MethodHead
	switch len(ranges) {
	case 0:
		h.Set("Content-Type", ctype)
		h.Set("Content-Length", strconv.FormatInt(size, 10))
		h.Set("Accept-Ranges", "bytes")
		w.WriteHeader(http.StatusOK)
		if !head {
			io.CopyN(w, file, size)
		}
	case 1:
		rg := ranges[0]
		h.Set("Content-Type", ctype)
		h.Set("Content-Length", strconv.FormatInt(rg.end-rg.start, 10))
		h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", rg.start, rg.end-1, size))
		w.WriteHeader(http.StatusPartialContent)
		if !head {
			if _, err := file.Seek(rg.start, io.SeekStart); err == nil {
				io.CopyN(w, file, rg.end-rg.start)
			}
		}
	default:
		boundary := fmt.Sprintf("%020d", nginxBoundary.Add(1))
		// The parts' heads are made twice, not kept: a request may name
		// thousands of ranges, and nginx answers them all.
		partHead := func(rg byteRange) string {
			return "\r\n--" + boundary + "\r\nContent-Type: " + ctype + "\r\nContent-Range: bytes " +
				strconv.FormatInt(rg.start, 10) + "-" + strconv.FormatInt(rg.end-1, 10) + "/" + strconv.FormatInt(size, 10) + "\r\n\r\n"
		}
		total := int64(len("\r\n--" + boundary + "--\r\n"))
		for _, rg := range ranges {
			total += int64(len(partHead(rg))) + rg.end - rg.start
		}
		h.Set("Content-Type", "multipart/byteranges; boundary="+boundary)
		h.Set("Content-Length", strconv.FormatInt(total, 10))
		w.WriteHeader(http.StatusPartialContent)
		if head {
			return
		}
		for _, rg := range ranges {
			if _, err := io.WriteString(w, partHead(rg)); err != nil {
				return
			}
			if _, err := file.Seek(rg.start, io.SeekStart); err != nil {
				return
			}
			if _, err := io.CopyN(w, file, rg.end-rg.start); err != nil {
				return
			}
		}
		io.WriteString(w, "\r\n--"+boundary+"--\r\n")
	}
}

// etagListed reports whether an If-None-Match list names etag ("*" names any).
func etagListed(list, etag string) bool {
	for _, e := range strings.Split(list, ",") {
		e = strings.TrimPrefix(strings.TrimSpace(e), "W/")
		if e == "*" || e == etag {
			return true
		}
	}
	return false
}

type byteRange struct{ start, end int64 } // end is exclusive

// parseNginxRanges reads the specs after "bytes=" as nginx's range filter
// does. ok false is 416: a spec that is not one, or none that falls inside
// the file. No ranges and ok is the whole file: the ranges ask for more than
// the file holds.
func parseNginxRanges(s string, size int64) (ranges []byteRange, ok bool) {
	var sum int64
	for _, spec := range strings.Split(s, ",") {
		spec = strings.TrimSpace(spec)
		a, b, found := strings.Cut(spec, "-")
		if !found {
			return nil, false
		}
		a, b = strings.TrimSpace(a), strings.TrimSpace(b)
		var start, end int64
		switch {
		case a == "":
			n, err := strconv.ParseUint(b, 10, 62)
			if err != nil {
				return nil, false
			}
			start, end = size-int64(n), size
			if start < 0 {
				start = 0
			}
		default:
			n, err := strconv.ParseUint(a, 10, 62)
			if err != nil {
				return nil, false
			}
			start, end = int64(n), size
			if b != "" {
				m, err := strconv.ParseUint(b, 10, 62)
				if err != nil {
					return nil, false
				}
				if int64(m) < size {
					end = int64(m) + 1
				}
			}
		}
		if start < end {
			ranges = append(ranges, byteRange{start, end})
			sum += end - start
		}
	}
	if len(ranges) == 0 {
		return nil, false
	}
	if sum > size {
		return nil, true
	}
	return ranges, true
}
