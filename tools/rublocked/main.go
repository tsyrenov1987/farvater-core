// Command rublocked writes the names in the Russian zones that Roskomnadzor
// blocks (switchboard/ru_blocked.txt): RuDirect sends the .ru, .su and .рф
// zones straight to the network, and a blocked site there answers with the
// provider's stub page or not at all, so these go over the paths instead.
// The source is Re:filter's domain lists (github.com/1andrevich/Re-filter-lists,
// a daily build from the registry and from what the community finds blocked):
//
//	curl -O https://raw.githubusercontent.com/1andrevich/Re-filter-lists/main/domains_all.lst
//	curl -O https://raw.githubusercontent.com/1andrevich/Re-filter-lists/main/community.lst
//	go run ./tools/rublocked switchboard/ru_blocked.txt domains_all.lst community.lst
//
// Names in the zones only are kept (elsewhere a name goes over the paths
// anyway), lower-case and IDNA-encoded as the lists give them; a name under
// one already kept is left out (the switchboard matches subdomains), and the
// rest are sorted one per line, which the switchboard searches in place.
package main

import (
	"bufio"
	"fmt"
	"os"
	"slices"
	"strings"
)

var zones = []string{".ru", ".su", ".xn--p1ai"}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: rublocked <out file> <list>...")
		os.Exit(2)
	}
	keep := map[string]bool{}
	for _, f := range os.Args[2:] {
		if err := read(f, keep); err != nil {
			fmt.Fprintln(os.Stderr, "rublocked:", err)
			os.Exit(1)
		}
	}
	var out []string
	for n := range keep {
		if !under(n, keep) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	if err := os.WriteFile(os.Args[1], []byte(strings.Join(out, "\n")+"\n"), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "rublocked:", err)
		os.Exit(1)
	}
	fmt.Printf("%d names\n", len(out))
}

func read(path string, keep map[string]bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		n := strings.Trim(strings.ToLower(strings.TrimSpace(sc.Text())), ".")
		if n == "" || strings.HasPrefix(n, "#") || strings.ContainsAny(n, " /*:\t") || !strings.Contains(n, ".") {
			continue
		}
		for _, z := range zones {
			if strings.HasSuffix(n, z) {
				keep[n] = true
				break
			}
		}
	}
	return sc.Err()
}

// under reports whether a parent of n is kept.
func under(n string, keep map[string]bool) bool {
	for i := strings.IndexByte(n, '.'); i >= 0; i = strings.IndexByte(n, '.') {
		n = n[i+1:]
		if keep[n] {
			return true
		}
	}
	return false
}
