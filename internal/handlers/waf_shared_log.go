package handlers

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var wafServerIDKey = []byte(`"server_id":"`)

// wafLogHost is the entry's server_id, caddy puts the request host there without the port
func wafLogHost(line []byte) string {
	i := bytes.Index(line, wafServerIDKey)
	if i < 0 {
		return ""
	}
	rest := line[i+len(wafServerIDKey):]
	j := bytes.IndexByte(rest, '"')
	if j < 0 {
		return ""
	}
	return string(rest[:j])
}

// wafEntryOf keeps the all.log entries of one domain, the template serves the domain and its www.
func wafEntryOf(domain string) func([]byte) bool {
	return func(line []byte) bool {
		h := wafLogHost(line)
		return h != "" && (strings.EqualFold(h, domain) || strings.EqualFold(h, "www."+domain))
	}
}

// wafScanBackward hands fn the non-empty lines of a file from the last one up until fn says stop
func wafScanBackward(path string, fn func(line []byte) (stop bool)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return
	}
	const blockSize = 64 * 1024
	var rest []byte
	for pos := info.Size(); pos > 0; {
		size := int64(blockSize)
		if size > pos {
			size = pos
		}
		pos -= size
		buf := make([]byte, size)
		if _, err := f.ReadAt(buf, pos); err != nil {
			return
		}
		lines := bytes.Split(append(buf, rest...), []byte("\n"))
		// first piece may be cut in half, keep it for the next block
		rest = lines[0]
		if pos == 0 {
			rest = nil
		} else {
			lines = lines[1:]
		}
		for i := len(lines) - 1; i >= 0; i-- {
			if l := bytes.TrimSpace(lines[i]); len(l) > 0 && fn(l) {
				return
			}
		}
	}
}

// wafDomainLogTails is up to max of each domain's newest entries, all.log is read once for all of them, then each per-domain log older versions wrote
func wafDomainLogTails(domains []string, max int) map[string][][]byte {
	out := map[string][][]byte{}
	want := map[string]string{}
	for _, d := range domains {
		want[strings.ToLower(d)] = d
	}
	full := 0
	if len(want) > 0 && max > 0 {
		wafScanBackward(filepath.Join(WAFLogDir, wafSharedLogName), func(line []byte) bool {
			h := strings.ToLower(wafLogHost(line))
			d, ok := want[h]
			if !ok && strings.HasPrefix(h, "www.") {
				d, ok = want[h[4:]]
			}
			if ok && len(out[d]) < max {
				out[d] = append(out[d], append([]byte(nil), line...))
				if len(out[d]) == max {
					full++
				}
			}
			return full == len(want)
		})
	}
	for _, d := range domains {
		if len(out[d]) < max {
			out[d] = append(out[d], wafReadLogTail(filepath.Join(WAFLogDir, d+".log"), max-len(out[d]))...)
		}
	}
	return out
}

// wafPurgeShared drops one domain's entries from all.log in place, caddy keeps the file open for appending so it has to stay the same inode
func wafPurgeShared(domain string) error {
	f, err := os.OpenFile(filepath.Join(WAFLogDir, wafSharedLogName), os.O_RDWR, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	drop := wafEntryOf(domain)
	var kept bytes.Buffer
	dropped := false
	for _, l := range bytes.SplitAfter(data, []byte("\n")) {
		if t := bytes.TrimSpace(l); len(t) > 0 && drop(t) {
			dropped = true
			continue
		}
		kept.Write(l)
	}
	if !dropped {
		return nil
	}
	// lines caddy wrote while we filtered go back after the kept ones
	if st, err := f.Stat(); err == nil && st.Size() > int64(len(data)) {
		tail := make([]byte, st.Size()-int64(len(data)))
		if n, _ := f.ReadAt(tail, int64(len(data))); n > 0 {
			kept.Write(tail[:n])
		}
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err = f.WriteAt(kept.Bytes(), 0)
	return err
}
