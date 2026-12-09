package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
)

// VerifyCopy checks a remote copy of the audit log, such as a collector's file of syslog
// lines. Each non-empty line is taken from its first '{' to the end, so raw RFC 5424 lines
// and files with a collector prefix both work, and the result goes to VerifyNDJSON.
// Duplicate events (at-least-once delivery) verify fine and count once. It returns the
// number of distinct events when the copy verifies, or the id of the first broken event.
func VerifyCopy(r io.Reader) (ok bool, events int, brokenAt int64, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 64*1024*1024)
	var buf bytes.Buffer
	seen := map[int64]struct{}{}
	for sc.Scan() {
		line := sc.Bytes()
		i := bytes.IndexByte(line, '{')
		if i < 0 {
			continue
		}
		buf.Write(line[i:])
		buf.WriteByte('\n')
		var id struct {
			ID int64 `json:"id"`
		}
		if json.Unmarshal(line[i:], &id) == nil {
			seen[id.ID] = struct{}{}
		}
	}
	if err := sc.Err(); err != nil {
		return false, 0, 0, err
	}
	ok, brokenAt, err = VerifyNDJSON(&buf)
	return ok, len(seen), brokenAt, err
}
