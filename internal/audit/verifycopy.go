package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"sort"
)

// IDRange is an inclusive run of audit event ids.
type IDRange struct{ From, To int64 }

// CopyResult is the verdict on a remote copy of the audit log.
type CopyResult struct {
	Events   int       // distinct audit events found
	First    int64     // lowest id found
	Last     int64     // highest id found
	Missing  []IDRange // ids absent between First and Last (only when no event is broken)
	Skipped  int       // non-blank lines that are not audit events
	BrokenAt int64     // lowest id with a hash/chain mismatch or a conflicting duplicate; 0 when none
}

// VerifyCopy checks a remote copy of the audit log, such as a collector's file of syslog
// lines. A line counts as an audit event only if, taken from its first '{', it parses as
// JSON with a non-zero id and non-empty hash and prev_hash; other lines are skipped and
// counted. Identical duplicates (at-least-once delivery) count once; the same id with two
// different lines is a conflict and reported as broken. Events are verified in id order
// by VerifyNDJSON, and ids missing between the lowest and highest are listed.
func VerifyCopy(r io.Reader) (CopyResult, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 64*1024*1024)
	var res CopyResult
	lines := map[int64][]byte{}
	var conflict int64
	for sc.Scan() {
		raw := sc.Bytes()
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		i := bytes.IndexByte(raw, '{')
		if i < 0 {
			res.Skipped++
			continue
		}
		var el struct {
			ID       int64  `json:"id"`
			Hash     string `json:"hash"`
			PrevHash string `json:"prev_hash"`
		}
		if json.Unmarshal(raw[i:], &el) != nil || el.ID == 0 || el.Hash == "" || el.PrevHash == "" {
			res.Skipped++
			continue
		}
		ev := bytes.TrimSpace(raw[i:])
		if prev, dup := lines[el.ID]; dup {
			if !bytes.Equal(prev, ev) && (conflict == 0 || el.ID < conflict) {
				conflict = el.ID
			}
			continue
		}
		lines[el.ID] = append([]byte(nil), ev...)
	}
	if err := sc.Err(); err != nil {
		return res, err
	}
	if len(lines) == 0 {
		return res, nil
	}
	ids := make([]int64, 0, len(lines))
	for id := range lines {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(a, b int) bool { return ids[a] < ids[b] })
	var buf bytes.Buffer
	for _, id := range ids {
		buf.Write(lines[id])
		buf.WriteByte('\n')
	}
	res.Events, res.First, res.Last = len(ids), ids[0], ids[len(ids)-1]
	ok, at, err := VerifyNDJSON(&buf)
	if err != nil {
		return res, err
	}
	if !ok {
		res.BrokenAt = at
	}
	if conflict != 0 && (res.BrokenAt == 0 || conflict < res.BrokenAt) {
		res.BrokenAt = conflict
	}
	if res.BrokenAt != 0 {
		return res, nil
	}
	for k := 1; k < len(ids); k++ {
		if ids[k] != ids[k-1]+1 {
			res.Missing = append(res.Missing, IDRange{ids[k-1] + 1, ids[k] - 1})
		}
	}
	return res, nil
}
