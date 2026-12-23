package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"time"
)

// update fetches the newest vulnerability list. Until it is complete the old
// one stays in use.
func update(ctx context.Context, keep uint64) (any, error) {
	tmp, done, err := tempDir()
	if err != nil {
		return nil, err
	}
	defer done()
	err = tool(ctx, keep, tmp, func(*exec.Cmd) {}, "grype", "db", "update")
	if err != nil {
		tidyDB(work + "/db")
		return nil, err
	}
	var b bytes.Buffer
	if err := tool(ctx, 0, "/tmp", func(c *exec.Cmd) { c.Stdout = &b }, "grype", "db", "status", "-o", "json"); err != nil {
		return nil, err
	}
	var v struct {
		Built time.Time `json:"built"`
	}
	if err := json.Unmarshal(b.Bytes(), &v); err != nil {
		return nil, err
	}
	return v, nil
}

// tidyDB removes half-made lists: the finished one is in a folder named by a number.
func tidyDB(dir string) {
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		if strings.Trim(e.Name(), "0123456789") != "" {
			os.RemoveAll(dir + "/" + e.Name())
		}
	}
}
