// Package worker is what hullcheck does inside its short-lived containers:
// read images, match vulnerabilities, keep the work folder, watch a test
// copy. Results go to standard output as JSON, reasons to standard error.
package worker

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// Exit codes the page knows the meaning of.
const (
	ExitNoRoom     = 75
	ExitIncomplete = 76
	ExitNoList     = 77
)

var (
	errNoRoom     = errors.New("stopped, because the disk would drop below the space to keep free")
	errIncomplete = errors.New("the image could not be read fully")
	errNoList     = errors.New("the package list of this image is not in the work folder")
)

const work = "/work"

// Main runs one worker mode and returns the exit code.
func Main(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "no worker mode given")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	fl := flag.NewFlagSet("worker", flag.ContinueOnError)
	id := fl.String("image-id", "", "")
	ref := fl.String("ref", "", "")
	keep := fl.Uint64("keep-free", 0, "")
	all := fl.Bool("all", false, "")
	if err := fl.Parse(args[1:]); err != nil {
		return 2
	}
	var out any
	var err error
	switch args[0] {
	case "disks":
		out, err = Disks("/host")
	case "init":
		err = Init(work)
	case "free":
		out = map[string]uint64{"free": Free(work)}
	case "sbom":
		out, err = sbom(ctx, *id, *keep)
	case "unpack":
		out, err = unpack(ctx, *id, *keep, os.Stdin)
	case "fetch":
		out, err = fetch(ctx, *id, *ref, *keep)
	case "match":
		var loaded []string
		if err = json.NewDecoder(os.Stdin).Decode(&loaded); err == nil {
			out, err = match(ctx, *id, loaded)
		}
	case "update":
		out, err = update(ctx, *keep)
	case "probe":
		probe(os.Stdout)
	case "clean":
		var ids []string
		if err = json.NewDecoder(os.Stdin).Decode(&ids); err == nil {
			err = Clean(work, ids, *all)
		}
	default:
		err = errors.New("unknown worker mode " + args[0])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		switch {
		case errors.Is(err, errNoRoom), errors.Is(err, syscall.ENOSPC):
			return ExitNoRoom
		case errors.Is(err, errIncomplete):
			return ExitIncomplete
		case errors.Is(err, errNoList):
			return ExitNoList
		}
		return 1
	}
	if out != nil {
		json.NewEncoder(os.Stdout).Encode(out)
	}
	return 0
}

// tool runs a scanner. While it runs, the work folder's disk is watched; when
// it gets too full the scanner is stopped and errNoRoom returned.
func tool(ctx context.Context, keep uint64, tmp string, prepare func(*exec.Cmd), name string, args ...string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	low := Guard(ctx, func() uint64 { return Free(work) }, keep, 2*time.Second, cancel)
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/tmp", "XDG_CACHE_HOME=/tmp/cache", "TMPDIR=" + tmp,
		"SYFT_CHECK_FOR_APP_UPDATE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false", "GRYPE_DB_CACHE_DIR=" + work + "/db",
		"GRYPE_DB_AUTO_UPDATE=false", "GRYPE_DB_VALIDATE_AGE=false"}
	var msg strings.Builder
	cmd.Stderr = &msg
	prepare(cmd)
	err := cmd.Run()
	if low() {
		return errNoRoom
	}
	if err != nil {
		if strings.Contains(msg.String(), "no space left on device") {
			return errNoRoom
		}
		return fmt.Errorf("%s: %s", name, reason(msg.String(), err))
	}
	return nil
}

// reason is the last error a scanner reported, or else its last words.
func reason(s string, err error) string {
	last := ""
	for _, l := range strings.Split(s, "\n") {
		if _, e, ok := strings.Cut(l, "ERROR "); ok {
			last = strings.TrimSpace(e)
		} else if strings.HasSuffix(last, ":") { // the reason follows on the next line
			last += " " + strings.TrimSpace(l)
		}
	}
	if last == "" {
		ls := strings.Split(strings.TrimSpace(s), "\n")
		last = strings.TrimSpace(ls[len(ls)-1])
	}
	if last == "" {
		return err.Error()
	}
	return last[:min(len(last), 300)]
}
