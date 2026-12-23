// hullcheck checks the images of the containers on this server for known
// vulnerabilities, test-runs a sealed copy of each, and shows what to deal
// with first.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"hullcheck/alerts"
	"hullcheck/demo"
	"hullcheck/dock"
	"hullcheck/model"
	"hullcheck/scan"
	"hullcheck/store"
	"hullcheck/web"
	"hullcheck/worker"
)

var version = "dev"

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("hullcheck ")
	mode := "serve"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	var err error
	switch mode {
	case "serve":
		err = serve()
	case "demo":
		err = demoPage()
	case "worker":
		os.Exit(worker.Main(os.Args[2:]))
	case "version":
		os.Stdout.WriteString(version + "\n")
	default:
		err = errors.New("unknown command " + mode)
	}
	if err != nil {
		log.Fatal(err)
	}
}

// listen serves h until the program is told to stop.
func listen(ctx context.Context, h http.Handler) error {
	srv := &http.Server{Addr: env("LISTEN", ":8087"), Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	log.Printf("%s listening on %s", version, srv.Addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// demoPage serves the page with invented containers. A second argument picks
// a situation: first, empty, docker, oldlist, noroom or login.
func demoPage() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	state := ""
	if len(os.Args) > 2 {
		state = os.Args[2]
	}
	d, err := demo.New(state)
	if err != nil {
		return err
	}
	d.Hosts = os.Getenv("ALLOWED_HOSTS")
	return listen(ctx, web.New(d))
}

// serve is the program proper: it watches Docker, scans, warns, and shows
// the page.
func serve() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	data := env("DATA", "/data")
	st, err := store.Open(filepath.Join(data, "hullcheck.db"))
	if err != nil {
		return fmt.Errorf("the data folder %s cannot be used by user %d: %w", data, os.Getuid(), err)
	}
	defer st.Close()
	id, err := instance(st)
	if err != nil {
		return err
	}
	settings := func() model.Settings {
		g, err := st.Settings()
		if err != nil {
			log.Print("settings: ", err)
		}
		return g
	}
	docker := dock.New(env("DOCKER_SOCKET", "/var/run/docker.sock"), id)
	image := func() string { return env("HULLCHECK_IMAGE", docker.SelfImage(ctx)) }
	freeData := func() uint64 { return worker.Free(data) }
	freeDocker := func() uint64 { return worker.Free("/") } // this container's own disk is Docker's storage
	crew := &scan.Crew{Docker: docker, Image: image, Folder: func() string { return settings().WorkFolder },
		Keep: func() uint64 { return uint64(settings().KeepFreeGB) * 1e9 }}
	s := scan.New(docker, crew, scan.NewTester(docker, image, freeDocker), st, time.Now)
	s.FreeData, s.FreeDocker = freeData, freeDocker
	s.Start(ctx)
	a := &alerts.Alerts{Store: st, Live: s.State, Now: time.Now, Send: alerts.Deliver}
	go a.Run(ctx)

	usage := func(p string) func() [2]uint64 {
		return func() [2]uint64 { free, total := worker.Usage(p); return [2]uint64{free, total} }
	}
	err = listen(ctx, web.New(web.Deps{Store: st, Scanner: s, Now: time.Now, Version: version, Hosts: os.Getenv("ALLOWED_HOSTS"),
		Disks: crew.Disks, DataSource: worker.SourceOf(data), FreeData: usage(data), FreeDocker: usage("/"),
		CheckWebhook: alerts.Validate, TestAlert: alerts.Test}))
	stop()
	s.Wait()
	return err
}

// instance is the mark on every container this installation starts; only
// containers with that mark are ever stopped or removed.
func instance(st *store.Store) (string, error) {
	id, err := st.Get("instance")
	if err != nil || id != "" {
		return id, err
	}
	b := make([]byte, 8)
	rand.Read(b)
	id = hex.EncodeToString(b)
	return id, st.Set("instance", id)
}
