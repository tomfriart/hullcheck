// Package model holds the types the other packages share.
package model

import "time"

// Finding is one vulnerability in one package of an image.
type Finding struct {
	ID         string   `json:"id"`
	Aliases    []string `json:"aliases,omitempty"` // CVEs a vendor advisory covers
	Package    string   `json:"package"`
	Version    string   `json:"version"`
	Type       string   `json:"type"`
	Severity   string   `json:"severity"` // critical, high, medium, low or unrated
	FixState   string   `json:"fixState"` // fixed, not-fixed, wont-fix or empty
	FixVersion string   `json:"fixVersion,omitempty"`
	Exploited  bool     `json:"exploited,omitempty"`
	InUse      bool     `json:"inUse,omitempty"`
	EPSS       float64  `json:"epss,omitempty"`
	Past       string   `json:"past,omitempty"` // probably a false alarm: fixed in this version, and the package is newer
}

// Rank orders severities: critical 5, high 4, medium 3, unrated 2, low 1.
func Rank(sev string) int {
	switch sev {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "unrated":
		return 2
	case "low":
		return 1
	}
	return 0
}

// Container is a real container on this server, as Docker's list shows it.
type Container struct {
	Name      string    `json:"name"`
	ID        string    `json:"id"`
	Ref       string    `json:"ref"` // the image name it was started with
	ImageID   string    `json:"imageId"`
	State     string    `json:"state"`
	PrevImage string    `json:"prevImage,omitempty"`
	ChangedAt time.Time `json:"changedAt"`
	Born      time.Time `json:"-"` // when Docker made it; not kept
}

// Image is what Docker knows about an image.
type Image struct {
	ID          string    `json:"id"`
	Ref         string    `json:"ref"`
	RepoDigests []string  `json:"repoDigests"` // registry ids; none: built on this server
	Size        int64     `json:"size"`
	Created     time.Time `json:"created"`
	Declared    []string  `json:"declared,omitempty"` // folders the image declares as volumes
}

// Scan is the state of reading and matching one image.
type Scan struct {
	ImageID  string         `json:"imageId"`
	State    string         `json:"state"` // waiting, scanning, done, incomplete, failed or noroom
	Error    string         `json:"error,omitempty"`
	OS       string         `json:"os,omitempty"`
	Packages int            `json:"packages"`
	Types    map[string]int `json:"types,omitempty"`
	At       time.Time      `json:"at"`
}

// TestRun is what a sealed copy of an image did.
type TestRun struct {
	ImageID  string    `json:"imageId"`
	Outcome  string    `json:"outcome"` // ran, stopped_early, wrote_too_much or skipped
	User     string    `json:"user,omitempty"`
	LastLine string    `json:"lastLine,omitempty"`
	Ports    []int     `json:"ports,omitempty"`
	Loaded   []string  `json:"loaded,omitempty"`
	ExitCode int       `json:"exitCode"`
	Seconds  int       `json:"seconds"`
	At       time.Time `json:"at"`
}

// Newer is what is known about a newer image for the same name.
type Newer struct {
	ImageID string    `json:"imageId"` // the image in use
	State   string    `json:"state"`   // none, available, scanned, unknown or local
	Digest  string    `json:"digest,omitempty"`
	Error   string    `json:"error,omitempty"`
	At      time.Time `json:"at"`
}

// Smaller is a smaller edition of an image, such as redis:alpine.
type Smaller struct {
	ImageID string    `json:"imageId"`       // the image in use
	Ref     string    `json:"ref,omitempty"` // empty: there is none worth it
	Digest  string    `json:"digest,omitempty"`
	At      time.Time `json:"at"` // when the registry was asked
}

// Event is one line of the history page.
type Event struct {
	ID        int64     `json:"id"`
	At        time.Time `json:"at"`
	Kind      string    `json:"kind"`
	Container string    `json:"container,omitempty"`
	Text      string    `json:"text"`
}

// Settings are the choices on the settings page. The Discord address and the
// password are kept apart, because they are never shown again.
type Settings struct {
	WorkFolder  string   `json:"workFolder"`
	KeepFreeGB  int      `json:"keepFreeGB"`
	HistoryDays int      `json:"historyDays"`
	ScanNew     bool     `json:"scanNew"`
	DailyAt     string   `json:"dailyAt"`
	Stopped     bool     `json:"stopped"`
	Parallel    int      `json:"parallel"`
	NewerImages bool     `json:"newerImages"`
	TestRun     bool     `json:"testRun"`
	TestSeconds int      `json:"testSeconds"`
	TestMaxMB   int      `json:"testMaxMB"`
	SkipTest    []string `json:"skipTest"`
	Lowest      string   `json:"lowest"`
	Smaller     bool     `json:"smaller"`    // look for a smaller edition of an image
	AcceptDays  int      `json:"acceptDays"` // 0: accepted findings never return
	Exposed     []string `json:"exposed"`    // reachable from the internet
	AlertNow    string   `json:"alertNow"`   // critical, high or none
	SummaryAt   string   `json:"summaryAt"`
}

// Defaults are the settings of a new installation.
func Defaults() Settings {
	return Settings{KeepFreeGB: 10, HistoryDays: 90, ScanNew: true, DailyAt: "04:00", Stopped: true, Parallel: 2, NewerImages: true,
		TestRun: true, TestSeconds: 60, TestMaxMB: 1000, SkipTest: []string{}, Lowest: "medium", Smaller: true, AcceptDays: 90,
		Exposed: []string{}, AlertNow: "critical", SummaryAt: "08:00"}
}

// Info is what reading an image gives.
type Info struct {
	Packages int            `json:"packages"`
	Types    map[string]int `json:"types"`
	OS       string         `json:"os"`
	Created  time.Time      `json:"created,omitzero"` // only known of an image from a registry
}

// Disk is a disk of this server that could hold the work folder.
type Disk struct {
	Path   string `json:"path"`
	Source string `json:"source"`
	Free   uint64 `json:"free"`
	Total  uint64 `json:"total"`
	Array  bool   `json:"array,omitempty"`  // an Unraid array disk, slower
	Docker bool   `json:"docker,omitempty"` // Docker's own storage is on it
	Fast   bool   `json:"fast,omitempty"`   // an SSD
}

// Doubtful tells whether a finding is probably a false alarm. One that is used
// in attacks never is.
func (f Finding) Doubtful() bool { return f.Past != "" && !f.Exploited }

// Sure returns the findings that are probably not false alarms.
func Sure(fs []Finding) (out []Finding) {
	for _, f := range fs {
		if !f.Doubtful() {
			out = append(out, f)
		}
	}
	return out
}

// Distinct returns the different vulnerabilities, each with its highest severity.
func Distinct(fs []Finding) map[string]string {
	out := map[string]string{}
	for _, f := range fs {
		if Rank(f.Severity) > Rank(out[f.ID]) {
			out[f.ID] = f.Severity
		}
	}
	return out
}
