package scan

import (
	"context"
	"fmt"

	"hullcheck/model"
)

// noRoom says which disk is too full, and for what.
type noRoom struct {
	disk             string
	free, need, keep uint64
}

func (e noRoom) Error() string {
	s := fmt.Sprintf("The disk of %s has %s free. %s must stay free", e.disk, size(e.free), size(e.keep))
	if e.need > 0 {
		s += fmt.Sprintf(", and the next step needs %s", size(e.need))
	}
	return s + "."
}
func (noRoom) Is(target error) bool { return target == ErrNoRoom }

func size(n uint64) string {
	if n >= 10e9 {
		return fmt.Sprintf("%d GB", n/1e9)
	}
	return fmt.Sprintf("%.3g GB", float64(n)/1e9)
}

// Need is the room a step takes: unpacking up to twice the image, the
// vulnerability list 5 GB because the old one stays until the new one is
// ready, a test copy what it may write.
func Need(step string, imageSize int64, set model.Settings) uint64 {
	switch step {
	case "unpack", "fetch":
		return 2 * uint64(imageSize)
	case "update":
		return 5e9
	case "copy":
		return uint64(set.TestMaxMB) * 1e6
	}
	return 0
}

// room checks every disk a step could fill, before it starts.
func (s *Scanner) room(ctx context.Context, step string, imageSize int64) error {
	set, err := s.s.Settings()
	if err != nil {
		return err
	}
	keep, need := uint64(set.KeepFreeGB)*1e9, Need(step, imageSize, set)
	free, err := s.w.FreeWork(ctx)
	if err != nil {
		return err
	}
	docker := uint64(0)
	if step == "copy" {
		docker, need = need, 0
	}
	for _, d := range []noRoom{{"the work folder", free, need, keep}, {"appdata", s.FreeData(), 0, keep}, {"Docker's storage", s.FreeDocker(), docker, keep}} {
		if d.free < d.need+d.keep {
			return d
		}
	}
	return nil
}
