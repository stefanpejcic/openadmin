package handlers

import (
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// panelReloadPodman runs podman for applyPanelSettings, swapped out in tests
var panelReloadPodman = func(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "podman", args...).Output()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return strings.TrimSpace(string(out)), err
}

// how often and how long a started reload is checked
var panelReloadPoll, panelReloadWait = time.Second, 10 * time.Minute

// panelStatusFile is written by pid 1 in the container, its start time is in the name so one from before a restart doesn't count
const panelStatusFile = `"/run/openpanel.handover.$(cut -d' ' -f22 /proc/1/stat)"`

// panelHandoverStatus is "<ready|waiting|starting|failed> <number of switches> [reason]" from pid 1 in the container, empty before 2.0.39
func panelHandoverStatus() (state, count string, err error) {
	out, err := panelReloadPodman("exec", "openpanel", "sh", "-c", "cat "+panelStatusFile)
	if f := strings.Fields(out); err == nil && len(f) > 1 {
		return f[0], f[1], nil
	}
	return "", "", err
}

var errPanelCantReload = errors.New("openpanel can't switch on its own")

// signalPanelReload asks for the switch and returns the number of switches before it
func signalPanelReload() (string, error) {
	state, count, err := panelHandoverStatus()
	if err != nil {
		return "", err
	}
	if state == "" {
		return "", errPanelCantReload
	}
	// checked and signalled in one go, a HUP while the container is only starting would stop it
	_, err = panelReloadPodman("exec", "openpanel", "sh", "-c", "[ -s "+panelStatusFile+" ] && kill -HUP 1")
	return count, err
}

// tests wait for these
var panelReloadJobs sync.WaitGroup

// reloadPanel has OpenPanel start again with the saved settings next to the running one, users aren't interrupted, false when only a container restart can do it
func reloadPanel(flag string) bool {
	count, err := signalPanelReload()
	if errors.Is(err, context.DeadlineExceeded) {
		panelReloadJobs.Go(func() { retryPanelReload(flag) })
		return true
	}
	if err != nil {
		return false
	}
	panelReloadJobs.Go(func() { watchPanelReload(count, flag) })
	return true
}

// retryPanelReload keeps asking while podman is busy, an image build can block it for longer than one try
func retryPanelReload(flag string) {
	for start := time.Now(); time.Since(start) < panelReloadWait; {
		time.Sleep(panelReloadPoll)
		count, err := signalPanelReload()
		if err == nil {
			watchPanelReload(count, flag)
			return
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			break
		}
	}
	panelRestartNeeded(flag)
}

// watchPanelReload brings the restart banner back when OpenPanel didn't start with the new settings
func watchPanelReload(count, flag string) {
	for start := time.Now(); time.Since(start) < panelReloadWait; {
		time.Sleep(panelReloadPoll)
		state, now, err := panelHandoverStatus()
		if errors.Is(err, context.DeadlineExceeded) {
			continue
		}
		switch {
		case state == "failed":
			log.Print("OPENPANEL - didn't start with the new settings, the previous process keeps running")
			panelRestartNeeded(flag)
			return
		case state == "" || now != count:
			return
		}
	}
}

// panelRestartNeeded shows the banner, for changes only a container restart applies
func panelRestartNeeded(flag string) {
	if err := os.WriteFile(flag, []byte("Restart needed for OpenPanel service."), 0o644); err != nil {
		log.Printf("OPENPANEL - restart flag not written: %v", err)
	}
}

// applyPanelSettings makes saved settings apply in OpenPanel right away, older versions get the restart banner
func applyPanelSettings(flag string) bool {
	if reloadPanel(flag) {
		return true
	}
	panelRestartNeeded(flag)
	return false
}
