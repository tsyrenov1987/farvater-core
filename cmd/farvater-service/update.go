//go:build windows || darwin

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tsyrenov1987/farvater-core/desktop"
	"github.com/tsyrenov1987/farvater-core/selfupdate"
	"github.com/tsyrenov1987/farvater-core/service"
)

var (
	updateDir = filepath.Join(desktop.StateDir, "update")
	// specFile, when there is one, takes the place of the built-in address and
	// key of the updates. Like reqFile it is in the folder only the machine and
	// administrators write to; the tests of a real installation put one there.
	specFile = filepath.Join(desktop.StateDir, "update-spec")
)

// newUpdater: app is where this service's app is, "" when it cannot be replaced.
func newUpdater(app string, logf func(string, ...any)) *selfupdate.Updater {
	spec := selfupdate.Spec
	if b, err := os.ReadFile(specFile); err == nil {
		spec = strings.TrimSpace(string(b))
	}
	return selfupdate.New(selfupdate.Config{
		Dir: updateDir, Version: service.Version, Platform: selfupdate.Platform(), App: app, Spec: spec, Start: startAlone, Logf: logf,
	})
}

// desk answers the window: the updates' requests here, the rest is the session's.
type desk struct {
	s *service.Session
	u *selfupdate.Updater
}

func (d desk) handle(line []byte) []byte {
	var r struct {
		Op string `json:"op"`
	}
	_ = json.Unmarshal(line, &r)
	switch r.Op {
	case "update":
		b, _ := json.Marshal(d.u.Status())
		return b
	case "update-check": // now, not in six hours
		go func() { _ = d.u.Check(context.Background()) }()
		return []byte(`{"ok":true}`)
	case "update-apply":
		if err := d.u.Apply(); err != nil {
			b, _ := json.Marshal(map[string]any{"ok": false, "error": err.Error()})
			return b
		}
		return []byte(`{"ok":true}`)
	case "state":
		d.u.SawWindow()
	}
	return d.s.Handle(line)
}

// byUpdate is set for what the installing process runs, the installer and its
// "install" among them.
const byUpdate = "FARVATER_UPDATE"

// byHand does what "install" and "uninstall" do. Unless the installing process
// runs them a person does, and a job left over must not undo that.
func byHand(h selfupdate.Hand) error {
	if os.Getenv(byUpdate) != "" {
		return h.Do()
	}
	logf := appendLog(filepath.Join(desktop.StateDir, "update.log"))
	h.EndOther = endUpdater
	return selfupdate.ByHand(updateDir, newMachine(logf), logf, h)
}

// installing has worked when this very version answers; if not, the last
// update goes on, so as not to leave the person without a service.
func installing(install func() error) selfupdate.Hand {
	return selfupdate.Hand{Do: install, Works: answers, GoOn: func() {
		if _, err := startAlone(filepath.Join(updateDir, selfupdate.UpdaterName), selfupdate.RecoverCommand, updateDir); err != nil {
			appendLog(filepath.Join(desktop.StateDir, "update.log"))("update: %v", err)
		}
	}}
}

// removing has worked when "uninstall" says so. If not, nothing brings back at
// once what the person is removing.
func removing(uninstall func() error) selfupdate.Hand {
	return selfupdate.Hand{Do: uninstall, Works: func(err error) error { return err }}
}

// answers waits for this version to answer: that may take longer than
// "install" waits, on a slow computer much longer.
func answers(done error) (err error) {
	wait := 90 * time.Second
	if done != nil {
		wait = 20 * time.Second
	}
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		var v string
		if v, _, err = askService(); err == nil && v == service.Version {
			return nil
		} else if err == nil {
			err = fmt.Errorf("version %s answers", v)
		}
	}
	return err
}

// updateCommand is the copy of the service that puts a version in place.
func updateCommand(cmd string) error {
	if err := os.Setenv(byUpdate, "1"); err != nil {
		return err
	}
	logf := appendLog(filepath.Join(desktop.StateDir, "update.log"))
	if cmd == selfupdate.RecoverCommand {
		return selfupdate.Recover(updateDir, newMachine(logf), logf)
	}
	return selfupdate.Run(updateDir, newMachine(logf), logf)
}

// askService puts the installing process's questions to the running service.
func askService() (version string, st selfupdate.Status, err error) {
	var v struct {
		Text string `json:"text"`
	}
	if err = askOne("version", &v); err == nil {
		err = askOne("update", &st)
	}
	return v.Text, st, err
}

func askOne(op string, out any) error {
	c, err := dialService()
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, `{"op":"`+op+`"}`+"\n"); err != nil {
		return err
	}
	b, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}
