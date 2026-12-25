package selfupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// The arguments the service's copy is started with, followed by the folder.
const (
	RunCommand     = "update-run"
	RecoverCommand = "update-recover"
)

const (
	jobFile    = "job.json"
	resultFile = "result.json"
	lockFile   = "lock"
)

// The phases of a job. Until installing nothing of the app has been touched.
const (
	preparing  = "preparing"
	installing = "installing"
)

type job struct {
	Version string `json:"version"`
	From    string `json:"from"`
	File    string `json:"file"`
	Want    File   `json:"want"`
	App     string `json:"app"`
	Phase   string `json:"phase"`
	Windows []int  `json:"windows"`
}

type result struct {
	Version string `json:"version"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}

func readResult(dir string) *result {
	b, err := os.ReadFile(filepath.Join(dir, resultFile))
	var r result
	if err != nil || json.Unmarshal(b, &r) != nil {
		return nil
	}
	return &r
}

// Machine is what putting a version in place takes on one system.
type Machine interface {
	// Prepare makes everything ready beside the app (the copy to go back to
	// among it) and changes nothing of the app.
	Prepare(file, version string) error
	// Windows lists whose windows are open: sessions on Windows, user ids on a Mac.
	Windows() []int
	// Install replaces the app and starts the new service.
	Install(file string) error
	// Open starts the app's window for each of who and says how many it started.
	Open(who []int) int
	// Ask reads the running service's version and updater status.
	Ask() (version string, st Status, err error)
	// Restore puts back what Prepare kept and starts the old service. It may
	// be called after an Install that did only a part, and twice.
	Restore() error
	// Clean removes what Prepare made.
	Clean()
}

var (
	serviceWait = time.Minute
	windowWait  = 3 * time.Minute // a cold start on an old disk is slow
	askEvery    = time.Second
)

// Run does the job in dir. Nil also when another process is doing it.
func Run(dir string, machine func(app string) Machine, logf func(string, ...any)) error {
	return locked(dir, func(j job) error {
		m := machine(j.App)
		if j.Phase != preparing {
			return takeBack(dir, j, m, errors.New("the installation was cut short"), logf)
		}
		logf("update %s -> %s", j.From, j.Version)
		err := checkFile(j.File, j.Want)
		if err == nil {
			err = m.Prepare(j.File, j.Version)
		}
		if err != nil {
			return finish(dir, j, m, fmt.Errorf("prepare: %w", err), logf)
		}
		j.Windows, j.Phase = m.Windows(), installing
		if err := writeJSON(filepath.Join(dir, jobFile), j); err != nil {
			return finish(dir, j, m, err, logf)
		}
		if err = m.Install(j.File); err != nil {
			err = fmt.Errorf("install: %w", err)
		} else {
			err = healthy(j, m)
		}
		if err != nil {
			return takeBack(dir, j, m, err, logf)
		}
		return finish(dir, j, m, nil, logf)
	})
}

// Recover ends a job no process is doing any more.
func Recover(dir string, machine func(app string) Machine, logf func(string, ...any)) error {
	return locked(dir, func(j job) error {
		m := machine(j.App)
		if j.Phase == preparing {
			// Nothing was changed: the version is offered again.
			m.Clean()
			return os.Remove(filepath.Join(dir, jobFile))
		}
		return takeBack(dir, j, m, errors.New("the installation was cut short"), logf)
	})
}

// locked reads the job once this process alone may do it.
func locked(dir string, do func(job) error) error {
	release, err := lock(filepath.Join(dir, lockFile))
	if err != nil {
		return nil // another process has it
	}
	defer release()
	b, err := os.ReadFile(filepath.Join(dir, jobFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var j job
	if err := json.Unmarshal(b, &j); err != nil {
		_ = os.Remove(filepath.Join(dir, jobFile))
		return err
	}
	return do(j)
}

// healthy: the new service answers as the new version and, where a window
// was open, the new window has talked to it.
func healthy(j job, m Machine) error {
	if err := until(serviceWait, func() error {
		v, _, err := m.Ask()
		if err == nil && v != j.Version {
			err = fmt.Errorf("version %s answers", v)
		}
		return err
	}); err != nil {
		return fmt.Errorf("the new service: %w", err)
	}
	if m.Open(j.Windows) == 0 {
		return nil // nobody's window to judge by
	}
	if err := until(windowWait, func() error {
		_, st, err := m.Ask()
		if err == nil && !st.Window {
			err = errors.New("it has not come")
		}
		return err
	}); err != nil {
		return fmt.Errorf("the new window: %w", err)
	}
	return nil
}

func until(limit time.Duration, try func() error) error {
	end := time.Now().Add(limit)
	for {
		err := try()
		if err == nil || time.Now().After(end) {
			return err
		}
		time.Sleep(askEvery)
	}
}

func takeBack(dir string, j job, m Machine, why error, logf func(string, ...any)) error {
	logf("update %s: %v; going back to %s", j.Version, why, j.From)
	// The result first: the old service reads it when it starts.
	_ = writeJSON(filepath.Join(dir, resultFile), result{Version: j.Version, Error: why.Error()})
	if err := m.Restore(); err != nil {
		// The job and the kept copy stay: the next start tries again.
		logf("update: going back failed: %v", err)
		return err
	}
	m.Open(j.Windows)
	return finish(dir, j, m, why, logf)
}

func finish(dir string, j job, m Machine, why error, logf func(string, ...any)) error {
	r := result{Version: j.Version, OK: why == nil}
	if why != nil {
		r.Error = why.Error()
	}
	logf("update %s: done, ok=%v %s", j.Version, r.OK, r.Error)
	err := writeJSON(filepath.Join(dir, resultFile), r)
	_ = os.Remove(filepath.Join(dir, jobFile))
	_ = os.Remove(j.File)
	m.Clean()
	if why != nil {
		return why
	}
	return err
}
