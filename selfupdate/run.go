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
	handFile   = "by-hand" // a person has installed the app while a job was being done
)

// The phases of a job. Until installing nothing of the app has been touched.
const (
	preparing  = "preparing"
	installing = "installing"
	checking   = "checking"  // the new version is in place; is it healthy?
	restoring  = "restoring" // it is not to stay: the only way on is back
)

type job struct {
	Version string `json:"version"`
	From    string `json:"from"`
	File    string `json:"file"`
	Want    File   `json:"want"`
	App     string `json:"app"`
	Phase   string `json:"phase"`
	Windows []int  `json:"windows"`
	// Why and Again are the result's Error and Again, learnt before restoring
	// began: going back may take several starts.
	Why   string `json:"why,omitempty"`
	Again bool   `json:"again,omitempty"`
}

type result struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256,omitempty"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	// Again: it says nothing against the version (no room on the disk, the
	// power went), which is offered again.
	Again bool `json:"again,omitempty"`
}

// bars tells whether f was put in place here and did not work.
func (r *result) bars(version string, f File) bool {
	return r != nil && !r.OK && !r.Again && r.Version == version && (r.SHA256 == "" || r.SHA256 == f.SHA256)
}

// errCut: the power went, or the installing process was ended. Whether the
// version works was not learnt.
var errCut = errors.New("the installation was cut short")

// ErrNoWayBack: Restore finds no kept copy.
var ErrNoWayBack = errors.New("the kept copy is gone")

// errNobody: those whose windows were open have signed out, so there is no
// window to judge the new version by.
var errNobody = errors.New("nobody to open the window for")

func resultOf(j job, why error) result {
	r := result{Version: j.Version, SHA256: j.Want.SHA256, OK: why == nil}
	if why != nil {
		r.Error = why.Error()
		r.Again = j.Phase == preparing || errors.Is(why, errCut)
	}
	if j.Phase == restoring {
		r.OK, r.Error, r.Again = false, j.Why, j.Again
	}
	return r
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
	// Install replaces the app and starts the new service. Should this process
	// end on the way, the next start of the system must run RecoverCommand
	// even where the new service does not start.
	Install(file string) error
	// Open starts the app's window for each of who and says how many it
	// started; the error is of one still signed in whose window did not start.
	Open(who []int) (int, error)
	// Ask reads the running service's version and updater status.
	Ask() (version string, st Status, err error)
	// Restore puts back what Prepare kept and starts the old service. It may
	// be called after an Install that did only a part, and twice. With
	// nothing kept it changes nothing and says ErrNoWayBack.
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
	return locked(dir, logf, func(j job) error {
		if j.Phase == "" {
			return nil
		}
		m := machine(j.App)
		if j.Phase != preparing {
			return resume(dir, j, m, logf)
		}
		logf("update %s -> %s", j.From, j.Version)
		_ = os.Remove(filepath.Join(dir, handFile))
		err := checkFile(j.File, j.Want)
		if err == nil {
			err = m.Prepare(j.File, j.Version)
		}
		if err != nil {
			return finish(dir, j, m, fmt.Errorf("prepare: %w", err), logf)
		}
		j.Windows, j.Phase = m.Windows(), installing
		if err := writeJSON(filepath.Join(dir, jobFile), j); err != nil {
			j.Phase = preparing
			return finish(dir, j, m, err, logf)
		}
		if err = m.Install(j.File); err != nil {
			err = fmt.Errorf("install: %w", err)
		} else {
			j.Phase = checking
			if err := writeJSON(filepath.Join(dir, jobFile), j); err != nil {
				logf("update: %v", err) // cut short now, it would be taken back
			}
			if err = healthy(j, m); errors.Is(err, errNobody) {
				err = nil
			}
		}
		if err != nil {
			return takeBack(dir, j, m, err, logf)
		}
		return finish(dir, j, m, nil, logf)
	})
}

// Recover ends a job no process is doing any more.
func Recover(dir string, machine func(app string) Machine, logf func(string, ...any)) error {
	return locked(dir, logf, func(j job) error {
		m := machine(j.App)
		if j.Phase == "" {
			m.Clean() // cut short after the job was done
			_ = os.Remove(filepath.Join(dir, jobFile))
			return nil
		}
		if j.Phase == preparing {
			// Nothing was changed: the version is offered again.
			m.Clean()
			return os.Remove(filepath.Join(dir, jobFile))
		}
		return resume(dir, j, m, logf)
	})
}

// ByHand is called before a person's own installation or removal of the app,
// which a job left over must not undo. The function it returns is called with
// how that went: the job is dropped, or is there again.
func ByHand(dir string, machine func(app string) Machine, logf func(string, ...any)) (end func(error)) {
	path, aside := filepath.Join(dir, jobFile), filepath.Join(dir, "job.aside")
	if _, err := os.Stat(path); err != nil {
		return func(error) {}
	}
	release, err := lock(filepath.Join(dir, lockFile))
	if err != nil {
		// The installing process is at work. It is told not to go back.
		mark := filepath.Join(dir, handFile)
		logf("update: an installation by hand meanwhile")
		if err := os.WriteFile(mark, nil, 0o600); err != nil {
			logf("update: %v", err)
		}
		return func(err error) {
			if err != nil {
				_ = os.Remove(mark)
			}
		}
	}
	// Out of the sight of the service about to start.
	if err := os.Rename(path, aside); err != nil {
		logf("update: %v", err)
	}
	return func(err error) {
		defer release()
		if err != nil {
			_ = os.Rename(aside, path)
			return
		}
		logf("update: installed or removed by hand, the last job is dropped")
		_ = os.Remove(aside)
		machine("").Clean()
	}
}

// pending tells whether the job in dir has touched the app and is not over.
// One that has not is dropped.
func pending(dir string, logf func(string, ...any)) bool {
	path := filepath.Join(dir, jobFile)
	if _, err := os.Stat(path); err != nil {
		return false
	}
	busy := true
	_ = locked(dir, logf, func(j job) error {
		busy = j.Phase != "" && j.Phase != preparing
		if j.Phase == preparing {
			return os.Remove(path)
		}
		return nil
	})
	if _, err := os.Stat(path); err != nil {
		return false
	}
	return busy
}

// resume goes on with a job cut short after the app was touched. A version
// wholly in place stays if it is seen to work: a start of the system may be
// what the person did about a window that did not open.
func resume(dir string, j job, m Machine, logf func(string, ...any)) error {
	if j.Phase == restoring {
		return takeBack(dir, j, m, errors.New(j.Why), logf)
	}
	if j.Phase != checking {
		return takeBack(dir, j, m, errCut, logf)
	}
	logf("update %s: cut short while being checked, checking again", j.Version)
	if err := healthy(j, m); err != nil {
		return takeBack(dir, j, m, fmt.Errorf("%w: %v", errCut, err), logf)
	}
	return finish(dir, j, m, nil, logf)
}

// locked reads the job once this process alone may do it. With no job there,
// do gets an empty one.
func locked(dir string, logf func(string, ...any), do func(job) error) error {
	release, err := lock(filepath.Join(dir, lockFile))
	if err != nil {
		return nil // another process has it
	}
	defer release()
	b, err := os.ReadFile(filepath.Join(dir, jobFile))
	if os.IsNotExist(err) {
		return do(job{})
	}
	if err != nil {
		return err
	}
	var j job
	if err := json.Unmarshal(b, &j); err != nil {
		logf("update: the job cannot be read: %v", err)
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
	if n, err := m.Open(j.Windows); n == 0 {
		if err != nil {
			return fmt.Errorf("the new window does not start: %w", err)
		}
		if len(j.Windows) > 0 {
			return errNobody
		}
		return nil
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
	if _, err := os.Stat(filepath.Join(dir, handFile)); err == nil {
		_ = os.Remove(filepath.Join(dir, handFile))
		return finish(dir, j, m, fmt.Errorf("%w: installed by hand (%v)", errCut, why), logf)
	}
	logf("update %s: %v; going back to %s", j.Version, why, j.From)
	if j.Phase != restoring {
		r := resultOf(j, why)
		j.Phase, j.Why, j.Again = restoring, r.Error, r.Again
		if err := writeJSON(filepath.Join(dir, jobFile), j); err != nil {
			logf("update: %v", err)
		}
	}
	// The result first: the old service reads it when it starts.
	_ = writeJSON(filepath.Join(dir, resultFile), resultOf(j, why))
	if err := m.Restore(); errors.Is(err, ErrNoWayBack) {
		logf("update: %v", err) // nor will it be there at the next start
	} else if err != nil {
		// The job and the kept copy stay: the next start tries again.
		logf("update: going back failed: %v", err)
		return err
	}
	_, _ = m.Open(j.Windows)
	return finish(dir, j, m, why, logf)
}

func finish(dir string, j job, m Machine, why error, logf func(string, ...any)) error {
	r := resultOf(j, why)
	logf("update %s: done, ok=%v %s", j.Version, r.OK, r.Error)
	err := writeJSON(filepath.Join(dir, resultFile), r)
	if e := os.Remove(filepath.Join(dir, jobFile)); e != nil && !os.IsNotExist(e) {
		// It is not to be done again; while it might be, its copy stays.
		if e := writeJSON(filepath.Join(dir, jobFile), job{}); e != nil {
			return e
		}
	}
	_ = os.Remove(j.File)
	m.Clean()
	if why != nil {
		return why
	}
	return err
}
