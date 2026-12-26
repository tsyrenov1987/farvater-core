// Command farvater-service is the part of Farvater for Windows that has the
// machine's rights. The installer registers it once, with the one UAC prompt
// there is; from then on the window starts like any program and asks this
// service over a named pipe.
//
//	farvater-service install     (register and start; updates an existing one)
//	farvater-service uninstall
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/ipc/namedpipe"

	"github.com/tsyrenov1987/farvater-core/desktop"
	"github.com/tsyrenov1987/farvater-core/selfupdate"
	"github.com/tsyrenov1987/farvater-core/service"
)

const (
	serviceName = "Farvater"
	description = "Держит соединение Farvater, чтобы приложению не нужны были права администратора."
	pipePath    = `\\.\pipe\farvater`

	// The machine owns the pipe; whoever sits at this computer, on its screen
	// or over Remote Desktop, may talk to it. Other computers cannot
	// (namedpipe refuses remote clients), nor can programs of other sessions'
	// services or the network account. Of those who connect, only the window
	// and administrators get answers (peers, peer_windows.go).
	pipeSDDL = "O:SYG:SYD:(A;;GA;;;SY)(A;;GRGW;;;IU)"

	// The folder holds the access code: the machine and administrators only.
	dirSDDL = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
)

func main() {
	isService, err := svc.IsWindowsService()
	if err != nil {
		log.Fatal(err)
	}
	if isService {
		if err := svc.Run(serviceName, handler{}); err != nil {
			os.Exit(1)
		}
		return
	}
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "install":
		err = byHand(installing(install))
	case "uninstall":
		err = byHand(removing(uninstall))
	case selfupdate.RunCommand, selfupdate.RecoverCommand:
		err = updateCommand(cmd)
	case "version":
		fmt.Println(service.Version)
	default:
		fmt.Fprintln(os.Stderr, "usage: farvater-service install | uninstall | version")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func install() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err == nil {
		defer s.Close()
		if err := end(s); err != nil {
			return err
		}
		c, err := s.Config()
		if err != nil {
			return err
		}
		c.BinaryPathName = `"` + exe + `"`
		c.StartType = mgr.StartAutomatic
		c.DisplayName, c.Description = serviceName, description
		if err := s.UpdateConfig(c); err != nil {
			return err
		}
	} else {
		s, err = m.CreateService(serviceName, exe, mgr.Config{
			DisplayName: serviceName,
			Description: description,
			StartType:   mgr.StartAutomatic,
		})
		if err != nil {
			return err
		}
		defer s.Close()
	}
	// A crash leaves the person's internet alone (nothing is cut off without
	// the tunnel's DNS rule, which the next start removes); come back quickly.
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 3600); err != nil {
		return err
	}
	return s.Start()
}

func uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return nil // nothing to remove
	}
	defer s.Close()
	if err := end(s); err != nil {
		return err
	}
	if err := s.Delete(); err != nil {
		return err
	}
	return desktop.Off()
}

// end stops the service, by force if need be: one that hangs must not keep
// another version out.
func end(s *mgr.Service) error {
	err := stop(s)
	if err == nil {
		return nil
	}
	_ = s.ResetRecoveryActions() // Windows is not to start it again
	if st, e := s.Query(); e == nil && st.ProcessId != 0 {
		if p, e := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, st.ProcessId); e == nil {
			_ = windows.TerminateProcess(p, 1)
			_, _ = windows.WaitForSingleObject(p, 10_000)
			windows.CloseHandle(p)
		}
	}
	return stop(s) // it may have ended by itself
}

// stop waits for the service to end; the installer replaces its files next.
// One still starting takes no orders, so it is asked until it does.
func stop(s *mgr.Service) error {
	asked := false
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		switch {
		case st.State == svc.Stopped:
			return nil
		case st.State == svc.StopPending || asked:
			continue
		}
		_, err = s.Control(svc.Stop)
		switch {
		case err == nil:
			asked = true
		case errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL), errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE):
		default:
			return err
		}
	}
	return errors.New("the service did not stop in 30 s")
}

type handler struct{}

func (handler) Execute(_ []string, r <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	logf := openLog()
	if err := lockDir(); err != nil {
		logf("state folder: %v", err) // the folder is the access code's only guard
		return true, 1
	}
	u := newUpdater(updatableApp(), logf)
	u.Recover()
	if err := desktop.Off(); err != nil && !os.IsNotExist(err) {
		logf("clean up after the last run: %v", err)
	}
	s := service.New(desktop.StateDir, service.RealHooks(), logf)
	l, err := listen()
	if err != nil {
		logf("pipe: %v", err)
		return true, 2
	}
	go serve(l, desk{s, u}, newPeers(logf).admit, logf)
	go u.Loop(context.Background())
	logf("started, version %s", service.Version)
	s.Resume()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			st <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			st <- svc.Status{State: svc.StopPending}
			_ = l.Close()
			s.Close(c.Cmd == svc.Shutdown)
			logf("stopped")
			return false, 0
		}
	}
	return false, 0
}

func lockDir() error {
	if err := os.MkdirAll(desktop.StateDir, 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(dirSDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(desktop.StateDir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func listen() (net.Listener, error) {
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL)
	if err != nil {
		return nil, err
	}
	return (&namedpipe.ListenConfig{SecurityDescriptor: sd}).Listen(pipePath)
}
