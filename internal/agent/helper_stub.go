//go:build !linux

package agent

import (
	"errors"
	"mui/internal/shared"
)

func ServeHelper() error                           { return errors.New("Linux only") }
func CallHelper(string, shared.DesiredState) error { return errors.New("Linux only") }
func CallHelperJob(shared.Job) error               { return errors.New("Linux only") }
func QueryHostStatus() HostStatus                  { return HostStatus{UFW: "unsupported", Supported: false} }
func QueryIDSPoll() (shared.IDSReport, error)      { return shared.IDSReport{}, errors.New("Linux only") }
func QueryHealthScan(shared.Job) (shared.HealthFacts, error) { return shared.HealthFacts{}, errors.New("Linux only") }
func ReadCurrent() shared.DesiredState             { return shared.DesiredState{} }
func CoreVersion() string                          { return "unavailable" }
func CheckCoreBuild() error                        { return errors.New("Linux only") }
func coreMainPID() string                          { return "" }
