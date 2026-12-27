package main

import (
	"log"
	"syscall"
)

// hideFromOthers closes /proc/<pid> of this process (its environment has the dashboard
// password and the API keys) to the other services, which run as the same user: a decoy
// that got broken into could read it there.
func hideFromOthers() {
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0, 0, 0, 0); e != 0 {
		log.Printf("cannot hide the process: %v", e)
	}
}
