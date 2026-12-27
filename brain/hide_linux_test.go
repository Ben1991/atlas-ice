package main

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Somebody with our own user must not read our environment.
func TestHideFromOthers(t *testing.T) {
	if os.Getenv("HIDE_CHILD") != "" {
		if os.Getenv("HIDE_CHILD") == "yes" {
			hideFromOthers()
		}
		os.Stdout.WriteString("ready\n")
		time.Sleep(5 * time.Second)
		return
	}
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	for _, hide := range []string{"no", "yes"} {
		c := exec.Command(os.Args[0], "-test.run=TestHideFromOthers$")
		c.Env = append(os.Environ(), "HIDE_CHILD="+hide)
		out, _ := c.StdoutPipe()
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		out.Read(make([]byte, 6))
		// the parent of a process is an ordinary reader here: only the user matters
		b, err := exec.Command("cat", "/proc/"+strconv.Itoa(c.Process.Pid)+"/environ").Output()
		if seen := err == nil && strings.Contains(string(b), "HIDE_CHILD"); seen != (hide == "no") {
			t.Errorf("hidden: %s, environment read by others: %v", hide, seen)
		}
		c.Process.Kill()
		c.Wait()
	}
}
