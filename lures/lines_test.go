package main

import (
	"bufio"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// flood sends open, then endless x's with no line end, and returns how much the decoy took before hanging up.
func flood(t *testing.T, conn func(net.Conn), open string) int64 {
	t.Helper()
	cli, srv := net.Pipe()
	defer cli.Close()
	go conn(srv)
	go func() { // whatever it answers
		b := make([]byte, 4096)
		for {
			if _, err := cli.Read(b); err != nil {
				return
			}
		}
	}()
	var sent atomic.Int64
	cli.SetWriteDeadline(time.Now().Add(5 * time.Second))
	cli.Write([]byte(open))
	chunk := []byte(strings.Repeat("x", 4096))
	for sent.Load() < 4<<20 {
		n, err := cli.Write(chunk)
		sent.Add(int64(n))
		if err != nil {
			break
		}
	}
	return sent.Load()
}

// A line that never ends must not fill the memory all the decoys share.
func TestEndlessLineIsCut(t *testing.T) {
	captureLog(t)
	for name, c := range map[string]struct {
		conn func(net.Conn)
		open string
	}{
		"ftp":          {ftpConn, ""},
		"smtp":         {smtpConn, ""},
		"smtp login":   {smtpConn, "AUTH LOGIN\r\n"},
		"smtp plain":   {smtpConn, "AUTH PLAIN\r\n"},
		"pop3":         {pop3Conn, ""},
		"imap":         {imapConn, ""},
		"imap login":   {imapConn, "a AUTHENTICATE LOGIN\r\n"},
		"redis":        {redisConn, ""},
		"redis header": {redisConn, "*1\r\n"},
	} {
		if n := flood(t, c.conn, c.open); n > 2*maxLine {
			t.Errorf("%s: still reading after %d bytes", name, n)
		}
	}
}

// One Redis request may not add up to megabytes either.
func TestRedisRequestIsCut(t *testing.T) {
	captureLog(t)
	arg := "$65536\r\n" + strings.Repeat("y", 65536) + "\r\n"
	if _, err := readRESP(bufio.NewReader(strings.NewReader("*8\r\n" + strings.Repeat(arg, 8)))); err == nil {
		t.Error("half a megabyte in one request was accepted")
	}
	args, err := readRESP(bufio.NewReader(strings.NewReader("*3\r\n$3\r\nSET\r\n$1\r\nk\r\n" + arg)))
	if err != nil || len(args) != 3 || len(args[2]) != 65536 {
		t.Errorf("a normal big SET was refused: %v", err)
	}
}

func TestReadLine(t *testing.T) {
	long := strings.Repeat("a", maxLine-1) + "\n"
	r := bufio.NewReader(strings.NewReader("one\r\n" + long + "left"))
	for _, want := range []string{"one\r\n", long} {
		if got, err := readLine(r); err != nil || got != want {
			t.Fatalf("%d bytes, %v", len(got), err)
		}
	}
	if got, err := readLine(r); err == nil || got != "left" {
		t.Errorf("the end of the connection: %q %v", got, err)
	}
	if _, err := readLine(bufio.NewReader(strings.NewReader("a" + long))); err != errLongLine {
		t.Errorf("one byte too many: %v", err)
	}
}

// A mail with a very long line is still a mail: only the line that is just a dot ends it.
func TestSMTPDataLongLines(t *testing.T) {
	line := strings.Repeat("z", 4095) + ".\r\n" // the dot opens the second read of a 4 KB buffer
	in := "Subject: hi\r\n" + line + strings.Repeat("w", 5000) + "\r\n.\r\nQUIT\r\n"
	r := bufio.NewReader(strings.NewReader(in))
	got, err := readSMTPData(r)
	if err != nil || got != strings.TrimSuffix(in, ".\r\nQUIT\r\n") {
		t.Fatalf("%d bytes, %v", len(got), err)
	}
	if rest, _ := r.ReadString('\n'); rest != "QUIT\r\n" {
		t.Errorf("left %q", rest)
	}
	big := strings.Repeat("q", 3<<20) + "\r\n.\r\nQUIT\r\n" // one line, 3 MB
	r = bufio.NewReader(strings.NewReader(big))
	got, err = readSMTPData(r)
	if err != nil || len(got) > maxMail+4096 {
		t.Errorf("kept %d bytes, %v", len(got), err)
	}
	if rest, _ := r.ReadString('\n'); rest != "QUIT\r\n" {
		t.Errorf("after a big mail: %q", rest)
	}
}
