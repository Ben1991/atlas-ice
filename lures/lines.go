package main

import (
	"bufio"
	"errors"
)

const (
	maxLine  = 64 << 10  // one line from a client; the limit of a real Redis
	maxMail  = 256 << 10 // what is kept of one mail
	maxRedis = 256 << 10 // the arguments of one Redis request
)

var errLongLine = errors.New("line too long")

// readLine is ReadString('\n') with a limit: somebody who never ends the line would
// otherwise fill the memory all the decoys share, and take them down together.
func readLine(r *bufio.Reader) (string, error) {
	var b []byte
	for {
		p, err := r.ReadSlice('\n')
		if len(b)+len(p) > maxLine {
			return "", errLongLine
		}
		b = append(b, p...)
		if err != bufio.ErrBufferFull {
			return string(b), err
		}
	}
}
