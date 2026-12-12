// Package backup takes and restores Valkey backups.
package backup

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// eofMarkLen is the length of the mark that ends a diskless RDB transfer.
const eofMarkLen = 40

// FetchRDB asks the server on rw for a snapshot of its dataset as a replica
// would, but for the RDB only (REPLCONF rdb-only), and copies it to w. It
// authenticates as user (the default user when "") with password, unless
// password is "". It returns the number of bytes copied.
func FetchRDB(rw io.ReadWriter, user, password string, w io.Writer) (int64, error) {
	r := bufio.NewReader(rw)
	if password != "" {
		args := []string{"AUTH", password}
		if user != "" {
			args = []string{"AUTH", user, password}
		}
		if err := command(rw, r, args...); err != nil {
			return 0, fmt.Errorf("AUTH: %w", err)
		}
	}
	if err := command(rw, r, "REPLCONF", "rdb-only", "1"); err != nil {
		return 0, fmt.Errorf("REPLCONF rdb-only: %w", err)
	}
	if _, err := rw.Write(resp("SYNC")); err != nil {
		return 0, err
	}
	// The server sends newlines to keep the link up while it prepares the
	// snapshot, then $<length> or $EOF:<mark>.
	var line string
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return 0, fmt.Errorf("reading the SYNC reply: %w", err)
		}
		if l = strings.TrimRight(l, "\r\n"); l != "" {
			line = l
			break
		}
	}
	switch {
	case strings.HasPrefix(line, "-"):
		return 0, fmt.Errorf("SYNC: %s", line[1:])
	case strings.HasPrefix(line, "$EOF:"):
		mark := []byte(line[len("$EOF:"):])
		if len(mark) != eofMarkLen {
			return 0, fmt.Errorf("SYNC: bad EOF mark %q", line)
		}
		return copyUntilMark(r, w, mark)
	case strings.HasPrefix(line, "$"):
		n, err := strconv.ParseInt(line[1:], 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("SYNC: bad length %q", line)
		}
		copied, err := io.CopyN(w, r, n)
		if err != nil {
			return copied, fmt.Errorf("copying the RDB: %w", err)
		}
		return copied, nil
	}
	return 0, fmt.Errorf("SYNC: unexpected reply %q", line)
}

// copyUntilMark copies r to w up to the mark that ends the transfer, which
// it leaves out.
func copyUntilMark(r io.Reader, w io.Writer, mark []byte) (int64, error) {
	var held []byte // the last bytes read, which may be the start of the mark
	buf := make([]byte, 64*1024)
	var total int64
	for {
		n, err := r.Read(buf)
		held = append(held, buf[:n]...)
		if len(held) >= eofMarkLen && bytes.Equal(held[len(held)-eofMarkLen:], mark) {
			m, werr := w.Write(held[:len(held)-eofMarkLen])
			return total + int64(m), werr
		}
		if len(held) > eofMarkLen {
			out := held[:len(held)-eofMarkLen]
			m, werr := w.Write(out)
			total += int64(m)
			if werr != nil {
				return total, werr
			}
			held = append(held[:0], held[len(held)-eofMarkLen:]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return total, errors.New("connection closed before the end of the RDB")
			}
			return total, err
		}
	}
}

func resp(args ...string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	return b.Bytes()
}

// command sends one command and expects +OK.
func command(w io.Writer, r *bufio.Reader, args ...string) error {
	if _, err := w.Write(resp(args...)); err != nil {
		return err
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "+") {
		return errors.New(strings.TrimPrefix(line, "-"))
	}
	return nil
}
