package collect

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"strconv"
	"time"

	"github.com/avramaruh92/rebootproof/internal/snap"
)

var rcodes = map[byte]string{
	0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
}

// ProbeDNS asks server for the root zone's NS records over UDP, a query any
// recursive resolver answers without looking up a real domain. It tries
// twice. NOERROR counts as an answer.
func ProbeDNS(server string, timeout time.Duration) snap.Probe {
	p := snap.Probe{Server: server, Result: "no answer"}
	for try := 0; try < 2; try++ {
		code, err := query(net.JoinHostPort(server, "53"), timeout)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				p.Result = "timeout"
			} else {
				p.Result = err.Error()
			}
			continue
		}
		p.Result = rcodes[code]
		if p.Result == "" {
			p.Result = "rcode " + strconv.Itoa(int(code))
		}
		p.OK = code == 0
		if p.OK {
			return p
		}
	}
	return p
}

func query(addr string, timeout time.Duration) (byte, error) {
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	var id [2]byte
	_, _ = rand.Read(id[:])
	msg := []byte{
		id[0], id[1],
		0x01, 0x00, // standard query, recursion desired
		0x00, 0x01, // one question
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00,       // root name
		0x00, 0x02, // type NS
		0x00, 0x01, // class IN
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(msg); err != nil {
		return 0, err
	}
	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return 0, err
		}
		if n < 12 || buf[0] != id[0] || buf[1] != id[1] || buf[2]&0x80 == 0 {
			continue // not our reply
		}
		return byte(binary.BigEndian.Uint16(buf[2:4]) & 0x0f), nil
	}
}
