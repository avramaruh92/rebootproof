package collect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The queries below serve `rebootproof mcp`. Like the rest of the client
// they only send GET requests.

var containerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// ValidName reports whether s can be a container name or ID.
func ValidName(s string) bool { return containerNameRe.MatchString(s) }

func (c *DockerClient) open(ctx context.Context, path string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		msg := strings.TrimSpace(string(b))
		var e struct{ Message string }
		if json.Unmarshal(b, &e) == nil && e.Message != "" {
			msg = e.Message
		}
		return nil, fmt.Errorf("%s: %s", resp.Status, msg)
	}
	return resp.Body, nil
}

func (c *DockerClient) getJSON(ctx context.Context, path string, v any) error {
	body, err := c.open(ctx, path)
	if err != nil {
		return err
	}
	defer body.Close()
	return json.NewDecoder(io.LimitReader(body, 32<<20)).Decode(v)
}

// Summary is one row of GET /containers/json.
type Summary struct {
	ID     string `json:"Id"`
	Names  []string
	Image  string
	State  string
	Status string
	Labels map[string]string
}

// Name is the container name without the leading slash.
func (s Summary) Name() string {
	if len(s.Names) == 0 {
		return s.ID[:min(12, len(s.ID))]
	}
	return strings.TrimPrefix(s.Names[0], "/")
}

// List returns every container, running or not.
func (c *DockerClient) List(ctx context.Context) ([]Summary, error) {
	var out []Summary
	err := c.getJSON(ctx, "/containers/json?all=1", &out)
	return out, err
}

// Detail is the part of GET /containers/{id}/json that the MCP tools show.
// Config.Env is read so values can be hidden; only its keys are ever shown.
type Detail struct {
	ID           string `json:"Id"`
	Name         string
	Created      string
	RestartCount int
	Config       struct {
		Image       string
		Tty         bool
		Env         []string
		Labels      map[string]string
		Healthcheck *struct {
			Test        []string
			Interval    int64
			Timeout     int64
			Retries     int
			StartPeriod int64
		}
	}
	State struct {
		Status     string
		Running    bool
		Restarting bool
		OOMKilled  bool
		ExitCode   int
		Error      string
		StartedAt  string
		FinishedAt string
		Health     *struct {
			Status        string
			FailingStreak int
			Log           []struct {
				Start    string
				End      string
				ExitCode int
				Output   string
			}
		}
	}
	HostConfig struct {
		RestartPolicy struct {
			Name              string
			MaximumRetryCount int
		}
		NetworkMode string
		Memory      int64
		NanoCpus    int64 `json:"NanoCpus"`
		LogConfig   struct {
			Type   string
			Config map[string]string
		}
	}
	Mounts []struct {
		Type        string
		Name        string
		Source      string
		Destination string
		RW          bool
	}
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string
		}
		Networks map[string]json.RawMessage
	}
}

// Detail inspects one container by name or ID.
func (c *DockerClient) Detail(ctx context.Context, name string) (Detail, error) {
	var d Detail
	if !ValidName(name) {
		return d, fmt.Errorf("not a container name: %q", name)
	}
	err := c.getJSON(ctx, "/containers/"+url.PathEscape(name)+"/json", &d)
	d.Name = strings.TrimPrefix(d.Name, "/")
	return d, err
}

// Details inspects every container (for restart counts and env keys).
func (c *DockerClient) Details(ctx context.Context) ([]Detail, error) {
	list, err := c.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Detail, 0, len(list))
	for _, s := range list {
		d, err := c.Detail(ctx, s.ID)
		if err != nil {
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			continue // removed between list and inspect
		}
		out = append(out, d)
	}
	return out, nil
}

// LogQuery selects container log lines.
type LogQuery struct {
	Tail  int       // last N lines
	Since time.Time // zero means no lower bound
}

// Logs returns log lines (stdout and stderr merged, with timestamps).
func (c *DockerClient) Logs(ctx context.Context, name string, tty bool, q LogQuery) ([]string, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("not a container name: %q", name)
	}
	v := url.Values{}
	v.Set("stdout", "1")
	v.Set("stderr", "1")
	v.Set("timestamps", "1")
	v.Set("tail", strconv.Itoa(q.Tail))
	if !q.Since.IsZero() {
		v.Set("since", strconv.FormatInt(q.Since.Unix(), 10))
	}
	body, err := c.open(ctx, "/containers/"+url.PathEscape(name)+"/logs?"+v.Encode())
	if err != nil {
		return nil, err
	}
	defer body.Close()
	r := io.LimitReader(body, 16<<20)
	var raw []byte
	if tty {
		raw, err = io.ReadAll(r)
	} else {
		raw, err = Demux(r)
	}
	if err != nil && len(raw) == 0 {
		return nil, err
	}
	text := strings.TrimRight(string(raw), "\n")
	if text == "" {
		return nil, nil
	}
	return strings.Split(text, "\n"), nil
}

// Demux joins Docker's multiplexed stdout/stderr stream (8-byte frame
// headers) into plain bytes, in arrival order.
func Demux(r io.Reader) ([]byte, error) {
	var out bytes.Buffer
	br := bufio.NewReader(r)
	hdr := make([]byte, 8)
	for {
		if _, err := io.ReadFull(br, hdr); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return out.Bytes(), nil
			}
			return out.Bytes(), err
		}
		n := binary.BigEndian.Uint32(hdr[4:])
		if _, err := io.CopyN(&out, br, int64(n)); err != nil {
			return out.Bytes(), err
		}
	}
}

// Event is one Docker event, reduced to fields that hold no secrets.
type Event struct {
	Type   string
	Action string
	Time   time.Time
	Name   string
	Exit   string
	Image  string
}

// Events returns the events between since and until (both in the past).
func (c *DockerClient) Events(ctx context.Context, since, until time.Time, typ string) ([]Event, error) {
	v := url.Values{}
	v.Set("since", strconv.FormatInt(since.Unix(), 10))
	v.Set("until", strconv.FormatInt(until.Unix(), 10))
	if typ != "" {
		f, _ := json.Marshal(map[string][]string{"type": {typ}})
		v.Set("filters", string(f))
	}
	body, err := c.open(ctx, "/events?"+v.Encode())
	if err != nil {
		return nil, err
	}
	defer body.Close()
	dec := json.NewDecoder(io.LimitReader(body, 32<<20))
	var out []Event
	for {
		var e struct {
			Type     string
			Action   string
			TimeNano int64 `json:"timeNano"`
			Actor    struct {
				ID         string
				Attributes map[string]string
			}
		}
		if err := dec.Decode(&e); err != nil {
			if err == io.EOF {
				return out, nil
			}
			return out, err
		}
		name := e.Actor.Attributes["name"]
		if name == "" && len(e.Actor.ID) >= 12 {
			name = e.Actor.ID[:12]
		}
		img := ""
		if e.Type == "container" {
			img = e.Actor.Attributes["image"]
		}
		out = append(out, Event{
			Type:   e.Type,
			Action: e.Action,
			Time:   time.Unix(0, e.TimeNano),
			Name:   name,
			Exit:   e.Actor.Attributes["exitCode"],
			Image:  img,
		})
	}
}
