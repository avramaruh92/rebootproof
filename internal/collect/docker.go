package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DockerClient talks to the Docker Engine API. It only ever sends GET
// requests: rebootproof never changes anything on the host.
type DockerClient struct {
	http *http.Client
	base string
}

// NewDocker connects to host, a DOCKER_HOST value (unix:// or tcp://).
// An empty host means the default socket.
func NewDocker(host string) (*DockerClient, error) {
	if host == "" {
		host = "unix:///var/run/docker.sock"
	}
	u, err := url.Parse(host)
	if err != nil {
		return nil, fmt.Errorf("DOCKER_HOST %q: %w", host, err)
	}
	tr := &http.Transport{}
	base := ""
	switch u.Scheme {
	case "unix":
		path := u.Path
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		}
		base = "http://docker"
	case "tcp", "http":
		base = "http://" + u.Host
	default:
		return nil, fmt.Errorf("DOCKER_HOST scheme %q is not supported (use unix:// or tcp://)", u.Scheme)
	}
	return &DockerClient{http: &http.Client{Transport: tr, Timeout: 10 * time.Second}, base: base}, nil
}

func (c *DockerClient) get(path string, v any) error {
	resp, err := c.http.Get(c.base + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("GET %s: %s %s", path, resp.Status, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

type dockerInfo struct {
	DockerRootDir string
	LoggingDriver string
}

func (c *DockerClient) Info() (dockerInfo, error) {
	var i dockerInfo
	err := c.get("/info", &i)
	return i, err
}

type listEntry struct {
	ID string `json:"Id"`
}

// Inspect is the part of GET /containers/{id}/json that rebootproof reads.
type Inspect struct {
	Name           string
	ResolvConfPath string
	RestartCount   int
	Config         struct {
		Image       string
		Healthcheck *struct{ Test []string }
	}
	State struct {
		Running    bool
		Restarting bool
		Health     *struct{ Status string }
	}
	HostConfig struct {
		RestartPolicy struct{ Name string }
		AutoRemove    bool
		NetworkMode   string
		DNS           []string `json:"Dns"`
		LogConfig     struct {
			Type   string
			Config map[string]string
		}
	}
	Mounts []struct {
		Type        string
		Source      string
		Destination string
	}
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string
		}
	}
}

func (c *DockerClient) Containers() ([]Inspect, error) {
	var list []listEntry
	if err := c.get("/containers/json?all=1", &list); err != nil {
		return nil, err
	}
	out := make([]Inspect, 0, len(list))
	for _, e := range list {
		var in Inspect
		if err := c.get("/containers/"+url.PathEscape(e.ID)+"/json", &in); err != nil {
			continue // removed between list and inspect
		}
		out = append(out, in)
	}
	return out, nil
}

// parsePortKey splits "53/udp" into 53 and "udp".
func parsePortKey(k string) (int, string) {
	num, proto, _ := strings.Cut(k, "/")
	n, _ := strconv.Atoi(num)
	return n, proto
}
