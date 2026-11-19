package croc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/schollz/croc/v11/src/utils"
	"github.com/schollz/peerdiscovery"
)

// This private, short-lived hint makes two terminals on one host work even
// when the OS or VPN suppresses multicast loopback. It contains no code or key;
// connecting to a hint still requires the full PAKE exchange and confirmation.
type localEndpoint struct {
	Port     string `json:"port"`
	Instance string `json:"instance"`
	Expires  int64  `json:"expires"`
}

func (c *Client) endpointPath() string {
	dir, err := utils.GetConfigDir(true)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256([]byte(c.baseRoomName))
	return filepath.Join(dir, "local-senders", hex.EncodeToString(sum[:])+".json")
}
func (c *Client) publishLocalEndpoint() func() {
	p := c.endpointPath()
	if p == "" {
		return func() {}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return func() {}
	}
	instance := hex.EncodeToString(nonce[:])
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return func() {}
	}
	write := func() {
		b, _ := json.Marshal(localEndpoint{c.localRelayPort, instance, time.Now().Add(30 * time.Second).Unix()})
		f, err := os.CreateTemp(filepath.Dir(p), ".sender-")
		if err != nil {
			return
		}
		name := f.Name()
		defer os.Remove(name)
		if err = f.Chmod(0600); err != nil {
			f.Close()
			return
		}
		_, err = f.Write(b)
		ce := f.Close()
		if err != nil || ce != nil {
			return
		}
		_ = os.Rename(name, p)
	}
	write()
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-c.clientContext().Done():
				return
			case <-ticker.C:
				write()
			}
		}
	}()
	return func() {
		close(done)
		<-stopped
		b, err := os.ReadFile(p)
		var hint localEndpoint
		if err == nil && json.Unmarshal(b, &hint) == nil && hint.Instance == instance {
			_ = os.Remove(p)
		}
	}
}
func (c *Client) sameMachineSender() (peerdiscovery.Discovered, bool) {
	var d peerdiscovery.Discovered
	p := c.endpointPath()
	if p == "" {
		return d, false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return d, false
	}
	var hint localEndpoint
	if json.Unmarshal(b, &hint) != nil || hint.Expires < time.Now().Unix() || hint.Port == "" {
		return d, false
	}
	d.Address = "127.0.0.1"
	d.Payload = []byte(fileDiscoveryPrefix(true) + hint.Port)
	return d, true
}
