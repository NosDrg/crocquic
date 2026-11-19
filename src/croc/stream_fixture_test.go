package croc

import (
	"context"
	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/relay"
	"github.com/schollz/croc/v11/src/testutil"
	"net"
	"os"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	comm.SetDialer(func(ctx context.Context, address string) (net.Conn, error) {
		return testutil.DialContext(ctx, "quic", address)
	})
	relay.SetListenerFactory(testutil.ListenContext)
	os.Setenv("CROC_CONFIG_DIR", mTempDir())
	os.Exit(m.Run())
}
func memoryDialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return testutil.DialContext(ctx, network, address)
}
func memoryDial(network, address string) (net.Conn, error) {
	return memoryDialTimeout(network, address, 30*time.Second)
}

func mTempDir() string {
	d, e := os.MkdirTemp("", "crocquic-core-unit-")
	if e != nil {
		panic(e)
	}
	return d
}
