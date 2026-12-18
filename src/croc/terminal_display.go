package croc

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"strings"
	"time"

	"github.com/schollz/croc/v11/src/termui"
	"github.com/schollz/croc/v11/src/utils"
	"github.com/schollz/progressbar/v3"
)

const (
	receiveStatusLookingForSender        = "looking for sender..."
	receiveStatusConnecting              = "connecting..."
	receiveStatusWaitingForSender        = "waiting for sender..."
	receiveStatusAuthenticatingCode      = "authenticating code..."
	receiveStatusOpeningTransferChannels = "opening transfer channels..."
	receiveStatusWaitingForFileList      = "waiting for file list..."
)

func writeReceiveStatus(output io.Writer, previousWidth int, status string) int {
	if previousWidth > 0 {
		_, _ = io.WriteString(output, "\r")
	}
	_, _ = io.WriteString(output, status)
	if padding := previousWidth - len(status); padding > 0 {
		_, _ = io.WriteString(output, strings.Repeat(" ", padding))
	}
	return len(status)
}

func clearReceiveStatus(output io.Writer, width int) {
	if width == 0 {
		return
	}
	_, _ = io.WriteString(output, "\r"+strings.Repeat(" ", width)+"\r")
}

func (c *Client) setReceiveStatus(status string) {
	output, _ := termui.Output(os.Stderr)
	c.receiveStatusWidth = writeReceiveStatus(output, c.receiveStatusWidth, status)
}

func (c *Client) clearReceiveStatus() {
	if c.receiveStatusWidth == 0 {
		return
	}
	output, _ := termui.Output(os.Stderr)
	clearReceiveStatus(output, c.receiveStatusWidth)
	c.receiveStatusWidth = 0
}

func (c *Client) newProgressBar(max int64, description string, throttle time.Duration) *progressbar.ProgressBar {
	if display := c.ensureProgressDisplay(false); display != nil {
		display.begin(max, description, c.finishedNum+1)
		return progressbar.NewOptions64(max,
			progressbar.OptionSetWriter(io.Discard),
			progressbar.OptionOnCompletion(c.fmtPrintUpdate),
		)
	}
	return c.newDataUnitProgressBar(max, description, throttle, c.fmtPrintUpdate)
}

func (c *Client) newDataUnitProgressBar(max int64, description string, throttle time.Duration, completed func()) *progressbar.ProgressBar {
	output, colorEnabled := termui.Output(os.Stderr)
	return termui.NewProgress(termui.ProgressConfig{
		Max:          max,
		Description:  termui.ProgressDescription("", description, colorEnabled),
		Writer:       output,
		ColorEnabled: colorEnabled,
		Hidden:       c.Options.SendingText,
		Throttle:     throttle,
		OnCompletion: completed,
	})
}

func quotedFilename(name string, colorEnabled bool) string {
	return "'" + termui.Filename(name, colorEnabled) + "'"
}

func peerIP(address string) string {
	address = strings.TrimSpace(address)
	if host, _, err := net.SplitHostPort(address); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(address, "[]")
}

func formatTransferDirection(isSender, peerToPeer bool, localAddress, peerAddress string) string {
	local := peerIP(localAddress)
	peer := peerIP(peerAddress)
	if !peerToPeer || local == "" {
		if isSender {
			return "->" + peer
		}
		return "<-" + peer
	}

	if isSender {
		return local + "->" + peer
	}
	return local + "<-" + peer
}

func (c *Client) peerToPeerDataPath() bool {
	switch c.selectedDataTransport.Load() {
	case selectedTransportRelay:
		address, _ := c.currentRelayControlRoute()
		return c.relayControlRouteIsPeerToPeer(address)
	case selectedTransportDirect:
		c.direct.bundleMu.Lock()
		p := directBundlePath(c.direct.bundle)
		c.direct.bundleMu.Unlock()
		return p == "" || p == "direct" || p == "direct-quic"
	default:
		return false
	}
}

// ClassifyTransferRoute returns a concise route tag (e.g., "local-lan-ipv4",
// "local-vpn", "local-ipv6-linklocal", or "relay") and an optional user notice
// when a local/direct transfer falls back to a VPN or IPv6 link-local route.
func ClassifyTransferRoute(isDirectP2P bool, peerAddr string, ifaceName string) (tag string, notice string) {
	if !isDirectP2P {
		return "relay", ""
	}
	host := strings.TrimSpace(peerAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		if utils.IsVPNInterfaceName(ifaceName) {
			return "local-vpn", "note: using VPN/Tailscale local route (use --no-local to force relay or --iface to pin LAN)"
		}
		return "local-lan-ipv4", ""
	}
	zone := addr.Zone()
	if zone == "" {
		zone = ifaceName
	}
	if utils.IsLinkLocalIPv6(addr) {
		return "local-ipv6-linklocal", "note: using IPv6 link-local route (use --no-local to force relay or --iface to pin LAN)"
	}
	if utils.IsCGNATIPv4(addr) || utils.IsVPNInterfaceName(zone) {
		return "local-vpn", "note: using VPN/Tailscale local route (use --no-local to force relay or --iface to pin LAN)"
	}
	if addr.Unmap().Is4() {
		if utils.IsRFC1918IPv4(addr) || addr.Unmap().IsLoopback() || addr.Unmap().IsLinkLocalUnicast() {
			return "local-lan-ipv4", ""
		}
		return "direct-wan", ""
	}
	return "local-lan-ipv6", ""
}

// activeDirectDataEndpoints returns the local and remote addresses of the first
// live data connection (c.conn[1:]) when selectedTransportDirect is active.
func (c *Client) activeDirectDataEndpoints() (localAddr, remoteAddr string) {
	if c.selectedDataTransport.Load() != selectedTransportDirect {
		return "", ""
	}
	conns := c.connectionsSnapshot()
	for i := 1; i < len(conns); i++ {
		dc := conns[i]
		if dc == nil || dc.Connection() == nil {
			continue
		}
		if ra := dc.Connection().RemoteAddr(); ra != nil {
			remoteAddr = ra.String()
		}
		if la := dc.Connection().LocalAddr(); la != nil {
			localAddr = la.String()
		}
		if remoteAddr != "" || localAddr != "" {
			return localAddr, remoteAddr
		}
	}
	return "", ""
}

func (c *Client) transferRouteSummary() (tag string, notice string) {
	_, peerAddr := c.activeDirectDataEndpoints()
	if peerAddr == "" {
		peerAddr = c.ExternalIPConnected
	}
	if peerAddr == "" {
		if conn := c.connection(0); conn != nil && conn.Connection() != nil && conn.Connection().RemoteAddr() != nil {
			peerAddr = conn.Connection().RemoteAddr().String()
		}
	}
	return ClassifyTransferRoute(c.peerToPeerDataPath(), peerAddr, c.Options.Interface)
}

func (c *Client) transferDirection() string {
	localAddr, peerAddr := c.activeDirectDataEndpoints()
	if localAddr == "" {
		localAddr = c.ExternalIP
	}
	if peerAddr == "" {
		peerAddr = c.ExternalIPConnected
	}
	return formatTransferDirection(
		c.Options.IsSender,
		c.peerToPeerDataPath(),
		localAddr,
		peerAddr,
	)
}

func preferredPeerIP(fallback, relayObserved string) string {
	fallback = peerIP(fallback)
	observed := peerIP(relayObserved)
	if isPublicIP(observed) {
		return observed
	}
	if isPublicIP(fallback) {
		return fallback
	}
	if observed != "" {
		return observed
	}
	return fallback
}

func preferredPublicIP(relayObserved string, localAddresses []string) string {
	observed := peerIP(relayObserved)
	if isPublicIP(observed) {
		return observed
	}
	for _, address := range localAddresses {
		if candidate := peerIP(address); isPublicIP(candidate) {
			return candidate
		}
	}
	return observed
}

func isPublicIP(address string) bool {
	addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(address), "[]"))
	if err != nil || utils.IsDisallowedTunnelIP(addr) {
		return false
	}
	ip := net.ParseIP(addr.Unmap().String())
	return ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate()
}

func formatNoTransferSummary(files []FileInfo, unchanged int, colorEnabled bool) string {
	if unchanged > 0 && unchanged == len(files) {
		detail := fmt.Sprintf("all %d files", unchanged)
		if unchanged == 1 {
			detail = quotedFilename(path.Join(files[0].FolderRemote, files[0].Name), colorEnabled)
		}
		return "\rAlready up to date: " + detail + "\n"
	}
	return "\rNo files transferred.\n"
}

func (c *Client) startSendProgress() {
	if c.firstSend {
		return
	}
	output, _ := termui.Output(os.Stderr)
	routeTag, routeNotice := c.transferRouteSummary()
	fmt.Fprintf(output, "\nSending (%s) [route=%s]\n", c.transferDirection(), routeTag)
	if !c.Options.DisableLocal && routeNotice != "" {
		fmt.Fprintf(output, "%s\n", routeNotice)
	}
	c.firstSend = true
	// if there are empty files, show them as already have been transferred now
	for i := range c.FilesToTransfer {
		if c.FilesToTransfer[i].Size == 0 {
			// setup the progressbar and takedown the progress bar for empty files
			description := fmt.Sprintf("%-*s", c.longestFilename, c.FilesToTransfer[i].Name)
			if len(c.FilesToTransfer) == 1 {
				description = c.FilesToTransfer[i].Name
				// description = ""
			}

			c.setProgressBar(c.newProgressBar(1, formatDescription(description), 0))
			c.finishProgress()
		}
	}
}
