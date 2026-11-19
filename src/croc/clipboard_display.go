package croc

import "strings"

// localClipboardDisplay forces the X11 helper onto a local Unix transport.
// Remote or SSH-forwarded display endpoints must never initiate stream traffic.
func localClipboardDisplay(display string) (string, bool) {
	switch {
	case strings.HasPrefix(display, "unix/:"):
		display = strings.TrimPrefix(display, "unix/:")
	case strings.HasPrefix(display, "unix:"):
		display = strings.TrimPrefix(display, "unix:")
	case strings.HasPrefix(display, ":"):
		display = strings.TrimPrefix(display, ":")
	default:
		return "", false
	}
	parts := strings.Split(display, ".")
	if len(parts) > 2 {
		return "", false
	}
	for _, part := range parts {
		if part == "" {
			return "", false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return "", false
			}
		}
	}
	return "unix/:" + display, true
}
