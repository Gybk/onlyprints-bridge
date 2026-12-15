package bridgev1

import "testing"

func TestDisplayIPAddresses(t *testing.T) {
	for _, ip := range []string{"[fd00::1]:7125", "fe80::1%eth0", "fd00::5", "1.2.3.4", "::ffff:10.1.2.3", "１２７.０.０.１:90", "ｆｄ00:\u200b:1", "2001:db8::1", "IP:fd00::5", "host:1.2.3.4", "fd00::1.3mf", "1.2.3.4.gcode", "rtsp://[fd00::5]:443?x=foo"} {
		if got := Display("job " + ip + " done"); got != "job done" {
			t.Errorf("%q leaked as %q", ip, got)
		}
	}
}

func TestIPDoesNotHideSecretMarker(t *testing.T) {
	if got := Display("job token=fd00::1 hidden"); got != "job" {
		t.Fatalf("sensitive suffix exposed: %q", got)
	}
}

func TestSanitizeTextIPv6BeforeColon(t *testing.T) {
	for input, want := range map[string]string{
		"err fd00::5: refused": "err refused",
		"ip=fe80::1:":          "",
		"err fd00:: refused":   "err refused",
		"err fd00::: refused":  "err refused",
	} {
		if got := SanitizeText(input); got != want {
			t.Errorf("%q: got %q, want %q", input, got, want)
		}
	}
}
